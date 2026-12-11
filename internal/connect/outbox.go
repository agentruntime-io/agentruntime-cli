package connect

// The acknowledged event outbox (Edge reliability spec, monorepo docs/architecture/EDGE_RELIABILITY_SPEC.md,
// sections 5.1 to 5.7 and 6.2).
//
//   - Every event, history state and drop report is an outbox record with the id "<generation>.<boot>.<hseq>"; hseq
//     counts from 1 in each run of connect (boot). A record stays until the platform answers event_ack (stored,
//     duplicate or refused: final). Error frames naming a record (rate_limited, slow_down, unavailable, not_ready)
//     are transient: the record is sent again after retry_after_ms. A record with no answer is sent again after
//     30 s.
//   - Events declared durability "persistent" (and history states of a resource with state_history "persistent") are
//     kept in outbox.json, rewritten atomically, so they survive a restart; the others are kept in memory.
//   - emit returns an explicit outcome: persisted, buffered_volatile, rejected_capacity, rejected_size,
//     storage_failed, rejected_rate or not_accepted. There is no flash write budget on a computer, so
//     rejected_budget never happens here.
//   - A full outbox drops, per the event's overflow rule, the oldest unsent record of that event from this run
//     (drop_oldest, the default; a drop report is sent) or refuses the new one (drop_newest). Events older than
//     their max_age_s are dropped unsent (drop report, reason expired).
//   - Records are sent oldest first, at most event_window unacked at a time; records made before the connection's
//     welcome are replays (replay bucket), the others live (live bucket). Plain state reports keep "latest wins" with
//     an sseq; each resource's last state is sent again after every new session.

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

const (
	outboxFile            = "outbox.json"
	defaultOutboxRecords  = 256
	maxOutboxRecords      = 4096
	maxRecordBytes        = maxFrameBytes - 1024
	recordResendAfter     = 30 * time.Second
	recordRetryDefault    = time.Second
	maxDropRanges         = 32
	stateInterval         = 1100 * time.Millisecond // the relay takes one plain state per second per resource
	healthEvery           = 5 * time.Minute
	healthMinGap          = 10 * time.Second
	defaultEventsPerS     = 10
	defaultEventBurst     = 50
	defaultReplayPerS     = 20
	defaultReplayBurst    = 50
	defaultEventWindow    = 8
	clientRateMargin      = 0.9 // a little under the relay's buckets, so arrival jitter never trips them
	outboxIdle            = time.Hour
	kindEvent             = "event"
	kindState             = "state"
	kindDropped           = "dropped"
	dropOverflow          = "overflow"
	dropExpired           = "expired"
	emitPersisted         = "persisted"
	emitBufferedVolatile  = "buffered_volatile"
	emitRejectedCapacity  = "rejected_capacity"
	emitRejectedSize      = "rejected_size"
	emitStorageFailed     = "storage_failed"
	emitRejectedRate      = "rejected_rate"
	emitNotAccepted       = "not_accepted"
	degradedJournalFull   = "journal_full"
	degradedStorageFailed = "storage_failed"
	degradedOutboxFull    = "outbox_full"
)

// emitOK reports whether an emit outcome kept the record.
func emitOK(outcome string) bool { return outcome == emitPersisted || outcome == emitBufferedVolatile }

type dropInfo struct {
	Ranges [][2]int64 `json:"ranges"`
	Count  int64      `json:"count"`
	Reason string     `json:"reason"`
}

// record is one outbox record. The exported fields are what outbox.json keeps.
type record struct {
	ID         string          `json:"id"`
	Gen        int64           `json:"gen"`
	Boot       int64           `json:"boot"`
	HSeq       int64           `json:"hseq"`
	Kind       string          `json:"kind"`
	Resource   string          `json:"resource"`
	Event      string          `json:"event,omitempty"`
	Key        string          `json:"key,omitempty"`
	Payload    json.RawMessage `json:"payload,omitempty"`
	TS         int64           `json:"ts"`
	Persistent bool            `json:"persistent,omitempty"`
	Dropped    *dropInfo       `json:"dropped,omitempty"`

	created  time.Time // when emitted in this run; zero for a record read from outbox.json
	maxAge   time.Duration
	sentSess int64 // the session it was last sent on (0: not sent in this session)
	sentAt   time.Time
	retryAt  time.Time
	frozen   bool // a drop report already sent is not extended
	size     int
}

func recordID(gen, boot, hseq int64) string {
	return strconv.FormatInt(gen, 10) + "." + strconv.FormatInt(boot, 10) + "." + strconv.FormatInt(hseq, 10)
}

type outboxDoc struct {
	Records []*record `json:"records"`
}

type bucket struct {
	rate, burst, tokens float64
	at                  time.Time
}

func (b *bucket) refill(now time.Time) {
	if now.After(b.at) {
		b.tokens += now.Sub(b.at).Seconds() * b.rate
		if b.tokens > b.burst {
			b.tokens = b.burst
		}
		b.at = now
	}
}

func (b *bucket) setRate(rate, burst float64, now time.Time) {
	b.refill(now)
	b.rate, b.burst = rate, burst
	if b.tokens > burst {
		b.tokens = burst
	}
}

func (b *bucket) take(now time.Time) bool {
	b.refill(now)
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

func (b *bucket) wait(now time.Time) time.Duration {
	b.refill(now)
	if b.tokens >= 1 || b.rate <= 0 {
		return 0
	}
	return time.Duration((1-b.tokens)/b.rate*float64(time.Second)) + time.Millisecond
}

type stateSlot struct {
	state   json.RawMessage
	setAt   time.Time
	pending bool
	sentAt  time.Time
}

// outbox keeps the records and plain states and sends them while a connection is ready.
type outbox struct {
	c      *Client
	notify chan struct{}
	path   string // "" when there is no state directory: persistent records are then refused or kept in RAM
	write  func(string, []byte) error
	ramCap int
	perCap int
	now    func() time.Time

	mu             sync.Mutex
	recs           []*record
	gen, boot      int64
	hseq, sseq     int64
	states         map[string]*stateSlot
	last           map[string]json.RawMessage // the last state of each resource (plain or history)
	live, replay   bucket
	window         int
	sess           int64
	welcomeAt      time.Time
	drops          map[string]*record // unsent drop reports, by resource/event/reason/generation
	droppedTotal   int64
	fallbacksTotal int64
	writeFailures  int
	failedAt       time.Time
	dirty          bool // the last write failed: the file is behind memory, written again on the next flush
	healthAt       time.Time
	healthDegraded string
	healthSess     int64
	// held stops sending while a test emits a burst (the conformance device's emit_test without pump).
	held atomic.Bool
}

func newOutbox(c *Client, dir string, ramCap, perCap int, gen, boot int64, write func(string, []byte) error) (*outbox, []string) {
	if ramCap <= 0 {
		ramCap = defaultOutboxRecords
	}
	if perCap <= 0 {
		perCap = defaultOutboxRecords
	}
	if write == nil {
		write = storeWrite
	}
	now := time.Now()
	o := &outbox{c: c, notify: make(chan struct{}, 1), write: write, ramCap: ramCap, perCap: perCap, now: time.Now,
		gen: gen, boot: boot, states: map[string]*stateSlot{}, last: map[string]json.RawMessage{}, drops: map[string]*record{},
		live:   bucket{rate: defaultEventsPerS * clientRateMargin, burst: defaultEventBurst, tokens: defaultEventBurst, at: now},
		replay: bucket{rate: defaultReplayPerS * clientRateMargin, burst: defaultReplayBurst, tokens: defaultReplayBurst, at: now},
		window: defaultEventWindow}
	var notes []string
	if dir == "" {
		return o, notes
	}
	o.path = filepath.Join(dir, outboxFile)
	raw, err := os.ReadFile(o.path)
	switch {
	case err == nil:
		var doc outboxDoc
		if json.Unmarshal(raw, &doc) != nil {
			_ = os.Rename(o.path, o.path+".bad")
			notes = append(notes, "the event outbox could not be read; it was moved to "+outboxFile+".bad")
			break
		}
		for _, r := range doc.Records {
			if r == nil || r.ID != recordID(r.Gen, r.Boot, r.HSeq) || r.HSeq < 1 || r.Resource == "" {
				continue
			}
			r.Persistent, r.frozen = true, true
			r.size = len(r.Payload) + len(r.Key) + 256
			o.recs = append(o.recs, r)
		}
		sort.SliceStable(o.recs, func(a, b int) bool {
			x, y := o.recs[a], o.recs[b]
			if x.Gen != y.Gen {
				return x.Gen < y.Gen
			}
			if x.Boot != y.Boot {
				return x.Boot < y.Boot
			}
			return x.HSeq < y.HSeq
		})
		if len(o.recs) > 0 {
			notes = append(notes, strconv.Itoa(len(o.recs))+" undelivered event record(s) kept from the last run will be sent again")
		}
	case errors.Is(err, os.ErrNotExist):
	default:
		notes = append(notes, "the event outbox cannot be read: "+err.Error())
	}
	return o, notes
}

func (o *outbox) poke() {
	select {
	case o.notify <- struct{}{}:
	default:
	}
}

// persistentOK reports whether persistent records can be written now.
func (o *outbox) persistentOKLocked() bool {
	return o.path != "" && (o.failedAt.IsZero() || o.now().Sub(o.failedAt) >= storeUnhealthyFor)
}

func (o *outbox) saveLocked() error {
	doc := outboxDoc{Records: []*record{}}
	for _, r := range o.recs {
		if r.Persistent {
			doc.Records = append(doc.Records, r)
		}
	}
	b, err := json.Marshal(doc)
	if err == nil {
		err = o.write(o.path, b)
	}
	if err != nil {
		o.failedAt = o.now()
		o.writeFailures++
		o.dirty = true
		return err
	}
	o.failedAt, o.dirty = time.Time{}, false
	return nil
}

func (o *outbox) countsLocked() (ram, per int) {
	for _, r := range o.recs {
		if r.Kind == kindDropped {
			continue
		}
		if r.Persistent {
			per++
		} else {
			ram++
		}
	}
	return
}

func (o *outbox) removeLocked(r *record) {
	for i, x := range o.recs {
		if x == r {
			o.recs = append(o.recs[:i], o.recs[i+1:]...)
			break
		}
	}
	if r.Kind == kindDropped {
		for k, d := range o.drops {
			if d == r {
				delete(o.drops, k)
			}
		}
	}
}

// addDropLocked notes victim in a drop report of its event (history states are counted only: a drop report names
// an event). It returns true when a persistent record changed.
func (o *outbox) addDropLocked(victim *record, reason string) bool {
	o.droppedTotal++
	if victim.Kind != kindEvent {
		return false
	}
	key := victim.Resource + "/" + victim.Event + "/" + reason + "/" + strconv.FormatInt(victim.Gen, 10) + "/" + strconv.FormatInt(victim.Boot, 10)
	d := o.drops[key]
	if d != nil && !d.frozen && d.sentSess == 0 && len(d.Dropped.Ranges) < maxDropRanges {
		last := &d.Dropped.Ranges[len(d.Dropped.Ranges)-1]
		if victim.HSeq == last[1]+1 {
			last[1] = victim.HSeq
		} else {
			d.Dropped.Ranges = append(d.Dropped.Ranges, [2]int64{victim.HSeq, victim.HSeq})
		}
		d.Dropped.Count++
		if victim.Persistent && o.path != "" && !d.Persistent {
			d.Persistent = true
		}
		return d.Persistent
	}
	if victim.Boot != o.boot {
		return false // a report can only be made in this run's numbering; earlier runs' drops stay gaps
	}
	o.hseq++
	d = &record{ID: recordID(o.gen, o.boot, o.hseq), Gen: o.gen, Boot: o.boot, HSeq: o.hseq, Kind: kindDropped, Resource: victim.Resource,
		Event: victim.Event, TS: o.now().UnixMilli(), Persistent: victim.Persistent && o.path != "", created: o.now(), size: 512,
		Dropped: &dropInfo{Ranges: [][2]int64{{victim.HSeq, victim.HSeq}}, Count: 1, Reason: reason}}
	o.recs = append(o.recs, d)
	o.drops[key] = d
	return d.Persistent
}

// emitOptions describe how one record is kept.
type emitOptions struct {
	persistent, fallbackRAM, dropNewest bool
	maxAge                              time.Duration
}

func eventOptions(ev Event) emitOptions {
	o := emitOptions{persistent: ev.Durability == "persistent", fallbackRAM: ev.Fallback == "ram", dropNewest: ev.Overflow == "drop_newest"}
	if ev.MaxAgeS != nil {
		o.maxAge = time.Duration(*ev.MaxAgeS) * time.Second
	}
	return o
}

// emit adds a record and returns its outcome and id ("" when refused).
func (o *outbox) emit(kind, resource, event, key string, payload json.RawMessage, opt emitOptions) (string, string) {
	if o.c.welcomedOnce() && !o.c.isAccepted(resource, "") {
		return emitNotAccepted, ""
	}
	size := len(payload) + len(key) + len(resource) + len(event) + 256
	if size > maxRecordBytes {
		return emitRejectedSize, ""
	}
	o.mu.Lock()
	outcome, id, changed := o.emitLocked(kind, resource, event, key, payload, opt, size)
	o.mu.Unlock()
	if changed {
		o.poke()
	}
	return outcome, id
}

func (o *outbox) emitLocked(kind, resource, event, key string, payload json.RawMessage, opt emitOptions, size int) (string, string, bool) {
	now := o.now()
	persistent := opt.persistent
	fellBack := false
	if persistent && !o.persistentOKLocked() {
		if !opt.fallbackRAM {
			return emitStorageFailed, "", false
		}
		persistent, fellBack = false, true
	}
	ram, per := o.countsLocked()
	if !persistent && ram >= o.ramCap && o.c.readySession() != nil && o.live.wait(now) > 0 {
		return emitRejectedRate, "", false
	}
	full := (!persistent && ram >= o.ramCap) || (persistent && per >= o.perCap)
	wrotePersistent := false
	if full {
		if opt.dropNewest {
			return emitRejectedCapacity, "", false
		}
		var victim *record
		for _, r := range o.recs {
			if r.Kind == kind && r.Resource == resource && r.Event == event && r.Persistent == persistent && r.Boot == o.boot && r.sentSess == 0 && r.sentAt.IsZero() {
				victim = r
				break
			}
		}
		if victim == nil {
			return emitRejectedCapacity, "", false
		}
		o.removeLocked(victim)
		if o.addDropLocked(victim, dropOverflow) || victim.Persistent {
			wrotePersistent = true
		}
	}
	o.hseq++
	r := &record{ID: recordID(o.gen, o.boot, o.hseq), Gen: o.gen, Boot: o.boot, HSeq: o.hseq, Kind: kind, Resource: resource, Event: event,
		Key: key, Payload: append(json.RawMessage(nil), payload...), TS: now.UnixMilli(), Persistent: persistent, created: now,
		maxAge: opt.maxAge, size: size}
	o.recs = append(o.recs, r)
	if persistent || wrotePersistent {
		if err := o.saveLocked(); err != nil && persistent {
			o.removeLocked(r)
			o.hseq-- // the number is given back: no false gap
			if !opt.fallbackRAM {
				return emitStorageFailed, "", true
			}
			r.Persistent, fellBack = false, true
			o.hseq++
			o.recs = append(o.recs, r)
		}
	}
	if fellBack {
		o.fallbacksTotal++
		return emitBufferedVolatile, r.ID, true
	}
	if persistent {
		return emitPersisted, r.ID, true
	}
	return emitBufferedVolatile, r.ID, true
}

// setState records a resource's state: a history record for a resource with state history (only when it changed),
// else the plain latest state.
func (o *outbox) setState(d *Device, state json.RawMessage) {
	state = append(json.RawMessage(nil), state...)
	o.mu.Lock()
	prev := o.last[d.Key]
	o.last[d.Key] = state
	history := d.StateHistory == "ram" || d.StateHistory == "persistent"
	if !history {
		s := o.states[d.Key]
		if s == nil {
			s = &stateSlot{}
			o.states[d.Key] = s
		}
		s.state, s.setAt, s.pending = state, o.now(), true
		o.mu.Unlock()
		o.poke()
		return
	}
	o.mu.Unlock()
	if string(prev) == string(state) {
		return
	}
	outcome, _ := o.emit(kindState, d.Key, "", "", state, emitOptions{persistent: d.StateHistory == "persistent"})
	if !emitOK(outcome) {
		o.c.log.Printf("connect: %s: a state change was not kept for history: %s", d.Key, outcome)
	}
}

// lastState is the latest state of a resource, or nil.
func (o *outbox) lastState(resource string) json.RawMessage {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.last[resource]
}

// setGeneration is the generation new records carry from now on (the welcome's).
func (o *outbox) setGeneration(gen int64) {
	o.mu.Lock()
	if gen > 0 {
		o.gen = gen
	}
	o.mu.Unlock()
}

// onWelcome starts sending for a ready connection. A new session sends every record again and every known plain
// state; a welcome pushed on the same session only updates the limits.
func (o *outbox) onWelcome(newSession bool, l *frameLimits) {
	o.mu.Lock()
	now := o.now()
	if l != nil {
		if l.EventsPerS > 0 {
			o.live.setRate(float64(l.EventsPerS)*clientRateMargin, float64(max(l.EventBurst, 1)), now)
		}
		if l.ReplayPerS > 0 {
			o.replay.setRate(float64(l.ReplayPerS)*clientRateMargin, float64(max(l.ReplayBurst, 1)), now)
		}
		if l.EventWindow > 0 {
			o.window = l.EventWindow
		}
	}
	if newSession {
		o.sess++
		o.welcomeAt = now
		for _, r := range o.recs {
			r.sentSess, r.retryAt = 0, time.Time{}
		}
		for _, s := range o.states {
			if s.state != nil {
				s.pending = true
			}
		}
	}
	o.mu.Unlock()
	o.poke()
}

// onAck removes acknowledged records (stored, duplicate, or refused: all final).
func (o *outbox) onAck(ids []string, refused []refusedRecord) {
	gone := map[string]string{}
	for _, id := range ids {
		gone[id] = ""
	}
	for _, r := range refused {
		gone[r.ID] = r.Code
		if r.Code == "" {
			gone[r.ID] = "refused"
		}
	}
	o.mu.Lock()
	save := false
	for i := 0; i < len(o.recs); {
		r := o.recs[i]
		code, ok := gone[r.ID]
		if !ok {
			i++
			continue
		}
		if code != "" {
			o.c.log.Printf("connect: the platform refused %s record %s (%s/%s): %s", r.Kind, r.ID, r.Resource, r.Event, truncate(code, 64))
		}
		save = save || r.Persistent
		o.removeLocked(r)
	}
	if save {
		_ = o.saveLocked()
	}
	o.mu.Unlock()
	o.poke()
}

// Transient refusals of a record: it is kept and sent again.
var transientRecordErrors = map[string]bool{"rate_limited": true, "slow_down": true, "unavailable": true, "not_ready": true}

// onError takes an error frame; it reports whether the frame named a record.
func (o *outbox) onError(id, code string, retryAfterMs int64) bool {
	o.mu.Lock()
	defer o.poke()
	defer o.mu.Unlock()
	for _, r := range o.recs {
		if r.ID != id {
			continue
		}
		if transientRecordErrors[code] {
			wait := time.Duration(retryAfterMs) * time.Millisecond
			if wait <= 0 {
				wait = recordRetryDefault
			}
			r.sentSess, r.retryAt = 0, o.now().Add(wait)
			return true
		}
		o.c.log.Printf("connect: the platform refused %s record %s: %s; dropped", r.Kind, r.ID, truncate(code, 64))
		o.removeLocked(r)
		if r.Persistent {
			_ = o.saveLocked()
		}
		return true
	}
	return false
}

func (o *outbox) run(ctx context.Context) {
	for {
		wait := o.flush()
		t := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-o.notify:
		case <-t.C:
		}
		t.Stop()
	}
}

// Outbound record and state frames.
type recordFrame struct {
	V        int             `json:"v"`
	Type     string          `json:"type"`
	ID       string          `json:"id"`
	History  bool            `json:"history,omitempty"`
	Resource string          `json:"resource"`
	Event    string          `json:"event,omitempty"`
	Key      string          `json:"key,omitempty"`
	Payload  json.RawMessage `json:"payload,omitempty"`
	State    json.RawMessage `json:"state,omitempty"`
	Ranges   [][2]int64      `json:"ranges,omitempty"`
	Count    int64           `json:"count,omitempty"`
	Reason   string          `json:"reason,omitempty"`
	TS       int64           `json:"ts"`
	AgeMs    *int64          `json:"age_ms,omitempty"`
	Replay   bool            `json:"replay,omitempty"`
}

type plainStateFrame struct {
	V        int             `json:"v"`
	Type     string          `json:"type"`
	Resource string          `json:"resource"`
	State    json.RawMessage `json:"state"`
	SSeq     int64           `json:"sseq"`
	TS       int64           `json:"ts"`
	AgeMs    int64           `json:"age_ms"`
}

type healthFrame struct {
	V       int             `json:"v"`
	Type    string          `json:"type"`
	Storage json.RawMessage `json:"storage"`
}

func (o *outbox) frameLocked(r *record, now time.Time) []byte {
	f := recordFrame{V: protocolVersion, ID: r.ID, Resource: r.Resource, TS: r.TS}
	if !r.created.IsZero() {
		age := now.Sub(r.created).Milliseconds()
		f.AgeMs = &age
	}
	f.Replay = r.created.IsZero() || r.created.Before(o.welcomeAt)
	switch r.Kind {
	case kindEvent:
		f.Type, f.Event, f.Key, f.Payload = "event", r.Event, r.Key, r.Payload
		if absentJSON(f.Payload) {
			f.Payload = json.RawMessage(`{}`)
		}
	case kindState:
		f.Type, f.History, f.State = "state", true, r.Payload
	case kindDropped:
		f.Type, f.Event = "events_dropped", r.Event
		f.Ranges, f.Count, f.Reason = r.Dropped.Ranges, r.Dropped.Count, r.Dropped.Reason
	}
	b, _ := json.Marshal(f)
	return b
}

// flush sends what it may now and returns how long to wait before trying again.
func (o *outbox) flush() time.Duration {
	if o.c.dead.Load() || o.held.Load() {
		return outboxIdle
	}
	s := o.c.readySession()
	now := o.now()
	next := outboxIdle

	o.mu.Lock()
	// Records past their max_age_s are dropped unsent.
	save := false
	for i := 0; i < len(o.recs); {
		r := o.recs[i]
		if r.maxAge > 0 && !r.created.IsZero() && r.sentAt.IsZero() && now.Sub(r.created) > r.maxAge {
			o.removeLocked(r)
			if o.addDropLocked(r, dropExpired) || r.Persistent {
				save = true
			}
			continue
		}
		if r.maxAge > 0 && !r.created.IsZero() && r.sentAt.IsZero() {
			if w := r.created.Add(r.maxAge).Sub(now) + time.Millisecond; w < next {
				next = w
			}
		}
		i++
	}
	if (save || o.dirty) && o.path != "" {
		if o.saveLocked() != nil {
			next = min(next, 5*time.Second)
		}
	}
	if s == nil {
		o.mu.Unlock()
		return next // poked on the next welcome
	}
	var send [][]byte
	for _, res := range sortedKeys(o.states) {
		st := o.states[res]
		if !st.pending || !o.c.isAccepted(res, "") {
			continue
		}
		if due := st.sentAt.Add(stateInterval); now.Before(due) {
			next = min(next, due.Sub(now))
			continue
		}
		o.sseq++
		st.pending, st.sentAt = false, now
		b, _ := json.Marshal(plainStateFrame{V: protocolVersion, Type: "state", Resource: res, State: st.state, SSeq: o.sseq,
			TS: st.setAt.UnixMilli(), AgeMs: now.Sub(st.setAt).Milliseconds()})
		send = append(send, b)
	}
	inFlight := 0
	for _, r := range o.recs {
		if r.sentSess == o.sess && now.Sub(r.sentAt) < recordResendAfter {
			inFlight++
		}
	}
	for _, r := range o.recs {
		if inFlight >= o.window {
			break
		}
		if r.sentSess == o.sess && now.Sub(r.sentAt) < recordResendAfter {
			next = min(next, r.sentAt.Add(recordResendAfter).Sub(now))
			continue
		}
		if now.Before(r.retryAt) {
			next = min(next, r.retryAt.Sub(now))
			continue
		}
		replay := r.created.IsZero() || r.created.Before(o.welcomeAt)
		b := &o.live
		if replay {
			b = &o.replay
		}
		if !b.take(now) {
			next = min(next, b.wait(now))
			continue
		}
		if r.Kind == kindDropped {
			r.frozen = true
		}
		r.sentSess, r.sentAt = o.sess, now
		inFlight++
		send = append(send, o.frameLocked(r, now))
	}
	healthDue := o.healthSess != o.sess || now.Sub(o.healthAt) >= healthEvery
	lastDegraded, lastHealth := o.healthDegraded, o.healthAt
	o.mu.Unlock()

	for _, b := range send {
		if err := s.send(b); err != nil {
			o.c.log.Printf("connect: an event or state report was not sent: %v", err)
			return next
		}
	}
	// Health: on every new session after the hello's block, every 5 minutes, and when degraded changes (10 s apart).
	block, degraded := o.c.storageBlock()
	o.mu.Lock()
	if o.healthSess != o.sess {
		o.healthSess, o.healthDegraded, o.healthAt = o.sess, degraded, now // the hello carried it
		healthDue = false
	}
	o.mu.Unlock()
	if healthDue || (degraded != lastDegraded && now.Sub(lastHealth) >= healthMinGap) {
		b, _ := json.Marshal(healthFrame{V: protocolVersion, Type: "health", Storage: block})
		if s.send(b) == nil {
			o.mu.Lock()
			o.healthAt, o.healthDegraded = now, degraded
			o.mu.Unlock()
		}
	} else if degraded != lastDegraded {
		next = min(next, lastHealth.Add(healthMinGap).Sub(now)+time.Millisecond)
	}
	next = min(next, healthEvery)
	return max(next, time.Millisecond)
}

// outboxStats is the outbox part of the storage health block.
type outboxStats struct {
	ram, per, ramCap, perCap int
	oldest                   time.Duration
	dropped, fallbacks       int64
	writeFailures            int
	failing                  bool
}

func (o *outbox) stats() outboxStats {
	o.mu.Lock()
	defer o.mu.Unlock()
	st := outboxStats{ramCap: o.ramCap, perCap: o.perCap, dropped: o.droppedTotal, fallbacks: o.fallbacksTotal, writeFailures: o.writeFailures,
		failing: o.path != "" && !o.persistentOKLocked()}
	st.ram, st.per = o.countsLocked()
	if o.path == "" {
		st.perCap = 0
	}
	now := o.now()
	for _, r := range o.recs {
		if age := now.Sub(time.UnixMilli(r.TS)); age > st.oldest {
			st.oldest = age
		}
	}
	return st
}

// pending reports the number of records not yet acknowledged.
func (o *outbox) pending() int {
	o.mu.Lock()
	defer o.mu.Unlock()
	return len(o.recs)
}
