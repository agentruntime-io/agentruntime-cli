package connect

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"os/exec"
	"strings"
	"sync"
	"time"
)

const (
	// Client-side limits, a little under the relay's (10 events/s with a burst of 50; 1 state report per second per
	// resource), so arrival jitter never pushes a frame over them.
	eventRate        = 9.0
	eventBurst       = 50.0
	stateInterval    = 1100 * time.Millisecond
	maxQueuedEvents  = 256
	maxEventAge      = time.Minute // an event that waited longer for a connection is dropped, not delivered late
	maxEventKeyBytes = 256
	maxSourceLine    = maxFrameBytes
	sourceRestartMax = time.Minute
)

type queuedEvent struct {
	resource, event, key string
	payload              json.RawMessage
	at                   time.Time
}

type eventFrame struct {
	V        int             `json:"v"`
	Type     string          `json:"type"`
	Resource string          `json:"resource"`
	Event    string          `json:"event"`
	Key      string          `json:"key"`
	Payload  json.RawMessage `json:"payload"`
}

type stateFrame struct {
	V        int             `json:"v"`
	Type     string          `json:"type"`
	Resource string          `json:"resource"`
	State    json.RawMessage `json:"state"`
}

type stateSlot struct {
	state   json.RawMessage
	pending bool
	sentAt  time.Time
}

// outbox sends events and state reports while a connection is ready, within the rate limits. Events wait (up to a
// minute) for a connection; the latest state of each resource is sent again after every new welcome.
type outbox struct {
	c      *Client
	notify chan struct{}

	mu     sync.Mutex
	events []queuedEvent
	states map[string]*stateSlot
	tokens float64
	at     time.Time
	now    func() time.Time
}

func newOutbox(c *Client) *outbox {
	return &outbox{c: c, notify: make(chan struct{}, 1), states: map[string]*stateSlot{}, tokens: eventBurst, at: time.Now(), now: time.Now}
}

func (o *outbox) poke() {
	select {
	case o.notify <- struct{}{}:
	default:
	}
}

func (o *outbox) addEvent(e queuedEvent) {
	o.mu.Lock()
	if len(o.events) >= maxQueuedEvents {
		o.events = o.events[1:]
		o.c.log.Printf("connect: event queue full; dropped the oldest event")
	}
	o.events = append(o.events, e)
	o.mu.Unlock()
	o.poke()
}

func (o *outbox) setState(resource string, state json.RawMessage) {
	o.mu.Lock()
	s := o.states[resource]
	if s == nil {
		s = &stateSlot{}
		o.states[resource] = s
	}
	s.state, s.pending = state, true
	o.mu.Unlock()
	o.poke()
}

// lastState is the latest state of a resource (reported or waiting), or nil.
func (o *outbox) lastState(resource string) json.RawMessage {
	o.mu.Lock()
	defer o.mu.Unlock()
	if s := o.states[resource]; s != nil {
		return s.state
	}
	return nil
}

// onWelcome marks every known state for sending again: a new connection starts without it.
func (o *outbox) onWelcome() {
	o.mu.Lock()
	for _, s := range o.states {
		if s.state != nil {
			s.pending = true
		}
	}
	o.mu.Unlock()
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

// flush sends what it may now and returns how long to wait before trying again.
func (o *outbox) flush() time.Duration {
	const idle = time.Hour
	s := o.c.readySession()
	if s == nil {
		return idle // poked on the next welcome
	}
	next := idle
	now := o.now()

	o.mu.Lock()
	if now.After(o.at) {
		o.tokens += now.Sub(o.at).Seconds() * eventRate
		if o.tokens > eventBurst {
			o.tokens = eventBurst
		}
		o.at = now
	}
	var send [][]byte
	for len(o.events) > 0 {
		e := o.events[0]
		if now.Sub(e.at) > maxEventAge {
			o.events = o.events[1:]
			o.c.log.Printf("connect: dropped event %s/%s: it waited over %s for a connection", e.resource, e.event, maxEventAge)
			continue
		}
		if !o.c.isAccepted(e.resource, "") {
			o.events = o.events[1:]
			o.c.log.Printf("connect: dropped event %s/%s: the resource is not accepted", e.resource, e.event)
			continue
		}
		if o.tokens < 1 {
			if w := time.Duration((1 - o.tokens) / eventRate * float64(time.Second)); w < next {
				next = w + time.Millisecond
			}
			break
		}
		o.tokens--
		o.events = o.events[1:]
		b, _ := json.Marshal(eventFrame{V: protocolVersion, Type: "event", Resource: e.resource, Event: e.event, Key: e.key, Payload: e.payload})
		send = append(send, b)
	}
	for _, res := range sortedKeys(o.states) {
		st := o.states[res]
		if !st.pending {
			continue
		}
		if !o.c.isAccepted(res, "") {
			continue // sent after a welcome that accepts it
		}
		if due := st.sentAt.Add(stateInterval); now.Before(due) {
			if w := due.Sub(now); w < next {
				next = w
			}
			continue
		}
		st.pending, st.sentAt = false, now
		b, _ := json.Marshal(stateFrame{V: protocolVersion, Type: "state", Resource: res, State: st.state})
		send = append(send, b)
	}
	o.mu.Unlock()

	for _, b := range send {
		if err := s.send(b); err != nil {
			o.c.log.Printf("connect: an event or state report was not sent: %v", err)
			break
		}
	}
	return next
}

// ---------------------------------------------------------------------------------------------------------------
// Source programs.

// sourceLine is one line a device's source program prints: an event, or a state report.
//
//	{"event":"motion","key":"m-17","payload":{"zone":"door"}}
//	{"state":{"relay":true}}
type sourceLine struct {
	Event   string          `json:"event"`
	Key     string          `json:"key"`
	Payload json.RawMessage `json:"payload"`
	State   json.RawMessage `json:"state"`
}

// runSource runs a device's source program until ctx ends, restarting it with backoff when it exits.
func runSource(ctx context.Context, c *Client, d *deviceRunner) {
	delay := time.Second
	for ctx.Err() == nil {
		start := time.Now()
		err := runSourceOnce(ctx, c, d)
		if ctx.Err() != nil {
			return
		}
		if time.Since(start) > sourceRestartMax {
			delay = time.Second
		}
		if err != nil {
			c.log.Printf("connect: %s: source ended: %v; restarting in %s", d.dev.Key, truncate(err.Error(), 200), delay)
		} else {
			c.log.Printf("connect: %s: source exited; restarting in %s", d.dev.Key, delay)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(delay):
		}
		if delay *= 2; delay > sourceRestartMax {
			delay = sourceRestartMax
		}
	}
}

func runSourceOnce(ctx context.Context, c *Client, d *deviceRunner) error {
	src := d.dev.Source
	p := exec.CommandContext(ctx, src.Run[0], src.Run[1:]...)
	p.Dir = c.cfg.resolveDir(src.Dir)
	p.Env = append(c.cfg.childEnv(), envResource+"="+d.dev.Key)
	p.Stderr = &logWriter{c: c, prefix: "connect: " + d.dev.Key + " source: "}
	p.WaitDelay = childWaitDelay
	out, err := p.StdoutPipe()
	if err != nil {
		return err
	}
	if err := p.Start(); err != nil {
		return err
	}
	sc := bufio.NewScanner(out)
	sc.Buffer(make([]byte, 0, 4096), maxSourceLine)
	for sc.Scan() {
		c.handleSourceLine(d, sc.Bytes())
	}
	return p.Wait()
}

func (c *Client) handleSourceLine(d *deviceRunner, line []byte) {
	line = bytes.TrimSpace(line)
	if len(line) == 0 {
		return
	}
	var l sourceLine
	if line[0] != '{' || json.Unmarshal(line, &l) != nil {
		c.log.Printf("connect: %s source: ignored a line that is not a JSON object", d.dev.Key)
		return
	}
	switch {
	case l.Event != "":
		if _, ok := d.dev.Events[l.Event]; !ok {
			c.log.Printf("connect: %s source: ignored event %q, which the config does not declare", d.dev.Key, truncate(l.Event, 64))
			return
		}
		key := l.Key
		if key == "" {
			key = newKey() // without a key the platform cannot drop duplicates; a fresh one at least marks it unique
		}
		if len(key) > maxEventKeyBytes {
			c.log.Printf("connect: %s source: ignored an event whose key is over %d bytes", d.dev.Key, maxEventKeyBytes)
			return
		}
		payload := l.Payload
		if absentJSON(payload) {
			payload = json.RawMessage(`{}`)
		}
		c.out.addEvent(queuedEvent{resource: d.dev.Key, event: l.Event, key: key, payload: payload, at: time.Now()})
	case !absentJSON(l.State):
		if absentJSON(d.dev.StateSchema) {
			c.log.Printf("connect: %s source: ignored a state report; the config declares no state_schema", d.dev.Key)
			return
		}
		c.out.setState(d.dev.Key, append(json.RawMessage(nil), l.State...))
	default:
		c.log.Printf("connect: %s source: ignored a line with neither event nor state", d.dev.Key)
	}
}

func newKey() string {
	b := make([]byte, 12)
	_, _ = rand.Read(b)
	return "ac-" + hex.EncodeToString(b)
}

// logWriter logs each line a program writes to stderr.
type logWriter struct {
	c      *Client
	prefix string
	buf    []byte
}

func (w *logWriter) Write(p []byte) (int, error) {
	w.buf = append(w.buf, p...)
	for {
		i := bytes.IndexByte(w.buf, '\n')
		if i < 0 {
			if len(w.buf) > 4096 {
				w.c.log.Print(w.prefix + truncate(string(w.buf), 4096))
				w.buf = w.buf[:0]
			}
			return len(p), nil
		}
		if line := strings.TrimSpace(string(w.buf[:i])); line != "" {
			w.c.log.Print(w.prefix + truncate(line, 1000))
		}
		w.buf = w.buf[i+1:]
	}
}
