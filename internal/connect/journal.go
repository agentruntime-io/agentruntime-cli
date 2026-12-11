package connect

// The persistent command journal (Edge reliability spec, monorepo docs/architecture/EDGE_RELIABILITY_SPEC.md,
// sections 4.3 to 4.5): journal.json in the state directory, rewritten atomically (temporary file, fsync, rename) on
// every change.
//
//   - A journal-tracked command (the command frame says journal: true) is written twice: its intent ("x",
//     executing) before the program runs, its outcome ("d" done, "f" failed) after. A failed intent write refuses the
//     command (storage_failed, not executed); a failed outcome write leaves the entry "x" and the ack says
//     recorded: false.
//   - An "x" entry found when the journal is opened is "i" (interrupted): the program may or may not have run. It is
//     never run again; a recheck answers "executing, interrupted".
//   - Eviction: free slots and entries of another generation first, then retired d/f/v/i entries oldest first, then
//     unretired d/f/v oldest first (counted). Never an "x" or an unretired "i": with no slot left a new
//     journal-tracked command is refused journal_full.
//   - The high-water mark is max(evicted max, largest seq present), per generation. A journal-tracked frame with a
//     seq at or below it that the journal does not hold is a stale duplicate (stale_command).
//   - Retired is a memory flag set by journal_ack (and welcome.journal_ack): control has committed the outcome.
//
// The file journal keeps the evicted max in its header instead of in each entry (the whole file is rewritten anyway),
// and keeps results up to 8 KB (a board keeps 192 bytes).

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"
)

const (
	journalFile         = "journal.json"
	defaultJournalSlots = 64
	minJournalSlots     = 4
	maxJournalSlots     = 64
	maxJournalResult    = 8 * 1024
	// storeUnhealthyFor is how long a failed write keeps the store degraded (storage_failed): journal-tracked
	// commands are refused meanwhile, and a later good write clears it.
	storeUnhealthyFor = 60 * time.Second
)

// Journal entry states.
const (
	jExecuting   = "x"
	jInterrupted = "i"
	jDone        = "d"
	jFailed      = "f"
	jVerdict     = "v"
)

var (
	errJournalFull  = errors.New("journal_full")
	errStoreFailing = errors.New("storage_failed")
)

type journalEntry struct {
	ID  string `json:"id"`
	Seq int64  `json:"seq"`
	Gen int64  `json:"gen"`
	St  string `json:"st"`
	// K is "<resource>/<command>": latest-wins reads the highest executed seq per key from the journal.
	K  string          `json:"k,omitempty"`
	R  json.RawMessage `json:"r,omitempty"`
	RT bool            `json:"rt,omitempty"`
	E  string          `json:"e,omitempty"`
	// VS is a verdict's status (done or failed) when St is "v".
	VS string `json:"vs,omitempty"`
	// N orders entries by write: eviction takes the oldest first.
	N int64 `json:"n"`
}

type journalDoc struct {
	ID         string `json:"id"`
	Generation int64  `json:"generation"`
	Boot       int64  `json:"boot"`
	N          int64  `json:"n"`
	// EvictedMax is the largest seq of an entry of this generation that was overwritten.
	EvictedMax int64           `json:"evicted_max"`
	Slots      []*journalEntry `json:"slots"`
}

// journal is the file journal; all methods are safe for concurrent use.
type journal struct {
	path  string
	write func(path string, data []byte) error
	now   func() time.Time

	mu               sync.Mutex
	doc              journalDoc
	retired          map[int64]bool
	failedAt         time.Time
	writeFailures    int
	evictedUnretired int
}

// openJournal reads (or creates) the journal in dir with the given capacity, counts this start as a new boot,
// turns entries left executing into interrupted ones, and writes the result. A file that cannot be read is moved
// aside as journal.json.bad and a new journal (new id) is started: control sees the id change and starts a new
// generation.
func openJournal(dir string, slots int, write func(string, []byte) error) (*journal, []string, error) {
	if slots == 0 {
		slots = defaultJournalSlots
	}
	if slots < minJournalSlots || slots > maxJournalSlots {
		return nil, nil, fmt.Errorf("journal slots must be %d to %d", minJournalSlots, maxJournalSlots)
	}
	if write == nil {
		write = storeWrite
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, nil, err
	}
	j := &journal{path: filepath.Join(dir, journalFile), write: write, now: time.Now, retired: map[int64]bool{}}
	var notes []string
	raw, err := os.ReadFile(j.path)
	switch {
	case err == nil:
		if jerr := json.Unmarshal(raw, &j.doc); jerr != nil || !journalIDPattern(j.doc.ID) {
			_ = os.Rename(j.path, j.path+".bad")
			notes = append(notes, "the command journal could not be read; it was moved to "+journalFile+".bad and a new one started")
			j.doc = journalDoc{}
		}
	case errors.Is(err, os.ErrNotExist):
	default:
		return nil, nil, err
	}
	if j.doc.ID == "" {
		j.doc = journalDoc{ID: newJournalID()}
	}
	j.resize(slots)
	j.doc.Boot++
	if j.doc.Boot > 1<<32-1 {
		j.doc.Boot = 1
	}
	interrupted := 0
	for _, e := range j.doc.Slots {
		if e != nil && e.St == jExecuting {
			e.St = jInterrupted
			interrupted++
		}
	}
	if interrupted > 0 {
		notes = append(notes, fmt.Sprintf("%d journal-tracked command(s) were running when connect last stopped; they read interrupted and do not run again", interrupted))
	}
	if err := j.saveLocked(); err != nil {
		return nil, notes, err
	}
	return j, notes, nil
}

// storeWrite writes a state file atomically. On Windows a rename can fail for a moment while another process
// (a backup tool, a virus scanner) has the file open, so it is tried a few times.
func storeWrite(path string, data []byte) error {
	var err error
	for i := 0; i < 5; i++ {
		if err = writeFileAtomic(path, data, 0o600); err == nil {
			return nil
		}
		time.Sleep(time.Duration(10*(i+1)) * time.Millisecond)
	}
	return err
}

func journalIDPattern(id string) bool {
	if len(id) != 8 {
		return false
	}
	for _, r := range id {
		if !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f') {
			return false
		}
	}
	return true
}

func newJournalID() string {
	b := make([]byte, 4)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// resize sets the capacity. Shrinking keeps the newest entries that are never evicted and as many others, newest
// first, as fit; seqs dropped raise the evicted max.
func (j *journal) resize(slots int) {
	var live []*journalEntry
	for _, e := range j.doc.Slots {
		if e != nil {
			live = append(live, e)
		}
	}
	if len(live) > slots {
		sort.Slice(live, func(a, b int) bool {
			ka, kb := keepRank(live[a]), keepRank(live[b])
			if ka != kb {
				return ka < kb
			}
			return live[a].N > live[b].N
		})
		for _, e := range live[slots:] {
			if e.Gen == j.doc.Generation && e.Seq > j.doc.EvictedMax {
				j.doc.EvictedMax = e.Seq
			}
		}
		live = live[:slots]
	}
	j.doc.Slots = make([]*journalEntry, slots)
	copy(j.doc.Slots, live)
}

// keepRank: entries that must survive a shrink first.
func keepRank(e *journalEntry) int {
	if e.St == jExecuting || e.St == jInterrupted {
		return 0
	}
	return 1
}

func (j *journal) saveLocked() error {
	b, err := json.Marshal(j.doc)
	if err != nil {
		return err
	}
	if err := j.write(j.path, b); err != nil {
		j.failedAt = j.now()
		j.writeFailures++
		return err
	}
	j.failedAt = time.Time{}
	return nil
}

// Header values.

func (j *journal) id() string {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.doc.ID
}

func (j *journal) boot() int64 {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.doc.Boot
}

func (j *journal) generation() int64 {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.doc.Generation
}

func (j *journal) slots() int {
	j.mu.Lock()
	defer j.mu.Unlock()
	return len(j.doc.Slots)
}

// setGeneration stores the generation a welcome assigned. Entries of another generation are then treated as
// evicted, and the evicted max starts again.
func (j *journal) setGeneration(gen int64) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if gen <= 0 || gen == j.doc.Generation {
		return nil
	}
	old, oldMax := j.doc.Generation, j.doc.EvictedMax
	j.doc.Generation, j.doc.EvictedMax = gen, 0
	j.retired = map[int64]bool{}
	if err := j.saveLocked(); err != nil {
		j.doc.Generation, j.doc.EvictedMax = old, oldMax
		return err
	}
	return nil
}

// healthy is false for a while after a failed write.
func (j *journal) healthy() bool {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.healthyLocked()
}

func (j *journal) healthyLocked() bool {
	return j.failedAt.IsZero() || j.now().Sub(j.failedAt) >= storeUnhealthyFor
}

// lookup returns a copy of the entry of this generation for id.
func (j *journal) lookup(id string) (journalEntry, bool) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if e := j.findLocked(id); e != nil {
		return *e, true
	}
	return journalEntry{}, false
}

func (j *journal) findLocked(id string) *journalEntry {
	for _, e := range j.doc.Slots {
		if e != nil && e.Gen == j.doc.Generation && e.ID == id {
			return e
		}
	}
	return nil
}

// evictedMax is the largest seq of this generation no longer in the journal.
func (j *journal) evictedMax() int64 {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.doc.EvictedMax
}

// hwm is max(evicted max, largest seq present) for this generation.
func (j *journal) hwm() int64 {
	j.mu.Lock()
	defer j.mu.Unlock()
	h := j.doc.EvictedMax
	for _, e := range j.doc.Slots {
		if e != nil && e.Gen == j.doc.Generation && e.Seq > h {
			h = e.Seq
		}
	}
	return h
}

// latestSeq is the highest seq of this generation the journal holds for key ("<resource>/<command>").
func (j *journal) latestSeq(key string) int64 {
	j.mu.Lock()
	defer j.mu.Unlock()
	var h int64
	for _, e := range j.doc.Slots {
		if e != nil && e.Gen == j.doc.Generation && e.K == key && e.Seq > h {
			h = e.Seq
		}
	}
	return h
}

// freeSlotLocked picks the slot a new entry may take, in eviction order, or -1. unretired reports that it evicts
// an entry whose outcome control has not confirmed.
func (j *journal) freeSlotLocked() (idx int, unretired bool) {
	best, bestClass := -1, 99
	var bestN int64
	for i, e := range j.doc.Slots {
		class := 0
		switch {
		case e == nil || e.Gen != j.doc.Generation:
			class = 0
		case e.St == jExecuting:
			continue
		case e.St == jInterrupted:
			if !j.retired[e.Seq] {
				continue
			}
			class = 1
		case j.retired[e.Seq]:
			class = 1
		default:
			class = 2
		}
		n := int64(-1)
		if e != nil {
			n = e.N
		}
		if class < bestClass || (class == bestClass && n < bestN) {
			best, bestClass, bestN = i, class, n
		}
	}
	return best, bestClass == 2
}

// canReserve reports whether a new journal-tracked command could be admitted now: a slot may be reused and the
// store is healthy. It returns the refusal code otherwise.
func (j *journal) canReserve() string {
	j.mu.Lock()
	defer j.mu.Unlock()
	if !j.healthyLocked() {
		return "storage_failed"
	}
	if idx, _ := j.freeSlotLocked(); idx < 0 {
		return "journal_full"
	}
	return ""
}

// intent writes the executing entry of a command before it runs. On a failed write nothing changes in memory and
// the store is degraded.
func (j *journal) intent(id string, seq int64, key string) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if !j.healthyLocked() {
		return errStoreFailing
	}
	idx, unretired := j.freeSlotLocked()
	if idx < 0 {
		return errJournalFull
	}
	old, oldMax, oldN := j.doc.Slots[idx], j.doc.EvictedMax, j.doc.N
	if old != nil && old.Gen == j.doc.Generation && old.Seq > j.doc.EvictedMax {
		j.doc.EvictedMax = old.Seq
	}
	j.doc.N++
	j.doc.Slots[idx] = &journalEntry{ID: id, Seq: seq, Gen: j.doc.Generation, St: jExecuting, K: key, N: j.doc.N}
	if err := j.saveLocked(); err != nil {
		j.doc.Slots[idx], j.doc.EvictedMax, j.doc.N = old, oldMax, oldN
		return errStoreFailing
	}
	if old != nil {
		delete(j.retired, old.Seq)
		if unretired {
			j.evictedUnretired++
		}
	}
	return nil
}

// outcome commits a command's result. It reports whether the write went through; when it did not, the entry stays
// executing (it reads interrupted after a restart) and the store is degraded.
func (j *journal) outcome(id string, status string, result json.RawMessage, errText string) bool {
	j.mu.Lock()
	defer j.mu.Unlock()
	e := j.findLocked(id)
	if e == nil || e.St != jExecuting {
		return false
	}
	prev := *e
	e.St = jDone
	if status != "done" {
		e.St = jFailed
	}
	e.R, e.RT, e.E = nil, false, errText
	if len(result) > maxJournalResult {
		e.RT = true
	} else if len(result) > 0 {
		e.R = append(json.RawMessage(nil), result...)
	}
	if err := j.saveLocked(); err != nil {
		*e = prev
		return false
	}
	return true
}

// verdict records a resolver's verdict on an interrupted entry ("v" with the status). It reports whether the write
// went through; the entry stays interrupted otherwise.
func (j *journal) verdict(id, status string, result json.RawMessage, errText string) bool {
	j.mu.Lock()
	defer j.mu.Unlock()
	e := j.findLocked(id)
	if e == nil || e.St != jInterrupted || (status != "done" && status != "failed") {
		return false
	}
	prev := *e
	e.St, e.VS, e.E, e.R, e.RT = jVerdict, status, errText, nil, false
	if len(result) > maxJournalResult {
		e.RT = true
	} else if len(result) > 0 {
		e.R = append(json.RawMessage(nil), result...)
	}
	if err := j.saveLocked(); err != nil {
		*e = prev
		return false
	}
	return true
}

// interrupted lists this generation's interrupted entries.
func (j *journal) interrupted() []journalEntry {
	j.mu.Lock()
	defer j.mu.Unlock()
	var out []journalEntry
	for _, e := range j.doc.Slots {
		if e != nil && e.Gen == j.doc.Generation && e.St == jInterrupted {
			out = append(out, *e)
		}
	}
	sort.Slice(out, func(a, b int) bool { return out[a].N < out[b].N })
	return out
}

// retire marks entries whose final outcome control has committed (journal_ack): they may be evicted first.
func (j *journal) retire(seqs []int64) {
	j.mu.Lock()
	defer j.mu.Unlock()
	for _, s := range seqs {
		if s > 0 {
			j.retired[s] = true
		}
	}
}

// journalStats is the journal part of the storage health block.
type journalStats struct {
	Slots            int `json:"slots"`
	Free             int `json:"free"`
	Blocked          int `json:"blocked"`
	EvictedUnretired int `json:"evicted_unretired"`
}

// stats returns the journal's health: its counts, whether the store is failing, whether no slot may be reused, and
// the number of failed writes since the start.
func (j *journal) stats() (s journalStats, failing, full bool, writeFailures int) {
	j.mu.Lock()
	defer j.mu.Unlock()
	s = journalStats{Slots: len(j.doc.Slots), EvictedUnretired: j.evictedUnretired}
	for _, e := range j.doc.Slots {
		switch {
		case e == nil || e.Gen != j.doc.Generation:
			s.Free++
		case e.St == jExecuting, e.St == jInterrupted && !j.retired[e.Seq]:
			s.Blocked++
		}
	}
	idx, _ := j.freeSlotLocked()
	return s, !j.healthyLocked(), idx < 0, j.writeFailures
}

// full reports that no slot may be reused now.
func (j *journal) full() bool {
	j.mu.Lock()
	defer j.mu.Unlock()
	idx, _ := j.freeSlotLocked()
	return idx < 0
}
