package connect

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// faultWriter writes atomically unless fail says no for this write.
type faultWriter struct {
	mu   sync.Mutex
	fail func(path string, data []byte) bool
	n    int
}

func (f *faultWriter) write(path string, data []byte) error {
	f.mu.Lock()
	fail := f.fail
	f.n++
	f.mu.Unlock()
	if fail != nil && fail(path, data) {
		return errors.New("disk on fire")
	}
	return writeFileAtomic(path, data, 0o600)
}

func (f *faultWriter) set(fail func(path string, data []byte) bool) {
	f.mu.Lock()
	f.fail = fail
	f.mu.Unlock()
}

func mustOpenJournal(t *testing.T, dir string, slots int, w *faultWriter) *journal {
	t.Helper()
	var write func(string, []byte) error
	if w != nil {
		write = w.write
	}
	j, _, err := openJournal(dir, slots, write)
	if err != nil {
		t.Fatal(err)
	}
	return j
}

func runCmd(t *testing.T, j *journal, id string, seq int64, status string) {
	t.Helper()
	if err := j.intent(id, seq, "pi/pulse"); err != nil {
		t.Fatalf("intent %s: %v", id, err)
	}
	if !j.outcome(id, status, json.RawMessage(`{"n":1}`), "") {
		t.Fatalf("outcome %s not recorded", id)
	}
}

func TestJournalBootsIntentOutcomeAndInterrupted(t *testing.T) {
	dir := t.TempDir()
	j := mustOpenJournal(t, dir, 0, nil)
	if j.boot() != 1 || j.slots() != defaultJournalSlots || !journalIDPattern(j.id()) || j.generation() != 0 {
		t.Fatalf("new journal: boot %d slots %d id %q gen %d", j.boot(), j.slots(), j.id(), j.generation())
	}
	if err := j.setGeneration(3); err != nil {
		t.Fatal(err)
	}
	runCmd(t, j, "c1", 10, "done")
	if err := j.intent("c2", 11, "pi/pulse"); err != nil {
		t.Fatal(err)
	}
	e, ok := j.lookup("c1")
	if !ok || e.St != jDone || string(e.R) != `{"n":1}` || e.Gen != 3 {
		t.Fatalf("c1 entry %+v", e)
	}
	if j.hwm() != 11 || j.evictedMax() != 0 {
		t.Fatalf("hwm %d evicted max %d", j.hwm(), j.evictedMax())
	}

	// Reopened: a new boot, same id and generation; the entry left executing reads interrupted.
	id := j.id()
	j2, notes, err := openJournal(dir, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	if j2.boot() != 2 || j2.id() != id || j2.generation() != 3 {
		t.Fatalf("reopened: boot %d id %q gen %d", j2.boot(), j2.id(), j2.generation())
	}
	if e, _ := j2.lookup("c2"); e.St != jInterrupted {
		t.Fatalf("c2 after restart: %+v", e)
	}
	if len(notes) != 1 || !strings.Contains(notes[0], "interrupted") {
		t.Fatalf("notes %v", notes)
	}
	if j2.outcome("c2", "done", nil, "") {
		t.Fatal("an interrupted entry took an outcome")
	}
	// A big result is not kept, and says so.
	if err := j2.intent("c3", 12, "pi/pulse"); err != nil {
		t.Fatal(err)
	}
	big := json.RawMessage(`{"s":"` + strings.Repeat("x", maxJournalResult) + `"}`)
	j2.outcome("c3", "done", big, "")
	if e, _ := j2.lookup("c3"); !e.RT || e.R != nil {
		t.Fatalf("big result entry %+v", e)
	}
}

func TestJournalEvictionOrderAndFull(t *testing.T) {
	j := mustOpenJournal(t, t.TempDir(), 4, nil)
	_ = j.setGeneration(1)
	for i, id := range []string{"a", "b", "c", "d"} {
		runCmd(t, j, id, int64(i+1), "done")
	}
	// Full of unretired done entries: they may still be evicted, oldest first, and that is counted.
	j.retire([]int64{3})
	runCmd(t, j, "e", 5, "done") // evicts retired c (seq 3) first
	if _, ok := j.lookup("c"); ok {
		t.Fatal("the retired entry was not evicted first")
	}
	if j.evictedMax() != 3 {
		t.Fatalf("evicted max %d, want 3", j.evictedMax())
	}
	runCmd(t, j, "f", 6, "failed") // no retired left: the oldest unretired (a, seq 1)
	if _, ok := j.lookup("a"); ok {
		t.Fatal("the oldest unretired entry was not evicted")
	}
	st, _, _, _ := j.stats()
	if st.EvictedUnretired != 1 || st.Free != 0 {
		t.Fatalf("stats %+v", st)
	}
	if j.evictedMax() != 3 || j.hwm() != 6 {
		t.Fatalf("evicted max %d hwm %d", j.evictedMax(), j.hwm())
	}

	// Executing and unretired interrupted entries are never evicted: with all four so, journal_full.
	j2dir := t.TempDir()
	j2 := mustOpenJournal(t, j2dir, 4, nil)
	_ = j2.setGeneration(1)
	for i, id := range []string{"w", "x", "y"} {
		if err := j2.intent(id, int64(i+1), "pi/pulse"); err != nil {
			t.Fatal(err)
		}
	}
	j2 = mustOpenJournal(t, j2dir, 4, nil) // w, x, y read interrupted
	if err := j2.intent("z", 4, "pi/pulse"); err != nil {
		t.Fatal(err)
	}
	if code := j2.canReserve(); code != "journal_full" {
		t.Fatalf("canReserve %q", code)
	}
	if err := j2.intent("q", 5, "pi/pulse"); !errors.Is(err, errJournalFull) {
		t.Fatalf("intent on a full journal: %v", err)
	}
	if _, _, full, _ := j2.stats(); !full {
		t.Fatal("stats do not say full")
	}
	j2.retire([]int64{2}) // control committed x (interrupted)
	if err := j2.intent("q", 5, "pi/pulse"); err != nil {
		t.Fatalf("intent after a retire: %v", err)
	}
	if _, ok := j2.lookup("x"); ok {
		t.Fatal("the retired interrupted entry was not the one evicted")
	}
	if j2.evictedMax() != 2 {
		t.Fatalf("evicted max %d", j2.evictedMax())
	}
}

func TestJournalWriteFailures(t *testing.T) {
	dir := t.TempDir()
	w := &faultWriter{}
	j := mustOpenJournal(t, dir, 4, w)
	_ = j.setGeneration(1)
	now := time.Now()
	j.now = func() time.Time { return now }

	// Intent write fails: nothing is kept, the store is unhealthy for a minute.
	w.set(func(string, []byte) bool { return true })
	if err := j.intent("c1", 1, "pi/pulse"); !errors.Is(err, errStoreFailing) {
		t.Fatalf("failed intent: %v", err)
	}
	if _, ok := j.lookup("c1"); ok {
		t.Fatal("a failed intent left an entry")
	}
	w.set(nil)
	if code := j.canReserve(); code != "storage_failed" {
		t.Fatalf("canReserve right after a failure: %q", code)
	}
	now = now.Add(storeUnhealthyFor)
	if code := j.canReserve(); code != "" {
		t.Fatalf("canReserve a minute later: %q", code)
	}

	// Outcome write fails: the entry stays executing, and reads interrupted after a restart.
	if err := j.intent("c2", 2, "pi/pulse"); err != nil {
		t.Fatal(err)
	}
	w.set(func(string, []byte) bool { return true })
	if j.outcome("c2", "done", nil, "") {
		t.Fatal("a failed outcome write was reported recorded")
	}
	if e, _ := j.lookup("c2"); e.St != jExecuting {
		t.Fatalf("after a failed outcome: %+v", e)
	}
	if _, failing, _, writes := j.stats(); !failing || writes != 2 {
		t.Fatalf("stats failing %v writes %d", failing, writes)
	}
	w.set(nil)
	j = mustOpenJournal(t, dir, 4, nil)
	if e, _ := j.lookup("c2"); e.St != jInterrupted {
		t.Fatalf("after restart: %+v", e)
	}
}

func TestJournalGenerationAndCorruptFile(t *testing.T) {
	dir := t.TempDir()
	j := mustOpenJournal(t, dir, 4, nil)
	_ = j.setGeneration(1)
	runCmd(t, j, "a", 7, "done")
	if err := j.setGeneration(2); err != nil {
		t.Fatal(err)
	}
	if _, ok := j.lookup("a"); ok {
		t.Fatal("an entry of the old generation is still found")
	}
	if j.hwm() != 0 || j.latestSeq("pi/pulse") != 0 {
		t.Fatalf("hwm %d latest %d after a new generation", j.hwm(), j.latestSeq("pi/pulse"))
	}
	if st, _, _, _ := j.stats(); st.Free != 4 {
		t.Fatalf("free %d", st.Free)
	}

	// A file that cannot be read is moved aside and a new journal (new id, generation 0) starts.
	id := j.id()
	path := filepath.Join(dir, journalFile)
	if err := os.WriteFile(path, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	j2, notes, err := openJournal(dir, 4, nil)
	if err != nil {
		t.Fatal(err)
	}
	if j2.id() == id || j2.generation() != 0 || j2.boot() != 1 {
		t.Fatalf("after a corrupt file: id %q gen %d boot %d", j2.id(), j2.generation(), j2.boot())
	}
	if _, err := os.Stat(path + ".bad"); err != nil || len(notes) == 0 {
		t.Fatalf("the corrupt file was not kept aside: %v %v", err, notes)
	}
}

func TestJournalShrink(t *testing.T) {
	dir := t.TempDir()
	j := mustOpenJournal(t, dir, 8, nil)
	_ = j.setGeneration(1)
	for i := 1; i <= 6; i++ {
		runCmd(t, j, "c"+string(rune('0'+i)), int64(i), "done")
	}
	if err := j.intent("c7", 7, "pi/pulse"); err != nil { // left executing: interrupted at the next open
		t.Fatal(err)
	}
	j = mustOpenJournal(t, dir, 4, nil)
	if j.slots() != 4 {
		t.Fatalf("slots %d", j.slots())
	}
	if e, ok := j.lookup("c7"); !ok || e.St != jInterrupted {
		t.Fatalf("the interrupted entry did not survive the shrink: %+v", e)
	}
	if _, ok := j.lookup("c6"); !ok {
		t.Fatal("the newest entries were not kept")
	}
	if j.evictedMax() != 3 || j.hwm() != 7 {
		t.Fatalf("evicted max %d hwm %d", j.evictedMax(), j.hwm())
	}
	if code := j.canReserve(); code != "" {
		t.Fatalf("reserve: %q", code)
	}
}
