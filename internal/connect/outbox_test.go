package connect

import (
	"encoding/json"
	"io"
	"log"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// outboxClient is a client (not running) with one device "pi" whose events are given, keeping its state in dir
// ("" for none).
func outboxClient(t *testing.T, dir, extra string, events string, w *faultWriter) *Client {
	t.Helper()
	raw := `{"url":"ws://127.0.0.1:1/v1/edge/connect",` + extra + `"devices":[{"key":"pi","events":` + events + `,"state_schema":{"type":"object"}}]}`
	if dir != "" {
		raw = strings.Replace(raw, `{"url"`, `{"state_dir":`+jsonString(dir)+`,"url"`, 1)
	}
	cfg := mustConfig(t, raw)
	opts := Options{Config: cfg, Key: testKey, Logger: log.New(io.Discard, "", 0)}
	if w != nil {
		opts.writeFile = w.write
	}
	c, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func emitEv(c *Client, event string, payload string) (string, string) {
	return c.out.emit(kindEvent, "pi", event, "", json.RawMessage(payload), eventOptions(c.cfg.Devices[0].Events[event]))
}

func outboxFileRecords(t *testing.T, dir string) []*record {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(dir, outboxFile))
	if err != nil {
		return nil
	}
	var doc outboxDoc
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	return doc.Records
}

func TestOutboxPersistentRecordsSurviveARestart(t *testing.T) {
	dir := t.TempDir()
	c := outboxClient(t, dir, "", `{"door":{"durability":"persistent"},"tick":{}}`, nil)
	out, id := emitEv(c, "door", `{"open":true}`)
	if out != emitPersisted || id != "0.1.1" {
		t.Fatalf("persistent emit: %s %s", out, id)
	}
	if out, id := emitEv(c, "tick", `{}`); out != emitBufferedVolatile || id != "0.1.2" {
		t.Fatalf("ram emit: %s %s", out, id)
	}
	if recs := outboxFileRecords(t, dir); len(recs) != 1 || recs[0].ID != "0.1.1" || string(recs[0].Payload) != `{"open":true}` {
		t.Fatalf("outbox.json %+v", recs)
	}

	// The next run (boot 2) keeps the persistent record with its id; the RAM one is gone.
	c2 := outboxClient(t, dir, "", `{"door":{"durability":"persistent"},"tick":{}}`, nil)
	if c2.boot != 2 || c2.out.pending() != 1 {
		t.Fatalf("boot %d pending %d", c2.boot, c2.out.pending())
	}
	if out, id := emitEv(c2, "door", `{}`); id != "0.2.1" || out != emitPersisted {
		t.Fatalf("new boot's first record: %s %s", out, id)
	}
	// A frame of a record from the last run is a replay with a ts but no age.
	f := map[string]json.RawMessage{}
	_ = json.Unmarshal(c2.out.frameLocked(c2.out.recs[0], time.Now()), &f)
	if str(f["id"]) != "0.1.1" || string(f["replay"]) != "true" || f["age_ms"] != nil || f["ts"] == nil || str(f["type"]) != "event" {
		t.Fatalf("replayed frame %v", f)
	}

	// Acks are final: stored and refused records are removed, from the file too.
	c2.out.onAck([]string{"0.1.1"}, []refusedRecord{{ID: "0.2.1", Code: "invalid_payload"}})
	if c2.out.pending() != 0 || len(outboxFileRecords(t, dir)) != 0 {
		t.Fatalf("after acks: %d pending, file %+v", c2.out.pending(), outboxFileRecords(t, dir))
	}
}

func TestOutboxOverflowAndDropReports(t *testing.T) {
	c := outboxClient(t, "", `"outbox_ram":3,`, `{"tick":{},"note":{"overflow":"drop_newest"}}`, nil)
	for i := 0; i < 3; i++ {
		if out, _ := emitEv(c, "tick", `{}`); out != emitBufferedVolatile {
			t.Fatalf("tick %d: %s", i, out)
		}
	}
	// drop_oldest: the oldest unsent tick of this run goes, and a drop report names it.
	for i := 0; i < 2; i++ {
		if out, _ := emitEv(c, "tick", `{}`); out != emitBufferedVolatile {
			t.Fatalf("overflowing tick %d: %s", i, out)
		}
	}
	var drop *record
	for _, r := range c.out.recs {
		if r.Kind == kindDropped {
			drop = r
		}
	}
	if drop == nil || drop.Dropped.Count != 2 || jsonString(drop.Dropped.Ranges) != `[[1,2]]` || drop.Dropped.Reason != dropOverflow || drop.HSeq != 4 {
		t.Fatalf("drop report %+v %+v", drop, drop.Dropped)
	}
	// drop_newest: refused. A drop report does not count against the capacity.
	if out, _ := emitEv(c, "note", `{}`); out != emitRejectedCapacity {
		t.Fatalf("note into a full outbox: %s", out)
	}
	// An event with nothing of its own to drop is refused too.
	c2 := outboxClient(t, "", `"outbox_ram":2,`, `{"tick":{},"note":{}}`, nil)
	emitEv(c2, "tick", `{}`)
	emitEv(c2, "tick", `{}`)
	if out, _ := emitEv(c2, "note", `{}`); out != emitRejectedCapacity {
		t.Fatalf("note with no note to drop: %s", out)
	}
	if out, _ := emitEv(c2, "tick", `{"big":"`+strings.Repeat("x", maxRecordBytes)+`"}`); out != emitRejectedSize {
		t.Fatalf("oversized: %s", out)
	}
	_, degraded := c2.storageBlock()
	if degraded != degradedOutboxFull {
		t.Fatalf("degraded %q", degraded)
	}
}

func TestOutboxPersistFailuresAndFallback(t *testing.T) {
	dir := t.TempDir()
	w := &faultWriter{}
	c := outboxClient(t, dir, "", `{"door":{"durability":"persistent"},"alarm":{"durability":"persistent","fallback":"ram"}}`, w)
	w.set(func(p string, _ []byte) bool { return strings.HasSuffix(p, outboxFile) })
	if out, id := emitEv(c, "door", `{}`); out != emitStorageFailed || id != "" {
		t.Fatalf("door with a failing disk: %s %s", out, id)
	}
	if out, id := emitEv(c, "alarm", `{}`); out != emitBufferedVolatile || id != "0.1.1" {
		t.Fatalf("alarm with a failing disk: %s %s (the refused door gives its number back)", out, id)
	}
	block, degraded := c.storageBlock()
	if degraded != degradedStorageFailed || !strings.Contains(string(block), `"fallbacks_total":1`) {
		t.Fatalf("storage block %s", block)
	}
	// While the store is unhealthy, persistent events do not even try.
	w.set(nil)
	if out, _ := emitEv(c, "door", `{}`); out != emitStorageFailed {
		t.Fatalf("door while unhealthy: %s", out)
	}
	c.out.now = func() time.Time { return time.Now().Add(storeUnhealthyFor) }
	if out, _ := emitEv(c, "door", `{}`); out != emitPersisted {
		t.Fatalf("door a minute later: %s", out)
	}

	// No state directory: persistent events are refused unless they may fall back.
	c2 := outboxClient(t, "", "", `{"door":{"durability":"persistent"},"alarm":{"durability":"persistent","fallback":"ram"}}`, nil)
	if out, _ := emitEv(c2, "door", `{}`); out != emitStorageFailed {
		t.Fatalf("door without a store: %s", out)
	}
	if out, _ := emitEv(c2, "alarm", `{}`); out != emitBufferedVolatile {
		t.Fatalf("alarm without a store: %s", out)
	}
	d := c2.helloDevice()
	if d.Journal != nil || len(d.Features) != 0 || d.Outbox.Persistent != 0 || d.Generation != 0 || d.Boot < 1 {
		t.Fatalf("hello device without a store: %+v", d)
	}
}

func TestOutboxErrorsAndExpiry(t *testing.T) {
	c := outboxClient(t, "", "", `{"tick":{"max_age_s":5},"note":{}}`, nil)
	now := time.Now()
	c.out.now = func() time.Time { return now }
	_, tick := emitEv(c, "tick", `{}`)
	_, note := emitEv(c, "note", `{}`)
	if !c.out.onError(note, "rate_limited", 1500) {
		t.Fatal("an error naming a record was not taken")
	}
	if r := c.out.recs[1]; r.ID != note || !r.retryAt.Equal(now.Add(1500*time.Millisecond)) {
		t.Fatalf("transient error: %+v", r)
	}
	if c.out.onError("cmd_1", "busy", 0) {
		t.Fatal("an error naming no record was taken")
	}
	if !c.out.onError(note, "invalid_event_id", 0) || c.out.pending() != 1 {
		t.Fatalf("a final error must drop the record: %d left", c.out.pending())
	}
	// The tick waits longer than its max_age_s: dropped unsent, with a drop report (reason expired).
	now = now.Add(6 * time.Second)
	c.out.flush()
	if c.out.pending() != 1 || c.out.recs[0].Kind != kindDropped || c.out.recs[0].Dropped.Reason != dropExpired || c.out.recs[0].ID == tick {
		t.Fatalf("after expiry: %+v", c.out.recs)
	}
}

func TestOutboxNotAcceptedAndStateHistory(t *testing.T) {
	c := outboxClient(t, "", "", `{"tick":{}}`, nil)
	c.mu.Lock()
	c.welcomed, c.accepted = true, map[string][]string{"other": {}}
	c.mu.Unlock()
	if out, _ := emitEv(c, "tick", `{}`); out != emitNotAccepted {
		t.Fatalf("emit for a resource not accepted: %s", out)
	}
	c.mu.Lock()
	c.accepted = map[string][]string{"pi": {}}
	c.mu.Unlock()

	// A resource with state history: every changed state is a record; a repeat is not.
	dev := c.cfg.Devices[0]
	dev.StateHistory = "ram"
	c.out.setState(&dev, json.RawMessage(`{"on":true}`))
	c.out.setState(&dev, json.RawMessage(`{"on":true}`))
	c.out.setState(&dev, json.RawMessage(`{"on":false}`))
	if c.out.pending() != 2 || c.out.recs[0].Kind != kindState || len(c.out.states) != 0 {
		t.Fatalf("history records %d, plain %d", c.out.pending(), len(c.out.states))
	}
	f := map[string]json.RawMessage{}
	_ = json.Unmarshal(c.out.frameLocked(c.out.recs[1], time.Now()), &f)
	if str(f["type"]) != "state" || string(f["history"]) != "true" || string(f["state"]) != `{"on":false}` || str(f["id"]) == "" {
		t.Fatalf("history frame %v", f)
	}
	if string(c.out.lastState("pi")) != `{"on":false}` {
		t.Fatalf("last state %s", c.out.lastState("pi"))
	}
}
