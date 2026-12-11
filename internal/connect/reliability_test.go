package connect

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func reliabilityConfig(t *testing.T, url, dir, countFile string) *Config {
	return mustConfig(t, `{"url":`+jsonString(url)+`,"state_dir":`+jsonString(dir)+`,"journal_slots":4,"devices":[{"key":"pi","commands":{
		"pulse":{"class":"final","delivery":"confirmed","max_trigger_age_s":120,"run":`+jsonString(helperRun("count", countFile))+`},
		"level":{"class":"undoable","delivery":"desired_state","max_queue_s":3600,"run":`+jsonString(helperRun("echo"))+`}}}]}`)
}

func runs(t *testing.T, countFile string) int {
	t.Helper()
	b, _ := os.ReadFile(countFile)
	return strings.Count(string(b), "ran")
}

func cmdFrame(id string, seq, epoch int64, command string, journal bool) map[string]any {
	f := map[string]any{"v": 2, "type": "command", "id": id, "seq": seq, "epoch": epoch, "resource": "pi", "command": command, "args": map[string]any{}, "ttl_ms": 10000}
	if journal {
		f["journal"] = true
	}
	return f
}

func TestJournalTrackedCommandsAcrossRestarts(t *testing.T) {
	edge := newFakeEdge(t, testKey)
	dir := t.TempDir()
	countFile := filepath.Join(t.TempDir(), "count.txt")
	w := &faultWriter{}
	opts := Options{Config: reliabilityConfig(t, edge.url(), dir, countFile), Key: testKey, writeFile: w.write, Backoff: func(int) time.Duration { return 20 * time.Millisecond }}
	stop, logs := startClient(t, opts)

	c := edge.accept(5 * time.Second)
	hello := c.expect("hello", "", 5*time.Second)
	var dev helloDevice
	_ = json.Unmarshal(hello["device"], &dev)
	if dev.Boot != 1 || dev.Generation != 0 || dev.Journal == nil || dev.Journal.Slots != 4 || strings.Join(dev.Features, ",") != "journal,outbox" || len(dev.Storage) == 0 {
		t.Fatalf("hello device %s", hello["device"])
	}
	if !strings.Contains(string(hello["capabilities"]), `"delivery":"confirmed"`) || !strings.Contains(string(hello["capabilities"]), `"max_queue_s":3600`) {
		t.Fatalf("capabilities lack the delivery policy: %s", hello["capabilities"])
	}
	c.welcomeEpoch(map[string][]string{"pi": {"level", "pulse"}}, 1, 1)

	// A journal-tracked command: stage received, stage executing, ack recorded.
	c.send(cmdFrame("p1", 1, 1, "pulse", true))
	for _, want := range []string{"received", "executing"} {
		if m := c.expectAnswer("p1", 5*time.Second); str(m["type"]) != "stage" || str(m["stage"]) != want {
			t.Fatalf("want stage %s, got %v", want, m)
		}
	}
	ack := c.expectAnswer("p1", 10*time.Second)
	if str(ack["type"]) != "ack" || str(ack["status"]) != "done" || string(ack["recorded"]) != "true" {
		t.Fatalf("ack %v", ack)
	}
	// Repeated: answered from the journal, not run.
	c.send(cmdFrame("p1", 1, 1, "pulse", true))
	if m := c.expectAnswer("p1", 5*time.Second); str(m["type"]) != "ack" || string(m["replayed"]) != "true" || string(m["result"]) != string(ack["result"]) {
		t.Fatalf("repeat %v", m)
	}
	// A stale duplicate the journal does not hold (seq at or below its mark): refused, not run.
	c.send(cmdFrame("p-old", 1, 1, "pulse", true))
	if m := c.expectAnswer("p-old", 5*time.Second); str(m["type"]) != "error" || str(m["code"]) != "stale_command" {
		t.Fatalf("stale duplicate %v", m)
	}
	// The outcome write fails: the true ack, recorded false; the store reports storage_failed in a health frame.
	w.set(func(p string, data []byte) bool {
		return strings.HasSuffix(p, journalFile) && strings.Contains(string(data), `"id":"p2","seq":2,"gen":1,"st":"d"`)
	})
	c.send(cmdFrame("p2", 2, 1, "pulse", true))
	c.expectAnswer("p2", 5*time.Second)
	c.expectAnswer("p2", 5*time.Second)
	if m := c.expectAnswer("p2", 10*time.Second); str(m["status"]) != "done" || string(m["recorded"]) != "false" {
		t.Fatalf("ack with a failed outcome write %v", m)
	}
	// A duplicate, and a recheck, get the answer held in memory, recorded: false: not "still executing" (spec 4.4).
	c.send(cmdFrame("p2", 2, 1, "pulse", true))
	if m := c.expectAnswer("p2", 5*time.Second); str(m["type"]) != "ack" || str(m["status"]) != "done" || string(m["replayed"]) != "true" || string(m["recorded"]) != "false" {
		t.Fatalf("duplicate of a command whose outcome was not written: %v", m)
	}
	c.send(map[string]any{"v": 2, "type": "recheck", "items": []map[string]any{{"id": "p2", "seq": 2, "generation": 1, "boot": 1, "tracking": "journal"}}, "more": false})
	if m := c.expectAnswer("p2", 5*time.Second); str(m["type"]) != "outcome" || str(m["status"]) != "done" || string(m["recorded"]) != "false" {
		t.Fatalf("recheck of a command whose outcome was not written: %v", m)
	}
	w.set(nil)
	if h := c.expect("health", "", 15*time.Second); !strings.Contains(string(h["storage"]), `"storage_failed"`) {
		t.Fatalf("health %s", h["storage"])
	}
	// Latest-wins (volatile): an older seq of the same command than one already run is superseded.
	c.send(cmdFrame("l10", 10, 1, "level", false))
	c.expectAnswer("l10", 10*time.Second)
	f := cmdFrame("l8", 8, 1, "level", false)
	f["order"] = "latest"
	c.send(f)
	if m := c.expectAnswer("l8", 5*time.Second); str(m["type"]) != "error" || str(m["code"]) != "superseded" {
		t.Fatalf("older latest-wins command %v", m)
	}
	// A new session on the same socket (a second welcome, epoch 3): a command of epoch 1 is refused.
	c.welcomeEpoch(map[string][]string{"pi": {"level", "pulse"}}, 3, 1)
	c.send(cmdFrame("p3", 3, 1, "pulse", true))
	if m := c.expectAnswer("p3", 5*time.Second); str(m["type"]) != "error" || str(m["code"]) != "stale_session" {
		t.Fatalf("command of the old epoch %v", m)
	}
	if err := stop(); err != nil {
		t.Fatal(err)
	}
	if n := runs(t, countFile); n != 2 {
		t.Fatalf("pulse ran %d times, want 2", n)
	}

	// Restart: boot 2, the generation kept; the recheck is answered from the journal.
	stop, logs = startClient(t, opts)
	c = edge.accept(5 * time.Second)
	hello = c.expect("hello", "", 5*time.Second)
	dev = helloDevice{}
	_ = json.Unmarshal(hello["device"], &dev)
	if dev.Boot != 2 || dev.Generation != 1 {
		t.Fatalf("hello device after restart %s", hello["device"])
	}
	c.send(map[string]any{"v": 2, "type": "welcome", "endpoint_id": "ep_test", "epoch": 4, "generation": 1,
		"accepted": map[string][]string{"pi": {"level", "pulse"}}, "pending": map[string]any{},
		"recheck": []map[string]any{
			{"id": "p1", "seq": 1, "generation": 1, "boot": 1, "tracking": "journal"},
			{"id": "p2", "seq": 2, "generation": 1, "boot": 1, "tracking": "journal"},
			{"id": "p9", "seq": 9, "generation": 1, "boot": 1, "tracking": "journal"},
			{"id": "g0", "seq": 9, "generation": 0, "boot": 1, "tracking": "journal"},
			{"id": "v1", "seq": 11, "generation": 1, "boot": 1, "tracking": "volatile"},
		}, "recheck_more": false})
	want := map[string]string{"p1": "done", "p2": "executing", "p9": "not_executed", "g0": "forgotten", "v1": "forgotten"}
	for _, id := range []string{"p1", "p2", "p9", "g0", "v1"} {
		m := c.expectAnswer(id, 5*time.Second)
		if str(m["type"]) != "outcome" || str(m["status"]) != want[id] {
			t.Fatalf("recheck %s: %v", id, m)
		}
		if id == "p2" && string(m["interrupted"]) != "true" {
			t.Fatalf("p2 is interrupted: %v", m)
		}
	}
	// A volatile item of this boot above every seq seen: never received, so not executed.
	c.send(map[string]any{"v": 2, "type": "recheck", "items": []map[string]any{{"id": "v2", "seq": 50, "generation": 1, "boot": 2, "tracking": "volatile"}}, "more": false})
	if m := c.expectAnswer("v2", 5*time.Second); str(m["status"]) != "not_executed" {
		t.Fatalf("volatile recheck %v", m)
	}
	// Duplicates after the restart: p1 from the journal, p2 (interrupted) never runs again.
	c.send(cmdFrame("p1", 1, 4, "pulse", true))
	if m := c.expectAnswer("p1", 5*time.Second); str(m["type"]) != "ack" || string(m["replayed"]) != "true" {
		t.Fatalf("p1 after restart %v", m)
	}
	c.send(cmdFrame("p2", 2, 4, "pulse", true))
	if m := c.expectAnswer("p2", 5*time.Second); str(m["type"]) != "outcome" || string(m["interrupted"]) != "true" {
		t.Fatalf("p2 after restart %v", m)
	}
	if n := runs(t, countFile); n != 2 {
		t.Fatalf("pulse ran %d times after the restart, want 2", n)
	}
	if !strings.Contains(logs.String(), "were running when connect last stopped") {
		t.Errorf("log:\n%s", logs.String())
	}
	_ = stop()
}

func TestAnswersWaitForTheNextWelcome(t *testing.T) {
	edge := newFakeEdge(t, testKey)
	cfg := mustConfig(t, `{"url":`+jsonString(edge.url())+`,"state_dir":`+jsonString(t.TempDir())+`,"devices":[{"key":"pi","commands":{
		"slow":{"class":"final","run":`+jsonString(helperRun("sleep"))+`,"timeout":"1s"}}}]}`)
	startClient(t, Options{Config: cfg, Key: testKey, Backoff: func(int) time.Duration { return 20 * time.Millisecond }})
	c := edge.accept(5 * time.Second)
	c.expect("hello", "", 5*time.Second)
	c.welcomeEpoch(map[string][]string{"pi": {"slow"}}, 1, 1)
	c.send(cmdFrame("s1", 1, 1, "slow", true))
	c.expectAnswer("s1", 5*time.Second) // received
	c.expectAnswer("s1", 5*time.Second) // executing
	c.kill()                            // the handler keeps running; its ack waits for the next welcome

	c = edge.accept(5 * time.Second)
	c.expect("hello", "", 5*time.Second)
	c.welcomeEpoch(map[string][]string{"pi": {"slow"}}, 2, 1)
	if m := c.expectAnswer("s1", 10*time.Second); str(m["type"]) != "ack" || str(m["error"]) != "timeout" || string(m["recorded"]) != "true" {
		t.Fatalf("the ack after the reconnect %v", m)
	}
}

func TestDrainHintAndRetryAfter(t *testing.T) {
	edge := newFakeEdge(t, testKey)
	var mu sync.Mutex
	backoffs := 0
	backoff := func(int) time.Duration {
		mu.Lock()
		backoffs++
		mu.Unlock()
		return 20 * time.Millisecond
	}
	cfg := mustConfig(t, `{"url":`+jsonString(edge.url())+`,"mcp_servers":[{"key":"files","url":"http://127.0.0.1:1/mcp"}]}`)
	stop, logs := startClient(t, Options{Config: cfg, Key: testKey, Backoff: backoff})
	c := edge.accept(5 * time.Second)
	c.expect("hello", "", 5*time.Second)
	c.welcome(map[string][]string{"files": {}})

	// close server_shutdown with a hint: wait exactly that, no backoff step. The next connect gets 503 with
	// Retry-After: 1 (a draining router): wait a second, no backoff step either.
	edge.setPlan(5031)
	closed := time.Now()
	c.send(map[string]any{"v": 2, "type": "close", "reason": "server_shutdown", "reconnect_after_ms": 400})
	c = edge.accept(10 * time.Second)
	c.expect("hello", "", 5*time.Second)
	at := edge.attemptList()
	if len(at) != 3 {
		t.Fatalf("%d attempts", len(at))
	}
	if d := at[1].at.Sub(closed); d < 400*time.Millisecond || d > 2*time.Second {
		t.Fatalf("reconnected %s after the close; the hint was 400 ms", d)
	}
	if d := at[2].at.Sub(at[1].at); d < time.Second || d > 3*time.Second {
		t.Fatalf("retried %s after the 503; Retry-After was 1 s", d)
	}
	mu.Lock()
	n := backoffs
	mu.Unlock()
	if n != 0 {
		t.Fatalf("%d backoff steps; a hint takes none", n)
	}
	_ = stop()
	if !strings.Contains(logs.String(), "as the platform asked") {
		t.Errorf("log:\n%s", logs.String())
	}
}

func TestPersistentEventsReplayAfterRestart(t *testing.T) {
	edge := newFakeEdge(t, testKey)
	dir := t.TempDir()
	cfg := mustConfig(t, `{"url":`+jsonString(edge.url())+`,"state_dir":`+jsonString(dir)+`,"devices":[{"key":"pi",
		"events":{"door":{"durability":"persistent"}},
		"source":{"run":`+jsonString(helperRun("door-events"))+`}}]}`)
	opts := Options{Config: cfg, Key: testKey, Backoff: func(int) time.Duration { return 20 * time.Millisecond }}
	stop, _ := startClient(t, opts)
	c := edge.accept(5 * time.Second)
	c.expect("hello", "", 5*time.Second)
	c.welcomeEpoch(map[string][]string{"pi": {}}, 1, 1)
	first := map[string]bool{}
	for len(first) < 3 {
		m := c.expect("event", "", 5*time.Second)
		first[str(m["id"])] = true
	}
	// Not acked: the records stay in outbox.json across the restart.
	_ = stop()
	if recs := outboxFileRecords(t, dir); len(recs) != 3 {
		t.Fatalf("outbox.json holds %d records", len(recs))
	}

	stop, _ = startClient(t, opts)
	c = edge.accept(5 * time.Second)
	c.expect("hello", "", 5*time.Second)
	c.welcomeEpoch(map[string][]string{"pi": {}}, 2, 1)
	seen := map[string]bool{}
	var acked []string
	for len(seen) < 6 {
		m := c.expect("event", "", 5*time.Second)
		id := str(m["id"])
		if seen[id] {
			t.Fatalf("record %s sent twice", id)
		}
		seen[id] = true
		if first[id] {
			if string(m["replay"]) != "true" || m["age_ms"] != nil {
				t.Fatalf("a record from the last run must be a replay without an age: %v", m)
			}
		} else if !strings.Contains(id, ".2.") {
			t.Fatalf("a new record of boot 2 has id %s", id)
		}
		acked = append(acked, id)
		c.send(map[string]any{"v": 2, "type": "event_ack", "ids": []string{id}})
	}
	for id := range first {
		if !seen[id] {
			t.Fatalf("record %s was not sent again", id)
		}
	}
	deadline := time.Now().Add(5 * time.Second)
	for len(outboxFileRecords(t, dir)) != 0 {
		if time.Now().After(deadline) {
			raw, _ := os.ReadFile(filepath.Join(dir, outboxFile))
			t.Fatalf("outbox.json still holds %d records after the acks (acked %v): %s", len(outboxFileRecords(t, dir)), acked, raw)
		}
		time.Sleep(20 * time.Millisecond)
	}
	_ = stop()
}

func TestSourceOutcomeLines(t *testing.T) {
	edge := newFakeEdge(t, testKey)
	outFile := filepath.Join(t.TempDir(), "outcomes.txt")
	cfg := mustConfig(t, `{"url":`+jsonString(edge.url())+`,"state_dir":`+jsonString(t.TempDir())+`,"devices":[{"key":"pi",
		"events":{"door":{"durability":"persistent"}},
		"source":{"run":`+jsonString(helperRun("source-outcomes", outFile))+`,"outcomes":true}}]}`)
	startClient(t, Options{Config: cfg, Key: testKey})
	edge.accept(5 * time.Second)
	deadline := time.Now().Add(5 * time.Second)
	for {
		b, _ := os.ReadFile(outFile)
		lines := strings.Split(strings.TrimSpace(string(b)), "\n")
		if len(lines) == 2 {
			if !strings.Contains(lines[0], `"event":"door","key":"k1","id":"0.1.1","outcome":"persisted"`) || !strings.Contains(lines[1], `"event":"nope","outcome":"not_accepted"`) {
				t.Fatalf("outcome lines %q", lines)
			}
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("outcome lines %q", lines)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestReliabilityConfigRefusals(t *testing.T) {
	cases := map[string]string{
		"bad delivery":             `{"devices":[{"key":"pi","commands":{"x":{"run":["x"],"delivery":"scheduled"}}}]}`,
		"online_only with a queue": `{"devices":[{"key":"pi","commands":{"x":{"run":["x"],"delivery":"online_only","max_queue_s":60}}}]}`,
		"bad tracking":             `{"devices":[{"key":"pi","commands":{"x":{"run":["x"],"tracking":"maybe"}}}]}`,
		"bad trigger age":          `{"devices":[{"key":"pi","commands":{"x":{"run":["x"],"max_trigger_age_s":0}}}]}`,
		"bad durability":           `{"devices":[{"key":"pi","events":{"e":{"durability":"disk"}}}]}`,
		"fallback on a ram event":  `{"devices":[{"key":"pi","events":{"e":{"fallback":"ram"}}}]}`,
		"bad overflow":             `{"devices":[{"key":"pi","events":{"e":{"overflow":"drop_all"}}}]}`,
		"bad max_age_s":            `{"devices":[{"key":"pi","events":{"e":{"max_age_s":700000}}}]}`,
		"bad state_history":        `{"devices":[{"key":"pi","events":{"e":{}},"state_history":"flash"}]}`,
		"journal too small":        `{"journal_slots":2,"devices":[{"key":"pi","events":{"e":{}}}]}`,
		"outbox too big":           `{"outbox_ram":5000,"devices":[{"key":"pi","events":{"e":{}}}]}`,
	}
	for name, raw := range cases {
		if _, err := ParseConfig([]byte(raw)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	cfg, err := ParseConfig([]byte(`{"journal_slots":8,"outbox_ram":32,"devices":[{"key":"pi","state_schema":{"type":"object"},"state_history":"persistent",
		"events":{"e":{"durability":"persistent","fallback":"ram","overflow":"drop_newest","max_age_s":600}},
		"commands":{"x":{"run":["x"],"delivery":"desired_state","tracking":"journal","retry":"never","max_queue_s":60}}}]}`))
	if err != nil {
		t.Fatal(err)
	}
	doc, _ := cfg.CapabilityDocument()
	for _, s := range []string{`"state_history":"persistent"`, `"durability":"persistent"`, `"fallback":"ram"`, `"overflow":"drop_newest"`, `"max_age_s":600`,
		`"delivery":"desired_state"`, `"tracking":"journal"`, `"retry":"never"`, `"max_queue_s":60`} {
		if !strings.Contains(string(doc), s) {
			t.Errorf("capability document lacks %s: %s", s, doc)
		}
	}
	if cfg.StateDirPath() != "" {
		t.Errorf("a config not loaded from a file has no state dir: %q", cfg.StateDirPath())
	}
}
