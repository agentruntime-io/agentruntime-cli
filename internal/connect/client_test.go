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

const testKey = "are_ep_test_0123456789abcdef"

func deviceConfig(t *testing.T, url, countFile string) *Config {
	return mustConfig(t, `{"url":`+jsonString(url)+`,"devices":[{"key":"pi","name":"Pi","commands":{
		"set_led":{"run":`+jsonString(helperRun("echo"))+`,"class":"undoable","input_schema":{"type":"object"}},
		"count":{"run":`+jsonString(helperRun("count", countFile))+`},
		"fail":{"run":`+jsonString(helperRun("fail"))+`},
		"jsonerr":{"run":`+jsonString(helperRun("jsonerr"))+`},
		"text":{"run":`+jsonString(helperRun("text"))+`},
		"slow":{"run":`+jsonString(helperRun("sleep"))+`,"timeout":"300ms"},
		"pending_cmd":{"run":`+jsonString(helperRun("echo"))+`}}}]}`)
}

func TestHelloWelcomePingAndCommands(t *testing.T) {
	t.Setenv(DefaultKeyEnv, testKey) // must not reach the programs
	edge := newFakeEdge(t, testKey)
	countFile := filepath.Join(t.TempDir(), "count.txt")
	_, wait, logs := startClientWait(t, Options{Config: deviceConfig(t, edge.url(), countFile), Key: testKey, Version: "1.2.3"})

	c := edge.accept(5 * time.Second)
	a := edge.attemptList()[0]
	if a.auth != "Bearer "+testKey || a.query != "" {
		t.Fatalf("key must travel only in the Authorization header: auth=%q query=%q", a.auth, a.query)
	}
	hello := c.expect("hello", "", 5*time.Second)
	if str(hello["fw"]) != "agentruntime-cli/1.2.3" {
		t.Fatalf("fw %s", hello["fw"])
	}
	var doc capDocument
	if err := json.Unmarshal(hello["capabilities"], &doc); err != nil || len(doc.Resources) != 1 || len(doc.Resources[0].Commands) != 7 {
		t.Fatalf("capabilities %s (%v)", hello["capabilities"], err)
	}
	c.welcome(map[string][]string{"pi": {"count", "fail", "jsonerr", "set_led", "slow", "text"}})

	c.send(map[string]any{"v": 1, "type": "ping", "id": "p1"})
	if p := c.expect("pong", "p1", 5*time.Second); str(p["id"]) != "p1" {
		t.Fatal("pong must echo the ping id")
	}

	command := func(id, name string, args any, ttl any) map[string]json.RawMessage {
		t.Helper()
		f := map[string]any{"v": 1, "type": "command", "id": id, "resource": "pi", "command": name, "args": args}
		if ttl != nil {
			f["ttl_ms"] = ttl
		}
		c.send(f)
		return c.expect("ack", id, 10*time.Second)
	}

	ack := command("c1", "set_led", map[string]any{"on": true}, 10000)
	if str(ack["status"]) != "done" {
		t.Fatalf("set_led: %v", ack)
	}
	var res struct {
		Got      map[string]any `json:"got"`
		Resource string         `json:"resource"`
		Command  string         `json:"command"`
		HasKey   bool           `json:"has_key"`
	}
	if err := json.Unmarshal(ack["result"], &res); err != nil {
		t.Fatal(err)
	}
	if res.Got["on"] != true || res.Resource != "pi" || res.Command != "set_led" {
		t.Fatalf("the program must get the args on stdin and the resource in its environment: %s", ack["result"])
	}
	if res.HasKey {
		t.Fatal("the program saw the endpoint key's environment variable")
	}

	// A repeated id gets the stored answer; the program runs once.
	first := command("c2", "count", nil, nil)
	again := command("c2", "count", nil, nil)
	if str(first["status"]) != "done" || string(first["result"]) != string(again["result"]) || str(again["status"]) != "done" {
		t.Fatalf("repeated id answered differently: %v vs %v", first, again)
	}
	if b, _ := os.ReadFile(countFile); strings.Count(string(b), "ran") != 1 {
		t.Fatalf("the program ran %d times for one id", strings.Count(string(b), "ran"))
	}

	cases := []struct {
		id, name string
		args     any
		ttl      any
		wantErr  string
	}{
		{"c3", "set_led", map[string]any{}, 0, "expired"},
		{"c4", "nope", nil, nil, "unknown_command"},
		{"c5", "pending_cmd", nil, nil, "not_accepted"},
		{"c6", "set_led", []int{1}, nil, "invalid_args"},
		{"c7", "fail", nil, nil, "exit status 3: boom happened"},
		{"c8", "jsonerr", nil, nil, "relay_jammed"},
		{"c9", "slow", nil, nil, "timeout"},
	}
	for _, tc := range cases {
		ack := command(tc.id, tc.name, tc.args, tc.ttl)
		if str(ack["status"]) != "failed" || str(ack["error"]) != tc.wantErr {
			t.Errorf("%s %s: got %s %q, want failed %q", tc.id, tc.name, str(ack["status"]), str(ack["error"]), tc.wantErr)
		}
	}
	if ack := command("c10", "text", nil, nil); string(ack["result"]) != `{"output":"plain words"}` {
		t.Errorf("text output is wrapped: %s", ack["result"])
	}
	c.send(map[string]any{"v": 1, "type": "command", "id": "c11", "resource": "garage", "command": "open"})
	if ack := c.expect("ack", "c11", 5*time.Second); str(ack["error"]) != "unknown_resource" {
		t.Errorf("unknown resource: %v", ack)
	}
	// Unknown frame types are ignored; the connection stays.
	c.send(map[string]any{"v": 1, "type": "future_frame"})
	c.send(map[string]any{"v": 1, "type": "ping", "id": "p2"})
	c.expect("pong", "p2", 5*time.Second)

	// close revoked: Run ends with ErrRevoked and does not come back.
	c.send(map[string]any{"v": 1, "type": "close", "reason": "revoked"})
	err, ended := wait(10 * time.Second)
	if !ended {
		t.Fatal("Run did not end after revoked")
	}
	if !errors.Is(err, ErrRevoked) {
		t.Fatalf("Run after revoked: %v", err)
	}
	if n := len(edge.attemptList()); n != 1 {
		t.Fatalf("%d connection attempts; none may follow revoked", n)
	}
	if !strings.Contains(logs.String(), "online as endpoint ep_test") {
		t.Errorf("log: %s", logs.String())
	}
}

func TestReconnectBackoffAndCloseReasons(t *testing.T) {
	edge := newFakeEdge(t, testKey)
	var mu sync.Mutex
	var calls []int
	backoff := func(n int) time.Duration {
		mu.Lock()
		calls = append(calls, n)
		mu.Unlock()
		return 20 * time.Millisecond
	}
	gotCalls := func() []int {
		mu.Lock()
		defer mu.Unlock()
		return append([]int(nil), calls...)
	}
	edge.setPlan(401, 503)
	cfg := mustConfig(t, `{"url":`+jsonString(edge.url())+`,"mcp_servers":[{"key":"files","url":"http://127.0.0.1:1/mcp"}]}`)
	stop, logs := startClient(t, Options{Config: cfg, Key: testKey, Backoff: backoff, WelcomeTimeout: 300 * time.Millisecond, IdleTimeout: 400 * time.Millisecond})

	// 401, 503, then a session that is replaced.
	c := edge.accept(5 * time.Second)
	c.expect("hello", "", 5*time.Second)
	c.welcome(map[string][]string{"files": {}})
	c.send(map[string]any{"v": 1, "type": "close", "reason": "replaced"})
	// The next session gets no welcome: the client gives up after the welcome timeout.
	c = edge.accept(5 * time.Second)
	c.expect("hello", "", 5*time.Second)
	// Then a session that goes silent: the idle timeout ends it.
	c = edge.accept(5 * time.Second)
	c.expect("hello", "", 5*time.Second)
	c.welcome(map[string][]string{"files": {}})
	// Then one that is dropped without a close frame.
	c = edge.accept(5 * time.Second)
	c.expect("hello", "", 5*time.Second)
	c.welcome(map[string][]string{"files": {}})
	c.kill()
	edge.accept(5 * time.Second)
	if err := stop(); err != nil {
		t.Fatalf("Run after cancel: %v", err)
	}

	// failures: 401 -> 0, 503 -> 1, replaced after a welcome -> at least 5, no welcome -> 6, idle after a welcome
	// -> 0, drop after a welcome -> 0.
	want := []int{0, 1, 5, 6, 0, 0}
	got := gotCalls()
	if len(got) < len(want) || jsonString(got[:len(want)]) != jsonString(want) {
		t.Fatalf("backoff failures %v, want %v\n%s", got, want, logs.String())
	}
	for _, s := range []string{"refused the endpoint key (401)", "cannot check the key now (503)", "no welcome within", "closing the connection: replaced"} {
		if !strings.Contains(logs.String(), s) {
			t.Errorf("log lacks %q:\n%s", s, logs.String())
		}
	}
}

func TestSourceEventsAndStateWithinTheLimits(t *testing.T) {
	edge := newFakeEdge(t, testKey)
	cfg := mustConfig(t, `{"url":`+jsonString(edge.url())+`,"devices":[{"key":"pi",
		"events":{"motion":{"payload_schema":{"type":"object"}}},
		"state_schema":{"type":"object"},
		"source":{"run":`+jsonString(helperRun("source", "70"))+`}}]}`)
	stop, logs := startClient(t, Options{Config: cfg, Key: testKey})
	c := edge.accept(5 * time.Second)
	c.expect("hello", "", 5*time.Second)
	time.Sleep(500 * time.Millisecond) // the source runs before welcome: its events wait
	c.welcome(map[string][]string{"pi": {}})

	start := time.Now()
	var times []time.Time
	keys := map[string]bool{}
	gotState := false
	deadline := time.After(5 * time.Second)
	for len(times) < 70 || !gotState {
		select {
		case m := <-c.frames:
			switch str(m["type"]) {
			case "event":
				if str(m["resource"]) != "pi" || str(m["event"]) != "motion" {
					t.Fatalf("event %v", m)
				}
				k := str(m["key"])
				if k == "" || keys[k] {
					t.Fatalf("event key %q empty or repeated", k)
				}
				keys[k] = true
				times = append(times, time.Now())
			case "state":
				if string(m["state"]) != `{"on":true}` {
					t.Fatalf("state %s", m["state"])
				}
				gotState = true
			}
		case <-deadline:
			t.Fatalf("got %d events, state %v\n%s", len(times), gotState, logs.String())
		}
	}
	// A burst of 50 at once, then no faster than 10 a second.
	burst := 0
	for _, at := range times {
		if at.Sub(start) < 500*time.Millisecond {
			burst++
		}
	}
	if burst < 50 || burst > 55 {
		t.Fatalf("%d events in the first half second; want the burst of 50", burst)
	}
	for i := 50; i < len(times); i++ {
		if min := time.Duration(float64(i-50+1)/10.0*float64(time.Second)) - 150*time.Millisecond; times[i].Sub(start) < min {
			t.Fatalf("event %d after %s: faster than 10 per second", i, times[i].Sub(start))
		}
	}
	if !strings.Contains(logs.String(), `ignored event "undeclared"`) || !strings.Contains(logs.String(), "not a JSON object") {
		t.Errorf("source log:\n%s", logs.String())
	}

	// After a reconnect the last state is sent again.
	c.kill()
	c = edge.accept(10 * time.Second)
	c.expect("hello", "", 5*time.Second)
	c.welcome(map[string][]string{"pi": {}})
	if m := c.expect("state", "", 5*time.Second); string(m["state"]) != `{"on":true}` {
		t.Fatalf("state after reconnect %s", m["state"])
	}
	_ = stop()
}
