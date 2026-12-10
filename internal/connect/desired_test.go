package connect

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestDesiredStateRunsTheProgramAndReports(t *testing.T) {
	edge := newFakeEdge(t, testKey)
	schema := `{"type":"object","properties":{"led":{"type":"boolean"},"level":{"type":"integer"}}}`
	cfg := mustConfig(t, `{"url":`+jsonString(edge.url())+`,"devices":[
		{"key":"pi","state_schema":`+schema+`,"desired":{"run":`+jsonString(helperRun("desired"))+`}},
		{"key":"lamp","state_schema":`+schema+`,"desired":{"run":`+jsonString(helperRun("silent"))+`}},
		{"key":"broken","state_schema":`+schema+`,"desired":{"run":`+jsonString(helperRun("fail"))+`}},
		{"key":"plain","state_schema":`+schema+`,"commands":{"x":{"run":`+jsonString(helperRun("echo"))+`}}}]}`)
	_, logs := startClient(t, Options{Config: cfg, Key: testKey})
	c := edge.accept(5 * time.Second)
	c.expect("hello", "", 5*time.Second)
	c.welcome(map[string][]string{"pi": {}, "lamp": {}, "broken": {}, "plain": {"x"}})

	desired := func(resource string, state any) {
		c.send(map[string]any{"v": 1, "type": "desired", "resource": resource, "state": state})
	}
	stateOf := func(resource string) map[string]any {
		t.Helper()
		deadline := time.Now().Add(10 * time.Second)
		for time.Now().Before(deadline) {
			m := c.expect("state", "", time.Until(deadline))
			if str(m["resource"]) == resource {
				var st map[string]any
				_ = json.Unmarshal(m["state"], &st)
				return st
			}
		}
		t.Fatalf("no state for %s", resource)
		return nil
	}

	// The program's output is the reported state; it gets the desired keys on stdin and the flag in its environment.
	desired("pi", map[string]any{"led": true})
	if st := stateOf("pi"); st["led"] != true || st["by"] != "program" || st["flag"] != "1" {
		t.Fatalf("pi state %v", st)
	}
	// A program that prints nothing: the desired keys are reported.
	desired("lamp", map[string]any{"level": 3})
	if st := stateOf("lamp"); st["level"] != float64(3) || len(st) != 1 {
		t.Fatalf("lamp state %v", st)
	}
	// Ignored: a failing program, a device without a desired program, an unknown resource, a state that is not an
	// object. Then a second desired state for lamp is merged into its last state.
	desired("broken", map[string]any{"led": true})
	desired("plain", map[string]any{"led": true})
	desired("nope", map[string]any{"led": true})
	c.send(map[string]any{"v": 1, "type": "desired", "resource": "pi", "state": []int{1}})
	time.Sleep(1200 * time.Millisecond) // lamp's state interval
	desired("lamp", map[string]any{"led": false})
	if st := stateOf("lamp"); st["level"] != float64(3) || st["led"] != false {
		t.Fatalf("lamp merged state %v", st)
	}
	for _, s := range []string{"broken: the desired state was not applied", "plain: a desired state arrived, but the config has no desired program", "ignored a desired state for an unknown resource"} {
		if !strings.Contains(logs.String(), s) {
			t.Errorf("log lacks %q:\n%s", s, logs.String())
		}
	}
}

func TestRecheckAnswersRememberedCommands(t *testing.T) {
	edge := newFakeEdge(t, testKey)
	countFile := filepath.Join(t.TempDir(), "count.txt")
	cfg := mustConfig(t, `{"url":`+jsonString(edge.url())+`,"devices":[{"key":"pi","commands":{
		"count":{"run":`+jsonString(helperRun("count", countFile))+`}}}]}`)
	_, logs := startClient(t, Options{Config: cfg, Key: testKey, Backoff: func(int) time.Duration { return 20 * time.Millisecond }})
	c := edge.accept(5 * time.Second)
	c.expect("hello", "", 5*time.Second)
	c.welcome(map[string][]string{"pi": {"count"}})
	c.send(map[string]any{"v": 1, "type": "command", "id": "c-ran", "resource": "pi", "command": "count"})
	first := c.expect("ack", "c-ran", 10*time.Second)
	c.kill()

	c = edge.accept(5 * time.Second)
	c.expect("hello", "", 5*time.Second)
	c.send(map[string]any{"v": 1, "type": "welcome", "endpoint_id": "ep_test", "accepted": map[string][]string{"pi": {"count"}},
		"pending": map[string]any{}, "recheck": []string{"c-never", "c-ran"}})
	again := c.expect("ack", "c-ran", 5*time.Second)
	if jsonString(again) != jsonString(first) {
		t.Fatalf("recheck answered %v, first answer %v", again, first)
	}
	select {
	case m := <-c.frames:
		if str(m["type"]) == "ack" {
			t.Fatalf("answered an id it never saw: %v", m)
		}
	case <-time.After(700 * time.Millisecond):
	}
	if b, _ := os.ReadFile(countFile); strings.Count(string(b), "ran") != 1 {
		t.Fatalf("the program ran %d times", strings.Count(string(b), "ran"))
	}
	if !strings.Contains(logs.String(), "asked about 2 command(s) whose answer it missed; answered 1 from memory") {
		t.Errorf("log:\n%s", logs.String())
	}
}

func TestDesiredConfigRefusals(t *testing.T) {
	cases := map[string]string{
		"desired without run":          `{"devices":[{"key":"pi","state_schema":{"type":"object"},"desired":{}}]}`,
		"desired without state_schema": `{"devices":[{"key":"pi","commands":{"x":{"run":["x"]}},"desired":{"run":["x"]}}]}`,
		"desired timeout too long":     `{"devices":[{"key":"pi","state_schema":{"type":"object"},"desired":{"run":["x"],"timeout":"1h"}}]}`,
	}
	for name, raw := range cases {
		if _, err := ParseConfig([]byte(raw)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := ParseConfig([]byte(`{"devices":[{"key":"pi","state_schema":{"type":"object"},"desired":{"run":["x"],"timeout":"5s"}}]}`)); err != nil {
		t.Errorf("a device with only a state_schema and a desired program: %v", err)
	}
}
