package connect

// The conformance test device of the reliability checks RC1-RC10 (edge-arduino conformance/reliability.go, mode
// -reliability; Edge reliability spec section 12.3), played by agentruntime connect. It mirrors
// test/host/host_client.cpp --reliability: resource "rel" with the commands pulse (final, journal-tracked, counts its
// executions), count, slow, level, emit_test, status, store_fault, gen, restart, factory_reset and resolver, run in
// process; the events tick (ram), note (ram, drop_newest), door (persistent) and alarm (persistent, fallback ram,
// drop_newest); journal 4 slots, RAM outbox 32, persistent outbox 16. Faults come in a command's args
// ({"fault": "<point>:<crash|drop>"}, points 3-7) or EDGE_TEST_FAULT. A crash stops the client at once and a new
// one starts from the same state directory, as the conformance run script restarts the host client.
//
// It runs only when EDGE_CONFORMANCE_URL is set. In edge-arduino/conformance:
//
//	go run . -reliability -quick
//
// and here:
//
//	EDGE_CONFORMANCE_URL=ws://127.0.0.1:8787/v1/edge/connect go test -run TestConformanceReliability -timeout 40m ./internal/connect/

import (
	"context"
	"encoding/json"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type confState struct {
	path string
	mu   sync.Mutex
	d    struct {
		Counts   map[string]int `json:"counts"`
		Began    []string       `json:"began"`
		Did      []string       `json:"did"`
		Resolver string         `json:"resolver"`
	}
}

func loadConfState(path string) *confState {
	s := &confState{path: path}
	if b, err := os.ReadFile(path); err == nil {
		_ = json.Unmarshal(b, &s.d)
	}
	if s.d.Counts == nil {
		s.d.Counts = map[string]int{}
	}
	return s
}

func (s *confState) saveLocked() {
	b, _ := json.Marshal(s.d)
	_ = writeFileAtomic(s.path, b, 0o600)
}

func (s *confState) update(f func()) {
	s.mu.Lock()
	f()
	s.saveLocked()
	s.mu.Unlock()
}

func (s *confState) count(k string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.d.Counts[k]
}

func (s *confState) has(list []string, id string) bool {
	for _, x := range list {
		if x == id {
			return true
		}
	}
	return false
}

func TestConformanceReliability(t *testing.T) {
	url := os.Getenv("EDGE_CONFORMANCE_URL")
	if url == "" {
		t.Skip("EDGE_CONFORMANCE_URL is not set (start edge-arduino's conformance server with -reliability)")
	}
	key := os.Getenv("EDGE_CONFORMANCE_KEY")
	if key == "" {
		key = "are_ep_conformance_localtest"
	}
	root := t.TempDir()
	store := filepath.Join(root, "store")
	state := loadConfState(filepath.Join(root, "state.json"))
	for run := 1; run < 200; run++ {
		code := runConformanceDevice(t, url, key, store, state)
		t.Logf("conformance device run %d ended with code %d", run, code)
		switch code {
		case 0:
			return
		case 4:
			if err := os.RemoveAll(store); err != nil {
				t.Fatal(err)
			}
		}
	}
	t.Fatal("too many restarts")
}

func runConformanceDevice(t *testing.T, url, key, store string, st *confState) int {
	obj := `"input_schema":{"type":"object"},"run":["in-process"]`
	cfg := mustConfig(t, `{"url":`+jsonString(url)+`,"state_dir":`+jsonString(store)+`,"journal_slots":4,"outbox_ram":32,"outbox_persistent":16,
		"devices":[{"key":"rel","name":"Reliability test device","commands":{
		"pulse":{"class":"final","delivery":"confirmed",`+obj+`},
		"count":{"class":"read_only",`+obj+`},
		"slow":{"class":"undoable",`+obj+`},
		"level":{"class":"undoable","delivery":"desired_state",`+obj+`},
		"emit_test":{"class":"undoable",`+obj+`},
		"status":{"class":"read_only",`+obj+`},
		"store_fault":{"class":"undoable",`+obj+`},
		"gen":{"class":"undoable",`+obj+`},
		"restart":{"class":"undoable",`+obj+`},
		"factory_reset":{"class":"final",`+obj+`},
		"resolver":{"class":"undoable",`+obj+`}},
		"events":{"tick":{},"note":{"overflow":"drop_newest"},"door":{"durability":"persistent"},
			"alarm":{"durability":"persistent","fallback":"ram","overflow":"drop_newest"}}}]}`)

	exit := make(chan int, 1)
	exitWith := func(code int) {
		select {
		case exit <- code:
		default:
		}
	}
	var c *Client
	fw := &faultWriter{}
	var curMu sync.Mutex
	currentID := ""
	envFault := os.Getenv("EDGE_TEST_FAULT")
	var tickMs, doorMs atomic.Int64

	result := func(v any) json.RawMessage { b, _ := json.Marshal(v); return b }
	argsOf := func(raw json.RawMessage) map[string]any {
		m := map[string]any{}
		_ = json.Unmarshal(raw, &m)
		return m
	}
	num := func(m map[string]any, k string) int {
		f, _ := m[k].(float64)
		return int(f)
	}
	emit := func(event string, payload map[string]any) string {
		ev, ok := c.cfg.Devices[0].Events[event]
		if !ok {
			return emitNotAccepted
		}
		b, _ := json.Marshal(payload)
		out, _ := c.out.emit(kindEvent, "rel", event, "", b, eventOptions(ev))
		return out
	}
	local := map[string]localCommand{
		"rel/pulse": func(context.Context, json.RawMessage) (json.RawMessage, string, func()) {
			curMu.Lock()
			id := currentID
			curMu.Unlock()
			st.update(func() { st.d.Began = append(st.d.Began, id) })
			st.update(func() { st.d.Counts["pulse"]++ })
			st.update(func() { st.d.Did = append(st.d.Did, id) })
			return result(map[string]int{"pulses": st.count("pulse")}), "", nil
		},
		"rel/count": func(context.Context, json.RawMessage) (json.RawMessage, string, func()) {
			return result(map[string]int{"pulse": st.count("pulse"), "slow": st.count("slow"), "level": st.count("level")}), "", nil
		},
		"rel/slow": func(ctx context.Context, raw json.RawMessage) (json.RawMessage, string, func()) {
			ms := num(argsOf(raw), "ms")
			select {
			case <-time.After(time.Duration(ms) * time.Millisecond):
			case <-ctx.Done():
				return nil, "stopped", nil
			}
			st.update(func() { st.d.Counts["slow"]++ })
			return result(map[string]int{"slept_ms": ms}), "", nil
		},
		"rel/level": func(_ context.Context, raw json.RawMessage) (json.RawMessage, string, func()) {
			st.update(func() { st.d.Counts["level"]++ })
			return result(map[string]any{"level": argsOf(raw)["level"]}), "", nil
		},
		"rel/emit_test": func(_ context.Context, raw json.RawMessage) (json.RawMessage, string, func()) {
			a := argsOf(raw)
			event, _ := a["event"].(string)
			n, bytes := num(a, "n"), num(a, "bytes")
			if _, has := a["n"]; !has {
				n = 1
			}
			pump, _ := a["pump"].(bool)
			outcomes := map[string]int{}
			if !pump {
				c.out.held.Store(true) // like the host client: nothing is sent while the handler runs
			}
			for i := 0; i < n; i++ {
				p := map[string]any{"i": i}
				if bytes > 0 {
					p["pad"] = strings.Repeat("x", bytes)
				}
				outcomes[emit(event, p)]++
				if pump {
					c.out.poke()
					time.Sleep(2 * time.Millisecond)
				}
			}
			c.out.held.Store(false)
			c.out.poke()
			return result(map[string]any{"outcomes": outcomes}), "", nil
		},
		"rel/status": func(context.Context, json.RawMessage) (json.RawMessage, string, func()) {
			block, _ := c.storageBlock()
			c.out.mu.Lock()
			ram, per := 0, 0
			for _, r := range c.out.recs {
				if r.Persistent {
					per++
				} else {
					ram++
				}
			}
			c.out.mu.Unlock()
			c.admitMu.RLock()
			gen := c.generation
			c.admitMu.RUnlock()
			return result(map[string]any{"storage": block, "boot": c.boot, "generation": gen, "outbox_ram": ram, "outbox_persistent": per,
				"budget_left": 0, "journal_id": c.jr.id()}), "", nil
		},
		"rel/store_fault": func(_ context.Context, raw json.RawMessage) (json.RawMessage, string, func()) {
			fail, _ := argsOf(raw)["fail"].(bool)
			if fail {
				fw.set(func(string, []byte) bool { return true })
			} else {
				fw.set(nil)
			}
			return result(map[string]bool{"fail": fail}), "", nil
		},
		"rel/gen": func(_ context.Context, raw json.RawMessage) (json.RawMessage, string, func()) {
			a := argsOf(raw)
			tickMs.Store(int64(num(a, "tick_ms")))
			doorMs.Store(int64(num(a, "door_ms")))
			return result(a), "", nil
		},
		"rel/restart": func(context.Context, json.RawMessage) (json.RawMessage, string, func()) {
			return result(map[string]any{}), "", func() { time.AfterFunc(100*time.Millisecond, func() { exitWith(3) }) }
		},
		"rel/factory_reset": func(context.Context, json.RawMessage) (json.RawMessage, string, func()) {
			return result(map[string]any{}), "", func() { time.AfterFunc(100*time.Millisecond, func() { exitWith(4) }) }
		},
		"rel/resolver": func(_ context.Context, raw json.RawMessage) (json.RawMessage, string, func()) {
			mode, _ := argsOf(raw)["mode"].(string)
			if mode == "" {
				mode = "off"
			}
			st.update(func() { st.d.Resolver = mode })
			return result(map[string]string{"mode": mode}), "", nil
		},
	}
	opts := Options{Config: cfg, Key: key, Version: "conformance", Logger: log.New(os.Stderr, "[client] ", log.Lmicroseconds),
		writeFile: fw.write, local: local, crashed: func() { exitWith(137) },
		fault: func(point int, id string, args json.RawMessage) string {
			curMu.Lock()
			currentID = id
			curMu.Unlock()
			f, _ := argsOf(args)["fault"].(string)
			if f == "" && envFault != "" {
				f = envFault
				if point == 7 {
					envFault = ""
				}
			}
			p, kind, _ := strings.Cut(f, ":")
			if n, err := strconv.Atoi(p); err != nil || n != point {
				return ""
			}
			log.Printf("[client] fault %s at boundary %d of %s", kind, point, id)
			return kind
		}}
	st.mu.Lock()
	counter := st.d.Resolver == "counter"
	st.mu.Unlock()
	if counter {
		opts.resolve = func(_ string, e journalEntry) (string, json.RawMessage, string, bool) {
			st.mu.Lock()
			did, began := st.has(st.d.Did, e.ID), st.has(st.d.Began, e.ID)
			st.mu.Unlock()
			switch {
			case did:
				return "done", json.RawMessage(`{"resolved_by":"counter"}`), "", true
			case began:
				return "failed", nil, "partial", true
			}
			return "failed", nil, "not_started", true
		}
	}
	var err error
	c, err = New(opts)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- c.Run(ctx) }()
	go func() {
		var lastTick, lastDoor time.Time
		tk := time.NewTicker(5 * time.Millisecond)
		defer tk.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case now := <-tk.C:
				if ms := tickMs.Load(); ms > 0 && now.Sub(lastTick) >= time.Duration(ms)*time.Millisecond {
					lastTick = now
					emit("tick", map[string]any{})
				}
				if ms := doorMs.Load(); ms > 0 && now.Sub(lastDoor) >= time.Duration(ms)*time.Millisecond {
					lastDoor = now
					emit("door", map[string]any{})
				}
			}
		}
	}()
	select {
	case code := <-exit:
		cancel()
		<-done
		return code
	case err := <-done:
		if err != nil && err != ErrRevoked {
			t.Logf("connect ended: %v", err)
		}
		return 0
	}
}
