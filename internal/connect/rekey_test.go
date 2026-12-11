package connect

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

const rotatedKey = "are_ep_test_fedcba9876543210"

func rekeyConfig(t *testing.T, edge *fakeEdge, keyPart string) (*Config, string) {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "connect.json")
	raw := `{"url":` + jsonString(edge.url()) + `,` + keyPart + `,"mcp_servers":[{"key":"files","url":"http://127.0.0.1:1/mcp"}]}`
	if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	return cfg, dir
}

func readKeys(t *testing.T, path string) []string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return parseKeyLines(b)
}

func countingBackoff() (func(int) time.Duration, func() int) {
	var mu sync.Mutex
	n := 0
	return func(int) time.Duration {
			mu.Lock()
			n++
			mu.Unlock()
			return 20 * time.Millisecond
		}, func() int {
			mu.Lock()
			defer mu.Unlock()
			return n
		}
}

func TestRekeyWithKeyFile(t *testing.T) {
	edge := newFakeEdge(t, testKey)
	cfg, dir := rekeyConfig(t, edge, `"key_file":"edge.key"`)
	keyPath := filepath.Join(dir, "edge.key")
	if err := writeKeyFile(keyPath, testKey); err != nil {
		t.Fatal(err)
	}
	key, err := cfg.ResolveKey(os.Getenv)
	if err != nil {
		t.Fatal(err)
	}
	backoff, backoffs := countingBackoff()
	_, logs := startClient(t, Options{Config: cfg, Key: key, Keys: cfg.KeyStore(), Backoff: backoff})

	c := edge.accept(5 * time.Second)
	h := c.expect("hello", "", 5*time.Second)
	if !strings.Contains(string(h["device"]), `"features":["rekey","journal","outbox"]`) || !strings.Contains(string(h["device"]), `"lib":"agentruntime-cli/test"`) {
		t.Fatalf("hello device: %s", h["device"])
	}
	c.welcome(map[string][]string{"files": {}})
	// Not a key of this endpoint, or no id: ignored.
	c.send(map[string]any{"v": 2, "type": "rekey", "id": "rk_bad", "key": "are_ep_other_0123456789abcdef"})
	c.send(map[string]any{"v": 2, "type": "rekey", "key": rotatedKey})
	c.send(map[string]any{"v": 2, "type": "rekey", "id": "rk_1", "key": rotatedKey})
	ack := c.expect("rekey_ack", "rk_1", 5*time.Second)
	if strings.Contains(string(ack["key"]), "are_") {
		t.Fatal("the ack carries the key")
	}
	if got := readKeys(t, keyPath); jsonString(got) != jsonString([]string{rotatedKey, testKey}) {
		t.Fatalf("key file during rotation: %v", got)
	}
	// The relay closes with reason rekey; the platform now takes only the new key.
	edge.allow(rotatedKey)
	before := backoffs()
	c.send(map[string]any{"v": 2, "type": "close", "reason": "rekey"})
	c = edge.accept(5 * time.Second)
	c.expect("hello", "", 5*time.Second)
	if backoffs() != before {
		t.Fatal("the reconnect after rekey waited")
	}
	att := edge.attemptList()
	if att[len(att)-1].auth != "Bearer "+rotatedKey {
		t.Fatalf("reconnected with %q", att[len(att)-1].auth)
	}
	c.welcome(map[string][]string{"files": {}})
	waitFor(t, func() bool { return jsonString(readKeys(t, keyPath)) == jsonString([]string{rotatedKey}) })
	if !strings.Contains(logs.String(), "key rotation done") {
		t.Fatalf("log: %s", logs.String())
	}
	matches, _ := filepath.Glob(filepath.Join(dir, ".edge-key-*"))
	if len(matches) != 0 {
		t.Fatalf("temporary files left: %v", matches)
	}
}

// Power lost after the new key was written but before it was used: the file holds both keys. If the platform
// discarded the new one (401), the old one is used at once and the file is cleaned up.
func TestRekeyFallbackAfterRestart(t *testing.T) {
	edge := newFakeEdge(t, testKey)
	cfg, dir := rekeyConfig(t, edge, `"key_file":"edge.key"`)
	keyPath := filepath.Join(dir, "edge.key")
	if err := writeKeyFile(keyPath, rotatedKey+"\n"+testKey); err != nil {
		t.Fatal(err)
	}
	key, err := cfg.ResolveKey(os.Getenv)
	if err != nil || key != rotatedKey {
		t.Fatalf("resolve: %q %v", key, err)
	}
	backoff, backoffs := countingBackoff()
	startClient(t, Options{Config: cfg, Key: key, Keys: cfg.KeyStore(), Backoff: backoff})
	c := edge.accept(5 * time.Second)
	c.expect("hello", "", 5*time.Second)
	att := edge.attemptList()
	if len(att) != 2 || att[0].status != 401 || att[1].auth != "Bearer "+testKey || backoffs() != 0 {
		t.Fatalf("attempts %+v backoffs %d", att, backoffs())
	}
	if got := readKeys(t, keyPath); jsonString(got) != jsonString([]string{testKey}) {
		t.Fatalf("refused new key not dropped: %v", got)
	}
	c.welcome(map[string][]string{"files": {}})
}

func TestRekeyRewritesTheConfigFileKey(t *testing.T) {
	edge := newFakeEdge(t, testKey)
	cfg, dir := rekeyConfig(t, edge, `"key":"`+testKey+`"`)
	path := filepath.Join(dir, "connect.json")
	before, _ := os.ReadFile(path)
	startClient(t, Options{Config: cfg, Key: testKey, Keys: cfg.KeyStore()})
	c := edge.accept(5 * time.Second)
	c.expect("hello", "", 5*time.Second)
	c.welcome(map[string][]string{"files": {}})
	c.send(map[string]any{"v": 2, "type": "rekey", "id": "rk_1", "key": rotatedKey})
	c.expect("rekey_ack", "rk_1", 5*time.Second)
	after, _ := os.ReadFile(path)
	if string(after) != strings.Replace(string(before), testKey, rotatedKey, 1) {
		t.Fatalf("config file:\n%s", after)
	}
	if _, err := LoadConfig(path); err != nil {
		t.Fatalf("rewritten config does not load: %v", err)
	}
}

func TestNoRekeyWithKeyFromEnvironment(t *testing.T) {
	edge := newFakeEdge(t, testKey)
	cfg := mustConfig(t, `{"url":`+jsonString(edge.url())+`,"mcp_servers":[{"key":"files","url":"http://127.0.0.1:1/mcp"}]}`)
	if cfg.KeyStore() != nil {
		t.Fatal("key_env has no key store")
	}
	startClient(t, Options{Config: cfg, Key: testKey})
	c := edge.accept(5 * time.Second)
	h := c.expect("hello", "", 5*time.Second)
	if !strings.Contains(string(h["device"]), `"features":[]`) {
		t.Fatalf("hello device: %s", h["device"])
	}
	c.welcome(map[string][]string{"files": {}})
	c.send(map[string]any{"v": 2, "type": "rekey", "id": "rk_1", "key": rotatedKey})
	c.send(map[string]any{"v": 2, "type": "ping", "id": "p1"})
	deadline := time.After(5 * time.Second)
	for {
		select {
		case m := <-c.frames:
			switch str(m["type"]) {
			case "rekey_ack":
				t.Fatal("acked a rekey with no place to store the key")
			case "pong":
				return
			}
		case <-deadline:
			t.Fatal("no pong")
		}
	}
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("condition not met in 5 s")
}
