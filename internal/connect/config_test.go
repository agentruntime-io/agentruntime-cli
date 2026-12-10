package connect

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestParseConfigAcceptsAFullConfigAndBuildsTheCapabilityDocument(t *testing.T) {
	cfg, err := ParseConfig([]byte(`{
		"mcp_servers": [{"key":"files","name":"Files","url":"http://user:pw@127.0.0.1:8000/mcp?token=secret","timeout":"20s"}],
		"devices": [{"key":"pi","name":"Pi",
			"commands":{"set_led":{"run":["led"],"class":"Undoable","input_schema":{"type":"object"}},"read":{"run":["read"],"timeout":5}},
			"events":{"motion":{"payload_schema":{"type":"object"}}},
			"state_schema":{"type":"object"},
			"source":{"run":["watch"]}}]
	}`))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.URL != DefaultURL {
		t.Fatalf("url defaults to %s, got %s", DefaultURL, cfg.URL)
	}
	if got := time.Duration(cfg.MCPServers[0].Timeout); got != 20*time.Second {
		t.Fatalf("timeout %s", got)
	}
	if got := time.Duration(cfg.Devices[0].Commands["read"].Timeout); got != 5*time.Second {
		t.Fatalf("numeric timeout %s", got)
	}
	raw, err := cfg.CapabilityDocument()
	if err != nil {
		t.Fatal(err)
	}
	var doc capDocument
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Resources) != 2 || doc.Resources[0].ResourceType != "mcp_server" || doc.Resources[1].ResourceType != "device" {
		t.Fatalf("resources %+v", doc.Resources)
	}
	if u := doc.Resources[0].MCPURL; u != "http://127.0.0.1:8000/mcp" {
		t.Fatalf("mcp_url must drop userinfo and query: %s", u)
	}
	if strings.Contains(string(raw), "secret") || strings.Contains(string(raw), "pw@") {
		t.Fatalf("capability document leaks local credentials: %s", raw)
	}
	pi := doc.Resources[1]
	if pi.Commands["set_led"].Class != "undoable" || pi.Commands["read"].Class != "final" {
		t.Fatalf("classes %+v", pi.Commands)
	}
	if string(pi.Commands["read"].InputSchema) != `{"type":"object","additionalProperties":false}` {
		t.Fatalf("a command without input_schema takes no arguments: %s", pi.Commands["read"].InputSchema)
	}
	if strings.Contains(string(raw), `"run"`) || strings.Contains(string(raw), "watch") {
		t.Fatalf("program paths must not be announced: %s", raw)
	}
}

func TestParseConfigRefusals(t *testing.T) {
	cases := map[string]string{
		"unknown field":         `{"mcp_servers":[{"key":"a","url":"http://127.0.0.1/mcp"}],"extra":1}`,
		"nothing declared":      `{}`,
		"plain ws to a remote":  `{"url":"ws://router.example.com/v1/edge/connect","mcp_servers":[{"key":"a","url":"http://127.0.0.1/mcp"}]}`,
		"query string in url":   `{"url":"wss://router.example.com/v1/edge/connect?key=are_x","mcp_servers":[{"key":"a","url":"http://127.0.0.1/mcp"}]}`,
		"bad resource key":      `{"mcp_servers":[{"key":"A-b","url":"http://127.0.0.1/mcp"}]}`,
		"duplicate key":         `{"mcp_servers":[{"key":"a","url":"http://127.0.0.1/mcp"}],"devices":[{"key":"a","commands":{"x":{"run":["x"]}}}]}`,
		"mcp url not http":      `{"mcp_servers":[{"key":"a","url":"file:///etc/passwd"}]}`,
		"two key sources":       `{"key":"are_ep_x","key_env":"X","mcp_servers":[{"key":"a","url":"http://127.0.0.1/mcp"}]}`,
		"inline key malformed":  `{"key":"pat_123","mcp_servers":[{"key":"a","url":"http://127.0.0.1/mcp"}]}`,
		"command without run":   `{"devices":[{"key":"pi","commands":{"x":{}}}]}`,
		"bad class":             `{"devices":[{"key":"pi","commands":{"x":{"run":["x"],"class":"dangerous"}}}]}`,
		"schema not an object":  `{"devices":[{"key":"pi","commands":{"x":{"run":["x"],"input_schema":[1]}}}]}`,
		"source with no output": `{"devices":[{"key":"pi","source":{"run":["x"]}}]}`,
		"bad timeout":           `{"devices":[{"key":"pi","commands":{"x":{"run":["x"],"timeout":"soon"}}}]}`,
	}
	for name, raw := range cases {
		if _, err := ParseConfig([]byte(raw)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := ParseConfig([]byte(`{"url":"ws://127.0.0.1:8787/v1/edge/connect","mcp_servers":[{"key":"a","url":"http://127.0.0.1/mcp"}]}`)); err != nil {
		t.Errorf("ws:// to loopback must be allowed: %v", err)
	}
}

func TestResolveKeySources(t *testing.T) {
	base := `"mcp_servers":[{"key":"a","url":"http://127.0.0.1/mcp"}]`
	env := map[string]string{DefaultKeyEnv: "are_ep_1_default", "MY_KEY": " are_ep_1_custom\n"}
	getenv := func(k string) string { return env[k] }

	cfg, _ := ParseConfig([]byte(`{` + base + `}`))
	if k, err := cfg.ResolveKey(getenv); err != nil || k != "are_ep_1_default" {
		t.Fatalf("default env: %q %v", k, err)
	}
	cfg, _ = ParseConfig([]byte(`{"key_env":"MY_KEY",` + base + `}`))
	if k, err := cfg.ResolveKey(getenv); err != nil || k != "are_ep_1_custom" {
		t.Fatalf("key_env: %q %v", k, err)
	}
	if cfg.KeySource() != "environment variable MY_KEY" {
		t.Fatalf("source %q", cfg.KeySource())
	}

	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "edge.key"), []byte("are_ep_1_file\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(dir, "connect.json")
	if err := os.WriteFile(cfgPath, []byte(`{"key_file":"edge.key",`+base+`}`), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadConfig(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if k, err := cfg.ResolveKey(getenv); err != nil || k != "are_ep_1_file" {
		t.Fatalf("key_file relative to the config: %q %v", k, err)
	}

	cfg, _ = ParseConfig([]byte(`{"key_env":"MISSING",` + base + `}`))
	if _, err := cfg.ResolveKey(getenv); err == nil || !strings.Contains(err.Error(), "MISSING") {
		t.Fatalf("missing env must name the variable: %v", err)
	}
	env["BAD"] = "pat_not_an_edge_key"
	cfg, _ = ParseConfig([]byte(`{"key_env":"BAD",` + base + `}`))
	if _, err := cfg.ResolveKey(getenv); err == nil || strings.Contains(err.Error(), "pat_not") {
		t.Fatalf("a malformed key is refused without echoing it: %v", err)
	}
}

func TestChildEnvDropsTheKeyVariables(t *testing.T) {
	t.Setenv(DefaultKeyEnv, "are_ep_1_secret")
	t.Setenv("MY_EDGE_KEY", "are_ep_1_secret2")
	t.Setenv("KEEP_ME", "1")
	cfg, err := ParseConfig([]byte(`{"key_env":"MY_EDGE_KEY","mcp_servers":[{"key":"a","url":"http://127.0.0.1/mcp"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	env := strings.Join(cfg.childEnv(), "\n")
	if strings.Contains(env, "are_ep_1_secret") {
		t.Fatal("a child process would see the endpoint key")
	}
	if !strings.Contains(env, "KEEP_ME=1") {
		t.Fatal("other variables must stay")
	}
}

func TestBackoffDelayFollowsTheSpec(t *testing.T) {
	for n := 0; n < 12; n++ {
		capD := backoffCap
		if n < 6 {
			if c := time.Duration(1<<(n+1)) * time.Second; c < capD {
				capD = c
			}
		}
		for i := 0; i < 200; i++ {
			d := backoffDelay(n)
			if d < capD/2 || d > capD {
				t.Fatalf("failures %d: %s outside [%s, %s]", n, d, capD/2, capD)
			}
		}
	}
	if backoffDelay(5) < 30*time.Second {
		t.Fatal("after rotated or replaced (failures >= 5) the wait is at least 30 s")
	}
}
