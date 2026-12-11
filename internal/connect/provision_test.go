package connect

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

const testProvKey = "arp_pk_0123456789abcdef0123_00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"

type provServer struct {
	mu      sync.Mutex
	answers []struct {
		status int
		body   string
	}
	seen []struct {
		path, auth string
		body       map[string]any
	}
}

func (p *provServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	raw, _ := io.ReadAll(r.Body)
	var body map[string]any
	_ = json.Unmarshal(raw, &body)
	p.mu.Lock()
	p.seen = append(p.seen, struct {
		path, auth string
		body       map[string]any
	}{r.URL.Path, r.Header.Get("Authorization"), body})
	a := p.answers[0]
	if len(p.answers) > 1 {
		p.answers = p.answers[1:]
	}
	p.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(a.status)
	_, _ = w.Write([]byte(a.body))
}

func (p *provServer) answer(status int, body string) {
	p.answers = append(p.answers, struct {
		status int
		body   string
	}{status, body})
}

func provConfig(t *testing.T, srvURL, extra string) (*Config, string) {
	t.Helper()
	dir := t.TempDir()
	u := strings.Replace(srvURL, "http://", "ws://", 1) + "/v1/edge/connect"
	cfgPath := filepath.Join(dir, "connect.json")
	raw := `{"url":"` + u + `","key_file":"edge.key","provisioning":{` + extra + `},"mcp_servers":[{"key":"a","url":"http://127.0.0.1/mcp"}]}`
	if err := os.WriteFile(cfgPath, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadConfig(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	return cfg, filepath.Join(dir, "edge.key")
}

func provOpts(cfg *Config) ProvisionOptions {
	return ProvisionOptions{
		Config:   cfg,
		Version:  "1.2.3",
		Getenv:   func(k string) string { return map[string]string{DefaultProvisioningKeyEnv: testProvKey}[k] },
		ReadFile: func(string) ([]byte, error) { return []byte("0123456789abcdef0123456789abcdef\n"), nil },
		Backoff:  func(int) time.Duration { return time.Millisecond },
	}
}

func TestProvisionWritesTheKeyOnceThenConnectUsesIt(t *testing.T) {
	p := &provServer{}
	p.answer(201, `{"endpoint_id":"ep_1","key":"are_ep_1_secret","status":"active","name":"pi-1"}`)
	srv := httptest.NewServer(p)
	defer srv.Close()
	cfg, keyPath := provConfig(t, srv.URL, "")
	if !cfg.NeedsProvisioning() {
		t.Fatal("an empty key_file must need provisioning")
	}
	key, pending, err := Provision(context.Background(), provOpts(cfg))
	if err != nil || key != "are_ep_1_secret" || pending {
		t.Fatalf("provision: %q %v %v", key, pending, err)
	}
	if len(p.seen) != 1 || p.seen[0].path != "/v1/edge/provision" || p.seen[0].auth != "Bearer "+testProvKey {
		t.Fatalf("request: %+v", p.seen)
	}
	hw, _ := p.seen[0].body["hardware_id"].(string)
	if len(hw) != 32 || strings.Contains(hw, "0123456789abcdef0123456789abcdef") {
		t.Fatalf("hardware id must be an app-specific hash of the machine id, got %q", hw)
	}
	if p.seen[0].body["fw"] != "agentruntime-cli/1.2.3" {
		t.Fatalf("fw: %v", p.seen[0].body)
	}
	b, err := os.ReadFile(keyPath)
	if err != nil || strings.TrimSpace(string(b)) != "are_ep_1_secret" {
		t.Fatalf("key_file: %q %v", b, err)
	}
	if st, _ := os.Stat(keyPath); !isWindows() && st.Mode().Perm() != 0o600 {
		t.Fatalf("key_file mode %v", st.Mode().Perm())
	}
	if cfg.NeedsProvisioning() {
		t.Fatal("a written key_file must not provision again")
	}
	if k, err := cfg.ResolveKey(func(string) string { return "" }); err != nil || k != "are_ep_1_secret" {
		t.Fatalf("resolve: %q %v", k, err)
	}
	// No temporary files left beside the key.
	entries, _ := os.ReadDir(filepath.Dir(keyPath))
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".edge-key-") {
			t.Fatalf("temporary file left: %s", e.Name())
		}
	}
}

func TestProvisionRetriesOutagesAndStopsOnRefusals(t *testing.T) {
	p := &provServer{}
	p.answer(503, `{"error":"unavailable"}`)
	p.answer(429, `{"error":"rate_limited"}`)
	p.answer(201, `{"endpoint_id":"ep_1","key":"not-an-endpoint-key"}`)
	p.answer(200, `{"endpoint_id":"ep_1","key":"are_ep_1_again","status":"pending"}`)
	srv := httptest.NewServer(p)
	defer srv.Close()
	cfg, _ := provConfig(t, srv.URL, `"hardware_id":"pi-lab-07"`)
	key, pending, err := Provision(context.Background(), provOpts(cfg))
	if err != nil || key != "are_ep_1_again" || !pending {
		t.Fatalf("provision: %q %v %v", key, pending, err)
	}
	if len(p.seen) != 4 || p.seen[0].body["hardware_id"] != "pi-lab-07" {
		t.Fatalf("requests: %d %+v", len(p.seen), p.seen[0].body)
	}

	for status, code := range map[int]string{401: "invalid_provisioning_key", 403: "hardware_not_allowed", 409: "already_provisioned"} {
		p := &provServer{}
		p.answer(status, `{"error":"`+code+`","message":"no"}`)
		srv := httptest.NewServer(p)
		cfg, keyPath := provConfig(t, srv.URL, "")
		_, _, err := Provision(context.Background(), provOpts(cfg))
		var refused *ProvisionRefusedError
		if !errors.As(err, &refused) || refused.Code != code || len(p.seen) != 1 {
			t.Fatalf("%d: %v (%d requests)", status, err, len(p.seen))
		}
		if _, err := os.Stat(keyPath); err == nil {
			t.Fatalf("%d: a key file was written", status)
		}
		srv.Close()
	}

	// An outage that never ends stops with the context.
	down := &provServer{}
	down.answer(503, `{}`)
	srv2 := httptest.NewServer(down)
	defer srv2.Close()
	cfg2, _ := provConfig(t, srv2.URL, "")
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if _, _, err := Provision(ctx, provOpts(cfg2)); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("outage: %v", err)
	}
}

func TestProvisioningConfigRules(t *testing.T) {
	base := `"mcp_servers":[{"key":"a","url":"http://127.0.0.1/mcp"}]`
	for name, raw := range map[string]string{
		"no key_file":           `{"provisioning":{},` + base + `}`,
		"key instead of a file": `{"key":"are_ep_1_x","provisioning":{},` + base + `}`,
		"two key sources":       `{"key_file":"k","provisioning":{"key_env":"A","key_file":"B"},` + base + `}`,
		"bad hardware id":       `{"key_file":"k","provisioning":{"hardware_id":"has space"},` + base + `}`,
		"unknown field":         `{"key_file":"k","provisioning":{"key":"arp_x"},` + base + `}`,
	} {
		if _, err := ParseConfig([]byte(raw)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	cfg, err := ParseConfig([]byte(`{"key_file":"k","provisioning":{"key_env":"MY_PROV"},` + base + `}`))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cfg.resolveProvisioningKey(func(k string) string { return map[string]string{"MY_PROV": "are_ep_1_not_prov"}[k] }); err == nil ||
		strings.Contains(err.Error(), "are_ep_1") {
		t.Fatalf("an endpoint key is not a provisioning key, and is not echoed: %v", err)
	}
	if _, err := cfg.resolveProvisioningKey(func(string) string { return "" }); err == nil || !strings.Contains(err.Error(), "MY_PROV") {
		t.Fatalf("missing key must name the variable: %v", err)
	}
	// Both key variables are kept from the programs connect starts.
	names := strings.Join(cfg.secretEnvNames(), ",")
	if !strings.Contains(names, DefaultProvisioningKeyEnv) || !strings.Contains(names, "MY_PROV") {
		t.Fatalf("secret env names: %s", names)
	}
	// No machine id and no hardware_id: a clear error.
	cfg2, _ := ParseConfig([]byte(`{"key_file":"k","provisioning":{},` + base + `}`))
	if _, err := cfg2.HardwareID(func(string) ([]byte, error) { return nil, os.ErrNotExist }); err == nil ||
		!strings.Contains(err.Error(), "hardware_id") {
		t.Fatalf("no machine id: %v", err)
	}
	if u, _ := provisionURL("wss://router.agentruntime.io/v1/edge/connect"); u != "https://router.agentruntime.io/v1/edge/provision" {
		t.Fatal(u)
	}
	if u, _ := provisionURL("ws://127.0.0.1:8787/v1/edge/connect"); u != "http://127.0.0.1:8787/v1/edge/provision" {
		t.Fatal(u)
	}
}
