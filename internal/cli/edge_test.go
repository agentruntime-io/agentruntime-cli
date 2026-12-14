package cli

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

const profileCodeText = "// generated\n#define RELAY_PIN 5\n\n\n  trailing spaces  \n"

type profileAPI struct {
	*httptest.Server
	mu    sync.Mutex
	reqs  []string // method + RequestURI
	auth  string
	state int
	body  string
}

func newProfileAPI(t *testing.T) *profileAPI {
	t.Helper()
	p := &profileAPI{state: 200, body: profileCodeText}
	p.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p.mu.Lock()
		defer p.mu.Unlock()
		p.reqs = append(p.reqs, r.Method+" "+r.URL.RequestURI())
		p.auth = r.Header.Get("Authorization")
		if p.state == 200 {
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		} else {
			w.Header().Set("Content-Type", "application/json")
		}
		w.WriteHeader(p.state)
		_, _ = w.Write([]byte(p.body))
	}))
	t.Cleanup(p.Close)
	return p
}

func profileRun(t *testing.T, p *profileAPI, args ...string) (int, string, string) {
	t.Helper()
	isolate(t)
	return run(t, "", append([]string{"--pat", testToken, "edge", "profile", "code", "--api-url", p.URL}, args...)...)
}

func TestEdgeProfileCodeToStdout(t *testing.T) {
	p := newProfileAPI(t)
	code, out, errOut := profileRun(t, p, "platform.relay_button@1", "--lang", "arduino")
	if code != 0 || out != profileCodeText || errOut != "" {
		t.Fatalf("code %d out %q err %q", code, out, errOut)
	}
	if len(p.reqs) != 1 || p.reqs[0] != "GET /v1/edge/profiles/platform.relay_button/versions/1/code?lang=arduino" {
		t.Fatalf("requests %v", p.reqs)
	}
	if p.auth != "Bearer "+testToken {
		t.Fatalf("auth %q", p.auth)
	}
}

func TestEdgeProfileCodeToFileWithNamespace(t *testing.T) {
	p := newProfileAPI(t)
	dest := filepath.Join(t.TempDir(), "relay.py")
	if err := os.WriteFile(dest, []byte("old content that is longer than the new one......................"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, errOut := profileRun(t, p, "prf_0123456789abcdef@12", "--lang", "micropython", "--namespace", "pump", "-o", dest)
	if code != 0 || out != "" {
		t.Fatalf("code %d out %q err %q", code, out, errOut)
	}
	got, _ := os.ReadFile(dest)
	if string(got) != profileCodeText {
		t.Fatalf("file %q", got)
	}
	if p.reqs[0] != "GET /v1/edge/profiles/prf_0123456789abcdef/versions/12/code?lang=micropython&namespace=pump" {
		t.Fatalf("requests %v", p.reqs)
	}
}

func TestEdgeProfileCodeEscapesTheID(t *testing.T) {
	p := newProfileAPI(t)
	if code, _, errOut := profileRun(t, p, "a b?c@1", "--lang", "arduino"); code != 0 {
		t.Fatalf("code %d %s", code, errOut)
	}
	if p.reqs[0] != "GET /v1/edge/profiles/a%20b%3Fc/versions/1/code?lang=arduino" {
		t.Fatalf("requests %v", p.reqs)
	}
	if code, _, errOut := profileRun(t, p, "a/b@1", "--lang", "arduino"); code != ExitUsage || len(p.reqs) != 1 {
		t.Fatalf("slash: %d %s %v", code, errOut, p.reqs)
	}
}

func TestEdgeProfileCodeUsageErrors(t *testing.T) {
	p := newProfileAPI(t)
	cases := []struct {
		name string
		args []string
		want string
	}{
		{"no lang", []string{"x@1"}, "--lang is required"},
		{"bad lang", []string{"x@1", "--lang", "rust"}, "not supported"},
		{"no version", []string{"platform.relay_button", "--lang", "arduino"}, "has no version"},
		{"empty version", []string{"x@", "--lang", "arduino"}, "positive whole number"},
		{"zero version", []string{"x@0", "--lang", "arduino"}, "positive whole number"},
		{"negative version", []string{"x@-1", "--lang", "arduino"}, "positive whole number"},
		{"text version", []string{"x@latest", "--lang", "arduino"}, "positive whole number"},
		{"no profile", []string{"@1", "--lang", "arduino"}, "has no profile"},
		{"no argument", []string{"--lang", "arduino"}, "expected one argument"},
	}
	for _, c := range cases {
		code, _, errOut := profileRun(t, p, c.args...)
		if code != ExitUsage || !strings.Contains(errOut, c.want) {
			t.Errorf("%s: code %d err %q", c.name, code, errOut)
		}
	}
	if len(p.reqs) != 0 {
		t.Fatalf("a request was made: %v", p.reqs)
	}
}

func TestEdgeProfileCodeServerError(t *testing.T) {
	p := newProfileAPI(t)
	p.state, p.body = 409, `{"error":"profile_not_published","message":"Version 2 of this profile is a draft; publish it first."}`
	dest := filepath.Join(t.TempDir(), "out.h")
	code, out, errOut := profileRun(t, p, "x@2", "--lang", "arduino", "-o", dest)
	if code != ExitError || out != "" || !strings.Contains(errOut, "Version 2 of this profile is a draft; publish it first.") {
		t.Fatalf("code %d out %q err %q", code, out, errOut)
	}
	if _, err := os.Stat(dest); err == nil {
		t.Fatal("a file was written for an error answer")
	}
}

func TestEdgeProfileCodeServerErrorWithoutMessage(t *testing.T) {
	p := newProfileAPI(t)
	p.state, p.body = 404, `not json`
	code, _, errOut := profileRun(t, p, "x@1", "--lang", "arduino")
	if code != ExitError || !strings.Contains(errOut, "HTTP 404") {
		t.Fatalf("code %d err %q", code, errOut)
	}
}

func TestEdgeProfileCodeHelp(t *testing.T) {
	isolate(t)
	code, out, _ := run(t, "", "edge", "profile", "code", "--help")
	if code != 0 || !strings.Contains(out, "--lang") || !strings.Contains(out, "--namespace") || !strings.Contains(out, "--output") {
		t.Fatalf("help %d %s", code, out)
	}
}
