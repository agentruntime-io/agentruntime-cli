package connect

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// fakeLocalMCP is a stateful streamable-HTTP MCP server: initialize makes a session, every other request needs it
// (400 without, 404 for an unknown one); tools/list answers as an event stream with a notification first.
type fakeLocalMCP struct {
	srv *httptest.Server

	mu       sync.Mutex
	sessions map[string]bool
	n        int
	seen     []http.Header
	inits    int32
}

func newFakeLocalMCP(t *testing.T) *fakeLocalMCP {
	f := &fakeLocalMCP{sessions: map[string]bool{}}
	f.srv = httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeLocalMCP) expireSessions() {
	f.mu.Lock()
	f.sessions = map[string]bool{}
	f.mu.Unlock()
}

func (f *fakeLocalMCP) headers() []http.Header {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]http.Header(nil), f.seen...)
}

func (f *fakeLocalMCP) serve(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	f.mu.Lock()
	f.seen = append(f.seen, r.Header.Clone())
	f.mu.Unlock()
	var req struct {
		ID     json.RawMessage `json:"id"`
		Method string          `json:"method"`
		Params json.RawMessage `json:"params"`
	}
	if json.Unmarshal(body, &req) != nil {
		http.Error(w, "bad json", http.StatusBadRequest)
		return
	}
	if req.Method == "initialize" {
		atomic.AddInt32(&f.inits, 1)
		f.mu.Lock()
		f.n++
		sid := fmt.Sprintf("s%d", f.n)
		f.sessions[sid] = true
		f.mu.Unlock()
		w.Header().Set("Mcp-Session-Id", sid)
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{"protocolVersion":"2025-06-18","capabilities":{"tools":{}},"serverInfo":{"name":"fake","version":"1"}}}`, req.ID)
		return
	}
	sid := r.Header.Get("Mcp-Session-Id")
	f.mu.Lock()
	known := f.sessions[sid]
	f.mu.Unlock()
	switch {
	case sid == "":
		http.Error(w, "Bad Request: missing session ID", http.StatusBadRequest)
		return
	case !known:
		http.Error(w, "session not found", http.StatusNotFound)
		return
	}
	switch req.Method {
	case "notifications/initialized":
		w.WriteHeader(http.StatusAccepted)
	case "tools/list":
		w.Header().Set("Content-Type", "text/event-stream")
		fmt.Fprintf(w, "event: message\ndata: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/message\",\"params\":{\"level\":\"info\",\"data\":\"listing\"}}\n\n")
		fmt.Fprintf(w, "event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":%s,\"result\":{\"tools\":[{\"name\":\"echo\",\"inputSchema\":{\"type\":\"object\"}}]}}\n\n", req.ID)
	case "tools/call":
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{"content":[{"type":"text","text":"called with %s"}]}}`, req.ID, strings.ReplaceAll(string(req.Params), `"`, `'`))
	case "big":
		n := 70 * 1024
		var p struct {
			N int `json:"n"`
		}
		if json.Unmarshal(req.Params, &p) == nil && p.N > 0 {
			n = p.N
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{"blob":%q}}`, req.ID, strings.Repeat("x", n))
	default:
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"error":{"code":-32601,"message":"no such method"}}`, req.ID)
	}
}

func TestMCPRequestsReachTheLocalServerWithoutThePlatformsHeaders(t *testing.T) {
	t.Setenv("LOCAL_MCP_TOKEN", "local-secret")
	local := newFakeLocalMCP(t)
	edge := newFakeEdge(t, testKey)
	cfg := mustConfig(t, `{"url":`+jsonString(edge.url())+`,"mcp_servers":[
		{"key":"files","url":`+jsonString(local.srv.URL+"/mcp")+`,"headers":{"X-Local":"yes"},"headers_env":{"Authorization":"LOCAL_MCP_TOKEN"}},
		{"key":"other","url":"http://127.0.0.1:1/mcp"}]}`)
	_, logs := startClient(t, Options{Config: cfg, Key: testKey})
	c := edge.accept(5 * time.Second)
	c.expect("hello", "", 5*time.Second)
	c.welcome(map[string][]string{"files": {}})

	call := func(id, resource, body string) (int, string) {
		t.Helper()
		// The extra headers field is what the relay's self-hosted path sends; an edge frame has none, and even if
		// one came, it must never reach the local server.
		c.send(map[string]any{"v": 2, "type": "mcp_request", "id": id, "resource": resource, "body": json.RawMessage(body),
			"headers": map[string]string{"authorization": "Bearer platform-run-token"}})
		m := c.expect("mcp_response", id, 10*time.Second)
		var status int
		_ = json.Unmarshal(m["status"], &status)
		return status, string(m["body"])
	}

	status, body := call("r1", "files", `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"platform","version":"1"}}}`)
	if status != 200 || !strings.Contains(body, `"serverInfo"`) {
		t.Fatalf("initialize: %d %s", status, body)
	}
	status, body = call("r2", "files", `{"jsonrpc":"2.0","method":"notifications/initialized"}`)
	if status != 202 || body != "" {
		t.Fatalf("notification: %d %q", status, body)
	}
	status, body = call("r3", "files", `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
	if status != 200 || !strings.HasPrefix(body, `{"jsonrpc":"2.0","id":2,"result":{"tools":[{"name":"echo"`) {
		t.Fatalf("tools/list (event stream unwrapped, notification skipped): %d %s", status, body)
	}
	// The session expires: the proxy starts a new one and retries once.
	local.expireSessions()
	status, body = call("r4", "files", `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"echo","arguments":{"text":"hi"}}}`)
	if status != 200 || !strings.Contains(body, "called with") {
		t.Fatalf("tools/call after the session expired: %d %s", status, body)
	}
	if n := atomic.LoadInt32(&local.inits); n != 2 {
		t.Fatalf("%d initialize calls; want the platform's plus one handshake", n)
	}
	status, body = call("r5", "files", `{"jsonrpc":"2.0","id":4,"method":"big"}`)
	if status != 502 || !strings.Contains(body, "65536 bytes") || !strings.Contains(body, `"id":4`) {
		t.Fatalf("an answer over the frame limit: %d %s", status, body)
	}
	if status, _ = call("r6", "other", `{"jsonrpc":"2.0","id":5,"method":"tools/list"}`); status != 404 {
		t.Fatalf("an MCP server that is not accepted: %d", status)
	}
	if status, _ = call("r7", "nope", `{"jsonrpc":"2.0","id":6,"method":"tools/list"}`); status != 404 {
		t.Fatalf("an unknown resource: %d", status)
	}

	for i, h := range local.headers() {
		if strings.Contains(h.Get("Authorization"), "platform-run-token") {
			t.Fatalf("request %d carried the platform's Authorization header", i)
		}
		if h.Get("Authorization") != "local-secret" || h.Get("X-Local") != "yes" {
			t.Fatalf("request %d lacks the local server's own headers: %v", i, h)
		}
	}
	if strings.Contains(logs.String(), "local-secret") {
		t.Fatal("a local server credential appeared in the log")
	}
}

func TestMCPUnreachableAndTimeout(t *testing.T) {
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(2 * time.Second)
	}))
	defer slow.Close()
	p := newMCPProxy(MCPServer{Key: "s", URL: slow.URL, Timeout: Duration(200 * time.Millisecond)}, "test")
	status, body := p.forward(t.Context(), json.RawMessage(`{"jsonrpc":"2.0","id":"a","method":"tools/list"}`))
	if status != 504 || !strings.Contains(string(body), `"id":"a"`) {
		t.Fatalf("timeout: %d %s", status, body)
	}
	p = newMCPProxy(MCPServer{Key: "s", URL: "http://127.0.0.1:1/mcp"}, "test")
	if status, _ = p.forward(t.Context(), json.RawMessage(`{"jsonrpc":"2.0","id":1,"method":"initialize"}`)); status != 502 {
		t.Fatalf("unreachable: %d", status)
	}
}

func TestMCPRedirectsStayOnTheConfiguredOrigin(t *testing.T) {
	var leaked atomic.Bool
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Local") != "" {
			leaked.Store(true)
		}
	}))
	defer other.Close()
	local := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/mcp":
			http.Redirect(w, r, "/mcp/", http.StatusTemporaryRedirect)
		case "/mcp/":
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{}}`)
		case "/away":
			http.Redirect(w, r, other.URL, http.StatusTemporaryRedirect)
		}
	}))
	defer local.Close()
	p := newMCPProxy(MCPServer{Key: "s", URL: local.URL + "/mcp", Headers: map[string]string{"X-Local": "secret"}}, "test")
	if status, body := p.forward(t.Context(), json.RawMessage(`{"jsonrpc":"2.0","id":1,"method":"initialize"}`)); status != 200 {
		t.Fatalf("same-origin redirect: %d %s", status, body)
	}
	p = newMCPProxy(MCPServer{Key: "s", URL: local.URL + "/away", Headers: map[string]string{"X-Local": "secret"}}, "test")
	if status, _ := p.forward(t.Context(), json.RawMessage(`{"jsonrpc":"2.0","id":1,"method":"initialize"}`)); status != 307 {
		t.Fatalf("cross-origin redirect must not be followed: %d", status)
	}
	if leaked.Load() {
		t.Fatal("the local server's headers went to another host")
	}
}

func TestReadSSEAnswer(t *testing.T) {
	stream := "data: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\"}\n\n" +
		"data: {\"jsonrpc\":\"2.0\",\"id\":9,\"method\":\"sampling/createMessage\"}\n\n" +
		"data: {\"jsonrpc\":\"2.0\",\n" + "data: \"id\":1,\"result\":{}}\n\n"
	got, err := readSSEAnswer(strings.NewReader(stream), []byte(`{"jsonrpc":"2.0","id":1,"method":"x"}`))
	if err != nil || string(got) != "{\"jsonrpc\":\"2.0\",\n\"id\":1,\"result\":{}}" {
		t.Fatalf("multi-line data: %q %v", got, err)
	}
	batch := "data: {\"jsonrpc\":\"2.0\",\"id\":\"a\",\"result\":1}\n\ndata: {\"jsonrpc\":\"2.0\",\"id\":\"b\",\"result\":2}\n\n"
	got, err = readSSEAnswer(strings.NewReader(batch), []byte(`[{"jsonrpc":"2.0","id":"a","method":"x"},{"jsonrpc":"2.0","id":"b","method":"y"}]`))
	if err != nil || string(got) != `[{"jsonrpc":"2.0","id":"a","result":1},{"jsonrpc":"2.0","id":"b","result":2}]` {
		t.Fatalf("batch: %s %v", got, err)
	}
	if _, err = readSSEAnswer(strings.NewReader("data: {\"jsonrpc\":\"2.0\",\"method\":\"n\"}\n\n"), []byte(`{"jsonrpc":"2.0","id":1,"method":"x"}`)); err == nil {
		t.Fatal("a stream without the answer is an error")
	}
}

func TestMCPFrameLimitFromWelcome(t *testing.T) {
	local := newFakeLocalMCP(t)
	edge := newFakeEdge(t, testKey)
	cfg := mustConfig(t, `{"url":`+jsonString(edge.url())+`,"mcp_servers":[{"key":"files","url":`+jsonString(local.srv.URL+"/mcp")+`}]}`)
	_, logs := startClient(t, Options{Config: cfg, Key: testKey})
	c := edge.accept(5 * time.Second)
	hello := c.expect("hello", "", 5*time.Second)
	if string(hello["limits"]) != `{"mcp_frame_bytes":16777216}` {
		t.Fatalf("hello must offer the client's MCP frame limit: %s", hello["limits"])
	}
	c.maxFrame.Store(256 * 1024)
	c.send(map[string]any{"v": 2, "type": "welcome", "endpoint_id": "ep_test", "epoch": 1, "generation": 1, "accepted": map[string][]string{"files": {}},
		"pending": map[string]any{}, "limits": map[string]any{"mcp_frame_bytes": 256 * 1024}})

	call := func(id, body string) (int, string) {
		t.Helper()
		c.send(map[string]any{"v": 2, "type": "mcp_request", "id": id, "resource": "files", "body": json.RawMessage(body)})
		m := c.expect("mcp_response", id, 10*time.Second)
		var status int
		_ = json.Unmarshal(m["status"], &status)
		return status, string(m["body"])
	}
	call("r0", `{"jsonrpc":"2.0","id":0,"method":"initialize","params":{}}`)
	// A 70 KB answer now fits, and so does a 100 KB request (with a 100 KB answer).
	if status, body := call("r1", `{"jsonrpc":"2.0","id":1,"method":"big"}`); status != 200 || len(body) < 70*1024 {
		t.Fatalf("70 KB answer under a 256 KB limit: %d, %d bytes", status, len(body))
	}
	pad := strings.Repeat("a", 100*1024)
	if status, body := call("r2", `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"pad":"`+pad+`"}}`); status != 200 || !strings.Contains(body, pad) {
		t.Fatalf("100 KB request: %d, %d bytes", status, len(body))
	}
	// An answer over the limit: 502 naming it.
	if status, body := call("r3", `{"jsonrpc":"2.0","id":3,"method":"big","params":{"n":300000}}`); status != 502 || !strings.Contains(body, "262144") {
		t.Fatalf("answer over the limit: %d %.200s", status, body)
	}
	// A request over the limit is not read as an MCP call: the client ignores it and stays connected.
	c.send(map[string]any{"v": 2, "type": "mcp_request", "id": "r4", "resource": "files", "body": json.RawMessage(`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"pad":"` + strings.Repeat("c", 300*1024) + `"}}`)})
	c.send(map[string]any{"v": 2, "type": "ping", "id": "p-after"})
	c.expect("pong", "p-after", 5*time.Second)
	if !strings.Contains(logs.String(), "MCP frames up to 262144 bytes") {
		t.Errorf("log:\n%s", logs.String())
	}
}

func TestHelloOffersNoMCPLimitWithoutMCPServers(t *testing.T) {
	edge := newFakeEdge(t, testKey)
	cfg := mustConfig(t, `{"url":`+jsonString(edge.url())+`,"devices":[{"key":"pi","commands":{"x":{"run":["x"]}}}]}`)
	startClient(t, Options{Config: cfg, Key: testKey})
	c := edge.accept(5 * time.Second)
	if hello := c.expect("hello", "", 5*time.Second); hello["limits"] != nil {
		t.Fatalf("a device-only client keeps 64 KB frames and offers no limits: %s", hello["limits"])
	}
	if welcomeMCPLimit(&frameLimits{MCPFrameBytes: 1 << 30}) != maxMCPFrameBytes || welcomeMCPLimit(nil) != maxFrameBytes {
		t.Fatal("welcomeMCPLimit clamps")
	}
}
