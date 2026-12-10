package e2e

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/agentruntime-io/agentruntime-cli/internal/connect"
	"github.com/agentruntime-io/agentruntime-mcp-go/relay"
)

const (
	edgeKey    = "are_ep_e2e_0123456789abcdef"
	relayToken = "relay-token-e2e"
	endpointID = "ep_e2e"
)

// Device programs in this test are the test binary itself: <binary> connect-helper <mode>.
func TestMain(m *testing.M) {
	if len(os.Args) > 2 && os.Args[1] == "connect-helper" {
		switch os.Args[2] {
		case "echo":
			in, _ := io.ReadAll(os.Stdin)
			fmt.Printf(`{"switched":true,"args":%s}`+"\n", in)
		case "source":
			fmt.Println(`{"state":{"relay":true}}`)
			fmt.Println(`{"event":"button_pressed","key":"press-1","payload":{"count":1}}`)
			time.Sleep(time.Hour)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func helper(mode string) []string {
	exe, _ := os.Executable()
	return []string{exe, "connect-helper", mode}
}

// fakeControl is the control-service side of the relay's EdgeBackend: one key, every announced resource accepted
// with id res_<key>, every command accepted.
type fakeControl struct {
	mu     sync.Mutex
	conn   []relay.EdgeConnectivity
	events []relay.EdgeEvent
	states []relay.EdgeState
}

func (f *fakeControl) Verify(_ context.Context, key string) (relay.EdgeIdentity, error) {
	if key != edgeKey {
		return relay.EdgeIdentity{}, relay.ErrEdgeInvalidKey
	}
	return relay.EdgeIdentity{EndpointID: endpointID, TenantID: "t_e2e", Status: "active"}, nil
}

func (f *fakeControl) Announce(_ context.Context, _ relay.EdgeEndpoint, a relay.EdgeAnnouncement) (relay.EdgeWelcome, error) {
	var doc struct {
		Resources []struct {
			Key          string                           `json:"key"`
			ResourceType string                           `json:"resource_type"`
			Name         string                           `json:"name"`
			Commands     map[string]relay.EdgeCommandSpec `json:"commands"`
			Events       map[string]relay.EdgeEventSpec   `json:"events"`
			StateSchema  json.RawMessage                  `json:"state_schema"`
			MCPURL       string                           `json:"mcp_url"`
		} `json:"resources"`
	}
	if err := json.Unmarshal(a.Capabilities, &doc); err != nil {
		return relay.EdgeWelcome{}, &relay.EdgeRefusal{Code: "invalid_capabilities", Message: err.Error()}
	}
	var w relay.EdgeWelcome
	for _, r := range doc.Resources {
		w.Resources = append(w.Resources, relay.EdgeResource{ID: "res_" + r.Key, Key: r.Key, ResourceType: r.ResourceType, Name: r.Name,
			Capabilities: relay.EdgeCapabilities{Commands: r.Commands, Events: r.Events, StateSchema: r.StateSchema, MCPURL: r.MCPURL}})
	}
	return w, nil
}

func (f *fakeControl) Connectivity(_ context.Context, _ relay.EdgeEndpoint, c relay.EdgeConnectivity) error {
	f.mu.Lock()
	f.conn = append(f.conn, c)
	f.mu.Unlock()
	return nil
}

func (f *fakeControl) Event(_ context.Context, _ relay.EdgeEndpoint, ev relay.EdgeEvent) error {
	f.mu.Lock()
	f.events = append(f.events, ev)
	f.mu.Unlock()
	return nil
}

func (f *fakeControl) State(_ context.Context, _ relay.EdgeEndpoint, st relay.EdgeState) error {
	f.mu.Lock()
	f.states = append(f.states, st)
	f.mu.Unlock()
	return nil
}

func (f *fakeControl) snapshot() ([]relay.EdgeConnectivity, []relay.EdgeEvent, []relay.EdgeState) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]relay.EdgeConnectivity(nil), f.conn...), append([]relay.EdgeEvent(nil), f.events...), append([]relay.EdgeState(nil), f.states...)
}

// localMCPServer is a real go-sdk MCP server (stateful, answering POSTs as event streams), with a header log.
func localMCPServer(t *testing.T) (*httptest.Server, func() []http.Header) {
	server := mcp.NewServer(&mcp.Implementation{Name: "local-test", Version: "1.0.0"}, nil)
	type echoIn struct {
		Text string `json:"text" jsonschema:"the text to echo"`
	}
	type echoOut struct {
		Echo string `json:"echo"`
	}
	mcp.AddTool(server, &mcp.Tool{Name: "echo", Description: "Echo the text back."}, func(_ context.Context, _ *mcp.CallToolRequest, in echoIn) (*mcp.CallToolResult, echoOut, error) {
		return nil, echoOut{Echo: "local says: " + in.Text}, nil
	})
	mcp.AddTool(server, &mcp.Tool{Name: "whoami", Description: "Name the machine."}, func(_ context.Context, _ *mcp.CallToolRequest, _ struct{}) (*mcp.CallToolResult, echoOut, error) {
		return nil, echoOut{Echo: "a desktop behind a home router"}, nil
	})
	h := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return server }, nil)
	var mu sync.Mutex
	var seen []http.Header
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = append(seen, r.Header.Clone())
		mu.Unlock()
		h.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	return srv, func() []http.Header {
		mu.Lock()
		defer mu.Unlock()
		return append([]http.Header(nil), seen...)
	}
}

type bearer struct {
	token string
	base  http.RoundTripper
}

func (b bearer) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("Authorization", "Bearer "+b.token)
	return b.base.RoundTrip(r)
}

type logSink struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *logSink) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *logSink) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

func TestConnectThroughTheRelay(t *testing.T) {
	control := &fakeControl{}
	srv := relay.NewServer(relay.ServerConfig{AuthToken: relayToken, EdgeBackend: control})
	mux := http.NewServeMux()
	srv.RegisterRoutes(mux)
	router := httptest.NewServer(mux)
	defer router.Close()

	local, localHeaders := localMCPServer(t)
	cfgJSON, _ := json.Marshal(map[string]any{
		"url": "ws" + strings.TrimPrefix(router.URL, "http") + relay.EdgeConnectPath,
		"mcp_servers": []map[string]any{{"key": "desk", "name": "Desk MCP", "url": local.URL + "/mcp",
			"headers": map[string]string{"X-Local-Token": "local-only"}}},
		"devices": []map[string]any{{"key": "relay1", "name": "Living room switch",
			"commands": map[string]any{"set_relay": map[string]any{"class": "undoable", "run": helper("echo"),
				"input_schema": map[string]any{"type": "object", "properties": map[string]any{"on": map[string]any{"type": "boolean"}}, "required": []string{"on"}}}},
			"events":       map[string]any{"button_pressed": map[string]any{"payload_schema": map[string]any{"type": "object"}}},
			"state_schema": map[string]any{"type": "object", "properties": map[string]any{"relay": map[string]any{"type": "boolean"}}},
			"source":       map[string]any{"run": helper("source")}}},
	})
	cfg, err := connect.ParseConfig(cfgJSON)
	if err != nil {
		t.Fatal(err)
	}
	logs := &logSink{}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- connect.Run(ctx, connect.Options{Config: cfg, Key: edgeKey, Version: "e2e", Logger: log.New(logs, "", 0), Verbose: true})
	}()
	defer func() {
		cancel()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			t.Error("connect did not stop")
		}
		if strings.Contains(logs.String(), edgeKey) {
			t.Error("the endpoint key appeared in the log")
		}
		if t.Failed() {
			t.Logf("connect log:\n%s", logs.String())
		}
	}()

	deadline := time.Now().Add(10 * time.Second)
	for !srv.EdgeConnected(endpointID) {
		if time.Now().After(deadline) {
			t.Fatal("the endpoint did not connect")
		}
		time.Sleep(20 * time.Millisecond)
	}

	// MCP through /relay/mcp/instances/{resource_id}, with a real MCP client as the platform uses one.
	client := mcp.NewClient(&mcp.Implementation{Name: "platform-e2e", Version: "1"}, nil)
	transport := &mcp.StreamableClientTransport{
		Endpoint:             router.URL + relay.MCPInstancePrefix + "res_desk",
		HTTPClient:           &http.Client{Transport: bearer{token: relayToken, base: http.DefaultTransport}},
		DisableStandaloneSSE: true,
		MaxRetries:           -1,
	}
	cctx, ccancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer ccancel()
	session, err := client.Connect(cctx, transport, nil)
	if err != nil {
		t.Fatalf("MCP connect through the relay: %v", err)
	}
	defer session.Close()
	tools, err := session.ListTools(cctx, nil)
	if err != nil {
		t.Fatalf("tools/list: %v", err)
	}
	var names []string
	for _, tl := range tools.Tools {
		names = append(names, tl.Name)
	}
	if strings.Join(names, ",") != "echo,whoami" {
		t.Fatalf("tools/list through the relay: %v", names)
	}
	res, err := session.CallTool(cctx, &mcp.CallToolParams{Name: "echo", Arguments: map[string]any{"text": "hello from a workflow"}})
	if err != nil {
		t.Fatalf("tools/call: %v", err)
	}
	out, _ := json.Marshal(res.StructuredContent)
	if res.IsError || !strings.Contains(string(out), "local says: hello from a workflow") {
		t.Fatalf("tools/call answer: %s (error %v)", out, res.IsError)
	}
	for i, h := range localHeaders() {
		if strings.Contains(h.Get("Authorization"), relayToken) {
			t.Fatalf("local request %d carried the platform's Authorization header", i)
		}
		if h.Get("X-Local-Token") != "local-only" {
			t.Fatalf("local request %d lacks the configured local header", i)
		}
	}
	t.Logf("MCP: initialize, tools/list %v and tools/call echo went through the relay to the local server", names)

	// A device command through the relay's command call, as the router's device_command does.
	cmdRes := srv.SendEdgeCommand(context.Background(), endpointID, relay.EdgeCommand{ID: "cmd_e2e_1", Resource: "relay1", Command: "set_relay", Args: json.RawMessage(`{"on":true}`), Timeout: 10 * time.Second})
	if cmdRes.Status != relay.EdgeCommandDone || !strings.Contains(string(cmdRes.Result), `"switched":true`) || !strings.Contains(string(cmdRes.Result), `"on":true`) {
		t.Fatalf("device command: %+v", cmdRes)
	}
	again := srv.SendEdgeCommand(context.Background(), endpointID, relay.EdgeCommand{ID: "cmd_e2e_1", Resource: "relay1", Command: "set_relay", Args: json.RawMessage(`{"on":true}`)})
	if again.Status != relay.EdgeCommandDone || string(again.Result) != string(cmdRes.Result) {
		t.Fatalf("repeated command id: %+v", again)
	}
	t.Logf("device command set_relay: %s %s", cmdRes.Status, cmdRes.Result)

	// The source's event and state reached control through the relay.
	deadline = time.Now().Add(10 * time.Second)
	for {
		conn, events, states := control.snapshot()
		if len(events) > 0 && len(states) > 0 && len(conn) > 0 {
			if events[0].Event != "button_pressed" || events[0].EventKey != endpointID+":press-1" || string(states[0].State) != `{"relay":true}` || conn[0].Status != relay.EdgeOnline {
				t.Fatalf("event %+v state %+v connectivity %+v", events[0], states[0], conn[0])
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("control got %d events, %d states, %d connectivity changes", len(events), len(states), len(conn))
		}
		time.Sleep(50 * time.Millisecond)
	}

	// Revoke: control calls the relay's close route; connect stops for good.
	req, _ := http.NewRequest(http.MethodPost, router.URL+relay.EdgeEndpointPrefix+endpointID+"/close", strings.NewReader(`{"reason":"revoked"}`))
	req.Header.Set("Authorization", "Bearer "+relayToken)
	resp, err := http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("close route: %v %v", resp, err)
	}
	resp.Body.Close()
	select {
	case err := <-done:
		if err != connect.ErrRevoked {
			t.Fatalf("connect after revoke: %v", err)
		}
		done <- err // for the deferred stop
	case <-time.After(10 * time.Second):
		t.Fatal("connect did not stop after revoke")
	}
}

// A tools/list the size of AgentRuntime's own Platform MCP (159 tools, about 177 KB) goes through the relay once
// both sides agree on a larger MCP frame limit; a device-only frame limit stays 64 KB.
func TestLargeToolsListThroughTheRelay(t *testing.T) {
	control := &fakeControl{}
	srv := relay.NewServer(relay.ServerConfig{AuthToken: relayToken, EdgeBackend: control})
	mux := http.NewServeMux()
	srv.RegisterRoutes(mux)
	router := httptest.NewServer(mux)
	defer router.Close()

	server := mcp.NewServer(&mcp.Implementation{Name: "big-local", Version: "1.0.0"}, nil)
	desc := strings.Repeat("A realistic tool description with arguments, examples and caveats. ", 15)
	for i := 0; i < 160; i++ {
		mcp.AddTool(server, &mcp.Tool{Name: fmt.Sprintf("tool_%03d", i), Description: desc}, func(_ context.Context, _ *mcp.CallToolRequest, _ struct {
			Text string `json:"text"`
		}) (*mcp.CallToolResult, struct{}, error) {
			return nil, struct{}{}, nil
		})
	}
	local := httptest.NewServer(mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return server }, nil))
	defer local.Close()

	cfgJSON, _ := json.Marshal(map[string]any{
		"url":         "ws" + strings.TrimPrefix(router.URL, "http") + relay.EdgeConnectPath,
		"mcp_servers": []map[string]any{{"key": "desk", "url": local.URL + "/mcp"}},
	})
	cfg, err := connect.ParseConfig(cfgJSON)
	if err != nil {
		t.Fatal(err)
	}
	logs := &logSink{}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- connect.Run(ctx, connect.Options{Config: cfg, Key: edgeKey, Version: "e2e", Logger: log.New(logs, "", 0)})
	}()
	defer func() {
		cancel()
		<-done
		if t.Failed() {
			t.Logf("connect log:\n%s", logs.String())
		}
	}()
	deadline := time.Now().Add(10 * time.Second)
	for !srv.EdgeConnected(endpointID) {
		if time.Now().After(deadline) {
			t.Fatal("the endpoint did not connect")
		}
		time.Sleep(20 * time.Millisecond)
	}

	// The raw answer size, as the platform sees it.
	post := func(body string) (int, []byte) {
		req, _ := http.NewRequest(http.MethodPost, router.URL+relay.MCPInstancePrefix+"res_desk", strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+relayToken)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, b
	}
	post(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"p","version":"1"}}}`)
	post(`{"jsonrpc":"2.0","method":"notifications/initialized"}`)
	code, body := post(`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
	var list struct {
		Result struct {
			Tools []json.RawMessage `json:"tools"`
		} `json:"result"`
	}
	_ = json.Unmarshal(body, &list)
	if code != 200 || len(list.Result.Tools) != 160 || len(body) < 150*1024 {
		t.Fatalf("tools/list through the relay: %d, %d tools, %d bytes", code, len(list.Result.Tools), len(body))
	}
	if !strings.Contains(logs.String(), "MCP frames up to 4194304 bytes") {
		t.Fatalf("the default 4 MB limit was not agreed:\n%s", logs.String())
	}
	t.Logf("tools/list of %d tools, %d bytes, through the relay in one frame", len(list.Result.Tools), len(body))
}
