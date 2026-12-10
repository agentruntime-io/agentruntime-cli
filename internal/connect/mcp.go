package connect

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
)

const (
	// maxLocalAnswerBytes bounds what is read from a local server. Anything over the connection's MCP frame limit
	// cannot be sent back anyway; reading a little more lets the log say how large the answer was.
	maxLocalAnswerBytes = maxMCPFrameBytes + 1<<20
	clientProtocolVer   = "2025-06-18"
)

// mcpProxy forwards mcp_request bodies to one local streamable-HTTP MCP server.
//
// Edge frames carry no headers in either direction, so the platform never sees the local server's Mcp-Session-Id.
// The proxy keeps the session itself: it adopts the session of the latest initialize the platform sends through
// it, attaches it to every later request, and when the server answers 404 (session gone) or 400 without a session,
// it runs its own initialize handshake once and retries.
type mcpProxy struct {
	srv     MCPServer
	version string
	http    *http.Client
	timeout time.Duration

	mu       sync.Mutex
	session  string
	protocol string
	gen      int // bumped whenever session changes

	initMu sync.Mutex // one handshake at a time
}

func newMCPProxy(srv MCPServer, version string) *mcpProxy {
	target, _ := url.Parse(srv.URL)
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.Proxy = nil // local servers are reached directly, never through an HTTP proxy from the environment
	timeout := time.Duration(srv.Timeout)
	if timeout <= 0 {
		timeout = defaultMCPTimeout
	}
	return &mcpProxy{srv: srv, version: version, timeout: timeout, http: &http.Client{
		Transport: t,
		// Follow a redirect only within the configured origin (for example /mcp -> /mcp/), so the server's own
		// credentials in headers never go to another host.
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 3 || target == nil || req.URL.Scheme != target.Scheme || req.URL.Host != target.Host {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}}
}

func (p *mcpProxy) current() (session, protocol string, gen int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.session, p.protocol, p.gen
}

func (p *mcpProxy) adopt(session, protocol string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if session != p.session {
		p.gen++
	}
	p.session = session
	if protocol != "" {
		p.protocol = protocol
	}
}

// localAnswer is one HTTP exchange with the local server.
type localAnswer struct {
	status  int
	body    []byte // the JSON-RPC answer (SSE already unwrapped); empty for 202
	session string // Mcp-Session-Id of the response
}

// forward sends one mcp_request body to the local server and returns the status and JSON body for mcp_response.
// No header from the platform is used: the frame carries none, and the request is built from the config alone.
func (p *mcpProxy) forward(ctx context.Context, body json.RawMessage) (int, []byte) {
	if !json.Valid(body) {
		return http.StatusBadRequest, jsonRPCError(nil, -32700, "the request body is not JSON")
	}
	method := jsonRPCMethod(body)
	ctx, cancel := context.WithTimeout(ctx, p.timeout)
	defer cancel()

	if method == "initialize" {
		a, err := p.do(ctx, body, "", "")
		if err != nil {
			return p.unreachable(body, err)
		}
		if a.status/100 == 2 {
			p.adopt(a.session, initializeProtocol(a.body))
		}
		return a.status, a.body
	}

	session, protocol, gen := p.current()
	a, err := p.do(ctx, body, session, protocol)
	if err != nil {
		return p.unreachable(body, err)
	}
	if (a.status == http.StatusNotFound && session != "") || (a.status == http.StatusBadRequest && session == "") {
		// The session is gone, or the server wants one: start our own and try once more.
		if ok := p.handshake(ctx, gen); ok {
			session, protocol, _ = p.current()
			if session != "" {
				if b, err := p.do(ctx, body, session, protocol); err == nil {
					a = b
				}
			}
		}
	}
	return a.status, a.body
}

func (p *mcpProxy) unreachable(body []byte, err error) (int, []byte) {
	msg := "the local MCP server cannot be reached"
	if errors.Is(err, context.DeadlineExceeded) {
		msg = fmt.Sprintf("the local MCP server did not answer within %s", p.timeout)
		return http.StatusGatewayTimeout, jsonRPCError(requestID(body), -32603, msg)
	}
	var tooLarge *answerTooLargeError
	if errors.As(err, &tooLarge) {
		return http.StatusBadGateway, jsonRPCError(requestID(body), -32603, err.Error())
	}
	return http.StatusBadGateway, jsonRPCError(requestID(body), -32603, msg)
}

// handshake runs initialize and notifications/initialized for the proxy's own session, unless another call did
// it since generation seen. It reports whether a session may now be in place.
func (p *mcpProxy) handshake(ctx context.Context, seen int) bool {
	p.initMu.Lock()
	defer p.initMu.Unlock()
	if _, _, gen := p.current(); gen != seen {
		return true // someone else replaced the session meanwhile
	}
	init, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0", "id": "agentruntime-connect-init", "method": "initialize",
		"params": map[string]any{
			"protocolVersion": clientProtocolVer,
			"capabilities":    map[string]any{},
			"clientInfo":      map[string]any{"name": "agentruntime-connect", "version": p.version},
		},
	})
	a, err := p.do(ctx, init, "", "")
	if err != nil || a.status/100 != 2 {
		return false
	}
	protocol := initializeProtocol(a.body)
	p.adopt(a.session, protocol)
	note, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "method": "notifications/initialized"})
	_, _ = p.do(ctx, note, a.session, protocol)
	return true
}

func (p *mcpProxy) do(ctx context.Context, body []byte, session, protocol string) (localAnswer, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.srv.URL, bytes.NewReader(body))
	if err != nil {
		return localAnswer{}, err
	}
	for k, v := range p.srv.Headers {
		req.Header.Set(k, v)
	}
	for k, env := range p.srv.HeadersEnv {
		if v := os.Getenv(env); v != "" {
			req.Header.Set(k, v)
		}
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	if session != "" {
		req.Header.Set("Mcp-Session-Id", session)
	}
	if protocol != "" {
		req.Header.Set("MCP-Protocol-Version", protocol)
	}
	resp, err := p.http.Do(req)
	if err != nil {
		return localAnswer{}, err
	}
	defer resp.Body.Close()
	a := localAnswer{status: resp.StatusCode, session: resp.Header.Get("Mcp-Session-Id")}
	ct, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if ct == "text/event-stream" {
		a.body, err = readSSEAnswer(resp.Body, body)
		if err != nil {
			return localAnswer{}, err
		}
		return a, nil
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxLocalAnswerBytes+1))
	if err != nil {
		return localAnswer{}, err
	}
	if len(raw) > maxLocalAnswerBytes {
		return localAnswer{}, &answerTooLargeError{n: len(raw)}
	}
	raw = bytes.TrimSpace(raw)
	switch {
	case len(raw) == 0:
	case json.Valid(raw):
		a.body = raw
	default:
		// A plain-text error page: pass it on as a JSON string, so the relay's JSON answer stays JSON.
		a.body, _ = json.Marshal(truncate(string(raw), 4000))
	}
	return a, nil
}

type answerTooLargeError struct{ n int }

func (e *answerTooLargeError) Error() string {
	return fmt.Sprintf("the local MCP server's answer is over %d bytes", maxLocalAnswerBytes)
}

// readSSEAnswer reads a text/event-stream answer to a POST and returns the JSON-RPC response(s) to the request:
// the message whose id matches, or for a batch an array of the responses. Server requests and notifications sent
// on the stream before the answer (progress, logging) cannot be passed on over an edge frame and are skipped.
func readSSEAnswer(r io.Reader, request []byte) ([]byte, error) {
	ids := requestIDs(request)
	want := len(ids)
	var found []json.RawMessage
	sc := bufio.NewScanner(io.LimitReader(r, maxLocalAnswerBytes+1))
	sc.Buffer(make([]byte, 0, 64*1024), maxLocalAnswerBytes+1)
	var data bytes.Buffer
	total := 0
	flush := func() bool {
		defer data.Reset()
		msg := bytes.TrimSpace(data.Bytes())
		if len(msg) == 0 || !json.Valid(msg) {
			return false
		}
		var m struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
		}
		if json.Unmarshal(msg, &m) != nil || m.Method != "" || absentJSON(m.ID) {
			return false // a request or notification from the server
		}
		if want > 0 && !ids[string(compactJSON(m.ID))] {
			return false
		}
		found = append(found, append(json.RawMessage(nil), msg...))
		return want > 0 && len(found) >= want
	}
	for sc.Scan() {
		line := sc.Bytes()
		total += len(line) + 1
		if total > maxLocalAnswerBytes {
			return nil, &answerTooLargeError{n: total}
		}
		if len(line) == 0 {
			if flush() {
				break
			}
			continue
		}
		if bytes.HasPrefix(line, []byte("data:")) {
			v := bytes.TrimPrefix(line, []byte("data:"))
			v = bytes.TrimPrefix(v, []byte(" "))
			if data.Len() > 0 {
				data.WriteByte('\n')
			}
			data.Write(v)
		}
	}
	if err := sc.Err(); err != nil {
		if errors.Is(err, bufio.ErrTooLong) {
			return nil, &answerTooLargeError{n: total}
		}
		if len(found) == 0 {
			return nil, err
		}
	}
	if data.Len() > 0 {
		flush()
	}
	if len(found) == 0 {
		return nil, errors.New("the local MCP server's event stream ended without an answer")
	}
	if isBatch(request) {
		return json.Marshal(found)
	}
	return found[len(found)-1], nil
}

// ---------------------------------------------------------------------------------------------------------------
// JSON-RPC helpers.

func isBatch(body []byte) bool {
	t := bytes.TrimSpace(body)
	return len(t) > 0 && t[0] == '['
}

func jsonRPCMethod(body []byte) string {
	var m struct {
		Method string `json:"method"`
	}
	if isBatch(body) {
		return "batch"
	}
	_ = json.Unmarshal(body, &m)
	return m.Method
}

// requestID is the id of a single JSON-RPC request, nil for a notification or a batch.
func requestID(body []byte) json.RawMessage {
	if isBatch(body) {
		return nil
	}
	var m struct {
		ID json.RawMessage `json:"id"`
	}
	if json.Unmarshal(body, &m) != nil || absentJSON(m.ID) {
		return nil
	}
	return m.ID
}

// requestIDs are the ids (compacted JSON) of the requests in a single message or batch.
func requestIDs(body []byte) map[string]bool {
	out := map[string]bool{}
	var msgs []json.RawMessage
	if isBatch(body) {
		_ = json.Unmarshal(body, &msgs)
	} else {
		msgs = []json.RawMessage{body}
	}
	for _, raw := range msgs {
		if id := requestID(raw); id != nil {
			out[string(compactJSON(id))] = true
		}
	}
	return out
}

func compactJSON(raw []byte) []byte {
	var b bytes.Buffer
	if json.Compact(&b, raw) != nil {
		return raw
	}
	return b.Bytes()
}

func jsonRPCError(id json.RawMessage, code int, msg string) []byte {
	if id == nil {
		id = json.RawMessage("null")
	}
	b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": id, "error": map[string]any{"code": code, "message": msg}})
	return b
}

func initializeProtocol(body []byte) string {
	var m struct {
		Result struct {
			ProtocolVersion string `json:"protocolVersion"`
		} `json:"result"`
	}
	_ = json.Unmarshal(body, &m)
	return strings.TrimSpace(m.Result.ProtocolVersion)
}

// checkJSONDepth reads data as one JSON value and refuses nesting deeper than max.
func checkJSONDepth(data []byte, max int) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	depth := 0
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return errors.New("not valid JSON")
		}
		if d, ok := tok.(json.Delim); ok {
			switch d {
			case '{', '[':
				depth++
				if depth > max {
					return errors.New("JSON nested too deep")
				}
			case '}', ']':
				depth--
			}
		}
	}
}
