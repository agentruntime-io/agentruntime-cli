package connect

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math/rand/v2"
	"net/http"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gorilla/websocket"
)

const (
	protocolVersion = 2
	// maxFrameBytes caps every frame in both directions (Edge Phase 2 spec section 9). The relay answers a larger
	// frame with frame_too_large and closes the socket for one over 256 KB, so nothing larger is ever sent.
	maxFrameBytes = 64 * 1024
	// maxMCPFrameBytes is the largest mcp_request or mcp_response frame this client takes; hello says so in
	// limits.mcp_frame_bytes, and the relay's welcome answers the limit in force (64 KB when it says nothing).
	maxMCPFrameBytes = 16 << 20
	maxJSONDepth     = 32
	readLimit        = 1 << 20 // frames above the limit are read and ignored, not fatal

	// Timers of spec section 3.6.
	idleTimeout      = 90 * time.Second // no frame at all: reconnect
	handshakeTimeout = 30 * time.Second // TCP, TLS and WebSocket upgrade
	welcomeTimeout   = 30 * time.Second // hello sent, no welcome
	backoffCap       = 60 * time.Second
	writeTimeout     = 10 * time.Second

	maxConcurrentMCP = 16

	// maxPendingAnswers is how many command answers (acks, stages, outcomes, refusals) wait for the next welcome
	// when no connection is ready (Edge reliability spec, section 8.5).
	maxPendingAnswers = 64
	// maxRetryAfter caps a refused connect's Retry-After (section 7.3).
	maxRetryAfter = 60 * time.Second
)

// Close reasons of the close frame.
const (
	closeRevoked        = "revoked"
	closeRotated        = "rotated"
	closeReplaced       = "replaced"
	closeServerShutdown = "server_shutdown"
)

// ErrRevoked is returned by Run after the platform closed the connection with reason revoked: the key is dead and
// reconnecting with it is pointless (and refused).
var ErrRevoked = errors.New("the platform revoked this endpoint key; create or rotate a key and update the config")

// Options configure Run.
type Options struct {
	Config *Config
	Key    string // the endpoint key (are_…); see Config.ResolveKey
	// Keys is where the key can be rewritten (Config.KeyStore); nil: the client does not take rotated keys. Its
	// keys are tried first, Key last (Edge Phase 5 part D, rekey.go).
	Keys    KeyStore
	Version string // reported as the hello's fw
	Logger  *log.Logger
	Verbose bool // log every frame type (never payloads)

	// Test seams; zero values mean the spec's timers.
	IdleTimeout, HandshakeTimeout, WelcomeTimeout time.Duration
	Backoff                                       func(failures int) time.Duration
	Dialer                                        *websocket.Dialer

	// Test seams (the conformance test device in conformance_test.go). writeFile replaces the atomic file write of
	// the journal and the outbox; local runs a command in process instead of its program ("<resource>/<command>");
	// resolve replaces a device's resolver program; fault is asked at the failure boundaries 3-7 of a
	// journal-tracked command and answers "", "crash" (the client stops at once: crashed is called) or "drop" (the
	// connection is closed).
	writeFile func(path string, data []byte) error
	local     map[string]localCommand
	resolve   func(resource string, e journalEntry) (status string, result json.RawMessage, errText string, ok bool)
	fault     func(point int, id string, args json.RawMessage) string
	crashed   func()
}

// localCommand runs a command in process: its result or error code, and an optional step to run after its ack.
type localCommand func(ctx context.Context, args json.RawMessage) (result json.RawMessage, errCode string, after func())

// Client keeps one Edge connection.
type Client struct {
	opts    Options
	cfg     *Config
	log     *log.Logger
	caps    json.RawMessage
	devices map[string]*deviceRunner
	mcp     map[string]*mcpProxy
	out     *outbox

	// jr is the command journal (nil without a state directory); boot counts runs of connect.
	jr   *journal
	boot int64
	// dead is set when a test fault crashed the client: it sends and writes nothing more.
	dead atomic.Bool

	// admitMu serializes command admission with session changes (section 8.5): admission holds it for reading, a
	// welcome that starts a new session for writing. epoch and generation are the last new session's.
	admitMu    sync.RWMutex
	epoch      int64
	generation int64

	mu       sync.Mutex
	cur      *session // the session that received welcome, nil otherwise
	welcomed bool     // a welcome has been received at least once
	accepted map[string][]string
	endpoint string
	keys     []string // keys to try, best first (rekey.go)
	keyIdx   int
	answers  [][]byte        // command answers waiting for a ready connection
	inflight map[string]bool // command ids received and not yet answered for good
	maxSeq   int64           // the highest command seq received in this run
}

// New checks the options and prepares a client.
func New(opts Options) (*Client, error) {
	if opts.Config == nil {
		return nil, errors.New("connect: no config")
	}
	if err := checkKey(opts.Key); err != nil {
		return nil, err
	}
	if opts.Logger == nil {
		opts.Logger = log.New(io.Discard, "", 0)
	}
	if opts.Version == "" {
		opts.Version = "dev"
	}
	caps, err := opts.Config.CapabilityDocument()
	if err != nil {
		return nil, err
	}
	c := &Client{opts: opts, cfg: opts.Config, log: opts.Logger, caps: caps, devices: map[string]*deviceRunner{}, mcp: map[string]*mcpProxy{},
		inflight: map[string]bool{}}
	if opts.Keys != nil {
		if stored, err := opts.Keys.Load(); err == nil {
			for _, k := range stored {
				if keyEndpoint(k) != "" && keyEndpoint(k) == keyEndpoint(opts.Key) {
					c.keys = append(c.keys, k)
				}
			}
		}
	}
	if !slices.Contains(c.keys, opts.Key) {
		c.keys = append(c.keys, opts.Key)
	}
	dir := opts.Config.StateDirPath()
	var notes []string
	if dir != "" {
		jr, jnotes, err := openJournal(dir, opts.Config.JournalSlots, opts.writeFile)
		notes = append(notes, jnotes...)
		if err != nil {
			c.log.Printf("connect: the state directory %s cannot be written (%v); running without a command journal or event outbox file", dir, err)
		} else {
			c.jr = jr
		}
	}
	outDir := ""
	if c.jr != nil {
		c.boot, c.generation = c.jr.boot(), c.jr.generation()
		outDir = dir
	} else {
		c.boot = 1 + rand.Int64N(1<<31-1) // no store: a random boot (spec 5.1)
	}
	var onotes []string
	c.out, onotes = newOutbox(c, outDir, opts.Config.OutboxRAM, opts.Config.OutboxPersistent, c.generation, c.boot, opts.writeFile)
	for _, n := range append(notes, onotes...) {
		c.log.Printf("connect: %s", n)
	}
	for i := range opts.Config.MCPServers {
		m := opts.Config.MCPServers[i]
		c.mcp[m.Key] = newMCPProxy(m, opts.Version)
	}
	for i := range opts.Config.Devices {
		d := opts.Config.Devices[i]
		c.devices[d.Key] = newDeviceRunner(c, d)
	}
	return c, nil
}

// Run connects and keeps the connection until ctx ends (nil) or the key is revoked (ErrRevoked).
func Run(ctx context.Context, opts Options) error {
	c, err := New(opts)
	if err != nil {
		return err
	}
	return c.Run(ctx)
}

func (c *Client) timer(v, def time.Duration) time.Duration {
	if v > 0 {
		return v
	}
	return def
}

// backoffDelay is spec section 3.6: a random wait in [cap/2, cap] with cap = min(60 s, 2^(n+1) s), n the failures
// since the last welcome.
func backoffDelay(failures int) time.Duration {
	capD := backoffCap
	if failures < 6 {
		capD = time.Duration(1<<(failures+1)) * time.Second
		if capD > backoffCap {
			capD = backoffCap
		}
	}
	half := capD / 2
	return half + time.Duration(rand.Int64N(int64(half)+1))
}

// Run is the connection loop.
func (c *Client) Run(ctx context.Context) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var wg sync.WaitGroup
	defer wg.Wait()
	defer cancel()

	for _, d := range c.devices {
		wg.Add(1)
		go func(d *deviceRunner) { defer wg.Done(); d.run(ctx) }(d)
		if d.dev.Source != nil {
			wg.Add(1)
			go func(d *deviceRunner) { defer wg.Done(); runSource(ctx, c, d) }(d)
		}
	}
	c.resolveInterrupted(ctx)
	wg.Add(1)
	go func() { defer wg.Done(); c.out.run(ctx) }()

	backoff := c.opts.Backoff
	if backoff == nil {
		backoff = backoffDelay
	}
	failures := 0
	c.log.Printf("connect: connecting to %s with %d resource(s); key from %s", c.cfg.URL, len(c.mcp)+len(c.devices), c.cfg.KeySource())
	immediate := true      // the first attempt, a fallback key after a 401, and the reconnect after a rekey go at once
	var hint time.Duration // a wait the platform asked for (close reconnect_after_ms, 503 Retry-After): no backoff step
	for {
		if hint > 0 {
			c.log.Printf("connect: reconnecting in %s, as the platform asked", hint.Round(10*time.Millisecond))
			select {
			case <-ctx.Done():
				return nil
			case <-time.After(hint):
			}
			hint = 0
		} else if !immediate {
			wait := backoff(failures)
			if failures < 250 {
				failures++
			}
			c.log.Printf("connect: reconnecting in %s", wait.Round(10*time.Millisecond))
			select {
			case <-ctx.Done():
				return nil
			case <-time.After(wait):
			}
		}
		immediate = false
		if ctx.Err() != nil {
			return nil
		}
		ws, status, retryAfter, err := c.dial(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			switch status {
			case http.StatusUnauthorized:
				if c.nextKeyAfter401() {
					immediate = true
					continue
				}
				c.log.Printf("connect: the platform refused the endpoint key (401): it is wrong, unknown or revoked; retrying with backoff")
			case http.StatusServiceUnavailable:
				c.log.Printf("connect: the platform cannot take the connection now (503)")
				if retryAfter > 0 {
					hint = min(retryAfter, maxRetryAfter)
				}
			case http.StatusForbidden:
				c.log.Printf("connect: this machine waits for an admin's approval in the Console (403 enrollment_pending)")
			default:
				c.log.Printf("connect: connect failed: %v", err)
			}
			continue
		}
		res := c.runSession(ctx, ws)
		if res.welcomed {
			failures = 0
		}
		if ctx.Err() != nil {
			return nil
		}
		switch res.closeReason {
		case closeRevoked:
			c.log.Printf("connect: the platform closed the connection: revoked")
			return ErrRevoked
		case closeRotated, closeReplaced:
			// The key is dead (rotated) or another connection holds it (replaced): wait at least 30 s.
			if failures < 5 {
				failures = 5
			}
		case closeRekey:
			if res.rekeyed {
				// The new key is written: reconnect with it at once (Edge Phase 5 D22).
				failures, immediate = 0, true
			}
		case closeServerShutdown:
			// The router is draining: wait exactly the hint (the spread is the jitter), with no backoff step.
			if res.reconnectAfter > 0 {
				hint = res.reconnectAfter
			}
		}
	}
}

func (c *Client) dial(ctx context.Context) (*websocket.Conn, int, time.Duration, error) {
	d := c.opts.Dialer
	if d == nil {
		d = &websocket.Dialer{Proxy: http.ProxyFromEnvironment}
	}
	dd := *d
	dd.HandshakeTimeout = c.timer(c.opts.HandshakeTimeout, handshakeTimeout)
	h := http.Header{}
	h.Set("Authorization", "Bearer "+c.currentKey())
	h.Set("User-Agent", "agentruntime-cli/"+c.opts.Version+" (connect)")
	dctx, cancel := context.WithTimeout(ctx, dd.HandshakeTimeout)
	defer cancel()
	ws, resp, err := dd.DialContext(dctx, c.cfg.URL, h)
	status := 0
	var retryAfter time.Duration
	if resp != nil {
		status = resp.StatusCode
		if n, perr := strconv.Atoi(strings.TrimSpace(resp.Header.Get("Retry-After"))); perr == nil && n > 0 {
			retryAfter = time.Duration(n) * time.Second
		}
		if resp.Body != nil {
			_ = resp.Body.Close()
		}
	}
	if err != nil {
		if status != 0 {
			return nil, status, retryAfter, fmt.Errorf("HTTP %d", status)
		}
		return nil, 0, 0, err
	}
	return ws, status, 0, nil
}

// ---------------------------------------------------------------------------------------------------------------
// One connection.

type session struct {
	c    *Client
	ws   *websocket.Conn
	wmu  sync.Mutex
	done chan struct{}

	mcpSlots chan struct{}
	// mcpLimit is the MCP frame limit of the last welcome: maxFrameBytes until a welcome says more.
	mcpLimit atomic.Int64
	// epoch is the session epoch of this connection's last new-session welcome (read loop only).
	epoch int64
}

type sessionResult struct {
	welcomed       bool
	closeReason    string
	rekeyed        bool          // a rekey frame's key was written and acked
	reconnectAfter time.Duration // close server_shutdown's reconnect_after_ms
}

// send writes one text frame; frames over 64 KB are never sent.
func (s *session) send(frame []byte) error { return s.sendLimited(frame, maxFrameBytes) }

// sendLimited writes one text frame of at most limit bytes.
func (s *session) sendLimited(frame []byte, limit int) error {
	if len(frame) > limit {
		return fmt.Errorf("frame of %d bytes is over the %d-byte limit", len(frame), limit)
	}
	select {
	case <-s.done:
		return errors.New("the connection is closed")
	default:
	}
	s.wmu.Lock()
	defer s.wmu.Unlock()
	_ = s.ws.SetWriteDeadline(time.Now().Add(writeTimeout))
	return s.ws.WriteMessage(websocket.TextMessage, frame)
}

func (s *session) sendJSON(v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return s.send(b)
}

type simpleFrame struct {
	V    int    `json:"v"`
	Type string `json:"type"`
	ID   string `json:"id,omitempty"`
}

type helloFrame struct {
	V            int             `json:"v"`
	Type         string          `json:"type"`
	FW           string          `json:"fw"`
	Capabilities json.RawMessage `json:"capabilities"`
	Limits       *frameLimits    `json:"limits,omitempty"`
	// Device says what this client is and supports (Edge Phase 5 section 6).
	Device *helloDevice `json:"device,omitempty"`
}

type helloDevice struct {
	HardwareID string   `json:"hardware_id,omitempty"`
	Lib        string   `json:"lib"`
	Features   []string `json:"features"`
	// Reliability (Edge reliability spec, section 2.1).
	Boot       int64           `json:"boot"`
	Generation int64           `json:"generation"`
	Journal    *helloJournal   `json:"journal,omitempty"`
	Outbox     helloOutbox     `json:"outbox"`
	Storage    json.RawMessage `json:"storage,omitempty"`
}

type helloJournal struct {
	ID    string `json:"id"`
	Slots int    `json:"slots"`
}

type helloOutbox struct {
	RAM        int `json:"ram"`
	Persistent int `json:"persistent"`
}

// frameLimits is the limits object of hello (what the client takes) and welcome (what is in force).
type frameLimits struct {
	MCPFrameBytes int `json:"mcp_frame_bytes"`
	EventsPerS    int `json:"events_per_s,omitempty"`
	EventBurst    int `json:"event_burst,omitempty"`
	ReplayPerS    int `json:"replay_per_s,omitempty"`
	ReplayBurst   int `json:"replay_burst,omitempty"`
	EventWindow   int `json:"event_window,omitempty"`
}

// recheckItem is one command whose outcome the platform does not know (section 4.5).
type recheckItem struct {
	ID         string `json:"id"`
	Seq        int64  `json:"seq"`
	Generation int64  `json:"generation"`
	Boot       int64  `json:"boot"`
	Tracking   string `json:"tracking"`
}

type refusedRecord struct {
	ID   string `json:"id"`
	Code string `json:"code"`
}

// welcomeMCPLimit is the MCP frame limit a welcome puts in force: 64 KB when it names none, never above what hello
// offered.
func welcomeMCPLimit(l *frameLimits) int {
	if l == nil || l.MCPFrameBytes <= maxFrameBytes {
		return maxFrameBytes
	}
	return min(l.MCPFrameBytes, maxMCPFrameBytes)
}

type inbound struct {
	V          int                 `json:"v"`
	Type       string              `json:"type"`
	ID         string              `json:"id"`
	EndpointID string              `json:"endpoint_id"`
	Accepted   map[string][]string `json:"accepted"`
	Pending    map[string][]string `json:"pending"`
	Resource   string              `json:"resource"`
	Command    string              `json:"command"`
	Args       json.RawMessage     `json:"args"`
	TTLMs      *float64            `json:"ttl_ms"`
	Body       json.RawMessage     `json:"body"`
	Code       string              `json:"code"`
	Message    string              `json:"message"`
	Reason     string              `json:"reason"`
	Limits     *frameLimits        `json:"limits"`
	// State is a desired frame's state.
	State json.RawMessage `json:"state"`
	// Key is a rekey frame's new endpoint key (Edge Phase 5 part D). Never logged.
	Key string `json:"key"`

	// Protocol v2 (Edge reliability spec, section 2.2).
	Epoch            int64                        `json:"epoch"`
	Generation       int64                        `json:"generation"`
	Seq              int64                        `json:"seq"`
	Journal          bool                         `json:"journal"`
	Order            string                       `json:"order"`
	Recheck          []recheckItem                `json:"recheck"`
	JournalAck       []int64                      `json:"journal_ack"`
	Unavailable      map[string]map[string]string `json:"unavailable"`
	Items            []recheckItem                `json:"items"`
	Seqs             []int64                      `json:"seqs"`
	IDs              []string                     `json:"ids"`
	Refused          []refusedRecord              `json:"refused"`
	ReconnectAfterMs int64                        `json:"reconnect_after_ms"`
	RetryAfterMs     int64                        `json:"retry_after_ms"`
}

func (c *Client) runSession(ctx context.Context, ws *websocket.Conn) sessionResult {
	s := &session{c: c, ws: ws, done: make(chan struct{}), mcpSlots: make(chan struct{}, maxConcurrentMCP)}
	s.mcpLimit.Store(maxFrameBytes)
	var res sessionResult
	ws.SetReadLimit(readLimit)
	idle := c.timer(c.opts.IdleTimeout, idleTimeout)

	// Hang up when ctx ends, or when no welcome came in time.
	stop := make(chan struct{})
	defer close(stop)
	welcomed := make(chan struct{})
	go func() {
		t := time.NewTimer(c.timer(c.opts.WelcomeTimeout, welcomeTimeout))
		defer t.Stop()
		select {
		case <-ctx.Done():
			s.wmu.Lock()
			_ = ws.WriteControl(websocket.CloseMessage, websocket.FormatCloseMessage(websocket.CloseNormalClosure, "client stopping"), time.Now().Add(time.Second))
			s.wmu.Unlock()
			_ = ws.Close()
		case <-t.C:
			c.log.Printf("connect: no welcome within %s; reconnecting", c.timer(c.opts.WelcomeTimeout, welcomeTimeout))
			_ = ws.Close()
			<-stop
		case <-welcomed:
			select {
			case <-ctx.Done():
				s.wmu.Lock()
				_ = ws.WriteControl(websocket.CloseMessage, websocket.FormatCloseMessage(websocket.CloseNormalClosure, "client stopping"), time.Now().Add(time.Second))
				s.wmu.Unlock()
				_ = ws.Close()
			case <-stop:
			}
		case <-stop:
		}
	}()
	defer func() {
		close(s.done)
		c.setReady(nil, nil, "", false, nil)
		_ = ws.Close()
	}()

	_ = ws.SetReadDeadline(time.Now().Add(idle))
	hello := helloFrame{V: protocolVersion, Type: "hello", FW: "agentruntime-cli/" + c.opts.Version, Capabilities: c.caps,
		Device: c.helloDevice()}
	if len(c.mcp) > 0 {
		hello.Limits = &frameLimits{MCPFrameBytes: maxMCPFrameBytes}
	}
	if err := s.sendJSON(hello); err != nil {
		c.log.Printf("connect: sending hello failed: %v", err)
		return res
	}
	c.debugf("connect: connected; hello sent")

	for {
		mt, data, err := ws.ReadMessage()
		if err != nil {
			if ctx.Err() == nil && res.closeReason == "" {
				c.log.Printf("connect: connection ended: %v", shortErr(err))
			}
			return res
		}
		_ = ws.SetReadDeadline(time.Now().Add(idle))
		if mt != websocket.TextMessage {
			continue
		}
		if len(data) > maxFrameBytes && (len(data) > int(s.mcpLimit.Load()) || !isMCPRequestFrame(data)) {
			c.log.Printf("connect: ignored a frame of %d bytes (over the limit)", len(data))
			continue
		}
		if checkJSONDepth(data, maxJSONDepth) != nil {
			c.log.Printf("connect: ignored a frame that is not valid JSON or nested too deep")
			continue
		}
		var f inbound
		if err := json.Unmarshal(data, &f); err != nil || f.V != protocolVersion {
			c.log.Printf("connect: ignored a frame that is not a version %d frame", protocolVersion)
			continue
		}
		c.debugf("connect: <- %s %s", f.Type, f.ID)
		switch f.Type {
		case "ping":
			_ = s.sendJSON(simpleFrame{V: protocolVersion, Type: "pong", ID: f.ID})
		case "pong":
		case "welcome":
			first := !res.welcomed
			newSession := first || (f.Epoch != 0 && f.Epoch != s.epoch)
			res.welcomed = true
			if limit := welcomeMCPLimit(f.Limits); int64(limit) != s.mcpLimit.Load() {
				// Only this read loop changes the socket's read limit.
				s.mcpLimit.Store(int64(limit))
				ws.SetReadLimit(max(int64(readLimit), int64(limit)+maxFrameBytes))
				c.log.Printf("connect: MCP frames up to %d bytes", limit)
			}
			if newSession {
				s.epoch = f.Epoch
				c.beginSession(f.Epoch, f.Generation)
			}
			c.setReady(s, f.Accepted, f.EndpointID, newSession, f.Limits)
			c.logWelcome(f, first)
			if first {
				close(welcomed)
				c.confirmKey()
			}
			if newSession {
				if c.jr != nil {
					c.jr.retire(f.JournalAck)
				}
				c.flushAnswers()
				c.answerRecheck(f.Recheck)
			}
		case "recheck":
			if res.welcomed {
				c.answerRecheck(f.Items)
			}
		case "journal_ack":
			if c.jr != nil {
				c.jr.retire(f.Seqs)
			}
		case "event_ack":
			c.out.onAck(f.IDs, f.Refused)
		case "desired":
			c.onDesired(f)
		case "rekey":
			if res.welcomed && c.onRekey(s, f) {
				res.rekeyed = true
			}
		case "command":
			c.onCommand(f, time.Now(), res.welcomed)
		case "mcp_request":
			c.onMCPRequest(ctx, s, f)
		case "error":
			if f.ID != "" && c.out.onError(f.ID, f.Code, f.RetryAfterMs) {
				c.debugf("connect: the platform deferred record %s: %s", truncate(f.ID, 64), truncate(f.Code, 64))
			} else if f.ID != "" {
				c.log.Printf("connect: the platform refused frame %s: %s: %s", truncate(f.ID, 64), truncate(f.Code, 64), truncate(f.Message, 300))
			} else {
				c.log.Printf("connect: the platform sent error %s: %s", truncate(f.Code, 64), truncate(f.Message, 300))
			}
		case "close":
			res.closeReason = f.Reason
			if f.Reason == closeServerShutdown && f.ReconnectAfterMs > 0 {
				res.reconnectAfter = min(time.Duration(f.ReconnectAfterMs)*time.Millisecond, 10*time.Minute)
			}
			c.log.Printf("connect: the platform is closing the connection: %s", truncate(f.Reason, 64))
			// Hang up ourselves, so the relay does not wait out its grace period.
			s.wmu.Lock()
			_ = ws.WriteControl(websocket.CloseMessage, websocket.FormatCloseMessage(websocket.CloseNormalClosure, ""), time.Now().Add(time.Second))
			s.wmu.Unlock()
			return res
		default:
			// Unknown types are ignored, so newer servers can add frames.
		}
	}
}

func (c *Client) logWelcome(f inbound, first bool) {
	var parts []string
	for _, k := range sortedKeys(f.Accepted) {
		if cmds := f.Accepted[k]; len(cmds) > 0 {
			parts = append(parts, fmt.Sprintf("%s %v", k, cmds))
		} else {
			parts = append(parts, k)
		}
	}
	msg := "connect: online as endpoint " + f.EndpointID + "; accepted: " + strings.Join(parts, ", ")
	if len(parts) == 0 {
		msg = "connect: online as endpoint " + f.EndpointID + "; nothing accepted yet"
	}
	if !first {
		msg = "connect: the accepted set changed; accepted: " + strings.Join(parts, ", ")
	}
	c.log.Print(msg)
	for _, k := range sortedKeys(f.Pending) {
		c.log.Printf("connect: waiting for approval in the Console: %s %v", k, f.Pending[k])
	}
	for _, k := range sortedKeys(c.mcp) {
		if _, ok := f.Accepted[k]; !ok {
			c.log.Printf("connect: MCP server %s is not accepted; calls to it are refused", k)
		}
	}
	for _, k := range sortedKeys(f.Unavailable) {
		for _, cmd := range sortedKeys(f.Unavailable[k]) {
			c.log.Printf("connect: command %s %s is not usable now: %s", k, cmd, truncate(f.Unavailable[k][cmd], 64))
		}
	}
}

func (c *Client) debugf(format string, args ...any) {
	if c.opts.Verbose {
		c.log.Printf(format, args...)
	}
}

// setReady records the session that received welcome and its accepted set (nil clears both).
func (c *Client) setReady(s *session, accepted map[string][]string, endpoint string, newSession bool, limits *frameLimits) {
	c.mu.Lock()
	if s == nil {
		c.cur = nil
	} else {
		c.cur = s
		c.welcomed = true
		c.accepted = accepted
		c.endpoint = endpoint
	}
	c.mu.Unlock()
	if s != nil {
		c.out.onWelcome(newSession, limits)
	}
	c.out.poke()
}

// welcomedOnce reports whether any welcome has said what the platform accepts.
func (c *Client) welcomedOnce() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.welcomed
}

// beginSession takes a new session's epoch and generation. It waits for a command admission in progress, and no
// command is admitted while it runs (section 8.5).
func (c *Client) beginSession(epoch, generation int64) {
	c.admitMu.Lock()
	c.epoch = epoch
	if generation > 0 {
		c.generation = generation
	}
	gen := c.generation
	c.admitMu.Unlock()
	if c.jr != nil {
		if err := c.jr.setGeneration(gen); err != nil {
			c.log.Printf("connect: the journal could not store the generation: %v", err)
		}
	}
	c.out.setGeneration(gen)
}

// helloDevice is hello's device block: what this client is, supports and keeps.
func (c *Client) helloDevice() *helloDevice {
	d := &helloDevice{Lib: "agentruntime-cli/" + c.opts.Version, Features: []string{}, Boot: c.boot}
	if c.opts.Keys != nil {
		d.Features = append(d.Features, featureRekey)
	}
	st := c.out.stats()
	d.Outbox = helloOutbox{RAM: st.ramCap, Persistent: st.perCap}
	if c.jr != nil {
		d.Features = append(d.Features, featureJournal, featureOutbox)
		d.Generation = c.jr.generation()
		d.Journal = &helloJournal{ID: c.jr.id(), Slots: c.jr.slots()}
	}
	d.Storage, _ = c.storageBlock()
	return d
}

// storageBlock is the storage health block of hello and the health frame (section 5.7), and its degraded list
// joined (what decides an early health frame).
func (c *Client) storageBlock() (json.RawMessage, string) {
	type outboxBlock struct {
		RAM        [2]int `json:"ram"`
		Persistent [2]int `json:"persistent"`
	}
	block := struct {
		Persistent    bool          `json:"persistent"`
		Journal       *journalStats `json:"journal,omitempty"`
		Outbox        outboxBlock   `json:"outbox"`
		Oldest        int64         `json:"oldest_undelivered_s"`
		Dropped       int64         `json:"dropped_total"`
		Fallbacks     int64         `json:"fallbacks_total"`
		WriteFailures int           `json:"write_failures"`
		Degraded      []string      `json:"degraded"`
	}{Persistent: c.jr != nil, Degraded: []string{}}
	ob := c.out.stats()
	block.Outbox = outboxBlock{RAM: [2]int{ob.ram, ob.ramCap}, Persistent: [2]int{ob.per, ob.perCap}}
	block.Oldest, block.Dropped, block.Fallbacks, block.WriteFailures = int64(ob.oldest/time.Second), ob.dropped, ob.fallbacks, ob.writeFailures
	failing := ob.failing
	if c.jr != nil {
		js, jfail, jfull, jw := c.jr.stats()
		block.Journal = &js
		block.WriteFailures += jw
		failing = failing || jfail
		if jfull {
			block.Degraded = append(block.Degraded, degradedJournalFull)
		}
	}
	if (ob.ramCap > 0 && ob.ram >= ob.ramCap) || (ob.perCap > 0 && ob.per >= ob.perCap) {
		block.Degraded = append(block.Degraded, degradedOutboxFull)
	}
	if failing {
		block.Degraded = append(block.Degraded, degradedStorageFailed)
	}
	sort.Strings(block.Degraded)
	b, _ := json.Marshal(block)
	return b, strings.Join(block.Degraded, ",")
}

// readySession is the session that may send events and state now, or nil.
func (c *Client) readySession() *session {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.cur
}

// isAccepted reports whether the last welcome accepted the resource and, when command is not empty, the command.
func (c *Client) isAccepted(resource, command string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	cmds, ok := c.accepted[resource]
	if !ok || command == "" {
		return ok
	}
	for _, n := range cmds {
		if n == command {
			return true
		}
	}
	return false
}

// ---------------------------------------------------------------------------------------------------------------
// Commands and MCP calls.

type ackFrame struct {
	V               int             `json:"v"`
	Type            string          `json:"type"`
	ID              string          `json:"id"`
	Status          string          `json:"status"`
	Result          json.RawMessage `json:"result,omitempty"`
	Error           string          `json:"error,omitempty"`
	Replayed        bool            `json:"replayed,omitempty"`
	ResultTruncated bool            `json:"result_truncated,omitempty"`
	Recorded        *bool           `json:"recorded,omitempty"`
}

type stageFrame struct {
	V     int    `json:"v"`
	Type  string `json:"type"`
	ID    string `json:"id"`
	Stage string `json:"stage"`
}

type outcomeFrame struct {
	V           int             `json:"v"`
	Type        string          `json:"type"`
	ID          string          `json:"id"`
	Seq         int64           `json:"seq"`
	Status      string          `json:"status"`
	Result      json.RawMessage `json:"result,omitempty"`
	Error       string          `json:"error,omitempty"`
	Interrupted bool            `json:"interrupted,omitempty"`
	Resolved    bool            `json:"resolved,omitempty"`
	Recorded    *bool           `json:"recorded,omitempty"`
}

type errorFrame struct {
	V       int    `json:"v"`
	Type    string `json:"type"`
	Code    string `json:"code"`
	Message string `json:"message"`
	ID      string `json:"id,omitempty"`
}

// onCommand takes a command frame. A command before this connection's welcome, or for another session's epoch,
// is refused stale_session (not executed); the rest wait in their device's queue.
func (c *Client) onCommand(f inbound, at time.Time, welcomed bool) {
	if f.ID == "" {
		c.log.Printf("connect: ignored a command without an id")
		return
	}
	c.mu.Lock()
	if f.Seq > c.maxSeq {
		c.maxSeq = f.Seq
	}
	c.mu.Unlock()
	c.admitMu.RLock()
	epoch := c.epoch
	c.admitMu.RUnlock()
	if !welcomed || f.Epoch == 0 || f.Epoch != epoch {
		c.refuse(f.ID, codeStaleSession, "the command is not for this connection's session")
		return
	}
	d := c.devices[f.Resource]
	if d == nil {
		c.sendAnswer(mustJSON(ackFrame{V: protocolVersion, Type: "ack", ID: f.ID, Status: "failed", Error: "unknown_resource"}))
		return
	}
	c.setInflight(f.ID, true)
	j := cmdJob{id: f.ID, seq: f.Seq, epoch: f.Epoch, journal: f.Journal, order: f.Order, command: f.Command, args: f.Args, ttlMs: f.TTLMs, receivedAt: at}
	if !d.enqueue(j) {
		c.setInflight(f.ID, false)
		if f.Journal {
			c.refuse(f.ID, codeJournalBusy, "too many commands waiting")
		} else {
			c.sendAnswer(mustJSON(ackFrame{V: protocolVersion, Type: "ack", ID: f.ID, Status: "failed", Error: errBusy}))
		}
	}
}

func (c *Client) setInflight(id string, on bool) {
	c.mu.Lock()
	if on {
		c.inflight[id] = true
	} else {
		delete(c.inflight, id)
	}
	c.mu.Unlock()
}

func (c *Client) isInflight(id string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.inflight[id]
}

// refuse answers a command that was not executed with an error frame naming it (section 2.3).
func (c *Client) refuse(id, code, msg string) {
	c.log.Printf("connect: command %s refused, not run: %s", truncate(id, 64), code)
	c.sendAnswer(mustJSON(errorFrame{V: protocolVersion, Type: "error", Code: code, Message: msg, ID: id}))
}

// sendAnswer sends a command answer on the ready connection, or keeps it for the next welcome.
func (c *Client) sendAnswer(frame []byte) {
	if frame == nil || c.dead.Load() {
		return
	}
	if s := c.readySession(); s != nil && s.send(frame) == nil {
		return
	}
	c.mu.Lock()
	if len(c.answers) >= maxPendingAnswers {
		c.answers = c.answers[1:]
		c.log.Printf("connect: too many command answers wait for a connection; dropped the oldest")
	}
	c.answers = append(c.answers, frame)
	ready := c.cur != nil
	c.mu.Unlock()
	if ready {
		c.flushAnswers()
	}
}

// flushAnswers sends the answers that waited for a connection.
func (c *Client) flushAnswers() {
	c.mu.Lock()
	s, list := c.cur, c.answers
	c.answers = nil
	c.mu.Unlock()
	for i, f := range list {
		if s == nil || s.send(f) != nil {
			c.mu.Lock()
			c.answers = append(append([][]byte(nil), list[i:]...), c.answers...)
			c.mu.Unlock()
			return
		}
	}
}

// answerRecheck answers each recheck item with one outcome frame (section 4.5).
func (c *Client) answerRecheck(items []recheckItem) {
	counts := map[string]int{}
	for _, it := range items {
		if it.ID == "" {
			continue
		}
		o := c.recheckOutcome(it)
		counts[o.Status]++
		c.sendAnswer(mustJSON(o))
	}
	if len(items) > 0 {
		c.log.Printf("connect: the platform asked about %d command(s) whose outcome it does not know; answered %v", len(items), counts)
	}
}

func (c *Client) recheckOutcome(it recheckItem) outcomeFrame {
	o := outcomeFrame{V: protocolVersion, Type: "outcome", ID: it.ID, Seq: it.Seq, Status: "forgotten"}
	c.admitMu.RLock()
	gen := c.generation
	c.admitMu.RUnlock()
	if it.Generation != gen {
		return o
	}
	if c.isInflight(it.ID) {
		o.Status = "executing" // received and not answered yet: the ack follows
		return o
	}
	if c.jr != nil {
		if e, ok := c.jr.lookup(it.ID); ok {
			if e.St == jExecuting {
				// Finished in this run with its outcome unwritten: the answer held in memory, recorded: false.
				for _, k := range sortedKeys(c.devices) {
					if a, ok := c.devices[k].unrecorded(it.ID); ok {
						o.Status, o.Result, o.Error, o.Recorded = a.Status, a.Result, a.Error, a.Recorded
						return o
					}
				}
			}
			return journalOutcome(o, e)
		}
	}
	for _, k := range sortedKeys(c.devices) {
		if a, ok := c.devices[k].stored(it.ID); ok {
			o.Status, o.Result, o.Error = a.Status, a.Result, a.Error
			return o
		}
	}
	c.mu.Lock()
	maxSeq := c.maxSeq
	c.mu.Unlock()
	switch {
	case it.Tracking == "journal" && c.jr != nil && it.Seq > c.jr.evictedMax():
		o.Status = "not_executed"
	case it.Tracking != "journal" && it.Boot == c.boot && it.Seq > maxSeq:
		o.Status = "not_executed"
	}
	return o
}

// journalOutcome is the recheck answer from a journal entry.
func journalOutcome(o outcomeFrame, e journalEntry) outcomeFrame {
	rec := true
	switch e.St {
	case jDone, jFailed, jVerdict:
		o.Status, o.Result, o.Error, o.Recorded = "done", e.R, e.E, &rec
		if e.St == jFailed || (e.St == jVerdict && e.VS == "failed") {
			o.Status = "failed"
		}
		o.Resolved = e.St == jVerdict
	case jInterrupted:
		o.Status, o.Interrupted = "executing", true
	default:
		o.Status = "executing"
	}
	return o
}

func mustJSON(v any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		return nil
	}
	return b
}

type mcpResponseFrame struct {
	V      int             `json:"v"`
	Type   string          `json:"type"`
	ID     string          `json:"id"`
	Status int             `json:"status"`
	Body   json.RawMessage `json:"body,omitempty"`
}

func (c *Client) onMCPRequest(ctx context.Context, s *session, f inbound) {
	if f.ID == "" {
		return
	}
	limit := int(s.mcpLimit.Load())
	reply := func(status int, body []byte) {
		frame, err := json.Marshal(mcpResponseFrame{V: protocolVersion, Type: "mcp_response", ID: f.ID, Status: status, Body: body})
		if err == nil && len(frame) > limit {
			c.log.Printf("connect: MCP %s: the local answer is %d bytes; an edge frame carries at most %d here, so the caller gets 502", f.Resource, len(body), limit)
			frame, err = json.Marshal(mcpResponseFrame{V: protocolVersion, Type: "mcp_response", ID: f.ID, Status: http.StatusBadGateway,
				Body: jsonRPCError(requestID(f.Body), -32603, fmt.Sprintf("the local MCP server's answer is %d bytes; an edge frame carries at most %d bytes on this connection", len(body), limit))})
		}
		if err != nil {
			return
		}
		if err := s.sendLimited(frame, limit); err != nil {
			c.log.Printf("connect: MCP %s: answer not delivered: %v", f.Resource, err)
		}
	}
	p := c.mcp[f.Resource]
	if p == nil || !c.isAccepted(f.Resource, "") {
		reply(http.StatusNotFound, jsonRPCError(requestID(f.Body), -32601, "this endpoint serves no accepted MCP server "+truncate(f.Resource, 64)))
		return
	}
	select {
	case s.mcpSlots <- struct{}{}:
	default:
		reply(http.StatusServiceUnavailable, jsonRPCError(requestID(f.Body), -32603, "too many MCP calls at once on this endpoint"))
		return
	}
	go func() {
		defer func() { <-s.mcpSlots }()
		status, body := p.forward(ctx, f.Body)
		c.debugf("connect: MCP %s %s -> %d (%d bytes)", f.Resource, jsonRPCMethod(f.Body), status, len(body))
		reply(status, body)
	}()
}

// ---------------------------------------------------------------------------------------------------------------
// Helpers.

// isMCPRequestFrame reports whether a frame is an mcp_request: the only frame that may be over 64 KB.
func isMCPRequestFrame(data []byte) bool {
	var head struct {
		Type string `json:"type"`
	}
	return json.Unmarshal(data, &head) == nil && head.Type == "mcp_request"
}

func shortErr(err error) string {
	var ce *websocket.CloseError
	if errors.As(err, &ce) {
		if ce.Text != "" {
			return fmt.Sprintf("closed (%d %s)", ce.Code, ce.Text)
		}
		return fmt.Sprintf("closed (%d)", ce.Code)
	}
	return truncate(err.Error(), 200)
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}
