package connect

import (
	"bufio"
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
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"github.com/agentruntime-io/agentruntime-mcp-go/relay/edgecodec"
)

// ---------------------------------------------------------------------------------------------------------------
// Helper process: device programs and sources in tests are this test binary, run as
//
//	<test binary> connect-helper <mode> [arg]
func TestMain(m *testing.M) {
	if len(os.Args) > 2 && os.Args[1] == "connect-helper" {
		os.Exit(helperMain(os.Args[2], os.Args[3:]))
	}
	os.Exit(m.Run())
}

func helperMain(mode string, args []string) int {
	switch mode {
	case "echo":
		in, _ := io.ReadAll(os.Stdin)
		_, hasKey := os.LookupEnv(DefaultKeyEnv)
		out, _ := json.Marshal(map[string]any{"got": json.RawMessage(in), "resource": os.Getenv(envResource), "command": os.Getenv(envCommand), "has_key": hasKey})
		fmt.Println(string(out))
	case "count":
		f, err := os.OpenFile(args[0], os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
		if err != nil {
			return 2
		}
		_, _ = f.WriteString("ran\n")
		_ = f.Close()
		fmt.Println(`{"counted":true}`)
	case "fail":
		fmt.Fprintln(os.Stderr, "starting")
		fmt.Fprintln(os.Stderr, "boom happened")
		return 3
	case "jsonerr":
		fmt.Println(`{"error":"relay_jammed"}`)
		return 1
	case "text":
		fmt.Println("plain words")
	case "desired":
		// Applies the desired state and prints the device's reading.
		in, _ := io.ReadAll(os.Stdin)
		var d map[string]any
		_ = json.Unmarshal(in, &d)
		d["by"] = "program"
		d["flag"] = os.Getenv(envDesired)
		out, _ := json.Marshal(d)
		fmt.Println(string(out))
	case "door-events":
		// Three persistent events, then nothing until killed.
		for i := 0; i < 3; i++ {
			fmt.Printf("{\"event\":\"door\",\"key\":\"d-%d\",\"payload\":{\"i\":%d}}\n", i, i)
		}
		time.Sleep(time.Hour)
	case "source-outcomes":
		// Two events, then every outcome line read from stdin is appended to args[0].
		fmt.Println(`{"event":"door","key":"k1"}`)
		fmt.Println(`{"event":"nope"}`)
		sc := bufio.NewScanner(os.Stdin)
		for sc.Scan() {
			f, err := os.OpenFile(args[0], os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
			if err != nil {
				return 2
			}
			_, _ = f.WriteString(sc.Text() + "\n")
			_ = f.Close()
		}
	case "silent":
	case "sleep":
		time.Sleep(5 * time.Second)
	case "source":
		// A state report, then a burst of events (the first without a key), then nothing until killed.
		fmt.Println(`{"state":{"on":true}}`)
		n := 60
		if len(args) > 0 {
			_, _ = fmt.Sscan(args[0], &n)
		}
		for i := 0; i < n; i++ {
			if i == 0 {
				fmt.Println(`{"event":"motion","payload":{"i":0}}`)
				continue
			}
			fmt.Printf("{\"event\":\"motion\",\"key\":\"m-%d\",\"payload\":{\"i\":%d}}\n", i, i)
		}
		fmt.Println(`{"event":"undeclared"}`)
		fmt.Println(`not json`)
		time.Sleep(time.Hour)
	default:
		return 9
	}
	return 0
}

func helperRun(mode string, args ...string) []string {
	exe, _ := os.Executable()
	return append([]string{exe, "connect-helper", mode}, args...)
}

// ---------------------------------------------------------------------------------------------------------------
// A fake edge server: the cloud side of the frames, enough to drive the client.

type fakeAttempt struct {
	auth, query string
	status      int
	at          time.Time
}

type fakeEdge struct {
	t     *testing.T
	srv   *httptest.Server
	key   string
	conns chan *fakeConn

	mu       sync.Mutex
	plan     []int
	attempts []fakeAttempt
	allowed  map[string]bool // when set, the keys accepted instead of key (key rotation tests)
}

// allow makes the fake accept exactly these keys.
func (f *fakeEdge) allow(keys ...string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.allowed = map[string]bool{}
	for _, k := range keys {
		f.allowed[k] = true
	}
}

func newFakeEdge(t *testing.T, key string) *fakeEdge {
	f := &fakeEdge{t: t, key: key, conns: make(chan *fakeConn, 8)}
	up := websocket.Upgrader{}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		a := fakeAttempt{auth: r.Header.Get("Authorization"), query: r.URL.RawQuery, status: 101, at: time.Now()}
		f.mu.Lock()
		if len(f.plan) > 0 {
			a.status, f.plan = f.plan[0], f.plan[1:]
		}
		ok := a.auth == "Bearer "+f.key
		if f.allowed != nil {
			ok = f.allowed[strings.TrimPrefix(a.auth, "Bearer ")]
		}
		if a.status == 101 && !ok {
			a.status = http.StatusUnauthorized
		}
		f.attempts = append(f.attempts, a)
		f.mu.Unlock()
		if a.status == 5031 {
			// 503 with Retry-After: 1, as a draining router answers.
			a.status = http.StatusServiceUnavailable
			w.Header().Set("Retry-After", "1")
		}
		if a.status != 101 {
			http.Error(w, http.StatusText(a.status), a.status)
			return
		}
		ws, err := up.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		c := &fakeConn{t: t, ws: ws, frames: make(chan map[string]json.RawMessage, 512), closed: make(chan struct{})}
		go c.read()
		f.conns <- c
	}))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeEdge) url() string {
	return "ws" + strings.TrimPrefix(f.srv.URL, "http") + "/v1/edge/connect"
}

func (f *fakeEdge) setPlan(p ...int) {
	f.mu.Lock()
	f.plan = p
	f.mu.Unlock()
}

func (f *fakeEdge) attemptList() []fakeAttempt {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]fakeAttempt(nil), f.attempts...)
}

func (f *fakeEdge) accept(d time.Duration) *fakeConn {
	f.t.Helper()
	select {
	case c := <-f.conns:
		return c
	case <-time.After(d):
		f.t.Fatalf("no connection within %s", d)
		return nil
	}
}

type fakeConn struct {
	maxFrame atomic.Int64 // the largest frame the client may send; 0 means 64 KB
	t        *testing.T
	ws       *websocket.Conn
	wmu      sync.Mutex
	frames   chan map[string]json.RawMessage
	closed   chan struct{}

	// codec is the relay's side of a compact session: set by the read loop when the first frame is a binary hello
	// (the hello decides the codec, as on the router). first is the first frame's first byte.
	codec *edgecodec.Session
	first atomic.Int32
}

// compact reports whether the client opened a compact session.
func (c *fakeConn) compact() bool { return c.first.Load() == 1 }

func (c *fakeConn) read() {
	defer close(c.closed)
	for {
		mt, data, err := c.ws.ReadMessage()
		if err != nil {
			return
		}
		if mt == websocket.BinaryMessage {
			if c.codec == nil {
				c.first.Store(int32(data[0]))
				if data[0] != 0x01 {
					c.t.Errorf("a binary first frame must start with 0x01, not 0x%02x", data[0])
					return
				}
				c.codec = edgecodec.NewSession()
			}
			js, err := c.codec.Decode(data)
			if err != nil {
				c.t.Errorf("client sent a compact frame the relay cannot read: %v", err)
				continue
			}
			if c.codec.Table() == nil {
				var hello struct {
					Capabilities json.RawMessage `json:"capabilities"`
				}
				_ = json.Unmarshal(js, &hello)
				tab, err := edgecodec.DynamicTable(hello.Capabilities)
				if err != nil {
					c.t.Errorf("the compact hello's capabilities: %v", err)
					return
				}
				c.codec.SetTable(tab)
			}
			data = js
		} else if c.codec != nil {
			c.t.Errorf("client sent a text frame on a compact session")
			continue
		} else if len(data) > 0 {
			c.first.CompareAndSwap(0, 2)
		}
		var m map[string]json.RawMessage
		if json.Unmarshal(data, &m) != nil {
			c.t.Errorf("client sent a frame that is not a JSON object: %s", data)
			continue
		}
		if limit := c.maxFrame.Load(); len(data) > maxFrameBytes && (limit == 0 || int64(len(data)) > limit) {
			c.t.Errorf("client sent a frame of %d bytes", len(data))
		}
		c.frames <- m
	}
}

func (c *fakeConn) send(v any) {
	c.t.Helper()
	if err := c.write(v); err != nil {
		c.t.Errorf("send: %v", err)
	}
}

// write sends a frame as one text message, or as compact binary messages on a compact session.
func (c *fakeConn) write(v any) error {
	b, _ := json.Marshal(v)
	c.wmu.Lock()
	defer c.wmu.Unlock()
	if c.codec == nil {
		return c.ws.WriteMessage(websocket.TextMessage, b)
	}
	msgs, err := c.codec.Encode(b)
	if err != nil {
		return err
	}
	for _, m := range msgs {
		if err := c.ws.WriteMessage(websocket.BinaryMessage, m); err != nil {
			return err
		}
	}
	return nil
}

// trySend sends a frame and ignores a closed connection.
func (c *fakeConn) trySend(v any) { _ = c.write(v) }

// expect waits for the next frame of type typ (and, when id is set, that id), dropping pongs and other types.
func (c *fakeConn) expect(typ, id string, d time.Duration) map[string]json.RawMessage {
	c.t.Helper()
	deadline := time.After(d)
	for {
		select {
		case m := <-c.frames:
			if str(m["type"]) == typ && (id == "" || str(m["id"]) == id) {
				return m
			}
		case <-c.closed:
			c.t.Fatalf("connection closed while waiting for %s %s", typ, id)
		case <-deadline:
			c.t.Fatalf("no %s %s within %s", typ, id, d)
		}
	}
}

// expectAnswer waits for the next ack, error, stage or outcome frame about command id.
func (c *fakeConn) expectAnswer(id string, d time.Duration) map[string]json.RawMessage {
	c.t.Helper()
	deadline := time.After(d)
	for {
		select {
		case m := <-c.frames:
			switch str(m["type"]) {
			case "ack", "error", "stage", "outcome":
				if str(m["id"]) == id {
					return m
				}
			}
		case <-c.closed:
			c.t.Fatalf("connection closed while waiting for an answer to %s", id)
		case <-deadline:
			c.t.Fatalf("no answer to %s within %s", id, d)
		}
	}
}

func (c *fakeConn) welcome(accepted map[string][]string) {
	c.welcomeEpoch(accepted, 1, 1)
}

// welcomeEpoch sends a welcome of the given session epoch and generation.
func (c *fakeConn) welcomeEpoch(accepted map[string][]string, epoch, generation int64) {
	c.send(map[string]any{"v": 2, "type": "welcome", "endpoint_id": "ep_test", "epoch": epoch, "generation": generation, "accepted": accepted, "pending": map[string]any{}})
}

func (c *fakeConn) kill() { _ = c.ws.UnderlyingConn().Close() }

func str(raw json.RawMessage) string {
	var s string
	_ = json.Unmarshal(raw, &s)
	return s
}

// syncBuffer is a log sink safe for concurrent writers.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// startClient runs a client against the fake edge. stop cancels it and returns Run's result; wait returns Run's
// result once it ends by itself.
func startClient(t *testing.T, opts Options) (stop func() error, logs *syncBuffer) {
	stop, _, logs = startClientWait(t, opts)
	return stop, logs
}

func startClientWait(t *testing.T, opts Options) (stop func() error, wait func(time.Duration) (error, bool), logs *syncBuffer) {
	t.Helper()
	logs = &syncBuffer{}
	opts.Logger = log.New(logs, "", 0)
	opts.Verbose = true
	if opts.Version == "" {
		opts.Version = "test"
	}
	ctx, cancel := context.WithCancel(context.Background())
	finished := make(chan struct{})
	var runErr error
	go func() { runErr = Run(ctx, opts); close(finished) }()
	wait = func(d time.Duration) (error, bool) {
		select {
		case <-finished:
			return runErr, true
		case <-time.After(d):
			return nil, false
		}
	}
	stop = func() error {
		cancel()
		err, ok := wait(10 * time.Second)
		if !ok {
			t.Errorf("Run did not return after cancel")
		}
		return err
	}
	t.Cleanup(func() {
		_ = stop()
		if strings.Contains(logs.String(), opts.Key) {
			t.Errorf("the endpoint key appeared in the log")
		}
	})
	return stop, wait, logs
}

func mustConfig(t *testing.T, raw string) *Config {
	t.Helper()
	cfg, err := ParseConfig([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

func jsonString(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}
