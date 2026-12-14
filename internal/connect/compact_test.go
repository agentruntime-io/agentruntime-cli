package connect

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/agentruntime-io/agentruntime-mcp-go/relay/edgecodec"
)

const ackCmdID = "cmd_9fK2mQ7xR4tY8wZ1aB3c"

func TestNewChecksCodecAndHeartbeat(t *testing.T) {
	cfg := mustConfig(t, `{"url":"ws://127.0.0.1:1/x","devices":[{"key":"pi","name":"Pi","commands":{"count":{"run":["true"]}}}]}`)
	for _, tc := range []struct {
		codec string
		hb    int
		ok    bool
	}{{"", 0, true}, {"json", 0, true}, {"compact", 60, true}, {"cbor", 0, false}, {"JSON", 0, false}, {"json", -1, false}, {"json", 3601, false}} {
		c, err := New(Options{Config: cfg, Key: testKey, Codec: tc.codec, HeartbeatS: tc.hb})
		if (err == nil) != tc.ok {
			t.Errorf("codec %q heartbeat %d: err %v, want ok=%v", tc.codec, tc.hb, err, tc.ok)
			continue
		}
		if err == nil && (c.codec != nil) != (tc.codec == "compact") {
			t.Errorf("codec %q: compact session is %v", tc.codec, c.codec != nil)
		}
	}
}

func TestHelloAsksForHeartbeatAndMaxRx(t *testing.T) {
	for _, codec := range []string{CodecJSON, CodecCompact} {
		t.Run(codec, func(t *testing.T) {
			edge := newFakeEdge(t, testKey)
			startClient(t, Options{Config: deviceConfig(t, edge.url(), filepath.Join(t.TempDir(), "n")), Key: testKey, Codec: codec, HeartbeatS: 60})
			c := edge.accept(5 * time.Second)
			hello := c.expect("hello", "", 5*time.Second)
			if string(hello["heartbeat_s"]) != "60" {
				t.Errorf("heartbeat_s = %s", hello["heartbeat_s"])
			}
			wantRx, wantCompact := "65536", false
			if codec == CodecCompact {
				wantRx, wantCompact = strconv.Itoa(edgecodec.MaxBody), true
			}
			if string(hello["max_rx"]) != wantRx || string(hello["v"]) != "2" {
				t.Errorf("v = %s, max_rx = %s, want 2 and %s", hello["v"], hello["max_rx"], wantRx)
			}
			if c.compact() != wantCompact {
				t.Errorf("first frame compact = %v, want %v (first byte %d)", c.compact(), wantCompact, c.first.Load())
			}
		})
	}
}

func TestHelloHeartbeatZeroLetsRelayDecide(t *testing.T) {
	edge := newFakeEdge(t, testKey)
	startClient(t, Options{Config: deviceConfig(t, edge.url(), filepath.Join(t.TempDir(), "n")), Key: testKey})
	hello := edge.accept(5*time.Second).expect("hello", "", 5*time.Second)
	if string(hello["heartbeat_s"]) != "0" {
		t.Errorf("heartbeat_s = %s, want 0", hello["heartbeat_s"])
	}
}

func TestCompactCommandReachesHandlerAndAcks(t *testing.T) {
	edge := newFakeEdge(t, testKey)
	countFile := filepath.Join(t.TempDir(), "count.txt")
	startClient(t, Options{Config: deviceConfig(t, edge.url(), countFile), Key: testKey, Codec: CodecCompact})
	c := edge.accept(5 * time.Second)
	c.expect("hello", "", 5*time.Second)
	c.welcome(map[string][]string{"pi": {"count", "set_led"}})

	c.send(map[string]any{"v": 2, "type": "command", "id": ackCmdID, "seq": 1287, "epoch": 1, "resource": "pi", "command": "set_led", "args": map[string]any{"on": true}, "ttl_ms": 10000})
	ack := c.expectAnswer(ackCmdID, 10*time.Second)
	if str(ack["type"]) != "ack" || str(ack["status"]) != "done" {
		t.Fatalf("answer %v", ack)
	}
	var res struct {
		Got json.RawMessage `json:"got"`
	}
	if err := json.Unmarshal(ack["result"], &res); err != nil || string(res.Got) != `{"on":true}` {
		t.Fatalf("the handler got %s (%v); the ack carries %s", res.Got, err, ack["result"])
	}

	c.send(map[string]any{"v": 2, "type": "command", "id": "cmd_second00000000000", "seq": 1288, "epoch": 1, "resource": "pi", "command": "count", "args": map[string]any{}, "ttl_ms": 10000})
	if a := c.expectAnswer("cmd_second00000000000", 10*time.Second); str(a["status"]) != "done" {
		t.Fatalf("count answer %v", a)
	}
	if b, _ := os.ReadFile(countFile); string(b) != "ran\n" {
		t.Fatalf("count program ran: %q", b)
	}
}

// A ping gets a pong on a compact connection too.
func TestCompactPingAnswered(t *testing.T) {
	edge := newFakeEdge(t, testKey)
	startClient(t, Options{Config: deviceConfig(t, edge.url(), filepath.Join(t.TempDir(), "n")), Key: testKey, Codec: CodecCompact})
	c := edge.accept(5 * time.Second)
	c.expect("hello", "", 5*time.Second)
	c.welcome(map[string][]string{"pi": {"count"}})
	c.send(map[string]any{"v": 2, "type": "ping"})
	c.expect("pong", "", 5*time.Second)
}

func TestClientPingsWhenSilent(t *testing.T) {
	for _, codec := range []string{CodecJSON, CodecCompact} {
		t.Run(codec, func(t *testing.T) {
			edge := newFakeEdge(t, testKey)
			// H = 3 units of 20 ms; the relay never pings, the client must.
			startClient(t, Options{Config: deviceConfig(t, edge.url(), filepath.Join(t.TempDir(), "n")), Key: testKey, Codec: codec,
				HeartbeatS: 3, HeartbeatUnit: 20 * time.Millisecond})
			c := edge.accept(5 * time.Second)
			c.expect("hello", "", 5*time.Second)
			c.send(map[string]any{"v": 2, "type": "welcome", "endpoint_id": "ep_test", "epoch": 1, "generation": 1, "heartbeat_s": 3,
				"accepted": map[string][]string{"pi": {"count"}}, "pending": map[string]any{}})
			start := time.Now()
			p := c.expect("ping", "", 3*time.Second)
			if string(p["v"]) != "2" {
				t.Errorf("ping frame %v", p)
			}
			if d := time.Since(start); d < 40*time.Millisecond {
				t.Errorf("ping after %s, before H = 60ms of silence", d)
			}
			c.send(map[string]any{"v": 2, "type": "pong"})
			c.expect("ping", "", 3*time.Second) // and again after the next quiet H
		})
	}
}

// A busy link sends no pings: any received frame counts.
func TestNoPingWhileFramesArrive(t *testing.T) {
	edge := newFakeEdge(t, testKey)
	startClient(t, Options{Config: deviceConfig(t, edge.url(), filepath.Join(t.TempDir(), "n")), Key: testKey, HeartbeatS: 10, HeartbeatUnit: 20 * time.Millisecond})
	c := edge.accept(5 * time.Second)
	c.expect("hello", "", 5*time.Second)
	c.welcome(map[string][]string{"pi": {"count"}})
	end := time.Now().Add(700 * time.Millisecond) // 3.5 H
	for time.Now().Before(end) {
		c.send(map[string]any{"v": 2, "type": "pong"})
		time.Sleep(30 * time.Millisecond)
	}
	for {
		select {
		case m := <-c.frames:
			if str(m["type"]) == "ping" {
				t.Fatal("the client pinged while frames kept arriving")
			}
		default:
			return
		}
	}
}

// The welcome's heartbeat is the one in force, not the one asked for.
func TestWelcomeHeartbeatWins(t *testing.T) {
	edge := newFakeEdge(t, testKey)
	startClient(t, Options{Config: deviceConfig(t, edge.url(), filepath.Join(t.TempDir(), "n")), Key: testKey, HeartbeatS: 2, HeartbeatUnit: 20 * time.Millisecond})
	c := edge.accept(5 * time.Second)
	c.expect("hello", "", 5*time.Second)
	c.send(map[string]any{"v": 2, "type": "welcome", "endpoint_id": "ep_test", "epoch": 1, "generation": 1, "heartbeat_s": 100,
		"accepted": map[string][]string{"pi": {"count"}}, "pending": map[string]any{}})
	// Asked for 40 ms, applied 2 s: no ping and no reconnect in 600 ms.
	deadline := time.After(600 * time.Millisecond)
	for {
		select {
		case m := <-c.frames:
			if str(m["type"]) == "ping" {
				t.Fatal("pinged after the asked heartbeat although the welcome applied a longer one")
			}
		case <-c.closed:
			t.Fatal("the connection ended")
		case <-deadline:
			return
		}
	}
}

// Nothing for H + 30 s: the client drops the connection and reconnects.
func TestSilentRelayIsDeadAfterHPlus30(t *testing.T) {
	edge := newFakeEdge(t, testKey)
	backoff := func(int) time.Duration { return 10 * time.Millisecond }
	startClient(t, Options{Config: deviceConfig(t, edge.url(), filepath.Join(t.TempDir(), "n")), Key: testKey, Backoff: backoff,
		HeartbeatS: 2, HeartbeatUnit: 10 * time.Millisecond})
	c := edge.accept(5 * time.Second)
	c.expect("hello", "", 5*time.Second)
	start := time.Now()
	c.send(map[string]any{"v": 2, "type": "welcome", "endpoint_id": "ep_test", "epoch": 1, "generation": 1, "heartbeat_s": 2,
		"accepted": map[string][]string{"pi": {"count"}}, "pending": map[string]any{}})
	select {
	case <-c.closed:
	case <-time.After(5 * time.Second):
		t.Fatal("the client kept a silent connection")
	}
	if d := time.Since(start); d < 250*time.Millisecond {
		t.Errorf("gave up after %s, before H + 30 = 320 ms", d)
	}
	edge.accept(5 * time.Second)
}

// --- the codec itself, through the public package ---

const roundTripCaps = `{"resources":[{"key":"pi","name":"Pi","commands":{"set_led":{"class":"undoable","input_schema":{"type":"object"}},"count":{}},"events":{"motion":{}}}]}`

func TestCompactRoundTripBetweenDeviceAndRelay(t *testing.T) {
	tab, err := edgecodec.DynamicTable([]byte(roundTripCaps))
	if err != nil {
		t.Fatal(err)
	}
	dev, rel := edgecodec.NewSession(), edgecodec.NewSession()
	dev.SetTable(tab)
	dev.SetBoot(7)
	dev.SetGeneration(2)
	rel.SetTable(tab)
	rel.SetGeneration(2)

	cmd := `{"v":2,"type":"command","id":"` + ackCmdID + `","seq":9,"epoch":4,"resource":"pi","command":"set_led","args":{"on":true,"level":3},"ttl_ms":5000}`
	frames, err := rel.Encode([]byte(cmd))
	if err != nil || len(frames) != 1 {
		t.Fatalf("encode command: %v", err)
	}
	if edgecodec.Opcode(frames[0]) == 0x01 || len(frames[0]) >= len(cmd)/2 {
		t.Errorf("the compact command is %d bytes against %d of JSON", len(frames[0]), len(cmd))
	}
	js, err := dev.Decode(frames[0])
	if err != nil {
		t.Fatal(err)
	}
	var got struct {
		ID       string          `json:"id"`
		Seq      int             `json:"seq"`
		Epoch    int             `json:"epoch"`
		Resource string          `json:"resource"`
		Command  string          `json:"command"`
		Args     json.RawMessage `json:"args"`
	}
	if err := json.Unmarshal(js, &got); err != nil {
		t.Fatal(err)
	}
	ck := edgecodec.CommandKey(ackCmdID)
	if got.ID != hex.EncodeToString(ck[:]) || got.Seq != 9 || got.Epoch != 4 || got.Resource != "pi" || got.Command != "set_led" || !jsonEqual(got.Args, `{"on":true,"level":3}`) {
		t.Fatalf("decoded command %s", js)
	}

	// The device answers by the id it was given; the relay names the real one again.
	ack, err := dev.Encode([]byte(`{"v":2,"type":"ack","id":"` + got.ID + `","status":"done","result":{"ok":true}}`))
	if err != nil || len(ack) != 1 {
		t.Fatalf("encode ack: %v", err)
	}
	back, err := rel.Decode(ack[0])
	if err != nil {
		t.Fatal(err)
	}
	var a struct {
		ID, Status string
		Result     json.RawMessage
	}
	_ = json.Unmarshal(back, &struct{}{})
	if err := json.Unmarshal(back, &a); err != nil || a.ID != ackCmdID || a.Status != "done" || !jsonEqual(a.Result, `{"ok":true}`) {
		t.Fatalf("decoded ack %s (%v)", back, err)
	}

	// An MCP frame uses a map frame, and a big body the extended length.
	big := strings.Repeat("x", 100_000)
	req := `{"v":2,"type":"mcp_request","id":"m1","resource":"pi","body":{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"pad":"` + big + `"}}}`
	mf, err := rel.Encode([]byte(req))
	if err != nil || len(mf) != 1 {
		t.Fatalf("encode mcp_request: %v", err)
	}
	if mf[0][1] != 0xFF || mf[0][2] != 0xFF {
		t.Errorf("a %d byte MCP frame should use the extended length, header % x", len(mf[0]), mf[0][:3])
	}
	mj, err := dev.Decode(mf[0])
	if err != nil {
		t.Fatal(err)
	}
	var m struct {
		Type, ID, Resource string
		Body               json.RawMessage
	}
	if err := json.Unmarshal(mj, &m); err != nil || m.Type != "mcp_request" || m.ID != "m1" || !strings.Contains(string(m.Body), big) {
		t.Fatalf("decoded mcp_request: %v", err)
	}
	// A device frame cannot be that long.
	if _, err := dev.Encode([]byte(`{"v":2,"type":"event","id":"2.7.1","resource":"pi","event":"motion","payload":{"pad":"` + big + `"}}`)); err == nil {
		t.Error("a 100 KB event frame must not encode")
	}
}

func jsonEqual(raw json.RawMessage, want string) bool {
	var a, b any
	return json.Unmarshal(raw, &a) == nil && json.Unmarshal([]byte(want), &b) == nil && reflect.DeepEqual(a, b)
}

// The golden vectors of agentruntime-mcp-go relay/edgecodec (a copy in testdata): decode each one and encode it
// again with the session setup the file describes (generation 1, boot 1; seq 1287 names ackCmdID, resource 0,
// command 1). The sessions learn seq 1287 the way a real connection does, from the command frame.
func TestGoldenVectors(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("testdata", "compact_frames.json"))
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Tables struct {
			Profile edgecodec.Table `json:"profile"`
			Dynamic json.RawMessage `json:"dynamic_capabilities"`
		} `json:"tables"`
		Frames []struct {
			Name  string          `json:"name"`
			Table string          `json:"table"`
			Dir   string          `json:"dir"`
			JSON  json.RawMessage `json:"json"`
			Hex   string          `json:"hex"`
		} `json:"frames"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	dyn, err := edgecodec.DynamicTable(doc.Tables.Dynamic)
	if err != nil {
		t.Fatal(err)
	}
	var teach []byte // the profile table's command, seq 1287
	for _, f := range doc.Frames {
		if f.Name == "command_set_relay_fixed" {
			teach = f.JSON
		}
	}
	if teach == nil || len(doc.Frames) < 10 {
		t.Fatalf("the vector file looks wrong: %d frames", len(doc.Frames))
	}
	sessions := func(table string) (dev, rel *edgecodec.Session) {
		tab := &doc.Tables.Profile
		if table == "dynamic" {
			tab = dyn
		}
		dev, rel = edgecodec.NewSession(), edgecodec.NewSession()
		for _, s := range []*edgecodec.Session{dev, rel} {
			s.SetTable(tab)
			s.SetGeneration(1)
			s.SetBoot(1)
		}
		if table != "dynamic" {
			cmdHex := ""
			for _, f := range doc.Frames {
				if f.Name == "command_set_relay_fixed" {
					cmdHex = f.Hex
				}
			}
			b, _ := hex.DecodeString(cmdHex)
			if _, err := rel.Encode(teach); err != nil {
				t.Fatal(err)
			}
			if _, err := dev.Decode(b); err != nil {
				t.Fatal(err)
			}
		}
		return dev, rel
	}
	ck := edgecodec.CommandKey(ackCmdID)
	deviceID := hex.EncodeToString(ck[:])
	for _, f := range doc.Frames {
		dev, rel := sessions(f.Table)
		wire, _ := hex.DecodeString(f.Hex)
		// Decode on the receiving side.
		to, from := dev, rel
		if f.Dir == "up" {
			to, from = rel, dev
		}
		js, err := to.Decode(wire)
		if err != nil {
			t.Errorf("%s: decode: %v", f.Name, err)
			continue
		}
		var got, want map[string]any
		_ = json.Unmarshal(js, &got)
		_ = json.Unmarshal(f.JSON, &want)
		for k, wv := range want {
			if k == "endpoint_id" || (k == "id" && f.Dir == "down") {
				continue // the device gets neither back
			}
			if !reflect.DeepEqual(got[k], wv) {
				t.Errorf("%s: %s = %v, want %v", f.Name, k, got[k], wv)
			}
		}
		// Encode on the sending side. A device names a command by the id it was given (the key in hex).
		in := f.JSON
		if f.Dir == "up" && want["id"] == ackCmdID {
			in = bytes.Replace(in, []byte(ackCmdID), []byte(deviceID), 1)
		}
		frames, err := from.Encode(in)
		if err != nil || len(frames) != 1 {
			t.Errorf("%s: encode: %v", f.Name, err)
			continue
		}
		if h := hex.EncodeToString(frames[0]); h != f.Hex {
			t.Errorf("%s: encodes to %s, the file says %s", f.Name, h, f.Hex)
		}
	}
}
