package connect

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	dedupWindow     = 32 // command ids remembered per resource, like the device library
	commandQueue    = 16
	maxStderrBytes  = 4096
	maxResultBytes  = maxFrameBytes - 512
	maxErrorRunes   = 300
	childWaitDelay  = 2 * time.Second
	envResource     = "AGENTRUNTIME_EDGE_RESOURCE"
	envCommand      = "AGENTRUNTIME_EDGE_COMMAND"
	envCommandID    = "AGENTRUNTIME_EDGE_COMMAND_ID"
	envDesired      = "AGENTRUNTIME_EDGE_DESIRED"
	errUnknownCmd   = "unknown_command"
	errNotAccepted  = "not_accepted"
	errInvalidArgs  = "invalid_args"
	errBusy         = "busy"
	errTimeout      = "timeout"
	errResultTooBig = "result_too_large"
)

// Device refusals of a command (Edge reliability spec, section 2.3): each means the command was not executed.
const (
	codeStaleSession  = "stale_session"
	codeExpired       = "expired"
	codeStaleCommand  = "stale_command"
	codeSuperseded    = "superseded"
	codeJournalFull   = "journal_full"
	codeJournalBusy   = "journal_busy"
	codeStorageFailed = "storage_failed"

	featureJournal = "journal"
	featureOutbox  = "outbox"
	orderLatest    = "latest"
)

type cmdJob struct {
	id         string
	seq, epoch int64
	journal    bool
	order      string
	command    string
	args       json.RawMessage
	ttlMs      *float64
	receivedAt time.Time
}

// deviceRunner runs one device resource's commands one at a time, in arrival order. It remembers the answers to
// the last 32 command ids in memory (volatile commands), and the journal keeps journal-tracked ones across
// restarts: a repeated id gets the stored answer and the program does not run again.
type deviceRunner struct {
	c     *Client
	dev   Device
	queue chan cmdJob

	mu      sync.Mutex
	answers [dedupWindow]*ackFrame
	next    int
	latest  map[string]int64 // command → the highest seq admitted in this run (latest-wins)

	// The latest desired state not yet applied (latest wins); desiredReady wakes run.
	desired      json.RawMessage
	desiredReady chan struct{}
}

func newDeviceRunner(c *Client, d Device) *deviceRunner {
	return &deviceRunner{c: c, dev: d, queue: make(chan cmdJob, commandQueue), desiredReady: make(chan struct{}, 1), latest: map[string]int64{}}
}

// enqueue queues a command; false when the queue is full.
func (d *deviceRunner) enqueue(j cmdJob) bool {
	select {
	case d.queue <- j:
		return true
	default:
		return false
	}
}

func (d *deviceRunner) run(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case j := <-d.queue:
			d.handle(ctx, j)
		case <-d.desiredReady:
			d.mu.Lock()
			state := d.desired
			d.desired = nil
			d.mu.Unlock()
			if state != nil {
				d.applyDesired(ctx, state)
			}
		}
	}
}

// stored returns a copy of the remembered answer to id.
func (d *deviceRunner) stored(id string) (ackFrame, bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, a := range d.answers {
		if a != nil && a.ID == id {
			return *a, true
		}
	}
	return ackFrame{}, false
}

// unrecorded returns the ack of a journal-tracked command that finished in this run whose outcome write failed.
func (d *deviceRunner) unrecorded(id string) (ackFrame, bool) {
	a, ok := d.stored(id)
	if !ok || a.Recorded == nil || *a.Recorded {
		return ackFrame{}, false
	}
	return a, true
}

func (d *deviceRunner) remember(a ackFrame) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.answers[d.next] = &a
	d.next = (d.next + 1) % dedupWindow
}

func (d *deviceRunner) latestSeq(command string) int64 {
	d.mu.Lock()
	h := d.latest[command]
	d.mu.Unlock()
	if jr := d.c.jr; jr != nil {
		h = max(h, jr.latestSeq(d.dev.Key+"/"+command))
	}
	return h
}

func (d *deviceRunner) noteLatest(command string, seq int64) {
	d.mu.Lock()
	if seq > d.latest[command] {
		d.latest[command] = seq
	}
	d.mu.Unlock()
}

// sendAck remembers and sends an ack; one that would not fit a frame fails with result_too_large.
func (d *deviceRunner) sendAck(a ackFrame) {
	frame, err := json.Marshal(a)
	if err == nil && len(frame) > maxFrameBytes {
		a.Result, a.Status, a.Error = nil, "failed", errResultTooBig
		frame, err = json.Marshal(a)
	}
	if err != nil {
		return
	}
	d.remember(a)
	d.c.sendAnswer(frame)
}

// answerFromJournal answers a repeated journal-tracked command from its entry, without running it.
func (d *deviceRunner) answerFromJournal(j cmdJob, e journalEntry) {
	switch e.St {
	case jExecuting:
		// Finished in this run but its outcome could not be written: the answer held in memory, recorded: false
		// (spec 4.4). Otherwise it is still running and its ack follows.
		if a, ok := d.unrecorded(j.id); ok {
			a.Replayed = true
			d.c.sendAnswer(mustJSON(a))
			return
		}
		d.c.sendAnswer(mustJSON(stageFrame{V: protocolVersion, Type: "stage", ID: j.id, Stage: "executing"}))
	case jInterrupted:
		d.c.sendAnswer(mustJSON(outcomeFrame{V: protocolVersion, Type: "outcome", ID: j.id, Seq: e.Seq, Status: "executing", Interrupted: true}))
	default:
		o := journalOutcome(outcomeFrame{}, e)
		rec := true
		d.c.sendAnswer(mustJSON(ackFrame{V: protocolVersion, Type: "ack", ID: j.id, Status: o.Status, Result: e.R, Error: e.E,
			Replayed: true, ResultTruncated: e.RT, Recorded: &rec}))
	}
}

// handle runs the receive path of section 4.4 for one command: epoch, admission deadline, dedupe (journal or
// memory), replay protection, latest-wins, the command's checks, the journal reservation, then the program. Steps
// before the program run under the admission lock, so a new session cannot begin in the middle of them.
func (d *deviceRunner) handle(ctx context.Context, j cmdJob) {
	c := d.c
	defer c.setInflight(j.id, false)
	c.admitMu.RLock()
	locked := true
	defer func() {
		if locked {
			c.admitMu.RUnlock()
		}
	}()
	refuse := func(code, msg string) { c.refuse(j.id, code, msg) }
	jr := c.jr
	// faultAt is a test seam: a crash stops the client here; a drop closes the connection and goes on.
	faultAt := func(point int) bool {
		if !j.journal || c.opts.fault == nil {
			return false
		}
		switch c.opts.fault(point, j.id, j.args) {
		case "crash":
			c.crash()
			return true
		case "drop":
			c.dropConnection()
		}
		return false
	}
	if faultAt(3) {
		return
	}

	if j.epoch == 0 || j.epoch != c.epoch {
		refuse(codeStaleSession, "the command belongs to an earlier session")
		return
	}
	// ttl_ms is relative to when the command arrived: at least ttl_ms since then means expired (0 always is).
	if j.ttlMs != nil && float64(time.Since(j.receivedAt).Milliseconds()) >= *j.ttlMs {
		refuse(codeExpired, "the command's admission deadline passed")
		return
	}
	if j.journal && jr != nil {
		if e, ok := jr.lookup(j.id); ok {
			d.answerFromJournal(j, e)
			return
		}
	}
	// The memory window answers volatile commands only: a journal-tracked command the journal no longer holds is a
	// stale duplicate (step 4), even when its answer is still in memory.
	if !j.journal {
		if a, ok := d.stored(j.id); ok {
			a.Replayed = true
			c.sendAnswer(mustJSON(a))
			return
		}
	}
	if j.journal && jr != nil && j.seq > 0 && j.seq <= jr.hwm() {
		refuse(codeStaleCommand, "a stale duplicate of a command this journal no longer holds")
		return
	}
	if j.order == orderLatest && j.seq > 0 && j.seq < d.latestSeq(j.command) {
		refuse(codeSuperseded, "a newer request of this command has run")
		return
	}

	ack := ackFrame{V: protocolVersion, Type: "ack", ID: j.id}
	fail := func(code string) {
		ack.Status, ack.Error = "failed", code
		c.log.Printf("connect: %s %s (%s): failed: %s", d.dev.Key, truncate(j.command, 64), truncate(j.id, 64), truncate(code, 200))
		d.sendAck(ack)
	}
	cmd, declared := d.dev.Commands[j.command]
	switch {
	case !declared:
		fail(errUnknownCmd)
		return
	case !c.isAccepted(d.dev.Key, j.command):
		fail(errNotAccepted)
		return
	}
	args := bytes.TrimSpace(j.args)
	if absentJSON(args) {
		args = []byte(`{}`)
	}
	if args[0] != '{' || !json.Valid(args) {
		fail(errInvalidArgs)
		return
	}
	if j.journal {
		if jr == nil {
			refuse(codeStorageFailed, "this computer keeps no command journal")
			return
		}
		if code := jr.canReserve(); code != "" {
			refuse(code, "the command journal cannot take it now")
			return
		}
		c.sendAnswer(mustJSON(stageFrame{V: protocolVersion, Type: "stage", ID: j.id, Stage: "received"}))
		if err := jr.intent(j.id, j.seq, d.dev.Key+"/"+j.command); err != nil {
			code := codeStorageFailed
			if errors.Is(err, errJournalFull) {
				code = codeJournalFull
			}
			refuse(code, "the command journal could not record it")
			c.out.poke()
			return
		}
		if faultAt(4) {
			return
		}
		c.sendAnswer(mustJSON(stageFrame{V: protocolVersion, Type: "stage", ID: j.id, Stage: "executing"}))
	}
	d.noteLatest(j.command, j.seq)
	c.admitMu.RUnlock()
	locked = false
	if faultAt(5) {
		return
	}

	start := time.Now()
	var after func()
	var result json.RawMessage
	var errCode string
	if run := c.opts.local[d.dev.Key+"/"+j.command]; run != nil {
		result, errCode, after = run(ctx, args)
	} else {
		result, errCode = d.runProgram(ctx, j, cmd, args)
	}
	if faultAt(6) {
		return
	}
	if errCode != "" {
		ack.Status, ack.Error = "failed", errCode
		c.log.Printf("connect: %s %s (%s): failed: %s", d.dev.Key, truncate(j.command, 64), truncate(j.id, 64), truncate(errCode, 200))
	} else {
		ack.Status, ack.Result = "done", result
		c.log.Printf("connect: %s %s (%s): done in %d ms", d.dev.Key, truncate(j.command, 64), truncate(j.id, 64), time.Since(start).Milliseconds())
	}
	if frame, _ := json.Marshal(ack); len(frame) > maxFrameBytes {
		ack.Result, ack.Status, ack.Error = nil, "failed", errResultTooBig
	}
	if j.journal {
		defer c.out.poke() // the storage health may have changed
		rec := jr.outcome(j.id, ack.Status, ack.Result, ack.Error)
		ack.Recorded = &rec
		if !rec {
			c.log.Printf("connect: %s %s (%s): the outcome could not be written to the journal; it reads interrupted after a restart", d.dev.Key, truncate(j.command, 64), truncate(j.id, 64))
		}
		if faultAt(7) {
			return
		}
	}
	d.sendAck(ack)
	if after != nil {
		after()
	}
}

// resolveInterrupted runs, once at start, each device's resolver for its interrupted journal entries (section
// 4.6): a verdict is journaled ("v") and answered with resolved: true from then on.
func (c *Client) resolveInterrupted(ctx context.Context) {
	if c.jr == nil {
		return
	}
	for _, e := range c.jr.interrupted() {
		resource, command, _ := strings.Cut(e.K, "/")
		d := c.devices[resource]
		if d == nil {
			continue
		}
		var status, errText string
		var result json.RawMessage
		ok := false
		switch {
		case c.opts.resolve != nil:
			status, result, errText, ok = c.opts.resolve(resource, e)
		case d.dev.Resolver != nil:
			in, _ := json.Marshal(map[string]any{"id": e.ID, "command": command, "seq": e.Seq})
			out, code := d.execProgram(ctx, d.dev.Resolver.Run, d.dev.Resolver.Dir, d.dev.Resolver.Timeout, in,
				envResource+"="+resource, envCommand+"="+command, envCommandID+"="+e.ID)
			var v struct {
				Status string          `json:"status"`
				Result json.RawMessage `json:"result"`
				Error  string          `json:"error"`
			}
			if code == "" && len(out) > 0 && json.Unmarshal(out, &v) == nil && (v.Status == "done" || v.Status == "failed") {
				status, result, errText, ok = v.Status, v.Result, truncate(v.Error, maxErrorRunes), true
			}
		}
		if !ok {
			continue
		}
		if c.jr.verdict(e.ID, status, result, errText) {
			c.log.Printf("connect: %s %s (%s): the resolver says %s", resource, truncate(command, 64), truncate(e.ID, 64), status)
		}
	}
}

// crash stops the client at once (a test fault): nothing more is sent or written for it.
func (c *Client) crash() {
	c.dead.Store(true)
	c.mu.Lock()
	s := c.cur
	c.mu.Unlock()
	if s != nil {
		_ = s.ws.Close()
	}
	if c.opts.crashed != nil {
		c.opts.crashed()
	}
}

// dropConnection closes the current connection as a network failure would (a test fault).
func (c *Client) dropConnection() {
	c.mu.Lock()
	s := c.cur
	c.mu.Unlock()
	if s != nil {
		_ = s.ws.UnderlyingConn().Close()
	}
}

// runProgram runs the command's program without a shell: args as JSON on stdin, the result as JSON on stdout. It
// returns the result, or an error code for the ack.
func (d *deviceRunner) runProgram(ctx context.Context, j cmdJob, cmd Command, args []byte) (json.RawMessage, string) {
	out, errCode := d.execProgram(ctx, cmd.Run, cmd.Dir, cmd.Timeout, args,
		envResource+"="+d.dev.Key, envCommand+"="+j.command, envCommandID+"="+j.id)
	if errCode != "" {
		return nil, errCode
	}
	switch {
	case len(out) == 0:
		return json.RawMessage(`{}`), ""
	case out[0] == '{' && json.Valid(out):
		return json.RawMessage(out), ""
	default:
		b, _ := json.Marshal(map[string]string{"output": string(out)})
		return b, ""
	}
}

// execProgram runs a program without a shell, stdin on its standard input, and returns its trimmed standard output,
// or an error code: timeout, result_too_large, run_failed: ..., the program's {"error":"..."}, or its exit status
// with the last line of its standard error.
func (d *deviceRunner) execProgram(ctx context.Context, run []string, dir string, limit Duration, stdin []byte, env ...string) ([]byte, string) {
	timeout := time.Duration(limit)
	if timeout <= 0 {
		timeout = defaultCmdTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	p := exec.CommandContext(ctx, run[0], run[1:]...)
	p.Dir = d.c.cfg.resolveDir(dir)
	p.Env = append(d.c.cfg.childEnv(), env...)
	p.Stdin = bytes.NewReader(stdin)
	stdout := &capBuffer{max: maxResultBytes + 1}
	stderr := &capBuffer{max: maxStderrBytes}
	p.Stdout, p.Stderr = stdout, stderr
	p.WaitDelay = childWaitDelay
	err := p.Run()
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return nil, errTimeout
	}
	out := bytes.TrimSpace(stdout.Bytes())
	if err != nil {
		var ee *exec.ExitError
		if !errors.As(err, &ee) {
			return nil, "run_failed: " + truncate(err.Error(), maxErrorRunes)
		}
		// The program's own error: {"error":"…"} on stdout, else the exit status and stderr's last line.
		var m struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(out, &m) == nil && strings.TrimSpace(m.Error) != "" {
			return nil, truncate(strings.TrimSpace(m.Error), maxErrorRunes)
		}
		msg := fmt.Sprintf("exit status %d", ee.ExitCode())
		if line := lastLine(stderr.Bytes()); line != "" {
			msg += ": " + line
		}
		return nil, truncate(msg, maxErrorRunes)
	}
	if stdout.overflow {
		return nil, errResultTooBig
	}
	return out, ""
}

func lastLine(b []byte) string {
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	return strings.TrimSpace(lines[len(lines)-1])
}

// capBuffer keeps at most max bytes and notes that more came.
type capBuffer struct {
	buf      bytes.Buffer
	max      int
	overflow bool
}

func (c *capBuffer) Write(p []byte) (int, error) {
	if room := c.max - c.buf.Len(); room > 0 {
		if len(p) > room {
			c.buf.Write(p[:room])
			c.overflow = true
		} else {
			c.buf.Write(p)
		}
	} else if len(p) > 0 {
		c.overflow = true
	}
	return len(p), nil
}

func (c *capBuffer) Bytes() []byte { return c.buf.Bytes() }

// childEnv is this process's environment without the endpoint key's variable: programs never see the key.
func (c *Config) childEnv() []string {
	drop := map[string]bool{}
	for _, n := range c.secretEnvNames() {
		drop[strings.ToUpper(n)] = true
	}
	var out []string
	for _, kv := range os.Environ() {
		name, _, _ := strings.Cut(kv, "=")
		if drop[strings.ToUpper(name)] {
			continue
		}
		out = append(out, kv)
	}
	return out
}

// resolveDir makes a relative working directory relative to the config file.
func (c *Config) resolveDir(dir string) string {
	if dir == "" || filepath.IsAbs(dir) || c.dir == "" {
		if dir == "" {
			return c.dir
		}
		return dir
	}
	return filepath.Join(c.dir, dir)
}
