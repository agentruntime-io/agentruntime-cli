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
	errExpired      = "expired"
	errUnknownCmd   = "unknown_command"
	errNotAccepted  = "not_accepted"
	errInvalidArgs  = "invalid_args"
	errBusy         = "busy"
	errTimeout      = "timeout"
	errResultTooBig = "result_too_large"
)

type cmdJob struct {
	id         string
	command    string
	args       json.RawMessage
	ttlMs      *float64
	receivedAt time.Time
	send       func([]byte) error
}

type storedAnswer struct {
	id    string
	frame []byte
}

// deviceRunner runs one device resource's commands one at a time, in arrival order, and remembers the answers to
// the last 32 command ids: a repeated id gets the stored answer and the program does not run again.
type deviceRunner struct {
	c     *Client
	dev   Device
	queue chan cmdJob

	mu      sync.Mutex
	answers [dedupWindow]storedAnswer
	next    int

	// The latest desired state not yet applied (latest wins); desiredReady wakes run.
	desired      json.RawMessage
	desiredReady chan struct{}
}

func newDeviceRunner(c *Client, d Device) *deviceRunner {
	return &deviceRunner{c: c, dev: d, queue: make(chan cmdJob, commandQueue), desiredReady: make(chan struct{}, 1)}
}

func (d *deviceRunner) enqueue(j cmdJob) {
	select {
	case d.queue <- j:
	default:
		d.sendAck(j, ackFrame{V: protocolVersion, Type: "ack", ID: j.id, Status: "failed", Error: errBusy}, false)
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

func (d *deviceRunner) stored(id string) []byte {
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, a := range d.answers {
		if a.id == id && a.frame != nil {
			return a.frame
		}
	}
	return nil
}

func (d *deviceRunner) store(id string, frame []byte) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.answers[d.next] = storedAnswer{id: id, frame: frame}
	d.next = (d.next + 1) % dedupWindow
}

func (d *deviceRunner) sendAck(j cmdJob, a ackFrame, remember bool) {
	frame, err := json.Marshal(a)
	if err == nil && len(frame) > maxFrameBytes {
		a.Result, a.Status, a.Error = nil, "failed", errResultTooBig
		frame, err = json.Marshal(a)
	}
	if err != nil {
		return
	}
	if remember {
		d.store(j.id, frame)
	}
	if err := j.send(frame); err != nil {
		d.c.log.Printf("connect: %s: the answer to command %s was not delivered: %v", d.dev.Key, truncate(j.id, 64), err)
	}
}

// handle answers one command: stored answer for a repeated id, expired past ttl_ms, refused when not accepted or
// not declared, otherwise the configured program runs.
func (d *deviceRunner) handle(ctx context.Context, j cmdJob) {
	if frame := d.stored(j.id); frame != nil {
		if err := j.send(frame); err != nil {
			d.c.log.Printf("connect: %s: the stored answer to %s was not delivered: %v", d.dev.Key, truncate(j.id, 64), err)
		}
		return
	}
	ack := ackFrame{V: protocolVersion, Type: "ack", ID: j.id}
	fail := func(code string) {
		ack.Status, ack.Error = "failed", code
		d.c.log.Printf("connect: %s %s (%s): failed: %s", d.dev.Key, truncate(j.command, 64), truncate(j.id, 64), truncate(code, 200))
		d.sendAck(j, ack, true)
	}
	// ttl_ms is relative to when the command arrived: at least ttl_ms since then means expired (0 always is).
	if j.ttlMs != nil && float64(time.Since(j.receivedAt).Milliseconds()) >= *j.ttlMs {
		fail(errExpired)
		return
	}
	cmd, declared := d.dev.Commands[j.command]
	switch {
	case !declared:
		fail(errUnknownCmd)
		return
	case !d.c.isAccepted(d.dev.Key, j.command):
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
	start := time.Now()
	result, errCode := d.runProgram(ctx, j, cmd, args)
	if errCode != "" {
		fail(errCode)
		return
	}
	ack.Status, ack.Result = "done", result
	d.c.log.Printf("connect: %s %s (%s): done in %d ms", d.dev.Key, truncate(j.command, 64), truncate(j.id, 64), time.Since(start).Milliseconds())
	d.sendAck(j, ack, true)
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
