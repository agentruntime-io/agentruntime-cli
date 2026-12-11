package connect

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os/exec"
	"strings"
	"time"
)

const (
	maxEventKeyBytes = 256
	maxSourceLine    = maxFrameBytes
	sourceRestartMax = time.Minute
	outcomeQueue     = 256
)

// ---------------------------------------------------------------------------------------------------------------
// Source programs.

// sourceLine is one line a device's source program prints: an event, or a state report.
//
//	{"event":"motion","key":"m-17","payload":{"zone":"door"}}
//	{"state":{"relay":true}}
type sourceLine struct {
	Event   string          `json:"event"`
	Key     string          `json:"key"`
	Payload json.RawMessage `json:"payload"`
	State   json.RawMessage `json:"state"`
}

// runSource runs a device's source program until ctx ends, restarting it with backoff when it exits.
func runSource(ctx context.Context, c *Client, d *deviceRunner) {
	delay := time.Second
	for ctx.Err() == nil {
		start := time.Now()
		err := runSourceOnce(ctx, c, d)
		if ctx.Err() != nil {
			return
		}
		if time.Since(start) > sourceRestartMax {
			delay = time.Second
		}
		if err != nil {
			c.log.Printf("connect: %s: source ended: %v; restarting in %s", d.dev.Key, truncate(err.Error(), 200), delay)
		} else {
			c.log.Printf("connect: %s: source exited; restarting in %s", d.dev.Key, delay)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(delay):
		}
		if delay *= 2; delay > sourceRestartMax {
			delay = sourceRestartMax
		}
	}
}

func runSourceOnce(ctx context.Context, c *Client, d *deviceRunner) error {
	src := d.dev.Source
	p := exec.CommandContext(ctx, src.Run[0], src.Run[1:]...)
	p.Dir = c.cfg.resolveDir(src.Dir)
	p.Env = append(c.cfg.childEnv(), envResource+"="+d.dev.Key)
	p.Stderr = &logWriter{c: c, prefix: "connect: " + d.dev.Key + " source: "}
	p.WaitDelay = childWaitDelay
	out, err := p.StdoutPipe()
	if err != nil {
		return err
	}
	// With outcomes on, each event's emit outcome is written to the program's stdin as one JSON line. A program
	// that does not read them only loses outcomes (the queue drops when full): it is never blocked.
	var outcomes chan []byte
	var stdin io.WriteCloser
	if src.Outcomes {
		if stdin, err = p.StdinPipe(); err != nil {
			return err
		}
	}
	if err := p.Start(); err != nil {
		return err
	}
	if stdin != nil {
		outcomes = make(chan []byte, outcomeQueue)
		done := make(chan struct{})
		defer func() { close(outcomes); <-done }()
		go func() {
			defer close(done)
			defer stdin.Close()
			broken := false
			for line := range outcomes {
				if !broken {
					if _, err := stdin.Write(line); err != nil {
						broken = true
					}
				}
			}
		}()
	}
	sc := bufio.NewScanner(out)
	sc.Buffer(make([]byte, 0, 4096), maxSourceLine)
	for sc.Scan() {
		ans := c.handleSourceLine(d, sc.Bytes())
		if outcomes != nil && ans != nil {
			select {
			case outcomes <- ans:
			default:
			}
		}
	}
	return p.Wait()
}

// emitAnswer is the line a source program with outcomes on reads for each event.
type emitAnswer struct {
	Event   string `json:"event"`
	Key     string `json:"key,omitempty"`
	ID      string `json:"id,omitempty"`
	Outcome string `json:"outcome"`
}

// handleSourceLine takes one line of a source program; for an event it returns the outcome line.
func (c *Client) handleSourceLine(d *deviceRunner, line []byte) []byte {
	line = bytes.TrimSpace(line)
	if len(line) == 0 {
		return nil
	}
	var l sourceLine
	if line[0] != '{' || json.Unmarshal(line, &l) != nil {
		c.log.Printf("connect: %s source: ignored a line that is not a JSON object", d.dev.Key)
		return nil
	}
	switch {
	case l.Event != "":
		ans := emitAnswer{Event: l.Event, Key: l.Key}
		ev, ok := d.dev.Events[l.Event]
		switch {
		case !ok:
			c.log.Printf("connect: %s source: ignored event %q, which the config does not declare", d.dev.Key, truncate(l.Event, 64))
			ans.Outcome = emitNotAccepted
		case len(l.Key) > maxEventKeyBytes:
			c.log.Printf("connect: %s source: ignored an event whose key is over %d bytes", d.dev.Key, maxEventKeyBytes)
			ans.Outcome = emitRejectedSize
		default:
			// Without a key the record id is the platform's dedupe key, so a resend is still dropped there.
			payload := l.Payload
			if absentJSON(payload) {
				payload = json.RawMessage(`{}`)
			}
			ans.Outcome, ans.ID = c.out.emit(kindEvent, d.dev.Key, l.Event, l.Key, payload, eventOptions(ev))
			if !emitOK(ans.Outcome) {
				c.log.Printf("connect: %s source: event %s not kept: %s", d.dev.Key, truncate(l.Event, 64), ans.Outcome)
			}
		}
		b, _ := json.Marshal(ans)
		return append(b, '\n')
	case !absentJSON(l.State):
		if absentJSON(d.dev.StateSchema) {
			c.log.Printf("connect: %s source: ignored a state report; the config declares no state_schema", d.dev.Key)
			return nil
		}
		c.out.setState(&d.dev, l.State)
	default:
		c.log.Printf("connect: %s source: ignored a line with neither event nor state", d.dev.Key)
	}
	return nil
}

// logWriter logs each line a program writes to stderr.
type logWriter struct {
	c      *Client
	prefix string
	buf    []byte
}

func (w *logWriter) Write(p []byte) (int, error) {
	w.buf = append(w.buf, p...)
	for {
		i := bytes.IndexByte(w.buf, '\n')
		if i < 0 {
			if len(w.buf) > 4096 {
				w.c.log.Print(w.prefix + truncate(string(w.buf), 4096))
				w.buf = w.buf[:0]
			}
			return len(p), nil
		}
		if line := strings.TrimSpace(string(w.buf[:i])); line != "" {
			w.c.log.Print(w.prefix + truncate(line, 1000))
		}
		w.buf = w.buf[i+1:]
	}
}
