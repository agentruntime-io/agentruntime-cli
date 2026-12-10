package connect

import (
	"bytes"
	"context"
	"encoding/json"
	"time"
)

// Desired state (Edge Phase 3, decision D5). The relay sends {"type":"desired","resource":…,"state":{…}} after every
// welcome and on every change. A device with a desired program in the config runs it with the desired state (only
// the keys to set) as JSON on stdin; the state it prints, or else the last reported state with the desired keys set,
// is then reported. Desired states run on the device's command queue goroutine, one at a time with its commands;
// only the latest waiting one runs.
//
// welcome.recheck (decision D3) lists command ids whose answer the platform never received; each id still in a
// device's dedup window is answered again with its stored ack.

// setDesired records the latest desired state for the device and wakes its runner.
func (d *deviceRunner) setDesired(state json.RawMessage) {
	d.mu.Lock()
	d.desired = append(json.RawMessage(nil), state...)
	d.mu.Unlock()
	select {
	case d.desiredReady <- struct{}{}:
	default:
	}
}

// applyDesired runs the device's desired program and reports the state.
func (d *deviceRunner) applyDesired(ctx context.Context, desired json.RawMessage) {
	p := d.dev.Desired
	if p == nil {
		d.c.log.Printf("connect: %s: a desired state arrived, but the config has no desired program; ignored", d.dev.Key)
		return
	}
	start := time.Now()
	out, errCode := d.execProgram(ctx, p.Run, p.Dir, p.Timeout, desired, envResource+"="+d.dev.Key, envDesired+"=1")
	if errCode != "" {
		d.c.log.Printf("connect: %s: the desired state was not applied: %s", d.dev.Key, truncate(errCode, 200))
		return
	}
	var state json.RawMessage
	switch {
	case len(out) > 0 && out[0] == '{' && json.Valid(out):
		state = append(json.RawMessage(nil), out...)
	case len(out) > 0:
		d.c.log.Printf("connect: %s: the desired program printed something that is not a JSON object; reporting the desired keys", d.dev.Key)
		fallthrough
	default:
		state = mergeState(d.c.out.lastState(d.dev.Key), desired)
	}
	d.c.out.setState(d.dev.Key, state)
	d.c.log.Printf("connect: %s: desired state applied in %d ms", d.dev.Key, time.Since(start).Milliseconds())
}

// mergeState is last (a JSON object, or nothing) with every key of desired set.
func mergeState(last, desired json.RawMessage) json.RawMessage {
	m := map[string]json.RawMessage{}
	_ = json.Unmarshal(last, &m)
	var d map[string]json.RawMessage
	_ = json.Unmarshal(desired, &d)
	for k, v := range d {
		m[k] = v
	}
	b, _ := json.Marshal(m)
	return b
}

// onDesired queues a desired frame for its device.
func (c *Client) onDesired(f inbound) {
	d := c.devices[f.Resource]
	st := bytes.TrimSpace(f.State)
	if d == nil || len(st) == 0 || st[0] != '{' {
		c.log.Printf("connect: ignored a desired state for an unknown resource or without a state object")
		return
	}
	d.setDesired(st)
}

// answerRecheck sends the stored ack of every rechecked command id a device still remembers. Ids no device
// remembers get nothing: their outcome stays unknown on the platform.
func (c *Client) answerRecheck(s *session, ids []string) {
	answered := 0
	for _, id := range ids {
		if id == "" {
			continue
		}
		for _, k := range sortedKeys(c.devices) {
			if frame := c.devices[k].stored(id); frame != nil {
				if err := s.send(frame); err == nil {
					answered++
				}
				break
			}
		}
	}
	if len(ids) > 0 {
		c.log.Printf("connect: the platform asked about %d command(s) whose answer it missed; answered %d from memory", len(ids), answered)
	}
}
