package connect

// Edge Phase 5 part D: automated key rotation (monorepo docs/architecture/EDGE_PHASE5_SPEC.md section 5).
//
// The platform sends {"type":"rekey","id","key"} on the live connection. The client writes the new key where its
// key came from, answers {"type":"rekey_ack","id"}, and when the platform closes with reason rekey it reconnects at
// once with the new key. Until the new key has been used once (a welcome on a connection made with it), the old key
// is kept as a fallback:
//
//   - key_file: the file holds the new key on its first line and the old key on its second, written atomically
//     (temporary file, fsync, rename). After the first welcome it holds only the key in use.
//   - key in the config file: the key's text in the file is replaced (atomic write); the old key is kept in memory
//     only, so a crash between the rewrite and the first welcome can leave the client with the new key alone.
//   - key_env: nothing can be rewritten; the client does not announce rekey and keys are rotated by hand.

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const (
	closeRekey   = "rekey"
	featureRekey = "rekey"
)

// KeyStore keeps a client's endpoint keys: the keys to try, best first.
type KeyStore interface {
	Load() ([]string, error)
	Save(keys []string) error
	// Where says where the keys are written, for logs.
	Where() string
}

// KeyStore returns where this config's endpoint key can be rewritten, or nil when it cannot (key_env).
func (c *Config) KeyStore() KeyStore {
	switch {
	case c.KeyFile != "":
		return &fileKeyStore{path: c.resolvePath(c.KeyFile), name: c.KeyFile}
	case c.Key != "" && c.path != "":
		return &configKeyStore{path: c.path, current: c.Key}
	}
	return nil
}

// parseKeyLines reads the keys of a key file: one per line, first preferred, blank lines and repeats skipped.
func parseKeyLines(raw []byte) []string {
	var out []string
	seen := map[string]bool{}
	for _, line := range strings.Split(string(raw), "\n") {
		k := strings.TrimSpace(line)
		if k == "" || seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, k)
	}
	return out
}

type fileKeyStore struct{ path, name string }

func (f *fileKeyStore) Load() ([]string, error) {
	b, err := os.ReadFile(f.path)
	if err != nil {
		return nil, err
	}
	return parseKeyLines(b), nil
}

func (f *fileKeyStore) Save(keys []string) error {
	if len(keys) == 0 {
		return errors.New("no key to write")
	}
	return writeKeyFile(f.path, strings.Join(keys, "\n"))
}

func (f *fileKeyStore) Where() string { return "key_file " + f.name }

// configKeyStore rewrites the key inside the config file: the old key's text is replaced by the new one, so the
// rest of the file (layout, order, other settings) stays as the person wrote it.
type configKeyStore struct {
	path    string
	current string
}

func (s *configKeyStore) Load() ([]string, error) { return []string{s.current}, nil }

func (s *configKeyStore) Save(keys []string) error {
	if len(keys) == 0 {
		return errors.New("no key to write")
	}
	next := keys[0]
	if next == s.current {
		return nil
	}
	raw, err := os.ReadFile(s.path)
	if err != nil {
		return err
	}
	old := []byte(`"` + s.current + `"`)
	if n := bytes.Count(raw, old); n != 1 {
		return fmt.Errorf("the config file holds the key %d times; expected once", n)
	}
	out := bytes.Replace(raw, old, []byte(`"`+next+`"`), 1)
	mode := os.FileMode(0o600)
	if st, err := os.Stat(s.path); err == nil {
		mode = st.Mode().Perm()
	}
	if err := writeFileAtomic(s.path, out, mode); err != nil {
		return err
	}
	s.current = next
	return nil
}

func (s *configKeyStore) Where() string { return "the config file" }

// writeFileAtomic writes data to path through a temporary file in the same directory, fsync and a rename.
func writeFileAtomic(path string, data []byte, mode os.FileMode) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".connect-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if err := f.Chmod(mode); err != nil && !isWindows() {
		f.Close()
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// keyEndpoint is the endpoint id inside an endpoint key (are_<endpoint id>_<random>), "" when not shaped like one.
func keyEndpoint(k string) string {
	if checkKey(k) != nil {
		return ""
	}
	rest := strings.TrimPrefix(k, keyPrefix)
	i := strings.LastIndexByte(rest, '_')
	if i <= 0 || i == len(rest)-1 {
		return ""
	}
	return rest[:i]
}

// currentKey is the key the next connection uses.
func (c *Client) currentKey() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.keys[c.keyIdx]
}

// nextKeyAfter401 moves to the next candidate key after a 401. A refused key that was waiting to be confirmed (the
// first of several) is dropped from the store: the platform discarded it.
func (c *Client) nextKeyAfter401() bool {
	c.mu.Lock()
	if c.keyIdx+1 >= len(c.keys) {
		c.mu.Unlock()
		return false
	}
	c.keyIdx++
	rest := append([]string(nil), c.keys[c.keyIdx:]...)
	c.mu.Unlock()
	if c.opts.Keys != nil {
		if err := c.opts.Keys.Save(rest); err != nil {
			c.log.Printf("connect: dropping the refused new key from %s failed: %v", c.opts.Keys.Where(), shortErr(err))
		}
	}
	c.log.Printf("connect: the platform refused the new key; using the previous key")
	return true
}

// confirmKey runs after the first welcome: the key in use is the only one kept.
func (c *Client) confirmKey() {
	c.mu.Lock()
	inUse := c.keys[c.keyIdx]
	changed := len(c.keys) > 1
	c.keys, c.keyIdx = []string{inUse}, 0
	c.mu.Unlock()
	if !changed || c.opts.Keys == nil {
		return
	}
	if err := c.opts.Keys.Save([]string{inUse}); err != nil {
		c.log.Printf("connect: writing the confirmed key to %s failed: %v", c.opts.Keys.Where(), shortErr(err))
		return
	}
	c.log.Printf("connect: key rotation done; the new key is in %s", c.opts.Keys.Where())
}

// onRekey stores the key of a rekey frame and acks it. A key that cannot be stored is not acked: the platform keeps
// the old key working and sends another later. It reports whether the client now waits for the rekey close.
func (c *Client) onRekey(s *session, f inbound) bool {
	if c.opts.Keys == nil || f.ID == "" {
		return false
	}
	cur := c.currentKey()
	if keyEndpoint(f.Key) == "" || keyEndpoint(f.Key) != keyEndpoint(cur) || f.Key == cur {
		c.log.Printf("connect: ignored a rekey frame whose key is not a new key of this endpoint")
		return false
	}
	keys := []string{f.Key, cur}
	if err := c.opts.Keys.Save(keys); err != nil {
		c.log.Printf("connect: the new key could not be written to %s (%v); keeping the current key", c.opts.Keys.Where(), shortErr(err))
		return false
	}
	c.mu.Lock()
	c.keys, c.keyIdx = keys, 0
	c.mu.Unlock()
	if err := s.sendJSON(simpleFrame{V: protocolVersion, Type: "rekey_ack", ID: f.ID}); err != nil {
		c.log.Printf("connect: sending rekey_ack failed: %v", err)
	}
	c.log.Printf("connect: new endpoint key written to %s; reconnecting with it when the platform closes", c.opts.Keys.Where())
	return true
}
