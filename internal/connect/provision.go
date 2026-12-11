package connect

// Provisioning (Edge Phase 5, docs/architecture/EDGE_PHASE5_SPEC.md section 3): a provisioning key (arp_…) is shared
// by a batch of machines; each trades it once, with its hardware id, for its own endpoint key at
// POST https://<router>/v1/edge/provision. The endpoint key is written to key_file (atomically, 0600) before it is
// used, so a machine that stops halfway provisions again and gets a new key for the same endpoint (the platform
// re-issues one for an endpoint that never connected). Later runs read key_file and never provision again.

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	// DefaultProvisioningKeyEnv is read for the provisioning key when the provisioning block names no source.
	DefaultProvisioningKeyEnv = "AGENTRUNTIME_EDGE_PROVISIONING_KEY"
	provisioningKeyPrefix     = "arp_"
	provisionPath             = "/v1/edge/provision"
	provisionTimeout          = 30 * time.Second
	// machineIDFiles hold the systemd/dbus machine id; the hardware id is an app-specific hash of it.
	machineIDAppKey = "agentruntime-edge-hardware-id"
)

var machineIDFiles = []string{"/etc/machine-id", "/var/lib/dbus/machine-id"}

// ProvisionRefusedError is a definite refusal (bad, used-up or expired key, hardware id not allowed, already
// provisioned): trying again does not help until an admin changes something.
type ProvisionRefusedError struct {
	Status  int
	Code    string
	Message string
}

func (e *ProvisionRefusedError) Error() string {
	hint := ""
	switch e.Code {
	case "already_provisioned":
		hint = " (this machine already has an endpoint; restore its key_file, or ask an admin to allow re-provisioning in the Console)"
	case "enrollment_pending":
		hint = " (an admin must approve this machine in the Console)"
	case "invalid_provisioning_key":
		hint = " (unknown, revoked or expired; ask for a new provisioning key)"
	}
	return fmt.Sprintf("provisioning refused: %d %s: %s%s", e.Status, e.Code, e.Message, hint)
}

// NeedsProvisioning reports whether the config provisions and key_file holds no key yet.
func (c *Config) NeedsProvisioning() bool {
	if c.Provisioning == nil || c.KeyFile == "" {
		return false
	}
	b, err := os.ReadFile(c.resolvePath(c.KeyFile))
	return err != nil || strings.TrimSpace(string(b)) == ""
}

// ProvisioningKeySource says where the provisioning key is read from, without the key.
func (c *Config) ProvisioningKeySource() string {
	if p := c.Provisioning; p != nil && p.KeyFile != "" {
		return "provisioning.key_file " + p.KeyFile
	}
	return "environment variable " + c.provisioningKeyEnv()
}

func (c *Config) provisioningKeyEnv() string {
	if p := c.Provisioning; p != nil && p.KeyEnv != "" {
		return p.KeyEnv
	}
	return DefaultProvisioningKeyEnv
}

// resolveProvisioningKey reads the provisioning key from its source.
func (c *Config) resolveProvisioningKey(getenv func(string) string) (string, error) {
	var k string
	if p := c.Provisioning; p != nil && p.KeyFile != "" {
		b, err := os.ReadFile(c.resolvePath(p.KeyFile))
		if err != nil {
			return "", fmt.Errorf("provisioning.key_file: %w", err)
		}
		k = strings.TrimSpace(string(b))
	} else {
		k = strings.TrimSpace(getenv(c.provisioningKeyEnv()))
		if k == "" {
			return "", fmt.Errorf("no provisioning key: set %s, or provisioning.key_file in the config", c.provisioningKeyEnv())
		}
	}
	if !strings.HasPrefix(k, provisioningKeyPrefix) || len(k) > maxKeyBytes || strings.ContainsAny(k, " \t\r\n") {
		return "", fmt.Errorf("provisioning key from %s: a provisioning key starts with arp_", c.ProvisioningKeySource())
	}
	return k, nil
}

// HardwareID is provisioning.hardware_id, or a hash of the machine id.
func (c *Config) HardwareID(readFile func(string) ([]byte, error)) (string, error) {
	if p := c.Provisioning; p != nil && p.HardwareID != "" {
		return p.HardwareID, nil
	}
	for _, f := range machineIDFiles {
		b, err := readFile(f)
		if err != nil {
			continue
		}
		id := strings.TrimSpace(string(b))
		if id == "" {
			continue
		}
		// Like sd_id128_get_machine_app_specific: the machine id itself is not sent.
		m := hmac.New(sha256.New, []byte(id))
		m.Write([]byte(machineIDAppKey))
		return hex.EncodeToString(m.Sum(nil))[:32], nil
	}
	return "", errors.New("no machine id found (/etc/machine-id); set provisioning.hardware_id in the config")
}

// provisionURL is the connect URL's host with the provision path: wss→https, ws (loopback only)→http.
func provisionURL(connectURL string) (string, error) {
	u, err := url.Parse(connectURL)
	if err != nil {
		return "", err
	}
	scheme := "https"
	if u.Scheme == "ws" {
		scheme = "http"
	}
	return (&url.URL{Scheme: scheme, Host: u.Host, Path: provisionPath}).String(), nil
}

// ProvisionOptions are the inputs of Provision. Zero values mean the defaults.
type ProvisionOptions struct {
	Config   *Config
	Version  string
	Logger   *log.Logger
	Getenv   func(string) string
	ReadFile func(string) ([]byte, error)
	Client   *http.Client
	// Backoff after an outage (no answer, 429, 5xx); spec 3.6 by default.
	Backoff func(failures int) time.Duration
}

type provisionAnswer struct {
	EndpointID string `json:"endpoint_id"`
	Key        string `json:"key"`
	Status     string `json:"status"`
	Name       string `json:"name"`
	Error      string `json:"error"`
	Message    string `json:"message"`
}

// Provision trades the provisioning key for this machine's endpoint key and writes it to key_file. Outages are
// retried with backoff until ctx ends; a definite refusal returns a *ProvisionRefusedError. It returns the endpoint
// key and whether the platform holds the endpoint for an admin's approval.
func Provision(ctx context.Context, o ProvisionOptions) (key string, pending bool, err error) {
	cfg := o.Config
	if cfg == nil || cfg.Provisioning == nil || cfg.KeyFile == "" {
		return "", false, errors.New("the config has no provisioning block with key_file")
	}
	if o.Getenv == nil {
		o.Getenv = os.Getenv
	}
	if o.ReadFile == nil {
		o.ReadFile = os.ReadFile
	}
	if o.Client == nil {
		o.Client = &http.Client{Timeout: provisionTimeout}
	}
	if o.Backoff == nil {
		o.Backoff = backoffDelay
	}
	if o.Logger == nil {
		o.Logger = log.New(io.Discard, "", 0)
	}
	pk, err := cfg.resolveProvisioningKey(o.Getenv)
	if err != nil {
		return "", false, err
	}
	hw, err := cfg.HardwareID(o.ReadFile)
	if err != nil {
		return "", false, err
	}
	target, err := provisionURL(cfg.URL)
	if err != nil {
		return "", false, err
	}
	body, _ := json.Marshal(map[string]string{"hardware_id": hw, "fw": "agentruntime-cli/" + o.Version, "lib": "agentruntime-cli/" + o.Version})
	for failures := 0; ; failures++ {
		if failures > 0 {
			wait := o.Backoff(failures - 1)
			o.Logger.Printf("provisioning again in %s", wait.Round(time.Millisecond))
			select {
			case <-ctx.Done():
				return "", false, ctx.Err()
			case <-time.After(wait):
			}
		}
		o.Logger.Printf("provisioning this machine (hardware id %s) at %s", hw, target)
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(body))
		if err != nil {
			return "", false, err
		}
		req.Header.Set("Authorization", "Bearer "+pk)
		req.Header.Set("Content-Type", "application/json")
		resp, err := o.Client.Do(req)
		if err != nil {
			if ctx.Err() != nil {
				return "", false, ctx.Err()
			}
			o.Logger.Printf("provisioning: no answer: %v", err)
			continue
		}
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
		resp.Body.Close()
		var a provisionAnswer
		_ = json.Unmarshal(raw, &a)
		switch {
		case resp.StatusCode == http.StatusOK || resp.StatusCode == http.StatusCreated:
			if checkKey(a.Key) != nil {
				o.Logger.Printf("provisioning: answer %d without an endpoint key", resp.StatusCode)
				continue
			}
			if err := writeKeyFile(cfg.resolvePath(cfg.KeyFile), a.Key); err != nil {
				// Not stored: not used. Running again gets a new key for the same endpoint.
				return "", false, fmt.Errorf("provisioned, but the key could not be written to key_file: %w", err)
			}
			o.Logger.Printf("provisioned as endpoint %s (%s); key written to %s", a.EndpointID, firstNonEmpty(a.Status, "active"), cfg.KeyFile)
			return a.Key, a.Status == "pending", nil
		case resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500:
			o.Logger.Printf("provisioning: %d %s", resp.StatusCode, firstNonEmpty(a.Error, http.StatusText(resp.StatusCode)))
			if resp.StatusCode == http.StatusTooManyRequests && failures < 5 {
				failures = 5 // at least 30-60 s
			}
			continue
		default:
			return "", false, &ProvisionRefusedError{Status: resp.StatusCode, Code: firstNonEmpty(a.Error, "refused"), Message: a.Message}
		}
	}
}

// writeKeyFile writes the key to path with mode 0600, through a temporary file in the same directory and a rename,
// so a crash never leaves half a key.
func writeKeyFile(path, key string) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".edge-key-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if err := f.Chmod(0o600); err != nil && !isWindows() {
		f.Close()
		return err
	}
	if _, err := f.WriteString(key + "\n"); err != nil {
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

func isWindows() bool { return os.PathSeparator == '\\' }

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}
