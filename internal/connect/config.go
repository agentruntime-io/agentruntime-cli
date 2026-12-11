// Package connect implements `agentruntime connect`: one AgentRuntime Edge connection for a computer, so local MCP
// servers and local programs can be used by workflows with no tunnel.
//
// It speaks version 2 of the Edge frames on wss://router.agentruntime.io/v1/edge/connect with the endpoint's own key
// (Authorization: Bearer are_…). Local MCP servers are announced as mcp_server resources: the platform forwards MCP
// calls for them as mcp_request frames, which this package sends to the local URL and answers with mcp_response.
// device resources run configured local programs for their commands, may run a source program whose output
// lines become events and state reports (the Raspberry Pi case), and may run a desired program that applies the
// desired state set in the cloud (Edge Phase 3).
package connect

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

const (
	// DefaultURL is the Edge connect route of the AgentRuntime router.
	DefaultURL = "wss://router.agentruntime.io/v1/edge/connect"
	// DefaultKeyEnv is the environment variable read for the endpoint key when the config names no other source.
	DefaultKeyEnv = "AGENTRUNTIME_EDGE_KEY"

	keyPrefix         = "are_"
	maxKeyBytes       = 512
	maxResources      = 32
	maxCommands       = 32
	maxEvents         = 32
	maxSchemaBytes    = 16 * 1024
	defaultMCPTimeout = 115 * time.Second // the relay gives up on a forwarded call after 120 s
	defaultCmdTimeout = 30 * time.Second
	maxCmdTimeout     = 10 * time.Minute
)

var namePattern = regexp.MustCompile(`^[a-z][a-z0-9_]{0,62}$`)

var hardwareIDPattern = regexp.MustCompile(`^[A-Za-z0-9:_-]{1,64}$`)

// Config is the connect config file (JSON).
type Config struct {
	// URL is the Edge connect route; wss:// always, ws:// only to a loopback host (tests, the conformance server).
	URL string `json:"url,omitempty"`
	// The endpoint key comes from exactly one of: Key (in this file), KeyFile (a file holding only the key) or
	// KeyEnv (an environment variable; AGENTRUNTIME_EDGE_KEY when none of the three is set). Never a flag.
	Key     string `json:"key,omitempty"`
	KeyFile string `json:"key_file,omitempty"`
	KeyEnv  string `json:"key_env,omitempty"`

	// Provisioning (Edge Phase 5): with no endpoint key in key_file yet, trade a provisioning key for this
	// computer's own endpoint key once and write it to key_file (see provision.go).
	Provisioning *Provisioning `json:"provisioning,omitempty"`

	MCPServers []MCPServer `json:"mcp_servers,omitempty"`
	Devices    []Device    `json:"devices,omitempty"`

	// StateDir holds the command journal (journal.json) and the event outbox (outbox.json) that survive restarts
	// (Edge reliability spec, sections 4.3 and 5.2). Default: the key_file's directory, else the config file's.
	// Relative paths resolve against the config file's directory. Two configs must not share one.
	StateDir string `json:"state_dir,omitempty"`
	// JournalSlots is the journal's capacity: 4 to 64 (default 64).
	JournalSlots int `json:"journal_slots,omitempty"`
	// OutboxRAM and OutboxPersistent are the event outbox capacities in records (default 256 each, at most 4096).
	OutboxRAM        int `json:"outbox_ram,omitempty"`
	OutboxPersistent int `json:"outbox_persistent,omitempty"`

	dir  string // the config file's directory: relative key_file and command dirs resolve against it
	path string // the config file itself (a key in it is rewritten on rotation)
}

// Provisioning names the provisioning key (arp_…, one key for a batch of machines) and this machine's hardware id.
// The provisioning key comes from KeyEnv (AGENTRUNTIME_EDGE_PROVISIONING_KEY by default) or KeyFile, never a flag.
type Provisioning struct {
	KeyEnv  string `json:"key_env,omitempty"`
	KeyFile string `json:"key_file,omitempty"`
	// HardwareID identifies this machine to the platform (1-64 characters [A-Za-z0-9:_-]). Default: derived from
	// /etc/machine-id (an app-specific hash, so the machine id itself is not sent).
	HardwareID string `json:"hardware_id,omitempty"`
}

// MCPServer is a local MCP server exposed as an mcp_server resource.
type MCPServer struct {
	Key  string `json:"key"`
	Name string `json:"name,omitempty"`
	// URL is the local streamable-HTTP MCP endpoint, for example http://127.0.0.1:8000/mcp.
	URL string `json:"url"`
	// Headers are sent to the local server on every request: its own credentials, never the platform's. HeadersEnv
	// maps a header name to an environment variable holding its value, so a secret need not sit in this file.
	Headers    map[string]string `json:"headers,omitempty"`
	HeadersEnv map[string]string `json:"headers_env,omitempty"`
	Timeout    Duration          `json:"timeout,omitempty"`
}

// Device is a device resource whose commands run local programs.
type Device struct {
	Key         string             `json:"key"`
	Name        string             `json:"name,omitempty"`
	Commands    map[string]Command `json:"commands,omitempty"`
	Events      map[string]Event   `json:"events,omitempty"`
	StateSchema json.RawMessage    `json:"state_schema,omitempty"`
	// Source is an optional long-running program; each line it prints is one event or state report (see source.go).
	Source *Program `json:"source,omitempty"`
	// Desired is an optional program that applies the desired state set in the cloud (see desired.go).
	Desired *DesiredProgram `json:"desired,omitempty"`
	// Resolver is an optional program run once, when connect starts, for each journal-tracked command of this
	// device that was running when connect last stopped (it reads interrupted). It gets {"id","command","seq"} on
	// stdin, may look at the hardware, and prints {"status":"done"|"failed","result":{…},"error":"…"}: that verdict
	// is recorded and reported. Nothing printed, or a non-zero exit, means it cannot tell (Edge reliability spec,
	// section 4.6).
	Resolver *DesiredProgram `json:"resolver,omitempty"`
	// StateHistory sends every changed state as a history record through the outbox: off (default), ram or
	// persistent (Edge reliability spec, section 6.2).
	StateHistory string `json:"state_history,omitempty"`
}

// DesiredProgram applies a desired state: it gets the desired state (only the keys to set) as JSON on stdin and
// prints the device's state afterwards as a JSON object, or nothing (the last reported state with the desired keys
// set is reported). A non-zero exit means it was not applied.
type DesiredProgram struct {
	Run     []string `json:"run"`
	Dir     string   `json:"dir,omitempty"`
	Timeout Duration `json:"timeout,omitempty"`
}

// Command is one device command and the program that runs it.
type Command struct {
	Description string          `json:"description,omitempty"`
	Class       string          `json:"class,omitempty"` // read_only, undoable or final (default)
	InputSchema json.RawMessage `json:"input_schema,omitempty"`
	// Run is the program and its arguments, run without a shell. The command's args arrive as JSON on stdin; a JSON
	// object on stdout is the result. A non-zero exit fails the command.
	Run     []string `json:"run"`
	Dir     string   `json:"dir,omitempty"`
	Timeout Duration `json:"timeout,omitempty"`

	// Delivery policy (Edge reliability spec, section 3): a preset (online_only, queue_until_expiry, desired_state,
	// confirmed; default by class) and stricter overrides. Passed to the platform in the capability document.
	Delivery       string `json:"delivery,omitempty"`
	MaxQueueS      *int   `json:"max_queue_s,omitempty"`
	Tracking       string `json:"tracking,omitempty"`
	Retry          string `json:"retry,omitempty"`
	MaxTriggerAgeS *int   `json:"max_trigger_age_s,omitempty"`
}

// Event is one declared event.
type Event struct {
	Description   string          `json:"description,omitempty"`
	PayloadSchema json.RawMessage `json:"payload_schema,omitempty"`
	// Durability is ram (default: kept in memory until the platform acknowledges it) or persistent (kept in
	// outbox.json, so it survives a restart). Fallback ram lets a persistent event stay in memory when it cannot be
	// written. Overflow (drop_oldest, the default, or drop_newest) says what a full outbox does; MaxAgeS drops an
	// event that waited longer.
	Durability string `json:"durability,omitempty"`
	Fallback   string `json:"fallback,omitempty"`
	Overflow   string `json:"overflow,omitempty"`
	MaxAgeS    *int   `json:"max_age_s,omitempty"`
}

// Program is a program run without a shell.
type Program struct {
	Run []string `json:"run"`
	Dir string   `json:"dir,omitempty"`
	// Outcomes (source programs only): write each event's emit outcome as one JSON line to the program's stdin,
	// {"event":…,"key":…,"id":…,"outcome":"persisted"} (see source.go).
	Outcomes bool `json:"outcomes,omitempty"`
}

// Duration reads "30s"-style strings (or a number of seconds) from JSON.
type Duration time.Duration

func (d *Duration) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err == nil {
		v, err := time.ParseDuration(s)
		if err != nil {
			return fmt.Errorf("duration %q: %w", s, err)
		}
		*d = Duration(v)
		return nil
	}
	var n float64
	if err := json.Unmarshal(b, &n); err != nil {
		return errors.New(`duration must be a string like "30s" or a number of seconds`)
	}
	*d = Duration(time.Duration(n * float64(time.Second)))
	return nil
}

func (d Duration) MarshalJSON() ([]byte, error) { return json.Marshal(time.Duration(d).String()) }

// DefaultConfigPath is <user config dir>/agentruntime/connect.json.
func DefaultConfigPath() (string, error) {
	dir, err := os.UserConfigDir()
	if err != nil {
		home, herr := os.UserHomeDir()
		if herr != nil {
			return "", fmt.Errorf("cannot locate the config dir: %w", err)
		}
		dir = filepath.Join(home, ".config")
	}
	return filepath.Join(dir, "agentruntime", "connect.json"), nil
}

// LoadConfig reads and checks a config file.
func LoadConfig(path string) (*Config, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	cfg, err := ParseConfig(raw)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if abs, err := filepath.Abs(path); err == nil {
		cfg.dir = filepath.Dir(abs)
		cfg.path = abs
	}
	return cfg, nil
}

// ParseConfig decodes a config (unknown fields refused) and checks it.
func ParseConfig(raw []byte) (*Config, error) {
	var cfg Config
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return nil, fmt.Errorf("not a valid connect config: %s", strings.TrimPrefix(err.Error(), "json: "))
	}
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

func (c *Config) validate() error {
	var problems []string
	add := func(format string, args ...any) { problems = append(problems, fmt.Sprintf(format, args...)) }

	if c.URL == "" {
		c.URL = DefaultURL
	}
	if err := checkConnectURL(c.URL); err != nil {
		add("url: %v", err)
	}
	sources := 0
	for _, s := range []string{c.Key, c.KeyFile, c.KeyEnv} {
		if s != "" {
			sources++
		}
	}
	if sources > 1 {
		add("set only one of key, key_file and key_env")
	}
	if c.Key != "" {
		if err := checkKey(c.Key); err != nil {
			add("key: %v", err)
		}
	}
	if p := c.Provisioning; p != nil {
		if c.KeyFile == "" {
			add("provisioning needs key_file: the endpoint key it gets is written there")
		}
		if p.KeyEnv != "" && p.KeyFile != "" {
			add("provisioning: set only one of key_env and key_file")
		}
		if p.HardwareID != "" && !hardwareIDPattern.MatchString(p.HardwareID) {
			add("provisioning.hardware_id must be 1-64 characters of [A-Za-z0-9:_-]")
		}
	}
	if c.JournalSlots != 0 && (c.JournalSlots < minJournalSlots || c.JournalSlots > maxJournalSlots) {
		add("journal_slots must be %d to %d", minJournalSlots, maxJournalSlots)
	}
	if c.OutboxRAM < 0 || c.OutboxRAM > maxOutboxRecords || c.OutboxPersistent < 0 || c.OutboxPersistent > maxOutboxRecords {
		add("outbox_ram and outbox_persistent must be 0 to %d", maxOutboxRecords)
	}
	if len(c.MCPServers)+len(c.Devices) == 0 {
		add("declare at least one entry in mcp_servers or devices")
	}
	if n := len(c.MCPServers) + len(c.Devices); n > maxResources {
		add("at most %d resources (mcp_servers plus devices), got %d", maxResources, n)
	}
	seen := map[string]bool{}
	checkKeyName := func(where, key string) {
		switch {
		case !namePattern.MatchString(key):
			add("%s.key %q must match %s", where, key, namePattern)
		case seen[key]:
			add("%s.key %q is used twice", where, key)
		}
		seen[key] = true
	}
	for i := range c.MCPServers {
		m := &c.MCPServers[i]
		where := fmt.Sprintf("mcp_servers[%d]", i)
		checkKeyName(where, m.Key)
		u, err := url.Parse(m.URL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			add("%s.url must be an http or https URL", where)
		}
		for h := range m.Headers {
			if strings.TrimSpace(h) == "" {
				add("%s.headers: empty header name", where)
			}
		}
		for h, env := range m.HeadersEnv {
			if strings.TrimSpace(h) == "" || strings.TrimSpace(env) == "" {
				add("%s.headers_env: header and variable names must not be empty", where)
			}
		}
		if m.Timeout < 0 {
			add("%s.timeout must not be negative", where)
		}
	}
	for i := range c.Devices {
		d := &c.Devices[i]
		where := fmt.Sprintf("devices[%d]", i)
		checkKeyName(where, d.Key)
		if len(d.Commands) > maxCommands {
			add("%s: at most %d commands", where, maxCommands)
		}
		if len(d.Events) > maxEvents {
			add("%s: at most %d events", where, maxEvents)
		}
		for _, name := range sortedKeys(d.Commands) {
			cmd := d.Commands[name]
			cw := where + ".commands." + name
			if !namePattern.MatchString(name) {
				add("%s: command name must match %s", cw, namePattern)
			}
			switch strings.ToLower(strings.TrimSpace(cmd.Class)) {
			case "", "read_only", "undoable", "final":
			default:
				add("%s.class must be read_only, undoable or final", cw)
			}
			if len(cmd.Run) == 0 || strings.TrimSpace(cmd.Run[0]) == "" {
				add("%s.run must name a program", cw)
			}
			if !absentJSON(cmd.InputSchema) {
				if err := checkSchema(cmd.InputSchema); err != nil {
					add("%s.input_schema: %v", cw, err)
				}
			}
			if cmd.Timeout < 0 || time.Duration(cmd.Timeout) > maxCmdTimeout {
				add("%s.timeout must be between 0 and %s", cw, maxCmdTimeout)
			}
			if !oneOf(cmd.Delivery, "", "online_only", "queue_until_expiry", "desired_state", "confirmed") {
				add("%s.delivery must be online_only, queue_until_expiry, desired_state or confirmed", cw)
			}
			if q := cmd.MaxQueueS; q != nil && (*q < 0 || *q > 86400 || (cmd.Delivery == "online_only" && *q != 0)) {
				add("%s.max_queue_s must be 0 to 86400 (0 with online_only)", cw)
			}
			if !oneOf(cmd.Tracking, "", "journal", "volatile") {
				add("%s.tracking must be journal or volatile", cw)
			}
			if !oneOf(cmd.Retry, "", "never", "proven_not_executed", "idempotent") {
				add("%s.retry must be never, proven_not_executed or idempotent", cw)
			}
			if a := cmd.MaxTriggerAgeS; a != nil && (*a < 1 || *a > 86400) {
				add("%s.max_trigger_age_s must be 1 to 86400", cw)
			}
		}
		for _, name := range sortedKeys(d.Events) {
			if !namePattern.MatchString(name) {
				add("%s.events.%s: event name must match %s", where, name, namePattern)
			}
			ev := d.Events[name]
			if !absentJSON(ev.PayloadSchema) {
				if err := checkSchema(ev.PayloadSchema); err != nil {
					add("%s.events.%s.payload_schema: %v", where, name, err)
				}
			}
			if !oneOf(ev.Durability, "", "ram", "persistent") {
				add("%s.events.%s.durability must be ram or persistent", where, name)
			}
			if !oneOf(ev.Fallback, "", "none", "ram") || (ev.Fallback == "ram" && ev.Durability != "persistent") {
				add("%s.events.%s.fallback must be none, or ram for a persistent event", where, name)
			}
			if !oneOf(ev.Overflow, "", "drop_oldest", "drop_newest") {
				add("%s.events.%s.overflow must be drop_oldest or drop_newest", where, name)
			}
			if a := ev.MaxAgeS; a != nil && (*a < 1 || *a > 604800) {
				add("%s.events.%s.max_age_s must be 1 to 604800", where, name)
			}
		}
		if !oneOf(d.StateHistory, "", "off", "ram", "persistent") {
			add("%s.state_history must be off, ram or persistent", where)
		}
		if !absentJSON(d.StateSchema) {
			if err := checkSchema(d.StateSchema); err != nil {
				add("%s.state_schema: %v", where, err)
			}
		}
		if d.Source != nil && (len(d.Source.Run) == 0 || strings.TrimSpace(d.Source.Run[0]) == "") {
			add("%s.source.run must name a program", where)
		}
		if d.Source != nil && len(d.Events) == 0 && absentJSON(d.StateSchema) {
			add("%s.source: declare events or a state_schema for the source to report", where)
		}
		if d.Desired != nil {
			if len(d.Desired.Run) == 0 || strings.TrimSpace(d.Desired.Run[0]) == "" {
				add("%s.desired.run must name a program", where)
			}
			if absentJSON(d.StateSchema) {
				add("%s.desired: declare a state_schema (the desired state is checked against it)", where)
			}
			if d.Desired.Timeout < 0 || time.Duration(d.Desired.Timeout) > maxCmdTimeout {
				add("%s.desired.timeout must be between 0 and %s", where, maxCmdTimeout)
			}
		}
		if r := d.Resolver; r != nil && (len(r.Run) == 0 || strings.TrimSpace(r.Run[0]) == "" || r.Timeout < 0 || time.Duration(r.Timeout) > maxCmdTimeout) {
			add("%s.resolver.run must name a program; its timeout at most %s", where, maxCmdTimeout)
		}
	}
	if len(problems) == 0 {
		if doc, err := c.CapabilityDocument(); err != nil {
			add("capability document: %v", err)
		} else if len(doc) > maxHelloCapsBytes {
			add("the capability document is %d bytes; the hello frame allows about %d", len(doc), maxHelloCapsBytes)
		}
	}
	if len(problems) > 0 {
		return errors.New(strings.Join(problems, "; "))
	}
	return nil
}

func checkSchema(raw json.RawMessage) error {
	if len(raw) > maxSchemaBytes {
		return fmt.Errorf("at most %d bytes", maxSchemaBytes)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		return errors.New("must be a JSON object")
	}
	return nil
}

// checkConnectURL allows wss:// anywhere and ws:// only to a loopback host, so the key never crosses a network in
// the clear.
func checkConnectURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return errors.New("must be a ws:// or wss:// URL")
	}
	if u.User != nil {
		return errors.New("must not carry credentials")
	}
	if u.RawQuery != "" {
		return errors.New("must not have a query string (the key goes only in the Authorization header)")
	}
	switch u.Scheme {
	case "wss":
		return nil
	case "ws":
		if isLoopbackHost(u.Hostname()) {
			return nil
		}
		return errors.New("ws:// is allowed only to localhost; use wss://")
	}
	return errors.New("must be a ws:// or wss:// URL")
}

func isLoopbackHost(h string) bool {
	if strings.EqualFold(h, "localhost") {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

func checkKey(k string) error {
	if !strings.HasPrefix(k, keyPrefix) {
		return errors.New("an endpoint key starts with are_")
	}
	if len(k) > maxKeyBytes || strings.ContainsAny(k, " \t\r\n") {
		return errors.New("not a valid endpoint key")
	}
	return nil
}

// KeySource says where the key is read from, without the key itself (for logs and --check).
func (c *Config) KeySource() string {
	switch {
	case c.Key != "":
		return "the config file"
	case c.KeyFile != "":
		return "key_file " + c.KeyFile
	default:
		return "environment variable " + c.keyEnv()
	}
}

func (c *Config) keyEnv() string {
	if c.KeyEnv != "" {
		return c.KeyEnv
	}
	return DefaultKeyEnv
}

// ResolveKey reads the endpoint key from its source.
func (c *Config) ResolveKey(getenv func(string) string) (string, error) {
	var k string
	switch {
	case c.Key != "":
		k = c.Key
	case c.KeyFile != "":
		p := c.KeyFile
		if !filepath.IsAbs(p) && c.dir != "" {
			p = filepath.Join(c.dir, p)
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return "", fmt.Errorf("key_file: %w", err)
		}
		// During a key rotation the file holds the new key on its first line and the old one on the next (rekey.go).
		if keys := parseKeyLines(b); len(keys) > 0 {
			k = keys[0]
		}
	default:
		k = strings.TrimSpace(getenv(c.keyEnv()))
		if k == "" {
			return "", fmt.Errorf("no endpoint key: set %s, or key_file or key in the config", c.keyEnv())
		}
	}
	if err := checkKey(k); err != nil {
		return "", fmt.Errorf("endpoint key from %s: %v", c.KeySource(), err)
	}
	return k, nil
}

// secretEnvNames are environment variables removed from the environment of the programs this package starts: the
// endpoint key must not reach them.
func (c *Config) secretEnvNames() []string {
	names := []string{DefaultKeyEnv, DefaultProvisioningKeyEnv}
	if c.KeyEnv != "" && c.KeyEnv != DefaultKeyEnv {
		names = append(names, c.KeyEnv)
	}
	if p := c.Provisioning; p != nil && p.KeyEnv != "" && p.KeyEnv != DefaultProvisioningKeyEnv {
		names = append(names, p.KeyEnv)
	}
	return names
}

// resolvePath resolves a path from the config against the config file's directory.
func (c *Config) resolvePath(p string) string {
	if p != "" && !filepath.IsAbs(p) && c.dir != "" {
		return filepath.Join(c.dir, p)
	}
	return p
}

// ---------------------------------------------------------------------------------------------------------------
// Capability document (Edge Phase 1, the part a hello carries).

type capDocument struct {
	Resources []capResource `json:"resources"`
}

type capResource struct {
	Key          string                `json:"key"`
	ResourceType string                `json:"resource_type"`
	Name         string                `json:"name,omitempty"`
	Commands     map[string]capCommand `json:"commands,omitempty"`
	Events       map[string]capEvent   `json:"events,omitempty"`
	StateSchema  json.RawMessage       `json:"state_schema,omitempty"`
	StateHistory string                `json:"state_history,omitempty"`
	MCPURL       string                `json:"mcp_url,omitempty"`
}

type capCommand struct {
	Description    string          `json:"description,omitempty"`
	Class          string          `json:"class"`
	InputSchema    json.RawMessage `json:"input_schema"`
	Delivery       string          `json:"delivery,omitempty"`
	MaxQueueS      *int            `json:"max_queue_s,omitempty"`
	Tracking       string          `json:"tracking,omitempty"`
	Retry          string          `json:"retry,omitempty"`
	MaxTriggerAgeS *int            `json:"max_trigger_age_s,omitempty"`
}

type capEvent struct {
	Description   string          `json:"description,omitempty"`
	PayloadSchema json.RawMessage `json:"payload_schema,omitempty"`
	Durability    string          `json:"durability,omitempty"`
	Fallback      string          `json:"fallback,omitempty"`
	Overflow      string          `json:"overflow,omitempty"`
	MaxAgeS       *int            `json:"max_age_s,omitempty"`
}

// maxHelloCapsBytes leaves room for the rest of the hello frame inside the 64 KB frame limit.
const maxHelloCapsBytes = maxFrameBytes - 1024

// CapabilityDocument is the document sent in hello: mcp_server resources first, then devices, in config order.
// An mcp_url carries only scheme, host and path: never userinfo or a query string, which may hold local secrets.
func (c *Config) CapabilityDocument() ([]byte, error) {
	doc := capDocument{Resources: []capResource{}}
	for _, m := range c.MCPServers {
		doc.Resources = append(doc.Resources, capResource{Key: m.Key, ResourceType: "mcp_server", Name: m.Name, MCPURL: publicMCPURL(m.URL)})
	}
	for _, d := range c.Devices {
		r := capResource{Key: d.Key, ResourceType: "device", Name: d.Name, StateSchema: d.StateSchema, StateHistory: d.StateHistory}
		if len(d.Commands) > 0 {
			r.Commands = map[string]capCommand{}
			for name, cmd := range d.Commands {
				class := strings.ToLower(strings.TrimSpace(cmd.Class))
				if class == "" {
					class = "final"
				}
				schema := cmd.InputSchema
				if absentJSON(schema) {
					schema = json.RawMessage(`{"type":"object","additionalProperties":false}`)
				}
				r.Commands[name] = capCommand{Description: cmd.Description, Class: class, InputSchema: schema, Delivery: cmd.Delivery,
					MaxQueueS: cmd.MaxQueueS, Tracking: cmd.Tracking, Retry: cmd.Retry, MaxTriggerAgeS: cmd.MaxTriggerAgeS}
			}
		}
		if len(d.Events) > 0 {
			r.Events = map[string]capEvent{}
			for name, ev := range d.Events {
				r.Events[name] = capEvent{Description: ev.Description, PayloadSchema: ev.PayloadSchema, Durability: ev.Durability,
					Fallback: ev.Fallback, Overflow: ev.Overflow, MaxAgeS: ev.MaxAgeS}
			}
		}
		doc.Resources = append(doc.Resources, r)
	}
	return json.Marshal(doc)
}

func oneOf(v string, allowed ...string) bool {
	for _, a := range allowed {
		if v == a {
			return true
		}
	}
	return false
}

// StateDirPath is where the journal and the outbox are kept, or "" when there is no such place (a config that was
// not loaded from a file and names no absolute state_dir): the client then runs without them.
func (c *Config) StateDirPath() string {
	if c.StateDir != "" {
		p := c.resolvePath(c.StateDir)
		if filepath.IsAbs(p) {
			return p
		}
		return ""
	}
	if c.KeyFile != "" {
		if p := c.resolvePath(c.KeyFile); filepath.IsAbs(p) {
			return filepath.Dir(p)
		}
	}
	return c.dir
}

func publicMCPURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return raw
	}
	return (&url.URL{Scheme: u.Scheme, Host: u.Host, Path: u.Path}).String()
}

func absentJSON(raw json.RawMessage) bool {
	t := strings.TrimSpace(string(raw))
	return t == "" || t == "null"
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
