package cli

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"

	"github.com/spf13/cobra"

	"github.com/agentruntime-io/agentruntime-cli/internal/connect"
	"github.com/agentruntime-io/agentruntime-cli/internal/render"
	"github.com/agentruntime-io/agentruntime-cli/internal/version"
)

func (a *App) connectCmd() *cobra.Command {
	var cfgPath, codec string
	var heartbeat int
	var check, verbose bool
	cmd := &cobra.Command{
		Use:   "connect",
		Short: "Connect this computer to AgentRuntime Edge: local MCP servers and programs for workflows, no tunnel",
		Long: `connect keeps one outbound AgentRuntime Edge connection for this computer, with an
endpoint key made in the Console (Devices) or with the Platform MCP edge_* tools.

Workflows can then use:
  - local MCP servers (mcp_servers): calls arrive over the connection and are sent to
    the local URL; nothing listens on the internet and no tunnel is needed
  - device commands (devices): each command runs a local program, without a shell,
    with its arguments as JSON on stdin; a JSON object on stdout is the result
  - device events and state: an optional source program prints one JSON line per
    event ({"event":"motion","key":"m-1","payload":{}}) or state ({"state":{...}})
  - desired state: an optional desired program gets the state set in the cloud (only
    the keys to set) as JSON on stdin, applies it, and prints the device's state as a
    JSON object (or nothing: the desired keys are reported); needs a state_schema

The key never goes on the command line. The config names its source: key_env (an
environment variable, AGENTRUNTIME_EDGE_KEY by default), key_file, or key.

Config (JSON), default ` + "`<user config dir>/agentruntime/connect.json`" + `:

  {
    "key_env": "AGENTRUNTIME_EDGE_KEY",
    "mcp_servers": [
      {"key": "files", "name": "Local files", "url": "http://127.0.0.1:8000/mcp",
       "headers_env": {"Authorization": "LOCAL_MCP_AUTH"}}
    ],
    "devices": [
      {"key": "pi", "name": "Raspberry Pi",
       "commands": {"set_led": {"class": "undoable",
         "input_schema": {"type": "object", "properties": {"on": {"type": "boolean"}}, "required": ["on"]},
         "run": ["python3", "led.py"], "timeout": "10s"}},
       "events": {"motion": {}},
       "state_schema": {"type": "object", "properties": {"led": {"type": "boolean"}}},
       "source": {"run": ["python3", "watch_motion.py"]},
       "desired": {"run": ["python3", "apply_state.py"], "timeout": "10s"}}
    ]
  }

Many machines from one key (provisioning): add a "provisioning" block and a key_file.
With no key in key_file yet, connect sends the provisioning key (arp_…, from
AGENTRUNTIME_EDGE_PROVISIONING_KEY or provisioning.key_env / provisioning.key_file)
and this machine's hardware id (provisioning.hardware_id, default a hash of
/etc/machine-id) to the router once, writes the endpoint key it gets to key_file
(mode 0600) and connects with it; later runs just read key_file:

  {"key_file": "edge.key", "provisioning": {}, "devices": [...]}

Reliability (Edge protocol v2): journal.json (the command journal: a repeated command
never runs twice, even after a restart) and outbox.json (events declared
"durability": "persistent" wait there until the platform acknowledges them) are kept in
state_dir, by default the key_file's directory or the config file's. "outcomes": true on
the source writes each event's outcome (persisted, buffered_volatile, rejected_capacity,
...) as a JSON line to the source program's stdin.

Frames: --codec json (the default) sends readable JSON text frames, which helps when
you debug a local MCP server. --codec compact sends the same frames in a small binary
form, far fewer bytes on a metered or slow link. The platform picks the form from the
first frame, so no setting is needed on its side. Command ids look different in compact
mode (a short hex key instead of cmd_...), so do not switch codecs while a state
directory still holds a journal you need to match against the platform's records.

Keep-alive: connect pings the platform when it has received nothing for H seconds, and
reconnects (with the usual backoff) when nothing arrives for H + 30 seconds. The platform
does not ping. --heartbeat asks for H; 0, the default, lets the platform decide (120 s by
default, 30-240 s allowed); the value the platform answers is the one used.

Only what the platform accepts (shown on connect) is usable; new or loosened commands
wait for approval in the Console. Reconnects with backoff; stops when the key is revoked.`,
		Example: `  agentruntime connect --check                 # check the config, print the capability document
  agentruntime connect                         # connect with the default config
  agentruntime connect --config ./edge.json -v
  agentruntime connect --codec compact --heartbeat 60   # binary frames, ping after 60 s of silence
  AGENTRUNTIME_EDGE_PROVISIONING_KEY=arp_… agentruntime connect   # first run of a provisioned machine`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if cfgPath == "" {
				p, err := connect.DefaultConfigPath()
				if err != nil {
					return &ExitErr{Code: ExitUsage, Err: err}
				}
				cfgPath = p
			}
			cfg, err := connect.LoadConfig(cfgPath)
			if err != nil {
				return &ExitErr{Code: ExitUsage, Err: err}
			}
			if check {
				doc, err := cfg.CapabilityDocument()
				if err != nil {
					return &ExitErr{Code: ExitUsage, Err: err}
				}
				fmt.Fprintf(a.Err, "config %s is valid; %d MCP server(s), %d device(s); the key is read from %s\n",
					cfgPath, len(cfg.MCPServers), len(cfg.Devices), cfg.KeySource())
				return render.JSON(a.Out, rawJSON(doc))
			}
			base := cmd.Context()
			if base == nil {
				base = context.Background()
			}
			// No --timeout here: connect runs until stopped.
			ctx, stop := signal.NotifyContext(base, os.Interrupt, syscall.SIGTERM)
			defer stop()
			logger := log.New(a.Err, "", log.LstdFlags)
			if cfg.NeedsProvisioning() {
				// Edge Phase 5: no endpoint key in key_file yet; trade the provisioning key for one, once.
				_, pending, err := connect.Provision(ctx, connect.ProvisionOptions{Config: cfg, Version: version.Version, Logger: logger})
				var refused *connect.ProvisionRefusedError
				if errors.As(err, &refused) {
					return &ExitErr{Code: ExitError, Err: err}
				}
				if err != nil {
					return err
				}
				if pending {
					logger.Printf("this machine waits for an admin's approval in the Console; connecting keeps retrying until then")
				}
			}
			if codec != connect.CodecJSON && codec != connect.CodecCompact {
				return &ExitErr{Code: ExitUsage, Err: fmt.Errorf("--codec must be json or compact, not %q", codec)}
			}
			if heartbeat < 0 || heartbeat > 3600 {
				return &ExitErr{Code: ExitUsage, Err: errors.New("--heartbeat must be 0 (the platform decides) or 1-3600 seconds")}
			}
			key, err := cfg.ResolveKey(os.Getenv)
			if err != nil {
				return &ExitErr{Code: ExitUsage, Err: err}
			}
			err = connect.Run(ctx, connect.Options{
				Config:     cfg,
				Key:        key,
				Keys:       cfg.KeyStore(),
				Version:    version.Version,
				Logger:     logger,
				Verbose:    verbose,
				Codec:      codec,
				HeartbeatS: heartbeat,
			})
			if errors.Is(err, connect.ErrRevoked) {
				return &ExitErr{Code: ExitError, Err: err}
			}
			return err
		},
	}
	cmd.Flags().StringVarP(&cfgPath, "config", "c", "", "connect config file (default <user config dir>/agentruntime/connect.json)")
	cmd.Flags().BoolVar(&check, "check", false, "check the config and print the capability document, without connecting")
	cmd.Flags().StringVar(&codec, "codec", connect.CodecJSON, "frame encoding: json (readable text) or compact (small binary frames)")
	cmd.Flags().IntVar(&heartbeat, "heartbeat", 0, "seconds of silence before connect pings the platform (0 = the platform decides, 120 by default)")
	cmd.Flags().BoolVarP(&verbose, "verbose", "v", false, "log every frame type (never payloads or the key)")
	return cmd
}

// rawJSON prints pre-encoded JSON through render.JSON.
type rawJSON []byte

func (r rawJSON) MarshalJSON() ([]byte, error) { return r, nil }
