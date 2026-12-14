package cli

// `agentruntime edge profile code`: print the generated device code (an Arduino sketch header or a MicroPython module)
// of one published version of an Edge device profile. The code is made by the server; this command only fetches it.

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"

	"github.com/spf13/cobra"
)

func (a *App) edgeCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "edge",
		Short: "Work with AgentRuntime Edge device profiles",
	}
	profile := &cobra.Command{
		Use:   "profile",
		Short: "Device profiles: what a kind of Edge device can do",
	}
	profile.AddCommand(a.edgeProfileCodeCmd())
	cmd.AddCommand(profile)
	return cmd
}

// parseProfileRef splits "<slug-or-id>@<version>". The version is a positive whole number.
func parseProfileRef(arg string) (id string, version int, err error) {
	i := strings.LastIndex(arg, "@")
	if i < 0 {
		return "", 0, fmt.Errorf("%q has no version: write <slug-or-id>@<version>, for example platform.relay_button@1", arg)
	}
	id, v := strings.TrimSpace(arg[:i]), arg[i+1:]
	if id == "" {
		return "", 0, fmt.Errorf("%q has no profile: write <slug-or-id>@<version>, for example platform.relay_button@1", arg)
	}
	if strings.ContainsAny(id, "/\\") {
		return "", 0, fmt.Errorf("the profile %q is not a profile id or slug", id)
	}
	n, perr := strconv.ParseUint(v, 10, 31)
	if perr != nil || n == 0 {
		return "", 0, fmt.Errorf("the version %q must be a positive whole number", v)
	}
	return id, int(n), nil
}

func (a *App) edgeProfileCodeCmd() *cobra.Command {
	var lang, namespace, output, apiURL string
	cmd := &cobra.Command{
		Use:   "code <slug-or-id>@<version> --lang arduino|micropython",
		Short: "Print the generated device code for a published profile version",
		Long: `Prints the device code the platform generates for one version of a device profile:
an Arduino header (--lang arduino) or a MicroPython module (--lang micropython).

The profile is its id (prf_...) or its slug, followed by @ and the version number.
Only a published or deprecated version has code; a draft is refused with the
server's reason. The code is printed exactly as the server made it; use -o to
write it to a file instead.`,
		Example: `  agentruntime edge profile code platform.relay_button@1 --lang arduino
  agentruntime edge profile code platform.relay_button@1 --lang micropython -o relay_button.py
  agentruntime edge profile code prf_0123456789abcdef@2 --lang arduino --namespace pump -o profile.h`,
		Args: func(_ *cobra.Command, args []string) error {
			if len(args) != 1 {
				return &ExitErr{Code: ExitUsage, Err: errors.New("expected one argument: <slug-or-id>@<version>")}
			}
			return nil
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			id, version, err := parseProfileRef(args[0])
			if err != nil {
				return &ExitErr{Code: ExitUsage, Err: err}
			}
			switch lang {
			case "arduino", "micropython":
			case "":
				return &ExitErr{Code: ExitUsage, Err: errors.New("--lang is required: arduino or micropython")}
			default:
				return &ExitErr{Code: ExitUsage, Err: fmt.Errorf("--lang %q is not supported: use arduino or micropython", lang)}
			}
			ctx, cancel := a.context(cmd)
			defer cancel()
			c, err := a.apiClient(apiURL)
			if err != nil {
				return err
			}
			code, err := c.ProfileCode(ctx, id, version, lang, namespace)
			if err != nil {
				return a.explainAPI(err)
			}
			if output != "" {
				if err := os.WriteFile(output, []byte(code), 0o644); err != nil {
					return &ExitErr{Code: ExitError, Err: fmt.Errorf("could not write %s: %w", output, err)}
				}
				fmt.Fprintf(a.Err, "Wrote %s (%d bytes).\n", output, len(code))
				return nil
			}
			_, err = fmt.Fprint(a.Out, code)
			return err
		},
	}
	f := cmd.Flags()
	f.StringVar(&lang, "lang", "", "language of the code: arduino or micropython (required)")
	f.StringVar(&namespace, "namespace", "", "namespace for the generated names (passed to the server as is)")
	f.StringVarP(&output, "output", "o", "", "write the code to this file (created or replaced) instead of standard output")
	f.StringVar(&apiURL, "api-url", "", apiURLHelp)
	return cmd
}
