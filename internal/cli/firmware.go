package cli

// `agentruntime firmware`: sign firmware images offline and upload them for over-the-air updates of Edge devices
// (monorepo docs/architecture/EDGE_PHASE1_CONTROL_API.md section 13). The private key is only ever read from a file
// (or standard input) on this computer and never leaves it: the platform gets the manifest, the signature, and the image.

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/agentruntime-io/agentruntime-cli/internal/firmware"
)

// EnvFirmwareKeyFile names the file that holds the signing private key, for `firmware sign`.
const EnvFirmwareKeyFile = "AGENTRUNTIME_FIRMWARE_KEY_FILE"

func (a *App) firmwareCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "firmware",
		Short: "Sign firmware and upload it for over-the-air updates of Edge devices",
		Long: `Signed firmware updates for Edge devices.

You sign each image with your own key. The private key stays on your computer;
the platform only stores the public key and checks every upload against it, and
each device checks the signature again before it boots the new image.

  agentruntime firmware keygen --out ./keys
  agentruntime firmware sign --key ./keys/firmware-signing.pem --product pump-ctl \
      --target esp32 --version 1.4.0 --security-version 3 build/pump.bin
  agentruntime firmware upload --register-key ./keys/firmware-signing.pub --key-name "Release key" \
      --manifest manifest.json --sig manifest.sig --image build/pump.bin

Keep the private key offline. Register the .pub file once, here or in the Console.`,
	}
	cmd.AddCommand(a.firmwareKeygenCmd(), a.firmwareSignCmd(), a.firmwareBundleCmd(), a.firmwareUploadCmd())
	return cmd
}

// ---- keygen -----------------------------------------------------------------------------------------------------

func (a *App) firmwareKeygenCmd() *cobra.Command {
	var out string
	var force bool
	cmd := &cobra.Command{
		Use:   "keygen",
		Short: "Make a new firmware signing key (private PEM, 0600, and a .pub to register)",
		Long: `Makes a new ECDSA P-256 signing key. The private key is written as a PKCS#8 PEM file
that only you can read; the public key goes next to it as <name>.pub.

--out is a directory (created if needed; the files are firmware-signing.pem and
firmware-signing.pub in it) or a file name with an extension for the private key. An existing file is never replaced unless you pass --force.`,
		Example: `  agentruntime firmware keygen --out ./keys
  agentruntime firmware keygen --out ./keys/release-2026.pem`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			priv, pub := keygenPaths(out)
			key, err := firmware.GenerateKey()
			if err != nil {
				return err
			}
			privPEM, err := key.PEM()
			if err != nil {
				return err
			}
			if err := firmware.WriteFileAtomic(priv, []byte(privPEM), 0o600, force); err != nil {
				return &ExitErr{Code: ExitError, Err: err}
			}
			if err := firmware.WriteFileAtomic(pub, []byte(key.Pub.PEM), 0o644, force); err != nil {
				return &ExitErr{Code: ExitError, Err: err}
			}
			if a.flags.json {
				return a.emit(map[string]any{"key_id": key.Pub.ID, "private_key": priv, "public_key": pub})
			}
			fmt.Fprintf(a.Out, "Key id:      %s\nPrivate key: %s\nPublic key:  %s\n\n", key.Pub.ID, priv, pub)
			fmt.Fprintln(a.Out, "Keep the private key offline and back it up: anyone who has it can sign firmware that your devices accept.")
			fmt.Fprintf(a.Out, "Register the public key in the Console (Edge, Firmware), or with:\n  agentruntime firmware upload --register-key %s --key-name <name> ...\n", pub)
			return nil
		},
	}
	cmd.Flags().StringVar(&out, "out", ".", "directory, or file name for the private key")
	cmd.Flags().BoolVar(&force, "force", false, "replace existing key files")
	return cmd
}

// keygenPaths turns --out into the private and public key paths.
func keygenPaths(out string) (priv, pub string) {
	if out == "" {
		out = "."
	}
	if st, err := os.Stat(out); (err == nil && st.IsDir()) || (err != nil && filepath.Ext(out) == "") || strings.HasSuffix(out, "/") || strings.HasSuffix(out, string(os.PathSeparator)) {
		out = filepath.Join(out, "firmware-signing.pem")
	}
	base := strings.TrimSuffix(out, filepath.Ext(out))
	if strings.EqualFold(filepath.Ext(out), ".pub") {
		// Never put the private key where the public one would go.
		out = base + ".pem"
	}
	return out, base + ".pub"
}

// ---- sign -------------------------------------------------------------------------------------------------------

// readSigningKey reads the private key from a file path, from standard input ("-") or from the file named by
// AGENTRUNTIME_FIRMWARE_KEY_FILE. A key is never taken as a value on the command line.
func (a *App) readSigningKey(flag string) (*firmware.PrivateKey, error) {
	flag = strings.TrimSpace(flag)
	var raw []byte
	var err error
	switch {
	case strings.HasPrefix(flag, "-----"):
		return nil, errors.New("--key takes the path of a key file (or - for standard input), never the key itself: a key on the command line ends up in shell history and process lists")
	case flag == "-":
		raw, err = io.ReadAll(io.LimitReader(a.In, 16*1024))
		if err != nil {
			return nil, fmt.Errorf("could not read the key from standard input: %w", err)
		}
	case flag != "":
		raw, err = os.ReadFile(flag)
	default:
		p := strings.TrimSpace(os.Getenv(EnvFirmwareKeyFile))
		if p == "" {
			return nil, fmt.Errorf("no signing key: pass --key <private.pem> (or - for standard input), or set %s to the key file path", EnvFirmwareKeyFile)
		}
		raw, err = os.ReadFile(p)
	}
	if err != nil {
		return nil, fmt.Errorf("could not read the signing key: %w", err)
	}
	k, err := firmware.ParsePrivateKey(string(raw))
	if err != nil {
		return nil, err
	}
	return k, nil
}

func (a *App) firmwareSignCmd() *cobra.Command {
	var keyFlag, product, target, version, out, createdAt string
	var secVer int64
	cmd := &cobra.Command{
		Use:   "sign [flags] <image.bin>",
		Short: "Sign a firmware image: writes manifest.json and manifest.sig",
		Long: `Signs a firmware image with your private key. This runs offline: nothing is sent anywhere.

It writes manifest.json (the size, SHA-256 and details of the image, in the exact form
that is signed) and manifest.sig (the signature) next to the image, or next to --out.

The key is a file: --key <private.pem>, --key - to read it from standard input, or
the file named by ` + EnvFirmwareKeyFile + `. A key is never accepted as a value on the
command line. A passphrase-protected key is not supported.

--security-version is the anti-rollback number: a device refuses an image whose number is
lower than the one it runs. Raise it only for fixes you never want to roll back past.`,
		Example: `  agentruntime firmware sign --key keys/firmware-signing.pem --product pump-ctl \
      --target esp32 --version 1.4.0 --security-version 3 build/pump.bin`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			for _, f := range []string{"product", "target", "version", "security-version"} {
				if !cmd.Flags().Changed(f) {
					return &ExitErr{Code: ExitUsage, Err: fmt.Errorf("--%s is required", f)}
				}
			}
			image, err := readImage(args[0])
			if err != nil {
				return &ExitErr{Code: ExitError, Err: err}
			}
			when := a.nowTime()
			if createdAt != "" {
				if when, err = time.Parse(time.RFC3339, createdAt); err != nil {
					return &ExitErr{Code: ExitUsage, Err: errors.New("--created-at must be a time like 2026-12-11T10:00:00Z")}
				}
			}
			key, err := a.readSigningKey(keyFlag)
			if err != nil {
				return &ExitErr{Code: ExitError, Err: err}
			}
			m, sig, err := firmware.Sign(key, product, target, version, secVer, image, when)
			if err != nil {
				return &ExitErr{Code: ExitError, Err: err}
			}
			mPath, sPath := signOutputPaths(out, args[0])
			if err := firmware.WriteFileAtomic(mPath, []byte(m.Canonical()), 0o644, true); err != nil {
				return &ExitErr{Code: ExitError, Err: err}
			}
			if err := firmware.WriteFileAtomic(sPath, []byte(sig), 0o644, true); err != nil {
				return &ExitErr{Code: ExitError, Err: err}
			}
			if a.flags.json {
				return a.emit(map[string]any{"manifest_file": mPath, "sig_file": sPath, "manifest": m, "key_id": m.KeyID})
			}
			fmt.Fprintf(a.Out, "Signed %s %s %s (security version %d, %d bytes) with key %s\nManifest: %s\nSignature: %s\n",
				m.Product, m.Target, m.Version, m.SecurityVersion, m.Size, m.KeyID, mPath, sPath)
			return nil
		},
	}
	f := cmd.Flags()
	f.StringVar(&keyFlag, "key", "", "private key file (PEM), or - for standard input (default: the file named by "+EnvFirmwareKeyFile+")")
	f.StringVar(&product, "product", "", "product name the device reports, for example pump-ctl")
	f.StringVar(&target, "target", "", "chip family, for example esp32, esp32s3")
	f.StringVar(&version, "version", "", "firmware version, for example 1.4.0")
	f.Int64Var(&secVer, "security-version", 0, "anti-rollback number (0 to 2147483647)")
	f.StringVar(&out, "out", "", "manifest file to write (default manifest.json next to the image); the signature goes next to it")
	f.StringVar(&createdAt, "created-at", "", "creation time, RFC 3339 (default now); set it for a reproducible manifest")
	return cmd
}

// signOutputPaths gives the manifest and signature paths for --out and the image path.
func signOutputPaths(out, image string) (manifest, sig string) {
	if out == "" {
		d := filepath.Dir(image)
		return filepath.Join(d, "manifest.json"), filepath.Join(d, "manifest.sig")
	}
	if strings.EqualFold(filepath.Ext(out), ".json") {
		return out, strings.TrimSuffix(out, filepath.Ext(out)) + ".sig"
	}
	return out, out + ".sig"
}

func readImage(path string) ([]byte, error) {
	st, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("cannot read the image: %w", err)
	}
	if st.IsDir() {
		return nil, fmt.Errorf("%s is a directory, not a firmware image", path)
	}
	if st.Size() > firmware.MaxFirmwareBytes {
		return nil, fmt.Errorf("the image is %d bytes; the limit is %d (16 MiB)", st.Size(), firmware.MaxFirmwareBytes)
	}
	return os.ReadFile(path)
}

// ---- bundle and upload --------------------------------------------------------------------------------------------

// readSigned reads a manifest and signature file. A trailing line break (an editor adds one) is dropped: the bytes
// that were signed have none.
func readSigned(manifestPath, sigPath string) (manifest, sig string, err error) {
	m, err := os.ReadFile(manifestPath)
	if err != nil {
		return "", "", fmt.Errorf("cannot read the manifest: %w", err)
	}
	s, err := os.ReadFile(sigPath)
	if err != nil {
		return "", "", fmt.Errorf("cannot read the signature: %w", err)
	}
	if len(m) > firmware.MaxManifestBytes*2 || len(s) > firmware.MaxSignatureB64*2 {
		return "", "", errors.New("the manifest or signature file is far larger than a real one")
	}
	return strings.TrimRight(string(m), "\r\n"), strings.TrimSpace(string(s)), nil
}

func readPub(path string) (*firmware.PublicKey, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("cannot read the public key: %w", err)
	}
	return firmware.ParsePublicKey(string(raw))
}

type signedFlags struct{ manifest, sig, image, pub string }

func (s *signedFlags) add(cmd *cobra.Command) {
	f := cmd.Flags()
	f.StringVar(&s.manifest, "manifest", "", "manifest.json from `firmware sign`")
	f.StringVar(&s.sig, "sig", "", "manifest.sig from `firmware sign`")
	f.StringVar(&s.image, "image", "", "the firmware image that was signed")
	f.StringVar(&s.pub, "pub", "", "public key (.pub): the signature is checked against it")
}

// load reads the three files into a bundle.
func (s signedFlags) load() (firmware.Bundle, error) {
	if s.manifest == "" || s.sig == "" || s.image == "" {
		return firmware.Bundle{}, errors.New("give --manifest, --sig and --image")
	}
	m, sig, err := readSigned(s.manifest, s.sig)
	if err != nil {
		return firmware.Bundle{}, err
	}
	img, err := readImage(s.image)
	if err != nil {
		return firmware.Bundle{}, err
	}
	return firmware.Bundle{Manifest: m, Sig: sig, Image: img}, nil
}

func (a *App) firmwareBundleCmd() *cobra.Command {
	var sf signedFlags
	var out string
	var force bool
	cmd := &cobra.Command{
		Use:   "bundle --manifest manifest.json --sig manifest.sig --image image.bin --out firmware.arfw",
		Short: "Pack a signed image into one .arfw file (checked first)",
		Long: `Packs manifest.json, manifest.sig and the image into one .arfw file that you can hand over
or upload in the Console. The files are checked first: the manifest must be canonical, the
image must be the one it describes, and with --pub the signature must be valid for that key.
With --pub the public key is also stored in the bundle, so the Console can offer to register it.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if out == "" {
				return &ExitErr{Code: ExitUsage, Err: errors.New("--out is required (for example firmware.arfw)")}
			}
			b, err := sf.load()
			if err != nil {
				return &ExitErr{Code: ExitError, Err: err}
			}
			var pub *firmware.PublicKey
			if sf.pub != "" {
				if pub, err = readPub(sf.pub); err != nil {
					return &ExitErr{Code: ExitError, Err: err}
				}
				b.PubPEM = pub.PEM
			}
			m, err := b.Check(pub)
			if err != nil {
				return &ExitErr{Code: ExitError, Err: fmt.Errorf("not bundled: %w", err)}
			}
			created, _ := time.Parse(time.RFC3339, m.CreatedAt)
			raw, err := firmware.BundleBytes(b, created)
			if err != nil {
				return err
			}
			if err := firmware.WriteFileAtomic(out, raw, 0o644, force); err != nil {
				return &ExitErr{Code: ExitError, Err: err}
			}
			if a.flags.json {
				return a.emit(map[string]any{"bundle": out, "manifest": m})
			}
			note := "signature not checked (no --pub)"
			if pub != nil {
				note = "signature checked"
			}
			fmt.Fprintf(a.Out, "Wrote %s: %s %s %s, %d bytes, key %s (%s)\n", out, m.Product, m.Target, m.Version, m.Size, m.KeyID, note)
			return nil
		},
	}
	sf.add(cmd)
	cmd.Flags().StringVar(&out, "out", "", "bundle file to write, ending in .arfw")
	cmd.Flags().BoolVar(&force, "force", false, "replace an existing bundle")
	return cmd
}

var unsafeFileChars = regexp.MustCompile(`[^A-Za-z0-9._-]+`)

func (a *App) firmwareUploadCmd() *cobra.Command {
	var sf signedFlags
	var notes, registerKey, keyName, apiURL string
	cmd := &cobra.Command{
		Use:   "upload <bundle.arfw> | --manifest manifest.json --sig manifest.sig --image image.bin",
		Short: "Upload signed firmware to your workspace (checked locally first)",
		Long: `Uploads a signed image so it can be rolled out to devices. Give a .arfw bundle, or the
three files from ` + "`firmware sign`" + `. They are checked on this computer first; then the image is
uploaded as a workspace file and registered with its manifest and signature. The platform checks
everything again: the manifest, that the signing key is registered in your workspace, the
signature, the size and SHA-256, your storage quota, and that this version is new.

The signing key must be registered once: use --register-key <key.pub> --key-name <name> here,
or add it in the Console. Uploading needs the workspace admin right (edge:write). Prints the
firmware id.`,
		Example: `  agentruntime firmware upload firmware.arfw
  agentruntime firmware upload --manifest manifest.json --sig manifest.sig --image pump.bin \
      --register-key keys/firmware-signing.pub --key-name "Release key" --notes "fixes the pump timeout"`,
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			var b firmware.Bundle
			var err error
			switch {
			case len(args) == 1 && (sf.manifest != "" || sf.sig != "" || sf.image != ""):
				return &ExitErr{Code: ExitUsage, Err: errors.New("give a bundle, or --manifest, --sig and --image, not both")}
			case len(args) == 1:
				b, err = firmware.ReadBundleFile(args[0])
			default:
				b, err = sf.load()
			}
			if err != nil {
				return &ExitErr{Code: ExitError, Err: err}
			}
			// Which public key can check the signature here: --pub, the key to register, or the one in the bundle.
			var pub *firmware.PublicKey
			var regPub *firmware.PublicKey
			if registerKey != "" {
				if regPub, err = readPub(registerKey); err != nil {
					return &ExitErr{Code: ExitError, Err: err}
				}
				pub = regPub
			}
			if sf.pub != "" {
				if pub, err = readPub(sf.pub); err != nil {
					return &ExitErr{Code: ExitError, Err: err}
				}
			} else if pub == nil && b.PubPEM != "" {
				if pub, err = firmware.ParsePublicKey(b.PubPEM); err != nil {
					return &ExitErr{Code: ExitError, Err: fmt.Errorf("the public key in the bundle: %w", err)}
				}
			}
			m, err := b.Check(pub)
			if err != nil {
				return &ExitErr{Code: ExitError, Err: fmt.Errorf("nothing was uploaded: %w", err)}
			}
			if regPub != nil && regPub.ID != m.KeyID {
				return &ExitErr{Code: ExitError, Err: fmt.Errorf("nothing was uploaded: --register-key is key %s but the manifest is signed with %s", regPub.ID, m.KeyID)}
			}
			if regPub != nil && keyName == "" {
				keyName = regPub.ID
			}
			if len(notes) > 2000 {
				return &ExitErr{Code: ExitUsage, Err: errors.New("--notes is too long (2000 characters at most)")}
			}

			ctx, cancel := a.context(cmd)
			defer cancel()
			c, err := a.apiClient(apiURL)
			if err != nil {
				return err
			}
			if regPub != nil {
				k, created, err := c.RegisterSigningKey(ctx, keyName, regPub.PEM)
				if err != nil {
					return a.explainFirmware(err, "")
				}
				if !a.flags.json {
					if created {
						fmt.Fprintf(a.Err, "Registered signing key %s (%s).\n", k.ID, keyName)
					} else {
						fmt.Fprintf(a.Err, "Signing key %s is already registered.\n", k.ID)
					}
				}
			}
			name := unsafeFileChars.ReplaceAllString(fmt.Sprintf("%s-%s-%s.bin", m.Product, m.Target, m.Version), "_")
			fileID, err := c.UploadFile(ctx, name, b.Image)
			if err != nil {
				return a.explainFirmware(err, "")
			}
			fw, err := c.CreateFirmware(ctx, b.Manifest, b.Sig, fileID, notes)
			if err != nil {
				hint := ""
				if regPub == nil {
					hint = "\nIf the key is not registered yet, run again with --register-key <key.pub> --key-name <name>."
				}
				return a.explainFirmware(err, fmt.Sprintf("\nThe image was uploaded as file %s but not registered as firmware.%s", fileID, hint))
			}
			if a.flags.json {
				return a.emit(map[string]any{"firmware": fw})
			}
			fmt.Fprintf(a.Out, "Uploaded firmware %s: %s %s %s (security version %d, %d bytes, key %s)\n",
				fw.ID, m.Product, m.Target, m.Version, m.SecurityVersion, m.Size, m.KeyID)
			return nil
		},
	}
	sf.add(cmd)
	f := cmd.Flags()
	f.StringVar(&notes, "notes", "", "release notes shown in the Console")
	f.StringVar(&registerKey, "register-key", "", "public key file (.pub) to register in your workspace before uploading")
	f.StringVar(&keyName, "key-name", "", "name for the registered key (default: the key id)")
	f.StringVar(&apiURL, "api-url", "", apiURLHelp)
	return cmd
}

// explainFirmware is explainAPI plus the extra sentence for the firmware codes that need more than the server's own.
func (a *App) explainFirmware(err error, extra string) error {
	e := a.explainAPI(err)
	if extra == "" {
		return e
	}
	var ee *ExitErr
	if errors.As(e, &ee) && ee.Err != nil {
		return &ExitErr{Code: ee.Code, Err: fmt.Errorf("%v%s", ee.Err, extra)}
	}
	return e
}
