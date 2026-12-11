package cli

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
)

// fwAPI stands in for the BFF routes `firmware upload` calls.
type fwAPI struct {
	*httptest.Server
	mu        sync.Mutex
	calls     []string
	bodies    map[string]map[string]any
	put       []byte
	putAuth   string
	fwStatus  int
	fwBody    string
	keyStatus int
}

func newFwAPI(t *testing.T) *fwAPI {
	t.Helper()
	f := &fwAPI{bodies: map[string]map[string]any{}, fwStatus: 201, keyStatus: 201}
	f.fwBody = `{"firmware":{"id":"fw_0123456789abcdef0123","product":"pump-ctl","target":"esp32","version":"1.4.0","file_id":"file-1"}}`
	f.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		f.mu.Lock()
		defer f.mu.Unlock()
		route := r.Method + " " + r.URL.Path
		f.calls = append(f.calls, route)
		var body map[string]any
		_ = json.Unmarshal(raw, &body)
		f.bodies[route] = body
		if route == "PUT /store/blob" {
			f.put, f.putAuth = raw, r.Header.Get("Authorization")
			w.WriteHeader(200)
			return
		}
		if r.Header.Get("Authorization") != "Bearer "+testToken {
			w.WriteHeader(401)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch route {
		case "POST /v1/edge/signing-keys":
			w.WriteHeader(f.keyStatus)
			_, _ = w.Write([]byte(`{"signing_key":{"id":"k_x","name":"n"}}`))
		case "POST /v1/work/files/presign":
			_, _ = w.Write([]byte(`{"fileId":"file-1","storageKey":"tenants/t/files/file-1/x.bin","uploadMode":"presigned_put","uploadUrl":"` + f.URL + `/store/blob","headers":{"Content-Type":"application/octet-stream"}}`))
		case "POST /v1/work/files/confirm":
			w.WriteHeader(201)
			_, _ = w.Write([]byte(`{"id":"file-1"}`))
		case "POST /v1/edge/firmware":
			w.WriteHeader(f.fwStatus)
			_, _ = w.Write([]byte(f.fwBody))
		default:
			w.WriteHeader(404)
		}
	}))
	t.Cleanup(f.Close)
	return f
}

func fwWrite(t *testing.T, dir, name, content string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// signed makes a key and a signed image in a temp dir and returns the paths.
func signed(t *testing.T) (dir, priv, pub, image, manifest, sig string) {
	t.Helper()
	isolate(t)
	dir = t.TempDir()
	keys := filepath.Join(dir, "keys")
	if code, out, errOut := run(t, "", "firmware", "keygen", "--out", keys); code != 0 {
		t.Fatalf("keygen %d %s %s", code, out, errOut)
	}
	priv, pub = filepath.Join(keys, "firmware-signing.pem"), filepath.Join(keys, "firmware-signing.pub")
	image = fwWrite(t, dir, "pump.bin", "edge-ota test image\n")
	code, out, errOut := run(t, "", "firmware", "sign", "--key", priv, "--product", "pump-ctl", "--target", "esp32",
		"--version", "1.4.0", "--security-version", "3", "--created-at", "2026-12-11T10:00:00Z", image)
	if code != 0 {
		t.Fatalf("sign %d %s %s", code, out, errOut)
	}
	return dir, priv, pub, image, filepath.Join(dir, "manifest.json"), filepath.Join(dir, "manifest.sig")
}

func TestFirmwareKeygenSignBundleRoundTrip(t *testing.T) {
	dir, priv, pub, image, manifest, sig := signed(t)
	if runtime.GOOS != "windows" {
		st, _ := os.Stat(priv)
		if st.Mode().Perm() != 0o600 {
			t.Fatalf("private key mode %v", st.Mode().Perm())
		}
	}
	raw, _ := os.ReadFile(manifest)
	if !strings.HasPrefix(string(raw), `{"created_at":"2026-12-11T10:00:00Z","key_id":"k_`) || strings.HasSuffix(string(raw), "\n") {
		t.Fatalf("manifest %q", raw)
	}
	// keygen refuses to overwrite without --force.
	if code, _, errOut := run(t, "", "firmware", "keygen", "--out", filepath.Dir(priv)); code == 0 || !strings.Contains(errOut, "--force") {
		t.Fatalf("overwrite: %d %s", code, errOut)
	}
	if code, _, _ := run(t, "", "firmware", "keygen", "--out", filepath.Dir(priv), "--force"); code != 0 {
		t.Fatal("force failed")
	}
	// The key was replaced: the old signature no longer verifies with the new public key.
	bundle := filepath.Join(dir, "p.arfw")
	if code, out, errOut := run(t, "", "firmware", "bundle", "--manifest", manifest, "--sig", sig, "--image", image, "--pub", pub, "--out", bundle); code == 0 {
		t.Fatalf("bundle with a different key accepted: %s %s", out, errOut)
	}
	// With the matching key it works.
	dir2, _, pub2, image2, manifest2, sig2 := signed(t)
	bundle2 := filepath.Join(dir2, "p.arfw")
	code, out, errOut := run(t, "", "firmware", "bundle", "--manifest", manifest2, "--sig", sig2, "--image", image2, "--pub", pub2, "--out", bundle2)
	if code != 0 || !strings.Contains(out, "signature checked") {
		t.Fatalf("bundle %d %s %s", code, out, errOut)
	}
	// A tampered image is refused.
	fwWrite(t, dir2, "pump.bin", "tampered\n")
	if code, _, errOut := run(t, "", "firmware", "bundle", "--manifest", manifest2, "--sig", sig2, "--image", image2, "--out", filepath.Join(dir2, "x.arfw")); code == 0 || !strings.Contains(errOut, "image_mismatch") {
		t.Fatalf("tampered: %d %s", code, errOut)
	}
}

func TestFirmwareSignKeyHandling(t *testing.T) {
	dir, priv, _, image, _, _ := signed(t)
	pemText, _ := os.ReadFile(priv)
	common := []string{"firmware", "sign", "--product", "pump-ctl", "--target", "esp32", "--version", "1", "--security-version", "0", image}
	// The key itself on the command line is refused.
	if code, _, errOut := run(t, "", "firmware", "sign", "--key", string(pemText), "--product", "p", "--target", "esp32", "--version", "1", "--security-version", "0", image); code == 0 || !strings.Contains(errOut, "never the key itself") {
		t.Fatalf("pem value: %d %s", code, errOut)
	}
	// No key at all.
	t.Setenv(EnvFirmwareKeyFile, "")
	if code, _, errOut := run(t, "", common...); code == 0 || !strings.Contains(errOut, EnvFirmwareKeyFile) {
		t.Fatalf("no key: %d %s", code, errOut)
	}
	// Standard input.
	if code, _, errOut := run(t, string(pemText), append([]string{"firmware", "sign", "--key", "-", "--out", filepath.Join(dir, "m2.json")}, common[2:]...)...); code != 0 {
		t.Fatalf("stdin: %d %s", code, errOut)
	}
	if _, err := os.Stat(filepath.Join(dir, "m2.sig")); err != nil {
		t.Fatal("m2.sig missing")
	}
	// The environment names a file.
	t.Setenv(EnvFirmwareKeyFile, priv)
	if code, _, errOut := run(t, "", common...); code != 0 {
		t.Fatalf("env: %d %s", code, errOut)
	}
	// An encrypted key is refused.
	enc := fwWrite(t, dir, "enc.pem", "-----BEGIN ENCRYPTED PRIVATE KEY-----\nAAAA\n-----END ENCRYPTED PRIVATE KEY-----\n")
	if code, _, errOut := run(t, "", append([]string{"firmware", "sign", "--key", enc}, common[2:]...)...); code == 0 || !strings.Contains(errOut, "encrypted") {
		t.Fatalf("encrypted: %d %s", code, errOut)
	}
	// A missing required flag.
	if code, _, errOut := run(t, "", "firmware", "sign", "--key", priv, "--product", "p", image); code != ExitUsage || !strings.Contains(errOut, "--target is required") {
		t.Fatalf("missing flag: %d %s", code, errOut)
	}
}

func fwRun(t *testing.T, f *fwAPI, args ...string) (int, string, string) {
	t.Helper()
	return run(t, "", append([]string{"--pat", testToken, "firmware", "upload", "--api-url", f.URL}, args...)...)
}

func TestFirmwareUploadFlow(t *testing.T) {
	_, _, pub, image, manifest, sig := signed(t)
	f := newFwAPI(t)
	code, out, errOut := fwRun(t, f, "--manifest", manifest, "--sig", sig, "--image", image, "--register-key", pub, "--key-name", "Release", "--notes", "first")
	if code != 0 || !strings.Contains(out, "fw_0123456789abcdef0123") {
		t.Fatalf("upload %d\n%s\n%s", code, out, errOut)
	}
	want := []string{"POST /v1/edge/signing-keys", "POST /v1/work/files/presign", "PUT /store/blob", "POST /v1/work/files/confirm", "POST /v1/edge/firmware"}
	if strings.Join(f.calls, ",") != strings.Join(want, ",") {
		t.Fatalf("calls %v", f.calls)
	}
	if string(f.put) != "edge-ota test image\n" {
		t.Fatalf("stored bytes %q", f.put)
	}
	if f.putAuth != "" {
		t.Fatal("the access key was sent to the storage address")
	}
	b := f.bodies["POST /v1/edge/firmware"]
	rawM, _ := os.ReadFile(manifest)
	rawS, _ := os.ReadFile(sig)
	if b["manifest"] != string(rawM) || b["sig"] != string(rawS) || b["file_id"] != "file-1" || b["notes"] != "first" {
		t.Fatalf("firmware body %v", b)
	}
	if f.bodies["POST /v1/edge/signing-keys"]["name"] != "Release" {
		t.Fatalf("key body %v", f.bodies["POST /v1/edge/signing-keys"])
	}
}

func TestFirmwareUploadBundleAndLocalRefusals(t *testing.T) {
	dir, _, pub, image, manifest, sig := signed(t)
	f := newFwAPI(t)
	bundle := filepath.Join(dir, "p.arfw")
	if code, out, errOut := run(t, "", "firmware", "bundle", "--manifest", manifest, "--sig", sig, "--image", image, "--pub", pub, "--out", bundle); code != 0 {
		t.Fatalf("bundle %s %s", out, errOut)
	}
	if code, out, errOut := fwRun(t, f, bundle); code != 0 || !strings.Contains(out, "fw_") {
		t.Fatalf("upload bundle %d %s %s", code, out, errOut)
	}
	if f.calls[0] != "POST /v1/work/files/presign" {
		t.Fatalf("a key was registered without --register-key: %v", f.calls)
	}
	// A tampered image never reaches the server.
	n := len(f.calls)
	fwWrite(t, dir, "pump.bin", "tampered\n")
	if code, _, errOut := fwRun(t, f, "--manifest", manifest, "--sig", sig, "--image", image); code == 0 || !strings.Contains(errOut, "nothing was uploaded") {
		t.Fatalf("tampered: %d %s", code, errOut)
	}
	// A different key to register than the one that signed.
	_, _, otherPub, _, _, _ := signed(t)
	fwWrite(t, dir, "pump.bin", "edge-ota test image\n")
	if code, _, errOut := fwRun(t, f, "--manifest", manifest, "--sig", sig, "--image", image, "--register-key", otherPub); code == 0 {
		t.Fatalf("wrong key accepted: %s", errOut)
	}
	if len(f.calls) != n {
		t.Fatalf("calls made for refused uploads: %v", f.calls[n:])
	}
}

func TestFirmwareUploadServerRefusals(t *testing.T) {
	_, _, _, image, manifest, sig := signed(t)
	for code, want := range map[string]string{
		"version_exists": "already uploaded",
		"untrusted_key":  "not registered",
		"image_mismatch": "does not match",
	} {
		f := newFwAPI(t)
		f.fwStatus = 422
		if code == "version_exists" {
			f.fwStatus = 409
		}
		f.fwBody = `{"error":"` + code + `"}`
		c, _, errOut := fwRun(t, f, "--manifest", manifest, "--sig", sig, "--image", image)
		if c == 0 || !strings.Contains(errOut, want) || !strings.Contains(errOut, "uploaded as file file-1 but not registered") {
			t.Fatalf("%s: %d %s", code, c, errOut)
		}
		if code == "untrusted_key" && !strings.Contains(errOut, "--register-key") {
			t.Fatalf("no hint: %s", errOut)
		}
	}
}
