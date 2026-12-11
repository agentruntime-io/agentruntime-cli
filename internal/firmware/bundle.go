package firmware

import (
	"archive/tar"
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Bundle file names inside a .arfw archive, in the order they are written.
const (
	BundleManifest = "manifest.json"
	BundleSig      = "manifest.sig"
	BundleImage    = "firmware.bin"
	BundlePub      = "signing_key.pub"
)

// Bundle is the content of a .arfw file: an uncompressed POSIX ustar tar.
type Bundle struct {
	Manifest string // the exact signed bytes
	Sig      string // base64, no newline
	Image    []byte
	PubPEM   string // optional signing_key.pub
}

// WriteBundle writes b as a ustar tar. modTime stamps every entry (use the manifest's created_at for a reproducible file).
func WriteBundle(w io.Writer, b Bundle, modTime time.Time) error {
	tw := tar.NewWriter(w)
	entries := []struct {
		name string
		data []byte
	}{
		{BundleManifest, []byte(b.Manifest)},
		{BundleSig, []byte(b.Sig)},
		{BundleImage, b.Image},
	}
	if b.PubPEM != "" {
		entries = append(entries, struct {
			name string
			data []byte
		}{BundlePub, []byte(b.PubPEM)})
	}
	for _, e := range entries {
		h := &tar.Header{Typeflag: tar.TypeReg, Name: e.name, Mode: 0o644, Size: int64(len(e.data)), ModTime: modTime, Format: tar.FormatUSTAR}
		if err := tw.WriteHeader(h); err != nil {
			return err
		}
		if _, err := tw.Write(e.data); err != nil {
			return err
		}
	}
	return tw.Close()
}

// ReadBundle reads a .arfw archive. The entries must be manifest.json, manifest.sig, firmware.bin and optionally
// signing_key.pub, in that order, each within its size limit.
func ReadBundle(r io.Reader) (Bundle, error) {
	var b Bundle
	tr := tar.NewReader(r)
	order := []struct {
		name string
		max  int64
		req  bool
	}{
		{BundleManifest, MaxManifestBytes, true},
		{BundleSig, MaxSignatureB64, true},
		{BundleImage, MaxFirmwareBytes, true},
		{BundlePub, MaxPublicKeyPEMBytes, false},
	}
	for _, want := range order {
		h, err := tr.Next()
		if err == io.EOF {
			if want.req {
				return Bundle{}, fmt.Errorf("the bundle has no %s", want.name)
			}
			break
		}
		if err != nil {
			return Bundle{}, fmt.Errorf("the bundle is not a tar archive: %w", err)
		}
		if h.Name != want.name || h.Typeflag != tar.TypeReg {
			return Bundle{}, fmt.Errorf("the bundle must hold %s, %s, %s (and optionally %s) in that order; found %q where %s was expected",
				BundleManifest, BundleSig, BundleImage, BundlePub, h.Name, want.name)
		}
		if h.Size > want.max {
			return Bundle{}, fmt.Errorf("%s in the bundle is larger than %d bytes", want.name, want.max)
		}
		data, err := io.ReadAll(io.LimitReader(tr, want.max+1))
		if err != nil || int64(len(data)) != h.Size {
			return Bundle{}, fmt.Errorf("%s in the bundle could not be read", want.name)
		}
		switch want.name {
		case BundleManifest:
			b.Manifest = string(data)
		case BundleSig:
			b.Sig = string(data)
		case BundleImage:
			b.Image = data
		case BundlePub:
			b.PubPEM = string(data)
		}
	}
	if _, err := tr.Next(); err != io.EOF {
		return Bundle{}, errors.New("the bundle holds files other than manifest.json, manifest.sig, firmware.bin and signing_key.pub")
	}
	return b, nil
}

// Check verifies a bundle: the manifest is canonical, the image is the one it describes and, when pub is not nil,
// the signature is valid for that key. It returns the parsed manifest.
func (b Bundle) Check(pub *PublicKey) (Manifest, error) {
	m, err := ParseManifest(b.Manifest)
	if err != nil {
		return Manifest{}, err
	}
	if err := CheckImage(m, b.Image); err != nil {
		return Manifest{}, err
	}
	if pub != nil {
		if err := Verify(pub, b.Manifest, m, b.Sig); err != nil {
			return Manifest{}, err
		}
	} else if _, err := DecodeSignature(b.Sig); err != nil {
		return Manifest{}, err
	}
	return m, nil
}

// WriteFileAtomic writes data to path through a temporary file in the same directory and a rename, with the given
// mode, so a crash never leaves half a file (and a private key is never readable by others, even briefly). Without
// overwrite it refuses an existing file.
func WriteFileAtomic(path string, data []byte, mode os.FileMode, overwrite bool) error {
	if !overwrite {
		if _, err := os.Lstat(path); err == nil {
			return fmt.Errorf("%s already exists (use --force to replace it)", path)
		}
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".firmware-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if err := f.Chmod(mode); err != nil && os.PathSeparator != '\\' {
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

// ReadBundleFile reads a .arfw file.
func ReadBundleFile(path string) (Bundle, error) {
	f, err := os.Open(path)
	if err != nil {
		return Bundle{}, err
	}
	defer f.Close()
	return ReadBundle(f)
}

// BundleBytes encodes b.
func BundleBytes(b Bundle, modTime time.Time) ([]byte, error) {
	var buf bytes.Buffer
	if err := WriteBundle(&buf, b, modTime); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// IsBundlePath reports whether p has the .arfw extension.
func IsBundlePath(p string) bool { return strings.HasSuffix(strings.ToLower(p), ".arfw") }
