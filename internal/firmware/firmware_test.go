package firmware

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type vectors struct {
	Image string `json:"image_ascii"`
	Keys  map[string]struct {
		PrivatePEM string `json:"private_pem"`
		PublicPEM  string `json:"public_pem"`
		KeyID      string `json:"key_id"`
	} `json:"keys"`
	Canonical []struct {
		Name      string   `json:"name"`
		Manifest  Manifest `json:"manifest"`
		Canonical string   `json:"canonical"`
	} `json:"canonical"`
	Verify []struct {
		Name     string `json:"name"`
		Key      string `json:"key"`
		Manifest string `json:"manifest"`
		Sig      string `json:"sig"`
		Expect   string `json:"expect"`
	} `json:"verify"`
}

func loadVectors(t *testing.T) vectors {
	t.Helper()
	raw, err := os.ReadFile("testdata/ota_vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v vectors
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	if len(v.Canonical) == 0 || len(v.Verify) == 0 || len(v.Keys) == 0 {
		t.Fatal("vectors are empty")
	}
	return v
}

func TestVectorKeys(t *testing.T) {
	for name, k := range loadVectors(t).Keys {
		pub, err := ParsePublicKey(k.PublicPEM)
		if err != nil {
			t.Fatal(err)
		}
		if pub.ID != k.KeyID || pub.PEM != k.PublicPEM {
			t.Fatalf("key %s: id %s or PEM differs from the vectors", name, pub.ID)
		}
		priv, err := ParsePrivateKey(k.PrivatePEM)
		if err != nil {
			t.Fatal(err)
		}
		if priv.Pub.ID != k.KeyID {
			t.Fatalf("key %s: private key id %s", name, priv.Pub.ID)
		}
	}
}

func TestVectorsCanonical(t *testing.T) {
	for _, c := range loadVectors(t).Canonical {
		if err := c.Manifest.Validate(); err != nil {
			t.Fatalf("%s: %v", c.Name, err)
		}
		if got := c.Manifest.Canonical(); got != c.Canonical {
			t.Fatalf("%s:\n got %s\nwant %s", c.Name, got, c.Canonical)
		}
		m, err := ParseManifest(c.Canonical)
		if err != nil || m != c.Manifest {
			t.Fatalf("%s: round trip %v %+v", c.Name, err, m)
		}
	}
}

func TestVectorsVerify(t *testing.T) {
	v := loadVectors(t)
	for _, c := range v.Verify {
		t.Run(c.Name, func(t *testing.T) {
			key, err := ParsePublicKey(v.Keys[c.Key].PublicPEM)
			if err != nil {
				t.Fatal(err)
			}
			got := "ok"
			m, err := ParseManifest(c.Manifest)
			if err == nil {
				err = Verify(key, c.Manifest, m, c.Sig)
			}
			if err != nil {
				got = ErrorCode(err)
			}
			if got != c.Expect {
				t.Fatalf("got %s (%v), want %s", got, err, c.Expect)
			}
		})
	}
}

func TestSignVerifyRoundTrip(t *testing.T) {
	v := loadVectors(t)
	priv, err := ParsePrivateKey(v.Keys["a"].PrivatePEM)
	if err != nil {
		t.Fatal(err)
	}
	image := []byte(v.Image)
	created := time.Date(2026, 12, 11, 10, 0, 0, 0, time.UTC)
	m, sig, err := Sign(priv, "pump-ctl", "esp32", "1.4.0", 3, image, created)
	if err != nil {
		t.Fatal(err)
	}
	// The vectors' first canonical case is this exact manifest.
	if m != v.Canonical[0].Manifest {
		t.Fatalf("signed manifest differs from the vector: %+v", m)
	}
	if err := Verify(priv.Pub, m.Canonical(), m, sig); err != nil {
		t.Fatal(err)
	}
	// A different key refuses it.
	other, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	if err := Verify(other.Pub, m.Canonical(), m, sig); ErrorCode(err) != ErrUntrustedKey {
		t.Fatalf("other key: %v", err)
	}
	// A changed image is caught.
	if err := CheckImage(m, append([]byte("x"), image...)); ErrorCode(err) != ErrImageMismatch {
		t.Fatalf("image: %v", err)
	}
	if _, _, err := Sign(priv, "Bad Product", "esp32", "1", 0, image, created); ErrorCode(err) != ErrInvalidManifest {
		t.Fatalf("invalid input: %v", err)
	}
	if _, _, err := Sign(priv, "p", "esp32", "1", 0, nil, created); ErrorCode(err) != ErrInvalidManifest {
		t.Fatalf("empty image: %v", err)
	}
}

func TestBundleRoundTrip(t *testing.T) {
	v := loadVectors(t)
	priv, _ := ParsePrivateKey(v.Keys["a"].PrivatePEM)
	image := []byte(v.Image)
	created := time.Date(2026, 12, 11, 10, 0, 0, 0, time.UTC)
	m, sig, err := Sign(priv, "pump-ctl", "esp32", "1.4.0", 3, image, created)
	if err != nil {
		t.Fatal(err)
	}
	for _, withPub := range []bool{false, true} {
		b := Bundle{Manifest: m.Canonical(), Sig: sig, Image: image}
		if withPub {
			b.PubPEM = priv.Pub.PEM
		}
		raw, err := BundleBytes(b, created)
		if err != nil {
			t.Fatal(err)
		}
		if string(raw[257:262]) != "ustar" {
			t.Fatal("not a ustar archive")
		}
		got, err := ReadBundle(bytes.NewReader(raw))
		if err != nil {
			t.Fatal(err)
		}
		if got.Manifest != b.Manifest || got.Sig != b.Sig || !bytes.Equal(got.Image, b.Image) || got.PubPEM != b.PubPEM {
			t.Fatalf("round trip changed the bundle: %+v", got)
		}
		if _, err := got.Check(priv.Pub); err != nil {
			t.Fatal(err)
		}
	}
}

func TestBundleRefusals(t *testing.T) {
	v := loadVectors(t)
	priv, _ := ParsePrivateKey(v.Keys["a"].PrivatePEM)
	image := []byte(v.Image)
	created := time.Date(2026, 12, 11, 10, 0, 0, 0, time.UTC)
	m, sig, _ := Sign(priv, "pump-ctl", "esp32", "1.4.0", 3, image, created)
	good := Bundle{Manifest: m.Canonical(), Sig: sig, Image: image}

	tampered := good
	tampered.Image = []byte("edge-ota test imagX\n")
	if _, err := tampered.Check(priv.Pub); ErrorCode(err) != ErrImageMismatch {
		t.Fatalf("tampered image: %v", err)
	}
	b := good
	b.Sig = sig[:len(sig)-6] + "AAAA=="
	if _, err := b.Check(priv.Pub); ErrorCode(err) != ErrBadSignature {
		t.Fatalf("bad signature: %v", err)
	}
	other, _ := ParsePrivateKey(v.Keys["b"].PrivatePEM)
	if _, err := good.Check(other.Pub); ErrorCode(err) != ErrUntrustedKey {
		t.Fatalf("wrong key: %v", err)
	}
	b = good
	b.Manifest = strings.Replace(good.Manifest, `{"created_at"`, `{ "created_at"`, 1)
	if _, err := b.Check(nil); ErrorCode(err) != ErrNotCanonical {
		t.Fatalf("non canonical: %v", err)
	}
	if _, err := ReadBundle(strings.NewReader("not a tar")); err == nil {
		t.Fatal("garbage accepted")
	}
	// Wrong order is refused.
	var buf bytes.Buffer
	_ = WriteBundle(&buf, good, created)
	raw := buf.Bytes()
	if _, err := ReadBundle(bytes.NewReader(raw[:512])); err == nil {
		t.Fatal("truncated bundle accepted")
	}
}

func TestPrivateKeyRefusals(t *testing.T) {
	if _, err := ParsePrivateKey("-----BEGIN ENCRYPTED PRIVATE KEY-----\nAAAA\n-----END ENCRYPTED PRIVATE KEY-----\n"); err != ErrEncryptedKey {
		t.Fatalf("encrypted: %v", err)
	}
	v := loadVectors(t)
	if _, err := ParsePrivateKey(v.Keys["a"].PublicPEM); err == nil {
		t.Fatal("public key accepted as private")
	}
	if _, err := ParsePrivateKey("garbage"); err == nil {
		t.Fatal("garbage accepted")
	}
}

func TestWriteFileAtomic(t *testing.T) {
	p := filepath.Join(t.TempDir(), "sub", "k.pem")
	if err := WriteFileAtomic(p, []byte("one"), 0o600, false); err != nil {
		t.Fatal(err)
	}
	if err := WriteFileAtomic(p, []byte("two"), 0o600, false); err == nil {
		t.Fatal("overwrite without force")
	}
	if err := WriteFileAtomic(p, []byte("two"), 0o600, true); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(p); string(b) != "two" {
		t.Fatal("not replaced")
	}
}
