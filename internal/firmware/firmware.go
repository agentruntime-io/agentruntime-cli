// Package firmware implements the signed over-the-air firmware format of Edge Phase 5 part C: the canonical manifest,
// the ECDSA P-256 signature over it, the signing key id and the .arfw bundle.
//
// The rules are the platform's (control-service internal/edge/firmware.go) and the device library's. The shared test
// vectors in testdata/ota_vectors.json keep the three implementations in agreement; change them together.
package firmware

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	ManifestVersion = 1
	// MaxFirmwareBytes is the largest image.
	MaxFirmwareBytes = 16 << 20
	// MaxSecurityVersion keeps security_version inside a signed 32-bit integer on every device.
	MaxSecurityVersion = 1<<31 - 1
	// MaxPublicKeyPEMBytes is the largest public key PEM the platform accepts.
	MaxPublicKeyPEMBytes = 4096
	// MaxManifestBytes is the largest manifest accepted (a valid one is under 400 bytes).
	MaxManifestBytes = 1024
	// MaxSignatureB64 is the longest base64 signature accepted.
	MaxSignatureB64 = 128
)

// Manifest is a firmware manifest. Field names are the JSON keys.
type Manifest struct {
	V               int    `json:"v"`
	Product         string `json:"product"`
	Target          string `json:"target"`
	Version         string `json:"version"`
	SecurityVersion int64  `json:"security_version"`
	Size            int64  `json:"size"`
	SHA256          string `json:"sha256"`
	KeyID           string `json:"key_id"`
	CreatedAt       string `json:"created_at"`
}

// Refusal codes, the same strings the platform and the device use.
const (
	ErrInvalidManifest = "invalid_manifest"
	ErrNotCanonical    = "not_canonical"
	ErrBadSignature    = "bad_signature"
	ErrUntrustedKey    = "untrusted_key"
	ErrInvalidKey      = "invalid_public_key"
	ErrImageMismatch   = "image_mismatch"
)

// Error is a refusal with a stable code.
type Error struct {
	Code string
	Msg  string
}

func (e *Error) Error() string { return e.Code + ": " + e.Msg }

func newErr(code, format string, args ...any) error {
	return &Error{Code: code, Msg: fmt.Sprintf(format, args...)}
}

// ErrorCode returns the code of an *Error, or "" for any other error.
func ErrorCode(err error) string {
	var fe *Error
	if errors.As(err, &fe) {
		return fe.Code
	}
	return ""
}

var (
	reProduct   = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)
	reTarget    = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,31}$`)
	reVersion   = regexp.MustCompile(`^[0-9A-Za-z][0-9A-Za-z.+_-]{0,63}$`)
	reSHA256    = regexp.MustCompile(`^[0-9a-f]{64}$`)
	reKeyID     = regexp.MustCompile(`^k_[0-9a-f]{16}$`)
	reCreatedAt = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$`)
)

// Validate checks every field of a manifest.
func (m Manifest) Validate() error {
	switch {
	case m.V != ManifestVersion:
		return newErr(ErrInvalidManifest, "v must be %d", ManifestVersion)
	case !reProduct.MatchString(m.Product):
		return newErr(ErrInvalidManifest, "product must be 1-64 characters of [a-z0-9._-], starting with a letter or digit")
	case !reTarget.MatchString(m.Target):
		return newErr(ErrInvalidManifest, "target must be 1-32 characters of [a-z0-9_-], starting with a letter or digit")
	case !reVersion.MatchString(m.Version):
		return newErr(ErrInvalidManifest, "version must be 1-64 characters of [0-9A-Za-z.+_-], starting with a letter or digit")
	case m.SecurityVersion < 0 || m.SecurityVersion > MaxSecurityVersion:
		return newErr(ErrInvalidManifest, "security_version must be 0-%d", MaxSecurityVersion)
	case m.Size < 1 || m.Size > MaxFirmwareBytes:
		return newErr(ErrInvalidManifest, "size must be 1-%d bytes", MaxFirmwareBytes)
	case !reSHA256.MatchString(m.SHA256):
		return newErr(ErrInvalidManifest, "sha256 must be 64 lowercase hex characters")
	case !reKeyID.MatchString(m.KeyID):
		return newErr(ErrInvalidManifest, "key_id must be k_ followed by 16 lowercase hex characters")
	case !reCreatedAt.MatchString(m.CreatedAt):
		return newErr(ErrInvalidManifest, "created_at must be UTC in the form 2006-01-02T15:04:05Z")
	}
	if _, err := time.Parse(time.RFC3339, m.CreatedAt); err != nil {
		return newErr(ErrInvalidManifest, "created_at is not a valid time")
	}
	return nil
}

// Canonical returns the canonical manifest JSON: the nine keys in byte order, no whitespace. It does not validate.
func (m Manifest) Canonical() string {
	var b strings.Builder
	b.WriteString(`{"created_at":"`)
	b.WriteString(m.CreatedAt)
	b.WriteString(`","key_id":"`)
	b.WriteString(m.KeyID)
	b.WriteString(`","product":"`)
	b.WriteString(m.Product)
	b.WriteString(`","security_version":`)
	b.WriteString(strconv.FormatInt(m.SecurityVersion, 10))
	b.WriteString(`,"sha256":"`)
	b.WriteString(m.SHA256)
	b.WriteString(`","size":`)
	b.WriteString(strconv.FormatInt(m.Size, 10))
	b.WriteString(`,"target":"`)
	b.WriteString(m.Target)
	b.WriteString(`","v":`)
	b.WriteString(strconv.Itoa(m.V))
	b.WriteString(`,"version":"`)
	b.WriteString(m.Version)
	b.WriteString(`"}`)
	return b.String()
}

// ParseManifest parses a manifest exactly as signed: it must be valid and byte-for-byte canonical.
func ParseManifest(raw string) (Manifest, error) {
	var m Manifest
	if len(raw) == 0 || len(raw) > MaxManifestBytes {
		return m, newErr(ErrInvalidManifest, "manifest must be 1-%d bytes", MaxManifestBytes)
	}
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&m); err != nil {
		return Manifest{}, newErr(ErrInvalidManifest, "manifest is not a valid manifest object: %v", err)
	}
	if dec.More() {
		return Manifest{}, newErr(ErrInvalidManifest, "manifest has data after the object")
	}
	if err := m.Validate(); err != nil {
		return Manifest{}, err
	}
	if m.Canonical() != raw {
		return Manifest{}, newErr(ErrNotCanonical, "manifest is not in canonical form (sorted keys, no whitespace)")
	}
	return m, nil
}

// PublicKey is a parsed signing public key.
type PublicKey struct {
	ID  string
	PEM string // normalized: one PUBLIC KEY block of the DER SubjectPublicKeyInfo
	Key *ecdsa.PublicKey
}

// KeyID is "k_" + the first 16 hex characters of SHA-256 of the DER SubjectPublicKeyInfo.
func KeyID(spkiDER []byte) string {
	sum := sha256.Sum256(spkiDER)
	return "k_" + hex.EncodeToString(sum[:])[:16]
}

func publicKeyFrom(ec *ecdsa.PublicKey) (*PublicKey, error) {
	if ec.Curve != elliptic.P256() {
		return nil, newErr(ErrInvalidKey, "public key must be ECDSA on P-256")
	}
	der, err := x509.MarshalPKIXPublicKey(ec)
	if err != nil {
		return nil, newErr(ErrInvalidKey, "public key could not be encoded: %v", err)
	}
	return &PublicKey{
		ID:  KeyID(der),
		PEM: string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})),
		Key: ec,
	}, nil
}

// ParsePublicKey reads a PEM PUBLIC KEY that must be ECDSA on P-256.
func ParsePublicKey(pemText string) (*PublicKey, error) {
	if len(pemText) == 0 || len(pemText) > MaxPublicKeyPEMBytes {
		return nil, newErr(ErrInvalidKey, "public key must be a PEM block of at most %d bytes", MaxPublicKeyPEMBytes)
	}
	block, rest := pem.Decode([]byte(strings.TrimSpace(pemText)))
	if block == nil || block.Type != "PUBLIC KEY" {
		return nil, newErr(ErrInvalidKey, "public key must be one PEM block of type PUBLIC KEY")
	}
	if len(strings.TrimSpace(string(rest))) != 0 {
		return nil, newErr(ErrInvalidKey, "public key must be exactly one PEM block")
	}
	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, newErr(ErrInvalidKey, "public key could not be read: %v", err)
	}
	ec, ok := pub.(*ecdsa.PublicKey)
	if !ok {
		return nil, newErr(ErrInvalidKey, "public key must be ECDSA on P-256")
	}
	return publicKeyFrom(ec)
}

// PrivateKey is a parsed signing private key.
type PrivateKey struct {
	Key *ecdsa.PrivateKey
	Pub *PublicKey
}

// GenerateKey makes a new P-256 key.
func GenerateKey() (*PrivateKey, error) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	return wrapPrivate(k)
}

func wrapPrivate(k *ecdsa.PrivateKey) (*PrivateKey, error) {
	pub, err := publicKeyFrom(&k.PublicKey)
	if err != nil {
		return nil, err
	}
	return &PrivateKey{Key: k, Pub: pub}, nil
}

// PEM encodes the private key as PKCS#8.
func (p *PrivateKey) PEM() (string, error) {
	der, err := x509.MarshalPKCS8PrivateKey(p.Key)
	if err != nil {
		return "", err
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})), nil
}

// ErrEncryptedKey is returned for a passphrase-protected private key.
var ErrEncryptedKey = errors.New("the private key is encrypted (passphrase protected), which this command does not support: decrypt a copy first (for example: openssl pkcs8 -in key.pem -out key-plain.pem) and keep it offline")

// ParsePrivateKey reads a PKCS#8 (or SEC1 EC) PEM private key on P-256. An encrypted key is refused.
func ParsePrivateKey(pemText string) (*PrivateKey, error) {
	block, _ := pem.Decode([]byte(strings.TrimSpace(pemText)))
	if block == nil {
		return nil, errors.New("the private key file is not PEM")
	}
	if block.Type == "ENCRYPTED PRIVATE KEY" || block.Headers["Proc-Type"] != "" || block.Headers["DEK-Info"] != "" {
		return nil, ErrEncryptedKey
	}
	var ec *ecdsa.PrivateKey
	switch block.Type {
	case "PRIVATE KEY":
		k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("the private key could not be read: %w", err)
		}
		var ok bool
		if ec, ok = k.(*ecdsa.PrivateKey); !ok {
			return nil, errors.New("the private key must be ECDSA on P-256")
		}
	case "EC PRIVATE KEY":
		k, err := x509.ParseECPrivateKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("the private key could not be read: %w", err)
		}
		ec = k
	default:
		return nil, fmt.Errorf("the file holds a PEM block of type %q, not a private key", block.Type)
	}
	if ec.Curve != elliptic.P256() {
		return nil, errors.New("the private key must be ECDSA on P-256")
	}
	return wrapPrivate(ec)
}

// SHA256Hex is the lowercase hex SHA-256 of data.
func SHA256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// Sign builds the manifest for image, signs its canonical bytes and returns both. createdAt is truncated to whole
// seconds in UTC.
func Sign(key *PrivateKey, product, target, version string, securityVersion int64, image []byte, createdAt time.Time) (Manifest, string, error) {
	m := Manifest{
		V:               ManifestVersion,
		Product:         product,
		Target:          target,
		Version:         version,
		SecurityVersion: securityVersion,
		Size:            int64(len(image)),
		SHA256:          SHA256Hex(image),
		KeyID:           key.Pub.ID,
		CreatedAt:       createdAt.UTC().Truncate(time.Second).Format("2006-01-02T15:04:05Z"),
	}
	if err := m.Validate(); err != nil {
		return Manifest{}, "", err
	}
	digest := sha256.Sum256([]byte(m.Canonical()))
	sig, err := ecdsa.SignASN1(rand.Reader, key.Key, digest[:])
	if err != nil {
		return Manifest{}, "", err
	}
	return m, base64.StdEncoding.EncodeToString(sig), nil
}

// DecodeSignature reads a base64 (standard, padded) DER signature.
func DecodeSignature(sigB64 string) ([]byte, error) {
	if len(sigB64) == 0 || len(sigB64) > MaxSignatureB64 {
		return nil, newErr(ErrBadSignature, "signature must be base64 of at most %d characters", MaxSignatureB64)
	}
	sig, err := base64.StdEncoding.DecodeString(sigB64)
	if err != nil {
		return nil, newErr(ErrBadSignature, "signature is not valid base64")
	}
	return sig, nil
}

// Verify checks, in the platform's order, that the manifest names this key and that the signature over the exact
// manifest bytes is valid. The manifest must already be parsed with ParseManifest.
func Verify(key *PublicKey, manifest string, m Manifest, sigB64 string) error {
	if key == nil || m.KeyID != key.ID {
		return newErr(ErrUntrustedKey, "manifest key_id %s is not this key", m.KeyID)
	}
	sig, err := DecodeSignature(sigB64)
	if err != nil {
		return err
	}
	digest := sha256.Sum256([]byte(manifest))
	if !ecdsa.VerifyASN1(key.Key, digest[:], sig) {
		return newErr(ErrBadSignature, "signature does not match the manifest and key")
	}
	return nil
}

// CheckImage checks that image is the one the manifest describes.
func CheckImage(m Manifest, image []byte) error {
	if int64(len(image)) != m.Size {
		return newErr(ErrImageMismatch, "the image is %d bytes but the manifest says %d", len(image), m.Size)
	}
	if SHA256Hex(image) != m.SHA256 {
		return newErr(ErrImageMismatch, "the image SHA-256 does not match the manifest")
	}
	return nil
}
