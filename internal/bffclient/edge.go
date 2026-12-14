package bffclient

// Firmware upload: signing keys, the work-file upload flow and the firmware record (Edge Phase 5 part C, monorepo
// docs/architecture/EDGE_PHASE1_CONTROL_API.md section 13). Nothing here sees a private key: the CLI signs offline
// and sends only the manifest, the signature and the image.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
)

const (
	edgeSigningKeysPath = "/v1/edge/signing-keys"
	edgeFirmwarePath    = "/v1/edge/firmware"
	edgeProfilesPath    = "/v1/edge/profiles"
	// The BFF mounts the work-service file routes under /v1/work (docs/work/WORK_FILE_STORAGE.md).
	workFilesPath = "/v1/work/files"
)

var edgeFallbacks = fallbackSet{
	byCode: map[string]string{
		"invalid_manifest":      "The manifest is not valid.",
		"not_canonical":         "The manifest is not in canonical form (sorted keys, no whitespace). Create it with `agentruntime firmware sign`.",
		"untrusted_key":         "The manifest is signed with a key that is not registered in this workspace. Register the public key first (--register-key, or in the Console).",
		"key_revoked":           "The signing key was revoked in this workspace. Revocation is final: sign with another key.",
		"bad_signature":         "The signature does not match the manifest and the registered key.",
		"image_mismatch":        "The uploaded image does not match the size or SHA-256 in the manifest.",
		"quota_exceeded":        "This workspace has reached its firmware storage limit. Delete firmware that is no longer used.",
		"version_exists":        "This product, target and version is already uploaded. Use a new version number.",
		"invalid_public_key":    "The public key must be one PEM PUBLIC KEY block on P-256.",
		"key_limit":             "This workspace already has 50 signing keys (revoked ones count).",
		"rate_limited":          "Too many requests.",
		"profile_not_published": "Only a published or deprecated version of a profile has code. Publish the version first.",
		"profile_not_found":     "No such profile or version.",
	},
	byStatus: func(status int) string {
		switch status {
		case http.StatusUnauthorized:
			return "The server did not accept the access key (HTTP 401): it may be invalid, expired or revoked. Run `agentruntime login`."
		case http.StatusForbidden:
			return "The access key may not do this (HTTP 403): firmware needs the edge:write right (workspace admin) and file upload."
		case http.StatusNotFound:
			return "The server does not offer this (HTTP 404): check --api-url."
		case http.StatusConflict:
			return "The request conflicts with what is stored (HTTP 409)."
		case http.StatusUnprocessableEntity:
			return "The server refused the request (HTTP 422)."
		}
		return fmt.Sprintf("The server refused the request (HTTP %d).", status)
	},
}

// SigningKey is a registered public key.
type SigningKey struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	PublicKey string `json:"public_key"`
	RevokedAt string `json:"revoked_at,omitempty"`
}

// Firmware is a stored firmware record.
type Firmware struct {
	ID              string `json:"id"`
	Product         string `json:"product"`
	Target          string `json:"target"`
	Version         string `json:"version"`
	SecurityVersion int64  `json:"security_version"`
	Size            int64  `json:"size"`
	SHA256          string `json:"sha256"`
	KeyID           string `json:"key_id"`
	FileID          string `json:"file_id"`
}

func (c *Client) edgeCall(ctx context.Context, method, path string, payload any, out any) (*reply, error) {
	r, err := c.callWith(ctx, edgeFallbacks, method, path, nil, payload)
	if err != nil {
		return nil, err
	}
	if out != nil {
		if err := json.Unmarshal(r.Body, out); err != nil {
			return nil, errors.New("unexpected answer from the server")
		}
	}
	return r, nil
}

// RegisterSigningKey registers a public key. created is false when the same key was already registered.
func (c *Client) RegisterSigningKey(ctx context.Context, name, publicPEM string) (key SigningKey, created bool, err error) {
	var ans struct {
		SigningKey SigningKey `json:"signing_key"`
	}
	r, err := c.edgeCall(ctx, http.MethodPost, edgeSigningKeysPath, map[string]string{"name": name, "public_key": publicPEM}, &ans)
	if err != nil {
		return SigningKey{}, false, err
	}
	return ans.SigningKey, r.Status == http.StatusCreated, nil
}

// CreateFirmware registers an uploaded image with its manifest and signature.
func (c *Client) CreateFirmware(ctx context.Context, manifest, sig, fileID, notes string) (Firmware, error) {
	body := map[string]string{"manifest": manifest, "sig": sig, "file_id": fileID}
	if notes != "" {
		body["notes"] = notes
	}
	var ans struct {
		Firmware Firmware `json:"firmware"`
	}
	if _, err := c.edgeCall(ctx, http.MethodPost, edgeFirmwarePath, body, &ans); err != nil {
		return Firmware{}, err
	}
	if ans.Firmware.ID == "" {
		return Firmware{}, errors.New("unexpected answer from the server (no firmware id)")
	}
	return ans.Firmware, nil
}

// UploadFile stores data as a work file (presign, upload, confirm) and returns the file id.
func (c *Client) UploadFile(ctx context.Context, filename string, data []byte) (string, error) {
	const mime = "application/octet-stream"
	var pre struct {
		FileID     string            `json:"fileId"`
		StorageKey string            `json:"storageKey"`
		UploadURL  string            `json:"uploadUrl"`
		UploadMode string            `json:"uploadMode"`
		Headers    map[string]string `json:"headers"`
		UploadID   string            `json:"uploadId"`
		PartSize   int64             `json:"partSize"`
		Parts      []struct {
			PartNumber int    `json:"partNumber"`
			UploadURL  string `json:"uploadUrl"`
		} `json:"parts"`
	}
	if _, err := c.edgeCall(ctx, http.MethodPost, workFilesPath+"/presign",
		map[string]any{"filename": filename, "mimeType": mime, "sizeBytes": len(data)}, &pre); err != nil {
		return "", err
	}
	if pre.FileID == "" || pre.StorageKey == "" {
		return "", errors.New("unexpected answer from the server (no file id)")
	}
	switch pre.UploadMode {
	case "presigned_put":
		if _, err := c.putExternal(ctx, pre.UploadURL, pre.Headers, mime, data); err != nil {
			return "", err
		}
	case "direct":
		q := url.Values{"storageKey": {pre.StorageKey}}
		u := *c.base
		u.Path += workFilesPath + "/upload"
		u.RawQuery = q.Encode()
		req, err := http.NewRequestWithContext(ctx, http.MethodPut, u.String(), bytes.NewReader(data))
		if err != nil {
			return "", err
		}
		req.Header.Set("Authorization", "Bearer "+c.token)
		req.Header.Set("Content-Type", mime)
		resp, err := c.http.Do(req)
		if err != nil {
			return "", fmt.Errorf("cannot reach the API at %s: %w", c.base.Redacted(), unwrapURLError(err))
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16))
		resp.Body.Close()
		if resp.StatusCode < 200 || resp.StatusCode > 299 {
			return "", apiError(resp.StatusCode, resp.Header, nil, edgeFallbacks)
		}
	case "presigned_multipart":
		if pre.PartSize <= 0 {
			return "", errors.New("unexpected answer from the server (multipart upload without a part size)")
		}
		type part struct {
			PartNumber int    `json:"partNumber"`
			ETag       string `json:"etag"`
		}
		var done []part
		for _, p := range pre.Parts {
			start := int64(p.PartNumber-1) * pre.PartSize
			if start >= int64(len(data)) {
				break
			}
			end := min(start+pre.PartSize, int64(len(data)))
			h, err := c.putExternal(ctx, p.UploadURL, nil, mime, data[start:end])
			if err != nil {
				return "", err
			}
			done = append(done, part{PartNumber: p.PartNumber, ETag: h.Get("ETag")})
		}
		if _, err := c.edgeCall(ctx, http.MethodPost, workFilesPath+"/multipart/complete",
			map[string]any{"storageKey": pre.StorageKey, "uploadId": pre.UploadID, "parts": done}, nil); err != nil {
			return "", err
		}
	default:
		return "", fmt.Errorf("unexpected answer from the server (unknown upload mode %q)", pre.UploadMode)
	}
	if _, err := c.edgeCall(ctx, http.MethodPost, workFilesPath+"/confirm", map[string]any{
		"fileId": pre.FileID, "storageKey": pre.StorageKey, "filename": filename, "mimeType": mime, "sizeBytes": len(data),
	}, nil); err != nil {
		return "", err
	}
	return pre.FileID, nil
}

// putExternal PUTs data to a presigned storage address. The access key is NOT sent there: that address is not the API.
func (c *Client) putExternal(ctx context.Context, address string, headers map[string]string, mime string, data []byte) (http.Header, error) {
	u, err := url.Parse(address)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return nil, errors.New("unexpected answer from the server (the upload address is not a web address)")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, address, bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	for k, v := range headers {
		if strings.EqualFold(k, "Authorization") || strings.EqualFold(k, "Host") || strings.EqualFold(k, "Content-Length") {
			continue
		}
		req.Header.Set(k, v)
	}
	if req.Header.Get("Content-Type") == "" {
		req.Header.Set("Content-Type", mime)
	}
	hc := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, fmt.Errorf("the image could not be uploaded to storage: %w", unwrapURLError(err))
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16))
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return nil, fmt.Errorf("storage refused the image upload (HTTP %d)", resp.StatusCode)
	}
	return resp.Header, nil
}

// ProfileCode returns the generated device code of one published or deprecated version of a device profile, as the
// plain text the server sent. id is a profile id (prf_...) or its slug; lang is "arduino" or "micropython"; namespace is
// optional. The text is returned exactly as received.
func (c *Client) ProfileCode(ctx context.Context, id string, version int, lang, namespace string) (string, error) {
	q := url.Values{"lang": {lang}}
	if namespace != "" {
		q.Set("namespace", namespace)
	}
	// send sets the path on the URL, which escapes it, so the id is passed as it is (the caller refuses a "/").
	r, err := c.callWith(ctx, edgeFallbacks, http.MethodGet, fmt.Sprintf("%s/%s/versions/%d/code", edgeProfilesPath, id, version), q, nil)
	if err != nil {
		return "", err
	}
	return string(r.Body), nil
}
