package upgrade

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"time"
)

// The release index is what an update server publishes: a small JSON file
// naming the newest release, and a detached ed25519 signature over its exact
// bytes, made with the same release key that signs bundles. The signature
// covers a domain prefix as well, so a bundle signature can never pass as an
// index signature or the other way round.
const (
	// IndexSchema is the format 0.9.17-r01 reads (v1/): no expiry, no
	// sequence. IndexSchemaV2 adds both and is what later versions read
	// (v2/); servers publish both while 0.9.17-r01 appliances exist.
	IndexSchema   = 1
	IndexSchemaV2 = 2
	IndexChannel  = "stable"
	// IndexPath and IndexSigPath are where a schema 1 index lives under a
	// server URL; IndexV2Path and IndexV2SigPath a schema 2 one.
	IndexPath      = "v1/stable.json"
	IndexSigPath   = "v1/stable.json.sig"
	IndexV2Path    = "v2/stable.json"
	IndexV2SigPath = "v2/stable.json.sig"
	// IndexLifetime is how long a v2 index stays valid: re-sign it
	// (sjbpkg index -refresh) before then, release or not.
	IndexLifetime = 90 * 24 * time.Hour
	// MaxClockSkew is how far in the future a publish time may be.
	MaxClockSkew = 24 * time.Hour
	// MaxIndexSize bounds what a client reads of an index or its signature.
	MaxIndexSize = 64 << 10
	indexDomain  = "sjb-os-release-index-v1\n"
)

// Release is one release an index lists.
type Release struct {
	Version        string `json:"version"`
	MinFromVersion string `json:"min_from_version,omitempty"`
	URL            string `json:"url"`
	Size           int64  `json:"size"`
	SHA256         string `json:"sha256"`
	Notes          string `json:"notes,omitempty"`
}

// Index is a release index.
type Index struct {
	Schema    int       `json:"schema"`
	Channel   string    `json:"channel"`
	Published time.Time `json:"published"`
	// Sequence (schema 2) rises with every index the server publishes;
	// appliances never accept a lower one, or a different index under one
	// they have accepted.
	Sequence uint64 `json:"sequence,omitempty"`
	// Expires (schema 2): appliances refuse the index after this.
	// omitzero: omitempty never omits a struct, so a schema 1 index would
	// otherwise carry "expires": "0001-01-01T00:00:00Z".
	Expires time.Time `json:"expires,omitzero"`
	Latest  Release   `json:"latest"`
}

// Check validates an index's contents (not its signature).
func (ix *Index) Check() error {
	switch ix.Schema {
	case IndexSchema:
	case IndexSchemaV2:
		if ix.Sequence == 0 {
			return fmt.Errorf("release index: schema 2 without a sequence number")
		}
		if !ix.Expires.After(ix.Published) {
			return fmt.Errorf("release index: expires %s, not after it was published", ix.Expires.Format(time.RFC3339))
		}
	default:
		return fmt.Errorf("release index: schema %d, want %d or %d", ix.Schema, IndexSchema, IndexSchemaV2)
	}
	if ix.Channel != IndexChannel {
		return fmt.Errorf("release index: channel %q, want %q", ix.Channel, IndexChannel)
	}
	if ix.Published.IsZero() {
		return fmt.Errorf("release index: no published time")
	}
	r := ix.Latest
	if _, err := ParseVersion(r.Version); err != nil {
		return fmt.Errorf("release index: %v", err)
	}
	if r.MinFromVersion != "" {
		if _, err := ParseVersion(r.MinFromVersion); err != nil {
			return fmt.Errorf("release index: min_from_version: %v", err)
		}
	}
	if err := HTTPSURL(r.URL); err != nil {
		return fmt.Errorf("release index: bundle URL: %v", err)
	}
	if r.Size <= 0 || r.Size > MaxBundleSize {
		return fmt.Errorf("release index: bundle size %d outside 1..%d", r.Size, MaxBundleSize)
	}
	if b, err := hex.DecodeString(r.SHA256); err != nil || len(b) != 32 {
		return fmt.Errorf("release index: bad sha256")
	}
	if r.Notes != "" {
		if err := HTTPSURL(r.Notes); err != nil {
			return fmt.Errorf("release index: notes URL: %v", err)
		}
	}
	return nil
}

// HTTPSURL reports whether s is an absolute https URL with a host and no
// user info.
func HTTPSURL(s string) error {
	u, err := url.Parse(s)
	if err != nil {
		return err
	}
	if u.Scheme != "https" {
		return fmt.Errorf("%q is not https", s)
	}
	if u.Host == "" || u.User != nil || u.Opaque != "" {
		return fmt.Errorf("%q: want https://host/...", s)
	}
	return nil
}

// MarshalIndex renders an index the way it is signed and published.
func MarshalIndex(ix *Index) ([]byte, error) {
	if err := ix.Check(); err != nil {
		return nil, err
	}
	b, err := json.MarshalIndent(ix, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

// SignIndex signs index bytes; the result is the .sig file (base64, one
// line).
func SignIndex(data []byte, key ed25519.PrivateKey) []byte {
	sig := ed25519.Sign(key, append([]byte(indexDomain), data...))
	return []byte(base64.StdEncoding.EncodeToString(sig) + "\n")
}

// VerifyIndex checks data against sig with the trusted keys, then parses and
// validates it. It returns the index and the name of the key that signed it.
func VerifyIndex(data, sig []byte, keys []PublicKey) (*Index, string, error) {
	ix, k, err := VerifyIndexKey(data, sig, keys)
	if err != nil {
		return nil, "", err
	}
	return ix, k.Name, nil
}

// KeyFingerprint identifies a signing key (the SHA-256 of its bytes, hex).
func KeyFingerprint(k PublicKey) string {
	sum := sha256.Sum256(k.Key)
	return hex.EncodeToString(sum[:])
}

// VerifyIndexKey is VerifyIndex returning the key itself.
func VerifyIndexKey(data, sig []byte, keys []PublicKey) (*Index, PublicKey, error) {
	ix, signer, err := verifyIndex(data, sig, keys)
	if err != nil {
		return nil, PublicKey{}, err
	}
	for _, k := range keys {
		if k.Name == signer {
			return ix, k, nil
		}
	}
	return nil, PublicKey{}, fmt.Errorf("release index: signer %q not found", signer)
}

func verifyIndex(data, sig []byte, keys []PublicKey) (*Index, string, error) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(sig)))
	if err != nil || len(raw) != ed25519.SignatureSize {
		return nil, "", fmt.Errorf("release index: bad signature file")
	}
	msg := append([]byte(indexDomain), data...)
	signer := ""
	for _, k := range keys {
		if ed25519.Verify(k.Key, msg, raw) {
			signer = k.Name
			break
		}
	}
	// (Two trusted keys never share a name: LoadKeys reads one per line,
	// and the name is what VerifyIndexKey matches on.)
	if signer == "" {
		return nil, "", fmt.Errorf("release index: signature does not match any trusted key")
	}
	// Unknown fields are ignored, so later servers can add some; an
	// incompatible change bumps the schema.
	var ix Index
	if err := json.NewDecoder(bytes.NewReader(data)).Decode(&ix); err != nil {
		return nil, "", fmt.Errorf("release index: %v", err)
	}
	if err := ix.Check(); err != nil {
		return nil, "", err
	}
	return &ix, signer, nil
}

// IndexState is what an appliance remembers of the last v2 index it
// accepted from one server, signed by one key: the replay watermark.
type IndexState struct {
	Sequence  uint64    `json:"sequence"`
	SHA256    string    `json:"sha256"` // of the index bytes
	Published time.Time `json:"published"`
	Accepted  time.Time `json:"accepted"`
}

// CheckFresh applies the freshness and replay rules to a verified v2
// index (data are its bytes) against what was accepted before (zero if
// nothing was), at time now. It returns the state to remember.
func CheckFresh(ix *Index, data []byte, prev IndexState, now time.Time) (IndexState, error) {
	if ix.Schema != IndexSchemaV2 {
		return prev, fmt.Errorf("release index: schema %d has no expiry or sequence; this version needs schema %d (%s)", ix.Schema, IndexSchemaV2, IndexV2Path)
	}
	if !now.Before(ix.Expires) {
		return prev, fmt.Errorf("release index: expired %s (the server hasn't re-signed it, or this is an old copy)", ix.Expires.UTC().Format(time.RFC3339))
	}
	if ix.Published.After(now.Add(MaxClockSkew)) {
		return prev, fmt.Errorf("release index: published %s, more than %s ahead of this appliance's clock", ix.Published.UTC().Format(time.RFC3339), MaxClockSkew)
	}
	sum := sha256.Sum256(data)
	h := hex.EncodeToString(sum[:])
	switch {
	case ix.Sequence < prev.Sequence:
		return prev, fmt.Errorf("release index: sequence %d is older than %d, already accepted from this server; refusing it (a replay?)", ix.Sequence, prev.Sequence)
	case ix.Sequence == prev.Sequence && h != prev.SHA256:
		return prev, fmt.Errorf("release index: sequence %d was already accepted with different contents; refusing it", ix.Sequence)
	case ix.Sequence == prev.Sequence:
		return prev, nil // the same index again
	}
	return IndexState{Sequence: ix.Sequence, SHA256: h, Published: ix.Published, Accepted: now.UTC()}, nil
}
