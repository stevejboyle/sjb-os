// Package upgrade builds, verifies and applies SJB-OS upgrade bundles: a
// signed overlay of appliance files (binaries, units, scripts) installed in
// place, with the replaced files kept so a failed or unwanted upgrade can be
// undone. Config, state and secrets are never part of a bundle.
//
// A bundle file is a tar holding two members:
//
//	bundle.tar.gz  manifest.json + files/<path> for each manifest entry
//	bundle.sig     ed25519 signature over bundle.tar.gz
package upgrade

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
)

// MaxBundleSize bounds what Read accepts, so an upload cannot exhaust memory.
const MaxBundleSize = 256 << 20

// KeyPrefix starts every public key line, so a key file says what it is for.
const KeyPrefix = "sjb-os-upgrade-ed25519"

// File is one manifest entry. Path is relative to the root filesystem.
type File struct {
	Path   string `json:"path"`
	Mode   uint32 `json:"mode"`
	SHA256 string `json:"sha256"`
}

// Manifest describes a bundle.
type Manifest struct {
	Version        string `json:"version"`
	MinFromVersion string `json:"min_from_version,omitempty"`
	Files          []File `json:"files"`
}

// Bundle is a verified bundle (Open, Read). Its files stay in the bundle
// file until Extract unpacks them.
type Bundle struct {
	Manifest Manifest
	KeyName  string // which trusted key signed it
	SHA256   string // of the whole bundle file, as verified
	Unpacked int64  // the files' total size
	src      source
}

// ErrInvalid marks a bundle that fails verification.
var ErrInvalid = errors.New("invalid upgrade bundle")

// allowed lists where a bundle may write. Everything else (config in
// /etc/ngfw, state in /var/lib, accounts, network settings written at first
// boot) belongs to the operator and is never touched.
var allowedPrefixes = []string{
	"usr/local/sbin/",
	"usr/share/sjb-os/",
	"etc/systemd/system/",
	"etc/update-motd.d/",
	"etc/sysctl.d/",
	"etc/ssh/sshd_config.d/",
}

var allowedFiles = map[string]bool{"etc/ngfw-version": true}

// Allowed reports whether a bundle may install p.
func Allowed(p string) bool {
	if p == "" || strings.HasPrefix(p, "/") || path.Clean(p) != p || strings.HasPrefix(p, "..") || strings.Contains(p, "/../") {
		return false
	}
	if allowedFiles[p] {
		return true
	}
	for _, pre := range allowedPrefixes {
		if strings.HasPrefix(p, pre) && len(p) > len(pre) {
			return true
		}
	}
	return false
}

// PublicKey is a trusted signing key.
type PublicKey struct {
	Name string
	Key  ed25519.PublicKey
}

// FormatPublicKey renders a key as one line: "<prefix> <base64> <name>".
func FormatPublicKey(k ed25519.PublicKey, name string) string {
	return fmt.Sprintf("%s %s %s\n", KeyPrefix, base64.StdEncoding.EncodeToString(k), name)
}

// ParsePublicKey reads a line written by FormatPublicKey.
func ParsePublicKey(line string) (PublicKey, error) {
	f := strings.Fields(line)
	if len(f) < 2 || f[0] != KeyPrefix {
		return PublicKey{}, fmt.Errorf("not a %s key", KeyPrefix)
	}
	b, err := base64.StdEncoding.DecodeString(f[1])
	if err != nil || len(b) != ed25519.PublicKeySize {
		return PublicKey{}, fmt.Errorf("bad key data")
	}
	name := "unnamed"
	if len(f) > 2 {
		name = strings.Join(f[2:], " ")
	}
	return PublicKey{Name: name, Key: ed25519.PublicKey(b)}, nil
}

// LoadKeys reads every *.pub file in dir.
func LoadKeys(dir string) ([]PublicKey, error) {
	matches, err := filepath.Glob(filepath.Join(dir, "*.pub"))
	if err != nil {
		return nil, err
	}
	var keys []PublicKey
	for _, m := range matches {
		data, err := os.ReadFile(m)
		if err != nil {
			return nil, err
		}
		for _, line := range strings.Split(string(data), "\n") {
			if strings.TrimSpace(line) == "" || strings.HasPrefix(line, "#") {
				continue
			}
			// A line that isn't a key in today's format (a file left by an
			// older version) adds no trust: skip it.
			if k, err := ParsePublicKey(line); err == nil {
				keys = append(keys, k)
			}
		}
	}
	if len(keys) == 0 {
		return nil, fmt.Errorf("no upgrade signing keys in %s", dir)
	}
	return keys, nil
}

// PrivateKey file format: one line, base64 of the 32-byte seed.

// FormatPrivateKey renders a key's seed.
func FormatPrivateKey(k ed25519.PrivateKey) string {
	return base64.StdEncoding.EncodeToString(k.Seed()) + "\n"
}

// ParsePrivateKey reads a FormatPrivateKey file.
func ParsePrivateKey(data []byte) (ed25519.PrivateKey, error) {
	seed, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(data)))
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, fmt.Errorf("bad private key")
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

// Build packs the files under root (a staged overlay of the appliance
// filesystem) into a signed bundle written to w. Every file must be Allowed.
func Build(w io.Writer, root, version, minFrom string, key ed25519.PrivateKey) (*Manifest, error) {
	if _, err := ParseVersion(version); err != nil {
		return nil, err
	}
	if minFrom != "" {
		if _, err := ParseVersion(minFrom); err != nil {
			return nil, err
		}
	}
	m := &Manifest{Version: version, MinFromVersion: minFrom}
	contents := map[string][]byte{}
	err := filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		rel, _ := filepath.Rel(root, p)
		rel = filepath.ToSlash(rel)
		if !d.Type().IsRegular() {
			return fmt.Errorf("%s: only regular files can go in a bundle", rel)
		}
		if !Allowed(rel) {
			return fmt.Errorf("%s: a bundle may not write there", rel)
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		data, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		sum := sha256.Sum256(data)
		m.Files = append(m.Files, File{Path: rel, Mode: uint32(info.Mode().Perm()), SHA256: hex.EncodeToString(sum[:])})
		contents[rel] = data
		return nil
	})
	if err != nil {
		return nil, err
	}
	if len(m.Files) == 0 {
		return nil, fmt.Errorf("no files under %s", root)
	}
	sort.Slice(m.Files, func(i, j int) bool { return m.Files[i].Path < m.Files[j].Path })

	var inner bytes.Buffer
	gz := gzip.NewWriter(&inner)
	tw := tar.NewWriter(gz)
	mj, _ := json.MarshalIndent(m, "", "  ")
	if err := writeMember(tw, "manifest.json", 0o644, mj); err != nil {
		return nil, err
	}
	for _, f := range m.Files {
		if err := writeMember(tw, "files/"+f.Path, int64(f.Mode), contents[f.Path]); err != nil {
			return nil, err
		}
	}
	if err := tw.Close(); err != nil {
		return nil, err
	}
	if err := gz.Close(); err != nil {
		return nil, err
	}
	sig := ed25519.Sign(key, inner.Bytes())

	outer := tar.NewWriter(w)
	if err := writeMember(outer, "bundle.tar.gz", 0o644, inner.Bytes()); err != nil {
		return nil, err
	}
	if err := writeMember(outer, "bundle.sig", 0o644, sig); err != nil {
		return nil, err
	}
	return m, outer.Close()
}

func writeMember(tw *tar.Writer, name string, mode int64, data []byte) error {
	if err := tw.WriteHeader(&tar.Header{Name: name, Mode: mode, Size: int64(len(data)), Typeflag: tar.TypeReg, Format: tar.FormatUSTAR}); err != nil {
		return err
	}
	_, err := tw.Write(data)
	return err
}
