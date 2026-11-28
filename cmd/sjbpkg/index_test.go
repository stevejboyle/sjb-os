package main

import (
	"crypto/ed25519"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stevejboyle/sjb-os/internal/upgrade"
)

func TestIndexWritesBothSchemasAndRefreshes(t *testing.T) {
	dir := t.TempDir()
	pub, priv, _ := ed25519.GenerateKey(nil)
	keyFile := filepath.Join(dir, "k")
	os.WriteFile(keyFile, []byte(upgrade.FormatPrivateKey(priv)), 0o600)
	stage := filepath.Join(dir, "stage")
	os.MkdirAll(filepath.Join(stage, "etc"), 0o755)
	os.WriteFile(filepath.Join(stage, "etc/ngfw-version"), []byte("0.9.17-r02\n"), 0o644)
	bundle := filepath.Join(dir, "b.upgrade")
	f, _ := os.Create(bundle)
	if _, err := upgrade.Build(f, stage, "0.9.17-r02", "", priv); err != nil {
		t.Fatal(err)
	}
	f.Close()
	out := filepath.Join(dir, "site")
	keys := []upgrade.PublicKey{{Name: "k", Key: pub}}
	read := func(path, sig string) *upgrade.Index {
		t.Helper()
		d, _ := os.ReadFile(filepath.Join(out, path))
		s, _ := os.ReadFile(filepath.Join(out, sig))
		ix, _, err := upgrade.VerifyIndex(d, s, keys)
		if err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		return ix
	}
	args := []string{"-bundle", bundle, "-url", "https://example.com/b.upgrade", "-key", keyFile, "-o", out}
	if err := index(args); err != nil {
		t.Fatal(err)
	}
	v1, v2 := read(upgrade.IndexPath, upgrade.IndexSigPath), read(upgrade.IndexV2Path, upgrade.IndexV2SigPath)
	if v1.Schema != 1 || v1.Sequence != 0 || v2.Schema != 2 || v2.Sequence != 1 || v2.Expires.Sub(v2.Published) != upgrade.IndexLifetime || v2.Latest != v1.Latest {
		t.Fatalf("v1 %+v / v2 %+v", v1, v2)
	}
	if raw, err := os.ReadFile(filepath.Join(out, filepath.FromSlash(upgrade.IndexPath))); err != nil || strings.Contains(string(raw), "expires") || strings.Contains(string(raw), "sequence") {
		t.Fatalf("v1 index carries schema 2 fields (%v):\n%s", err, raw)
	}
	// -refresh: same release, the next sequence, a new expiry.
	if err := index([]string{"-refresh", "-key", keyFile, "-o", out, "-published", "2027-01-15T00:00:00Z"}); err != nil {
		t.Fatal(err)
	}
	r := read(upgrade.IndexV2Path, upgrade.IndexV2SigPath)
	if r.Sequence != 2 || r.Latest != v2.Latest || !r.Expires.After(v2.Expires) {
		t.Errorf("refresh: %+v", r)
	}
	// A sequence that isn't above the current one is refused.
	if err := index(append(args, "-sequence", "2")); err == nil || !strings.Contains(err.Error(), "isn't above") {
		t.Errorf("lower sequence: %v", err)
	}
}
