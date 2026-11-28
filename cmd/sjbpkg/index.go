package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/stevejboyle/sjb-os/internal/upgrade"
)

// index writes the release indexes an update server publishes for a
// bundle: OUT/v1/stable.json (schema 1, read by 0.9.17-r01) and
// OUT/v2/stable.json (schema 2: the next sequence number after the one in
// OUT, and an expiry 90 days on), each with its signature. The bundle is
// verified against the public half of the signing key first, so an index
// never names a bundle the appliances would refuse. With -refresh, no
// bundle: the current v2 release is re-signed with a new sequence and
// expiry (do it before the old one expires, release or not).
func index(args []string) error {
	fl := flag.NewFlagSet("index", flag.ExitOnError)
	bundle := fl.String("bundle", "", "the release's .upgrade file")
	u := fl.String("url", "", "https URL the bundle is downloaded from")
	notes := fl.String("notes", "", "https URL of the release notes (optional)")
	keyFile := fl.String("key", "", "private signing key (the one that signed the bundle)")
	out := fl.String("o", "", "the update server's directory (v1/ and v2/ are written under it)")
	published := fl.String("published", "", "publish time, RFC 3339 (default now)")
	sequence := fl.Uint64("sequence", 0, "v2 sequence number (default: one more than the one in -o)")
	lifetime := fl.Duration("lifetime", upgrade.IndexLifetime, "how long the v2 index stays valid")
	refresh := fl.Bool("refresh", false, "re-sign the current release (from -o) with a new sequence and expiry; no -bundle")
	fl.Parse(args)
	if *keyFile == "" || *out == "" || (!*refresh && (*bundle == "" || *u == "")) {
		return fmt.Errorf("index needs -key and -o, and -bundle and -url unless -refresh")
	}
	kd, err := os.ReadFile(*keyFile)
	if err != nil {
		return err
	}
	key, err := upgrade.ParsePrivateKey(kd)
	if err != nil {
		return err
	}
	pub := upgrade.PublicKey{Name: "signing key", Key: key.Public().(ed25519.PublicKey)}
	when := time.Now().UTC().Truncate(time.Second)
	if *published != "" {
		if when, err = time.Parse(time.RFC3339, *published); err != nil {
			return err
		}
	}
	// The previous v2 index, if any: its sequence, and for -refresh its release.
	var prev *upgrade.Index
	if data, err := os.ReadFile(filepath.Join(*out, filepath.FromSlash(upgrade.IndexV2Path))); err == nil {
		sig, err := os.ReadFile(filepath.Join(*out, filepath.FromSlash(upgrade.IndexV2SigPath)))
		if err != nil {
			return err
		}
		if prev, _, err = upgrade.VerifyIndex(data, sig, []upgrade.PublicKey{pub}); err != nil {
			return fmt.Errorf("the current v2 index in %s doesn't verify with this key: %w", *out, err)
		}
	}
	var rel upgrade.Release
	if *refresh {
		if prev == nil {
			return fmt.Errorf("-refresh: no v2 index in %s to re-sign", *out)
		}
		rel = prev.Latest
	} else {
		data, err := os.ReadFile(*bundle)
		if err != nil {
			return err
		}
		b, err := upgrade.Read(bytes.NewReader(data), []upgrade.PublicKey{pub})
		if err != nil {
			return fmt.Errorf("%s: %w (was it signed with this key?)", *bundle, err)
		}
		sum := sha256.Sum256(data)
		rel = upgrade.Release{Version: b.Manifest.Version, MinFromVersion: b.Manifest.MinFromVersion,
			URL: *u, Size: int64(len(data)), SHA256: hex.EncodeToString(sum[:]), Notes: *notes}
	}
	seq := *sequence
	if seq == 0 {
		seq = 1
		if prev != nil {
			seq = prev.Sequence + 1
		}
	} else if prev != nil && seq <= prev.Sequence {
		return fmt.Errorf("-sequence %d isn't above the current %d: appliances would refuse it", seq, prev.Sequence)
	}
	v1 := &upgrade.Index{Schema: upgrade.IndexSchema, Channel: upgrade.IndexChannel, Published: when.UTC(), Latest: rel}
	v2 := &upgrade.Index{Schema: upgrade.IndexSchemaV2, Channel: upgrade.IndexChannel, Published: when.UTC(),
		Sequence: seq, Expires: when.UTC().Add(*lifetime), Latest: rel}
	for _, w := range []struct {
		ix        *upgrade.Index
		path, sig string
	}{{v1, upgrade.IndexPath, upgrade.IndexSigPath}, {v2, upgrade.IndexV2Path, upgrade.IndexV2SigPath}} {
		js, err := upgrade.MarshalIndex(w.ix)
		if err != nil {
			return err
		}
		if err := os.MkdirAll(filepath.Join(*out, filepath.Dir(filepath.FromSlash(w.path))), 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(*out, filepath.FromSlash(w.path)), js, 0o644); err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(*out, filepath.FromSlash(w.sig)), upgrade.SignIndex(js, key), 0o644); err != nil {
			return err
		}
	}
	fmt.Printf("wrote %s/{%s,%s}: SJB-OS %s, %d bytes, published %s; v2 sequence %d, expires %s (re-sign before then: sjbpkg index -refresh)\n",
		*out, upgrade.IndexPath, upgrade.IndexV2Path, rel.Version, rel.Size, when.Format(time.RFC3339), seq, v2.Expires.Format("2006-01-02"))
	return nil
}
