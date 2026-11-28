package upgrade

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"strings"
	"testing"
	"time"
)

func testIndex() *Index {
	return &Index{Schema: IndexSchema, Channel: IndexChannel, Published: time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC),
		Latest: Release{Version: "0.9.17-r01", MinFromVersion: "0.8.0", URL: "https://example.com/b.upgrade", Size: 1000,
			SHA256: strings.Repeat("ab", 32), Notes: "https://example.com/notes"}}
}

func TestIndexSignVerify(t *testing.T) {
	priv, keys := key(t)
	data, err := MarshalIndex(testIndex())
	if err != nil {
		t.Fatal(err)
	}
	sig := SignIndex(data, priv)
	ix, signer, err := VerifyIndex(data, sig, keys)
	if err != nil {
		t.Fatal(err)
	}
	if signer != keys[0].Name || ix.Latest.Version != "0.9.17-r01" || !ix.Published.Equal(testIndex().Published) {
		t.Errorf("got %+v by %q", ix, signer)
	}

	// Tampered contents, another key, a garbled signature file.
	bad := bytes.Replace(data, []byte("0.9.17-r01"), []byte("0.9.18-r01"), 1)
	if _, _, err := VerifyIndex(bad, sig, keys); err == nil {
		t.Error("tampered index accepted")
	}
	_, other := key(t)
	if _, _, err := VerifyIndex(data, sig, other); err == nil {
		t.Error("index accepted with the wrong key")
	}
	if _, _, err := VerifyIndex(data, []byte("not base64!"), keys); err == nil {
		t.Error("garbled signature accepted")
	}
	// A plain signature over the bytes (as a bundle signature is made) is
	// not an index signature.
	plain := ed25519.Sign(priv, data)
	if _, _, err := VerifyIndex(data, []byte(b64(plain)), keys); err == nil {
		t.Error("signature without the index domain accepted")
	}
}

func TestIndexCheck(t *testing.T) {
	for name, mod := range map[string]func(*Index){
		"http URL":       func(ix *Index) { ix.Latest.URL = "http://example.com/b.upgrade" },
		"no host":        func(ix *Index) { ix.Latest.URL = "https:///b.upgrade" },
		"user in URL":    func(ix *Index) { ix.Latest.URL = "https://u:p@example.com/b" },
		"size over cap":  func(ix *Index) { ix.Latest.Size = MaxBundleSize + 1 },
		"zero size":      func(ix *Index) { ix.Latest.Size = 0 },
		"bad sha":        func(ix *Index) { ix.Latest.SHA256 = "abc" },
		"bad version":    func(ix *Index) { ix.Latest.Version = "latest" },
		"bad min-from":   func(ix *Index) { ix.Latest.MinFromVersion = "x" },
		"schema":         func(ix *Index) { ix.Schema = 2 },
		"channel":        func(ix *Index) { ix.Channel = "beta" },
		"no publish":     func(ix *Index) { ix.Published = time.Time{} },
		"http notes URL": func(ix *Index) { ix.Latest.Notes = "http://example.com/n" },
	} {
		ix := testIndex()
		mod(ix)
		if _, err := MarshalIndex(ix); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func b64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

func TestCheckFresh(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	v2 := func(seq uint64, pub time.Time, life time.Duration) (*Index, []byte) {
		ix := testIndex()
		ix.Schema, ix.Sequence, ix.Published, ix.Expires = IndexSchemaV2, seq, pub, pub.Add(life)
		data, err := MarshalIndex(ix)
		if err != nil {
			t.Fatal(err)
		}
		return ix, data
	}
	ix5, d5 := v2(5, now.Add(-time.Hour), IndexLifetime)
	st, err := CheckFresh(ix5, d5, IndexState{}, now)
	if err != nil || st.Sequence != 5 {
		t.Fatalf("valid current index: %+v %v", st, err)
	}
	// The identical index again: accepted, state unchanged.
	if again, err := CheckFresh(ix5, d5, st, now); err != nil || again != st {
		t.Errorf("repeated identical index: %+v %v", again, err)
	}
	for name, tc := range map[string]struct {
		seq  uint64
		pub  time.Time
		life time.Duration
		want string
	}{
		"expired":             {6, now.Add(-IndexLifetime - time.Hour), IndexLifetime, "expired"},
		"far in the future":   {6, now.Add(MaxClockSkew + time.Hour), IndexLifetime, "ahead of this appliance's clock"},
		"lower sequence":      {4, now, IndexLifetime, "older than 5"},
		"same seq, new bytes": {5, now, IndexLifetime, "different contents"},
	} {
		ix, data := v2(tc.seq, tc.pub, tc.life)
		got, err := CheckFresh(ix, data, st, now)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v", name, err)
		}
		if got != st {
			t.Errorf("%s: a refused index moved the state: %+v", name, got)
		}
	}
	// A schema 1 index (no expiry, no sequence) isn't acceptable to v2 readers.
	v1 := testIndex()
	d1, _ := MarshalIndex(v1)
	if _, err := CheckFresh(v1, d1, IndexState{}, now); err == nil || !strings.Contains(err.Error(), "schema 1") {
		t.Errorf("legacy index: %v", err)
	}
	// Schema 2 needs both fields.
	bad := testIndex()
	bad.Schema = IndexSchemaV2
	if _, err := MarshalIndex(bad); err == nil {
		t.Error("schema 2 without sequence and expiry")
	}
}
