package upgrade

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// tarMembers reads every member of a tar held in memory (tests only).
func tarMembers(data []byte) (map[string][]byte, error) {
	tr := tar.NewReader(bytes.NewReader(data))
	out := map[string][]byte{}
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return out, nil
		}
		if err != nil {
			return nil, err
		}
		d, err := io.ReadAll(tr)
		if err != nil {
			return nil, err
		}
		out[h.Name] = d
	}
}

type member struct {
	name string
	data []byte
	kind byte // 0: regular
}

// signed builds a bundle from inner members as given (any order, any
// content), signed with priv: what Build would never write.
func signed(t *testing.T, priv ed25519.PrivateKey, inner []member) []byte {
	t.Helper()
	var ib bytes.Buffer
	gz := gzip.NewWriter(&ib)
	tw := tar.NewWriter(gz)
	for _, m := range inner {
		h := &tar.Header{Name: m.name, Mode: 0o644, Size: int64(len(m.data)), Typeflag: tar.TypeReg, Format: tar.FormatUSTAR}
		if m.kind != 0 {
			h.Typeflag, h.Size, h.Linkname = m.kind, 0, "x"
		}
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if m.kind == 0 {
			tw.Write(m.data)
		}
	}
	tw.Close()
	gz.Close()
	var out bytes.Buffer
	ow := tar.NewWriter(&out)
	writeMember(ow, "bundle.tar.gz", 0o644, ib.Bytes())
	writeMember(ow, "bundle.sig", 0o644, ed25519.Sign(priv, ib.Bytes()))
	ow.Close()
	return out.Bytes()
}

func manifestOf(t *testing.T, files ...File) []byte {
	t.Helper()
	mj, err := json.Marshal(Manifest{Version: "0.3.1", Files: files})
	if err != nil {
		t.Fatal(err)
	}
	return mj
}

func fileOf(p, data string) File {
	sum := sha256.Sum256([]byte(data))
	return File{Path: p, Mode: 0o755, SHA256: hex.EncodeToString(sum[:])}
}

// The inner archive is checked file by file as it streams, with the same
// rules the in-memory reader had.
func TestOpenRejectsInner(t *testing.T) {
	priv, keys := key(t)
	a, b := fileOf("usr/local/sbin/ngfwd", "A"), fileOf("usr/local/sbin/fwctl", "B")
	m := func(fs ...File) member { return member{name: "manifest.json", data: manifestOf(t, fs...)} }
	f := func(p, d string) member { return member{name: "files/" + p, data: []byte(d)} }
	tests := []struct {
		name  string
		inner []member
		want  string
	}{
		{"checksum mismatch", []member{m(a, b), f(a.Path, "A"), f(b.Path, "not B")}, "checksum mismatch"},
		{"missing file", []member{m(a, b), f(a.Path, "A")}, "missing"},
		{"file not in manifest", []member{m(a), f(a.Path, "A"), f(b.Path, "B")}, "not listed"},
		{"member outside files/", []member{m(a), f(a.Path, "A"), {name: "extra", data: []byte("x")}}, "not listed"},
		{"file twice", []member{m(a), f(a.Path, "A"), f(a.Path, "A")}, "appears twice"},
		{"listed twice", []member{m(a, a), f(a.Path, "A")}, "listed twice"},
		{"forbidden path", []member{m(fileOf("etc/shadow", "x")), f("etc/shadow", "x")}, "may not write"},
		{"manifest not first", []member{f(a.Path, "A"), m(a)}, "must come first"},
		{"no manifest", nil, "manifest"},
		{"bad manifest", []member{{name: "manifest.json", data: []byte("{")}}, "manifest"},
		{"no files", []member{m()}, "no files"},
		{"not a regular file", []member{m(a), {name: "files/" + a.Path, kind: tar.TypeSymlink}}, "not a regular file"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			data := signed(t, priv, tt.inner)
			_, err := Read(bytes.NewReader(data), keys)
			if !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("Read: got %v, want ErrInvalid containing %q", err, tt.want)
			}
			p := filepath.Join(t.TempDir(), "b.upgrade")
			os.WriteFile(p, data, 0o600)
			if _, err := Open(p, keys); !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("Open: got %v, want ErrInvalid containing %q", err, tt.want)
			}
		})
	}
	// The same members in a valid arrangement pass.
	if _, err := Read(bytes.NewReader(signed(t, priv, []member{m(a, b), f(a.Path, "A"), f(b.Path, "B")})), keys); err != nil {
		t.Fatal(err)
	}
}

func TestOpenAndExtract(t *testing.T) {
	priv, keys := key(t)
	data := build(t, priv, "0.3.1", v031)
	p := filepath.Join(t.TempDir(), "b.upgrade")
	os.WriteFile(p, data, 0o600)
	b, err := Open(p, keys)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(data)
	if b.SHA256 != hex.EncodeToString(sum[:]) || b.Manifest.Version != "0.3.1" || b.KeyName != "test" {
		t.Fatalf("bundle %+v", b)
	}
	dir := filepath.Join(t.TempDir(), "staging")
	if err := b.Extract(dir); err != nil {
		t.Fatal(err)
	}
	for path, want := range v031 {
		got, err := os.ReadFile(filepath.Join(dir, path))
		if err != nil || string(got) != want {
			t.Errorf("%s: %q, %v", path, got, err)
		}
		if info, _ := os.Stat(filepath.Join(dir, path)); info.Mode().Perm() != 0o755 {
			t.Errorf("%s: mode %v", path, info.Mode())
		}
	}
	if err := b.Extract(dir); err == nil {
		t.Fatal("Extract into an existing directory worked")
	}
}

// A bundle file replaced or cut short after it was verified never installs:
// Extract fails and leaves nothing.
func TestExtractRefusesAChangedFile(t *testing.T) {
	priv, keys := key(t)
	other := map[string]string{}
	for k, v := range v031 {
		other[k] = v
	}
	other["usr/local/sbin/ngfwd"] = "something else"
	for name, change := range map[string]func(p string){
		"replaced":  func(p string) { os.WriteFile(p, build(t, priv, "0.3.1", other), 0o600) },
		"cut short": func(p string) { os.Truncate(p, 1024) },
		"removed":   func(p string) { os.Remove(p) },
	} {
		t.Run(name, func(t *testing.T) {
			p := filepath.Join(t.TempDir(), "b.upgrade")
			os.WriteFile(p, build(t, priv, "0.3.1", v031), 0o600)
			b, err := Open(p, keys)
			if err != nil {
				t.Fatal(err)
			}
			change(p)
			dir := filepath.Join(t.TempDir(), "staging")
			if err := b.Extract(dir); err == nil {
				t.Fatal("a changed bundle was extracted")
			}
			if _, err := os.Stat(dir); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("staging left behind: %v", err)
			}
		})
	}
}

// Reading a mapping past the end of a file that shrank faults; guarded turns
// that into an error instead of crashing the process.
func TestGuardedTurnsAFaultIntoAnError(t *testing.T) {
	p := filepath.Join(t.TempDir(), "f")
	os.WriteFile(p, make([]byte, 3*os.Getpagesize()), 0o600)
	data, done, err := mapFile(p)
	if err != nil {
		t.Fatal(err)
	}
	defer done()
	if err := os.Truncate(p, 0); err != nil {
		t.Fatal(err)
	}
	var sink byte
	err = guarded(func() error {
		sink = data[2*os.Getpagesize()]
		return nil
	})
	if !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "changed while it was read") {
		t.Fatalf("got %v (read %d)", err, sink)
	}
	// Other panics are not swallowed.
	defer func() {
		if r := recover(); r != "boom" {
			t.Fatalf("recovered %v", r)
		}
	}()
	guarded(func() error { panic("boom") })
}

// The point of Open: verifying and installing a large bundle allocates a
// small, fixed amount, not the bundle's size (it was about 3.5x).
func TestInstallMemoryDoesNotGrowWithTheBundle(t *testing.T) {
	if testing.Short() {
		t.Skip("builds a 64 MB bundle")
	}
	priv, keys := key(t)
	big := make([]byte, 64<<20)
	rand.Read(big) // incompressible, like the packages in a real bundle
	files := map[string]string{}
	for k, v := range v031 {
		files[k] = v
	}
	files["usr/share/sjb-os/packages/big.deb"] = string(big)
	p := filepath.Join(t.TempDir(), "b.upgrade")
	os.WriteFile(p, build(t, priv, "0.3.1", files), 0o600)
	big, files = nil, nil
	in, _ := installed(t)

	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	b, err := Open(p, keys)
	if err != nil {
		t.Fatal(err)
	}
	if err := in.Apply(b, false); err != nil {
		t.Fatal(err)
	}
	runtime.ReadMemStats(&after)
	got := after.TotalAlloc - before.TotalAlloc
	t.Logf("Open + Apply of a 64 MB bundle allocated %.1f MB", float64(got)/(1<<20))
	if got > 16<<20 {
		t.Fatalf("Open + Apply of a 64 MB bundle allocated %d MB", got>>20)
	}
	if fi, err := os.Stat(in.p("usr/share/sjb-os/packages/big.deb")); err != nil || fi.Size() != 64<<20 {
		t.Fatalf("big file not installed: %v", err)
	}
	if _, err := os.Stat(in.stagingRoot()); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("staging left after the install: %v", err)
	}
}

func TestApplyRefusesWhenTheDiskIsShort(t *testing.T) {
	priv, keys := key(t)
	in, sys := installed(t)
	in.FreeSpace = func(string) (uint64, error) { return 1 << 20, nil }
	b, err := Read(bytes.NewReader(build(t, priv, "0.3.1", v031)), keys)
	if err != nil {
		t.Fatal(err)
	}
	if err := in.Apply(b, false); err == nil || !strings.Contains(err.Error(), "not enough disk space") {
		t.Fatalf("got %v", err)
	}
	if read(t, in, "usr/local/sbin/ngfwd") != "ngfwd 0.3.0" || sys.restarts != 0 {
		t.Fatal("a refused install changed something")
	}
	if st, _ := in.Status(); len(st.History) != 0 {
		t.Fatalf("history %+v", st.History)
	}
}

// Unpacked files a crashed install left are cleared by the next install and
// by recovery.
func TestStaleStagingIsRemoved(t *testing.T) {
	priv, keys := key(t)
	in, _ := installed(t)
	stale := filepath.Join(in.stagingRoot(), "old", "usr/local/sbin/ngfwd")
	os.MkdirAll(filepath.Dir(stale), 0o700)
	os.WriteFile(stale, []byte("old"), 0o600)
	if _, err := in.Recover(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(in.stagingRoot()); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("recover left staging: %v", err)
	}
	os.MkdirAll(filepath.Dir(stale), 0o700)
	b, _ := Read(bytes.NewReader(build(t, priv, "0.3.1", v031)), keys)
	if err := in.Apply(b, false); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(in.stagingRoot()); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("apply left staging: %v", err)
	}
}
