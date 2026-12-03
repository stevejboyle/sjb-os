package daemon

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"fmt"
	"github.com/stevejboyle/sjb-os/internal/accounts"
	"github.com/stevejboyle/sjb-os/internal/upgrade"
)

// updateServer is a fake update server: an index and the bundles it names.
type updateServer struct {
	t     *testing.T
	srv   *httptest.Server
	key   ed25519.PrivateKey
	mu    sync.Mutex
	files map[string][]byte
	gets  int
	seq   uint64 // the last v2 sequence published
	// redirects send a path elsewhere.
	redirects map[string]string
}

// snapshot and restore copy what the server serves.
func (s *updateServer) snapshot() map[string][]byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := map[string][]byte{}
	for k, v := range s.files {
		out[k] = v
	}
	return out
}

func (s *updateServer) restore(files map[string][]byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.files = files
}

func newUpdateServer(t *testing.T, key ed25519.PrivateKey) *updateServer {
	s := &updateServer{t: t, key: key, files: map[string][]byte{}}
	s.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		s.gets++
		b, ok := s.files[r.URL.Path]
		to := s.redirects[r.URL.Path]
		s.mu.Unlock()
		if to != "" {
			http.Redirect(w, r, to, http.StatusFound)
			return
		}
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Write(b)
	}))
	t.Cleanup(s.srv.Close)
	return s
}

func testBundle(t *testing.T, key ed25519.PrivateKey, version string) []byte {
	t.Helper()
	dir := t.TempDir()
	os.MkdirAll(filepath.Join(dir, "etc"), 0o755)
	os.WriteFile(filepath.Join(dir, "etc/ngfw-version"), []byte(version+"\n"), 0o644)
	var buf bytes.Buffer
	if _, err := upgrade.Build(&buf, dir, version, "", key); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// publish serves bundle as the newest release, with an index published at
// when. mod may change the index before it is signed.
func (s *updateServer) publish(version string, bundle []byte, when time.Time, mod func(*upgrade.Index)) {
	s.t.Helper()
	sum := sha256.Sum256(bundle)
	path := "/releases/sjb-os-" + version + ".upgrade"
	s.mu.Lock()
	s.seq++
	seq := s.seq
	s.mu.Unlock()
	ix := &upgrade.Index{Schema: upgrade.IndexSchemaV2, Channel: upgrade.IndexChannel, Published: when,
		Sequence: seq, Expires: when.Add(upgrade.IndexLifetime),
		Latest: upgrade.Release{Version: version, URL: s.srv.URL + path, Size: int64(len(bundle)), SHA256: hex.EncodeToString(sum[:])}}
	if mod != nil {
		mod(ix)
	}
	data, err := upgrade.MarshalIndex(ix)
	if err != nil {
		s.t.Fatal(err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.files[path] = bundle
	s.files["/"+upgrade.IndexV2Path] = data
	s.files["/"+upgrade.IndexV2SigPath] = upgrade.SignIndex(data, s.key)
}

type updatesFixture struct {
	d       *Daemon
	srv     *updateServer
	key     ed25519.PrivateKey
	root    string
	started []string
	free    uint64
}

// setupUpdates: a daemon on SJB-OS 0.9.16-r01 whose running config points
// at a fake update server.
func setupUpdates(t *testing.T, extra string) *updatesFixture {
	t.Helper()
	pub, priv, _ := ed25519.GenerateKey(nil)
	fx := &updatesFixture{key: priv, root: t.TempDir(), free: 1 << 40}
	fx.srv = newUpdateServer(t, priv)
	os.MkdirAll(filepath.Join(fx.root, "etc"), 0o755)
	os.WriteFile(filepath.Join(fx.root, upgrade.VersionFile), []byte("0.9.16-r01\n"), 0o644)
	kd := filepath.Join(fx.root, upgrade.KeysDir)
	os.MkdirAll(kd, 0o755)
	os.WriteFile(filepath.Join(kd, "test.pub"), []byte(upgrade.FormatPublicKey(pub, "test-release")), 0o644)
	d, _ := setup(t)
	d.Now = func() time.Time { return t0.Add(time.Hour) } // indexes are published at t0 on
	fx.d = d
	cfg := strings.Replace(string(lab(t)), "system:\n  hostname: fw-lab\n", "system:\n  hostname: fw-lab\n  update_server: "+fx.srv.srv.URL+"\n"+extra, 1)
	if err := d.SetCandidate([]byte(cfg)); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Commit("steve", "lab", 0); err != nil {
		t.Fatal(err)
	}
	fx.setUpdates()
	return fx
}

func (fx *updatesFixture) setUpdates() {
	fx.d.SetUpdates(UpdateSource{
		Installer: &upgrade.Installer{Root: fx.root},
		Client:    fx.srv.srv.Client(),
		Start:     func(p, sum, version string) error { fx.started = append(fx.started, p); return nil },
		FreeBytes: func(string) (uint64, error) { return fx.free, nil },
	})
}

var t0 = time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)

func TestUpdateCheckDownloadsAndInstalls(t *testing.T) {
	fx := setupUpdates(t, "")
	d := fx.d
	// Nothing newer: up to date.
	fx.srv.publish("0.9.16-r01", testBundle(t, fx.key, "0.9.16-r01"), t0, nil)
	st, err := d.CheckUpdates(context.Background())
	if err != nil || st.UpdateReady || st.Staged != nil || !strings.Contains(st.LastCheck.Result, "up to date") {
		t.Fatalf("same version: %+v %v", st, err)
	}
	if _, err := d.InstallUpdate(accounts.Root); err == nil {
		t.Error("install with nothing staged")
	}

	// A newer release is downloaded, verified and staged; not installed.
	fx.srv.publish("0.9.17-r01", testBundle(t, fx.key, "0.9.17-r01"), t0.Add(time.Hour), nil)
	st, err = d.CheckUpdates(context.Background())
	if err != nil || !st.UpdateReady || st.Staged == nil || st.Staged.Version != "0.9.17-r01" || !st.LastCheck.OK {
		t.Fatalf("newer: %+v %v", st, err)
	}
	if len(fx.started) != 0 {
		t.Fatal("a check installed something")
	}
	staged := filepath.Join(fx.root, upgrade.StateDir, "incoming", st.Staged.SHA256+".upgrade")
	if _, err := os.Stat(staged); err != nil {
		t.Fatal(err)
	}
	// A second check doesn't download it again.
	fx.srv.mu.Lock()
	before := fx.srv.gets
	fx.srv.mu.Unlock()
	if st, err = d.CheckUpdates(context.Background()); err != nil || !st.UpdateReady {
		t.Fatalf("recheck: %+v %v", st, err)
	}
	if fx.srv.gets-before != 2 {
		t.Errorf("recheck made %d requests, want 2 (index and signature)", fx.srv.gets-before)
	}

	// Install: refused while a commit awaits confirmation.
	if _, err := d.Commit("steve", "confirm me", time.Minute); err != nil {
		t.Fatal(err)
	}
	if _, err := d.InstallUpdate(accounts.Root); err == nil || !strings.Contains(err.Error(), "confirmation") {
		t.Errorf("install during commit-confirm: %v", err)
	}
	if err := d.Confirm(); err != nil {
		t.Fatal(err)
	}
	if _, err := d.InstallUpdate(accounts.Root); err != nil {
		t.Fatal(err)
	}
	if len(fx.started) != 1 || fx.started[0] != staged {
		t.Errorf("started %v", fx.started)
	}

	// After the upgrade (the new version installed, ngfwd restarted), the
	// staged bundle is removed.
	os.WriteFile(filepath.Join(fx.root, upgrade.VersionFile), []byte("0.9.17-r01\n"), 0o644)
	fx.setUpdates()
	if st := d.Updates(); st.Staged != nil || st.UpdateReady {
		t.Errorf("after the upgrade: %+v", st)
	}
	if _, err := os.Stat(staged); !os.IsNotExist(err) {
		t.Error("staged bundle left behind")
	}
}

func TestUpdateCheckRefusals(t *testing.T) {
	for name, tc := range map[string]struct {
		prep func(fx *updatesFixture)
		want string
	}{
		"index signed with another key": {func(fx *updatesFixture) {
			_, other, _ := ed25519.GenerateKey(nil)
			fx.srv.key = other
			fx.srv.publish("0.9.17-r01", testBundle(t, fx.key, "0.9.17-r01"), t0, nil)
		}, "signature"},
		"bundle signed with another key": {func(fx *updatesFixture) {
			_, other, _ := ed25519.GenerateKey(nil)
			fx.srv.publish("0.9.17-r01", testBundle(t, other, "0.9.17-r01"), t0, nil)
		}, "trusted key"},
		"SHA-256 mismatch": {func(fx *updatesFixture) {
			b := testBundle(t, fx.key, "0.9.17-r01")
			fx.srv.publish("0.9.17-r01", b, t0, func(ix *upgrade.Index) { ix.Latest.SHA256 = strings.Repeat("00", 32) })
		}, "SHA-256"},
		"short body": {func(fx *updatesFixture) {
			b := testBundle(t, fx.key, "0.9.17-r01")
			fx.srv.publish("0.9.17-r01", b, t0, func(ix *upgrade.Index) { ix.Latest.Size += 10 })
		}, "bytes"},
		"bundle version differs from the index": {func(fx *updatesFixture) {
			fx.srv.publish("0.9.17-r01", testBundle(t, fx.key, "0.9.18-r01"), t0, nil)
		}, "the bundle is SJB-OS 0.9.18-r01"},
		"not found": {func(fx *updatesFixture) {}, "404"},
		"not enough disk": {func(fx *updatesFixture) {
			fx.free = 1 << 20
			fx.srv.publish("0.9.17-r01", testBundle(t, fx.key, "0.9.17-r01"), t0, nil)
		}, "disk space"},
		"needs a newer installed version": {func(fx *updatesFixture) {
			fx.srv.publish("0.9.17-r01", testBundle(t, fx.key, "0.9.17-r01"), t0, func(ix *upgrade.Index) { ix.Latest.MinFromVersion = "0.9.17" })
		}, "can't install here"},
	} {
		t.Run(name, func(t *testing.T) {
			fx := setupUpdates(t, "")
			tc.prep(fx)
			st, err := fx.d.CheckUpdates(context.Background())
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err %v, want %q", err, tc.want)
			}
			if st.Staged != nil || st.LastCheck.OK || !strings.Contains(st.LastCheck.Result, tc.want) {
				t.Errorf("status %+v", st)
			}
			matches, _ := filepath.Glob(filepath.Join(fx.root, upgrade.StateDir, "incoming", "*"))
			if len(matches) != 0 {
				t.Errorf("left files: %v", matches)
			}
		})
	}
}

func TestUpdateCheckReplayAndReplace(t *testing.T) {
	fx := setupUpdates(t, "")
	d := fx.d
	fx.srv.publish("0.9.17-r01", testBundle(t, fx.key, "0.9.17-r01"), t0, nil)
	if _, err := d.CheckUpdates(context.Background()); err != nil {
		t.Fatal(err)
	}
	old := fx.srv.snapshot() // the first index, as served
	// A newer release replaces the staged one.
	fx.srv.publish("0.9.17-r02", testBundle(t, fx.key, "0.9.17-r02"), t0.Add(time.Hour), nil)
	st, err := d.CheckUpdates(context.Background())
	if err != nil || st.Staged == nil || st.Staged.Version != "0.9.17-r02" {
		t.Fatalf("replace: %+v %v", st, err)
	}
	// The first index served again (a replay: valid signature, not
	// expired, lower sequence) is refused, and what is staged stays.
	fx.srv.restore(old)
	st, err = d.CheckUpdates(context.Background())
	if err == nil || !strings.Contains(err.Error(), "older than") {
		t.Fatalf("replay: %v", err)
	}
	if st.Staged == nil || st.Staged.Version != "0.9.17-r02" || !st.UpdateReady {
		t.Errorf("staged release lost on a failed check: %+v", st)
	}
	// A failure keeps it too, and survives a restart.
	fx.srv.mu.Lock()
	fx.srv.files = map[string][]byte{}
	fx.srv.mu.Unlock()
	if _, err := d.CheckUpdates(context.Background()); err == nil {
		t.Fatal("check against an empty server passed")
	}
	fx.setUpdates()
	if st := d.Updates(); st.Staged == nil || st.Staged.Version != "0.9.17-r02" || st.LastCheck.OK {
		t.Errorf("after restart: %+v", st)
	}
}

func TestUpdateCheckDue(t *testing.T) {
	fx := setupUpdates(t, "")
	d := fx.d
	now := t0
	d.Now = func() time.Time { return now }
	if !d.updateCheckDue() {
		t.Error("never checked: not due")
	}
	fx.srv.publish("0.9.16-r01", testBundle(t, fx.key, "0.9.16-r01"), t0, nil)
	if _, err := d.CheckUpdates(context.Background()); err != nil {
		t.Fatal(err)
	}
	if d.updateCheckDue() {
		t.Error("due right after a check")
	}
	now = now.Add(23 * time.Hour)
	if !d.updateCheckDue() {
		t.Error("not due after 23 h")
	}

	off := setupUpdates(t, "  update_check: \"off\"\n")
	if off.d.updateCheckDue() {
		t.Error("due with update-check off")
	}
	// Check now still works with the daily check off.
	off.srv.publish("0.9.17-r01", testBundle(t, off.key, "0.9.17-r01"), t0, nil)
	if st, err := off.d.CheckUpdates(context.Background()); err != nil || !st.UpdateReady || st.Enabled {
		t.Errorf("manual check with the daily check off: %+v %v", st, err)
	}
}

func TestUpdatesUnavailable(t *testing.T) {
	d, _ := setup(t)
	if _, err := d.CheckUpdates(context.Background()); !errors.Is(err, ErrInvalid) {
		t.Errorf("check: %v", err)
	}
	if _, err := d.InstallUpdate(accounts.Root); !errors.Is(err, ErrInvalid) {
		t.Errorf("install: %v", err)
	}
	if st := d.Updates(); st.Available || !st.Enabled || st.Server != "https://updates.os.sjbconsulting.ai" {
		t.Errorf("status: %+v", st)
	}
	if d.updatesMetrics() != nil {
		t.Error("metrics without online updates")
	}
}

// stageNewer publishes and downloads a newer release, returning its
// staged status.
func (fx *updatesFixture) stageNewer(t *testing.T, version string, when time.Time) *StagedUpdate {
	t.Helper()
	fx.srv.publish(version, testBundle(t, fx.key, version), when, nil)
	st, err := fx.d.CheckUpdates(context.Background())
	if err != nil || st.Staged == nil || st.Staged.Version != version {
		t.Fatalf("staging %s: %+v %v", version, st, err)
	}
	return st.Staged
}

func TestInstallCoordination(t *testing.T) {
	fx := setupUpdates(t, "")
	d := fx.d
	s := fx.stageNewer(t, "0.9.17-r01", t0)
	in := &upgrade.Installer{Root: fx.root}

	// The install reserves the exact artifact and hands fwctl its hash
	// and version.
	var gotSHA, gotVersion string
	d.updates.Load().src.Start = func(p, sum, version string) error {
		fx.started = append(fx.started, p)
		gotSHA, gotVersion = sum, version
		return nil
	}
	if _, err := d.InstallUpdate(accounts.Root); err != nil {
		t.Fatal(err)
	}
	if gotSHA != s.SHA256 || gotVersion != "0.9.17-r01" || !strings.HasSuffix(fx.started[0], s.SHA256+".upgrade") {
		t.Errorf("fwctl was given %s %s %v", gotSHA, gotVersion, fx.started)
	}
	r := in.Reserved()
	if r == nil || r.Op != "install" || r.SHA256 != s.SHA256 || r.By != accounts.Root.Author() {
		t.Fatalf("reservation: %+v", r)
	}

	// While it holds: a second install, a check, a commit, a rollback of a
	// revision and a web UI rollback are all refused, with what's going on.
	if _, err := d.InstallUpdate(accounts.Root); !errors.Is(err, upgrade.ErrBusy) {
		t.Errorf("second install: %v", err)
	}
	if _, err := d.CheckUpdates(context.Background()); !errors.Is(err, upgrade.ErrBusy) {
		t.Errorf("check during an install: %v", err)
	}
	d.SetCandidate(lab(t))
	if _, err := d.Commit("steve", "during the upgrade", 0); !errors.Is(err, upgrade.ErrBusy) || !strings.Contains(err.Error(), "install of SJB-OS 0.9.17-r01") {
		t.Errorf("commit during an install: %v", err)
	}
	if HTTPStatus(fmt.Errorf("%w: x", upgrade.ErrBusy)) != http.StatusConflict {
		t.Error("busy isn't a 409")
	}
	if _, err := d.Rollback(1, "steve"); !errors.Is(err, upgrade.ErrBusy) {
		t.Errorf("rollback of a revision during an install: %v", err)
	}
	if err := in.Reserve(upgrade.Operation{Op: "rollback"}); !errors.Is(err, upgrade.ErrBusy) {
		t.Errorf("upgrade rollback during an install: %v", err)
	}
	// The staged bundle the install reserved is never tidied away.
	d.updates.Load().mu.Lock()
	d.updates.Load().tidyLocked()
	d.updates.Load().mu.Unlock()
	if _, err := os.Stat(fx.started[0]); err != nil {
		t.Errorf("the reserved bundle was removed: %v", err)
	}

	// The install ends (fwctl removes the reservation): commits work again.
	in.Release(*r)
	if _, err := d.Commit("steve", "after", 0); err != nil {
		t.Errorf("commit after the install: %v", err)
	}
}

func TestInstallRefusals(t *testing.T) {
	fx := setupUpdates(t, "")
	d := fx.d
	s := fx.stageNewer(t, "0.9.17-r01", t0)
	u := d.updates.Load()

	// A check under way: no install.
	u.mu.Lock()
	u.checking = true
	u.mu.Unlock()
	if _, err := d.InstallUpdate(accounts.Root); err == nil || !strings.Contains(err.Error(), "already running") {
		t.Errorf("install during a check: %v", err)
	}
	u.mu.Lock()
	u.checking = false
	u.mu.Unlock()

	// Too little free memory: refused before anything is reserved.
	u.src.Installer.FreeMemory = func() (uint64, bool, error) { return 100 << 20, true, nil }
	if _, err := d.InstallUpdate(accounts.Root); !errors.Is(err, upgrade.ErrLowMemory) || HTTPStatus(err) != http.StatusConflict {
		t.Errorf("install with 100 MiB free: %v", err)
	}
	if (&upgrade.Installer{Root: fx.root}).Reserved() != nil {
		t.Error("a refused install left a reservation")
	}
	u.src.Installer.FreeMemory = nil

	// The staged file changed after it was verified: refused, and the
	// reservation is released.
	p := u.pathOf(s)
	b, _ := os.ReadFile(p)
	os.WriteFile(p, append(b, 'x'), 0o600)
	if _, err := d.InstallUpdate(accounts.Root); err == nil || !strings.Contains(err.Error(), "changed or is missing") {
		t.Errorf("tampered staged file: %v", err)
	}
	if (&upgrade.Installer{Root: fx.root}).Reserved() != nil {
		t.Error("a refused install left its reservation")
	}
	os.WriteFile(p, b, 0o600)

	// Launching fwctl fails: the reservation is released.
	u.src.Start = func(string, string, string) error { return errors.New("systemd-run failed") }
	if _, err := d.InstallUpdate(accounts.Root); err == nil {
		t.Error("install reported success when fwctl didn't start")
	}
	if (&upgrade.Installer{Root: fx.root}).Reserved() != nil {
		t.Error("a failed launch left its reservation")
	}
}

// A newer release downloaded while an older one is reserved for install
// never replaces or removes it: bundles are named by their hash.
func TestNewerDownloadKeepsReservedBundle(t *testing.T) {
	fx := setupUpdates(t, "")
	d := fx.d
	s1 := fx.stageNewer(t, "0.9.17-r01", t0)
	in := &upgrade.Installer{Root: fx.root}
	p1 := d.updates.Load().pathOf(s1)
	// Reserved, then the reservation's install is running in fwctl (the
	// lock is what a running install holds; the reservation stays too).
	in.Reserve(upgrade.Operation{Op: "install", SHA256: s1.SHA256, Version: s1.Version, Path: p1})
	// No check runs while it holds, so nothing can replace or tidy it.
	if _, err := d.CheckUpdates(context.Background()); !errors.Is(err, upgrade.ErrBusy) {
		t.Fatalf("check while reserved: %v", err)
	}
	b1, err := os.ReadFile(p1)
	sum := sha256.Sum256(b1)
	if err != nil || hex.EncodeToString(sum[:]) != s1.SHA256 {
		t.Fatalf("the reserved bundle changed: %v", err)
	}
	// Once released, a newer release downloads to a file of its own.
	in.Release(upgrade.Operation{Op: "install", SHA256: s1.SHA256})
	s2 := fx.stageNewer(t, "0.9.17-r02", t0.Add(time.Hour))
	if s2.SHA256 == s1.SHA256 || d.updates.Load().pathOf(s2) == p1 {
		t.Fatal("two releases share a staged file")
	}
}

func TestRestartRecoversReservation(t *testing.T) {
	fx := setupUpdates(t, "")
	in := &upgrade.Installer{Root: fx.root}
	in.Reserve(upgrade.Operation{Op: "install", SHA256: "aa", Version: "0.9.17-r01"})
	// The unit is still running: the reservation stays across the restart.
	fx.d.SetUpdates(UpdateSource{Installer: in, UnitActive: func() bool { return true }, FreeBytes: func(string) (uint64, error) { return 1 << 40, nil }})
	if in.Reserved() == nil {
		t.Fatal("cleared while the install unit runs")
	}
	// Nothing acting on it any more: cleared at start.
	fx.d.SetUpdates(UpdateSource{Installer: in, UnitActive: func() bool { return false }, FreeBytes: func(string) (uint64, error) { return 1 << 40, nil }})
	if in.Reserved() != nil {
		t.Error("an abandoned reservation survived the restart")
	}
	if _, err := fx.d.Commit("steve", "after recovery", 0); err != nil {
		t.Errorf("commit after recovery: %v", err)
	}
}

// The new ngfwd starts while the install is still checking its health (the
// reservation holds): the bundle it installed is removed then, since the
// install has read it and the staged entry is gone.
func TestInstalledReservedBundleIsRemoved(t *testing.T) {
	fx := setupUpdates(t, "")
	d := fx.d
	s := fx.stageNewer(t, "0.9.17-r01", t0)
	if _, err := d.InstallUpdate(accounts.Root); err != nil {
		t.Fatal(err)
	}
	p := fx.started[0]
	in := &upgrade.Installer{Root: fx.root}
	os.WriteFile(filepath.Join(fx.root, "etc/ngfw-version"), []byte(s.Version+"\n"), 0o644) // activated
	d.SetUpdates(UpdateSource{Installer: in, UnitActive: func() bool { return true }, FreeBytes: func(string) (uint64, error) { return 1 << 40, nil }})
	if in.Reserved() == nil {
		t.Fatal("the reservation went while the install unit runs")
	}
	if _, err := os.Stat(p); !os.IsNotExist(err) {
		t.Errorf("the installed bundle is still staged: %v", err)
	}
	if st := d.Updates(); st.Staged != nil || st.UpdateReady {
		t.Errorf("still offered: %+v", st.Staged)
	}
}

// The replay watermark: per server, durable across restarts, untouched by
// failed checks, and never silently reset.
func TestUpdateTrustState(t *testing.T) {
	fx := setupUpdates(t, "")
	d := fx.d
	fx.srv.publish("0.9.16-r01", testBundle(t, fx.key, "0.9.16-r01"), t0, nil)
	if _, err := d.CheckUpdates(context.Background()); err != nil {
		t.Fatal(err)
	}
	first := fx.srv.snapshot() // sequence 1
	fx.srv.publish("0.9.16-r01", testBundle(t, fx.key, "0.9.16-r01"), t0, nil)
	if _, err := d.CheckUpdates(context.Background()); err != nil {
		t.Fatal(err)
	}

	// A restart keeps the watermark: sequence 1 is still a replay.
	fx.setUpdates()
	fx.srv.restore(first)
	if _, err := d.CheckUpdates(context.Background()); err == nil || !strings.Contains(err.Error(), "older than 2") {
		t.Fatalf("replay after a restart: %v", err)
	}

	// Another server keeps its own watermark: its sequence 1 is fine, and
	// switching back still remembers the first server's 2.
	other := newUpdateServer(t, fx.key)
	other.publish("0.9.16-r01", testBundle(t, fx.key, "0.9.16-r01"), t0, nil)
	setServer := func(url string) {
		cfg := strings.Replace(string(lab(t)), "system:\n  hostname: fw-lab\n", "system:\n  hostname: fw-lab\n  update_server: "+url+"\n", 1)
		d.SetCandidate([]byte(cfg))
		if _, err := d.Commit("steve", "server", 0); err != nil {
			t.Fatal(err)
		}
	}
	d.updates.Load().src.Client = other.srv.Client()
	setServer(other.srv.URL)
	if _, err := d.CheckUpdates(context.Background()); err != nil {
		t.Fatalf("new server: %v", err)
	}
	// A failed check against the new server moves nothing.
	other.restore(map[string][]byte{})
	if _, err := d.CheckUpdates(context.Background()); err == nil {
		t.Fatal("check against an empty server passed")
	}
	d.updates.Load().src.Client = fx.srv.srv.Client()
	setServer(fx.srv.srv.URL)
	if _, err := d.CheckUpdates(context.Background()); err == nil || !strings.Contains(err.Error(), "older than 2") {
		t.Errorf("back on the first server, its watermark was lost: %v", err)
	}

	// A damaged state file: every check refuses, nothing is reset.
	p := filepath.Join(fx.root, upgrade.StateDir, updatesTrustFile)
	os.WriteFile(p, []byte("{nope"), 0o600)
	fx.srv.publish("0.9.16-r01", testBundle(t, fx.key, "0.9.16-r01"), t0, nil)
	if _, err := d.CheckUpdates(context.Background()); err == nil || !strings.Contains(err.Error(), "reset-trust") {
		t.Errorf("damaged replay state: %v", err)
	}
	if b, _ := os.ReadFile(p); string(b) != "{nope" {
		t.Error("the damaged state was overwritten")
	}
}

func TestUpdateCheckNeedsSynchronizedClock(t *testing.T) {
	fx := setupUpdates(t, "")
	fx.d.updates.Load().src.ClockSynced = func() (bool, string) { return false, "no NTP server answered" }
	fx.srv.publish("0.9.17-r01", testBundle(t, fx.key, "0.9.17-r01"), t0, nil)
	st, err := fx.d.CheckUpdates(context.Background())
	if err == nil || !strings.Contains(err.Error(), "clock isn't synchronized") || st.Staged != nil {
		t.Errorf("unsynchronized clock: %v %+v", err, st.Staged)
	}
	fx.srv.mu.Lock()
	gets := fx.srv.gets
	fx.srv.mu.Unlock()
	if gets != 0 {
		t.Errorf("%d requests with an unsynchronized clock", gets)
	}
	// The appliance's clock wrong in the other direction: the index looks
	// expired, and nothing is accepted.
	fx.d.updates.Load().src.ClockSynced = nil
	fx.d.Now = func() time.Time { return t0.Add(upgrade.IndexLifetime + time.Hour) }
	if _, err := fx.d.CheckUpdates(context.Background()); err == nil || !strings.Contains(err.Error(), "expired") {
		t.Errorf("expired by the clock: %v", err)
	}
}

// A schema 1 index (what 0.9.17-r01 reads) served at v2 is refused.
func TestUpdateCheckRefusesLegacyIndex(t *testing.T) {
	fx := setupUpdates(t, "")
	fx.srv.publish("0.9.17-r01", testBundle(t, fx.key, "0.9.17-r01"), t0, func(ix *upgrade.Index) {
		ix.Schema, ix.Sequence, ix.Expires = upgrade.IndexSchema, 0, time.Time{}
	})
	if _, err := fx.d.CheckUpdates(context.Background()); err == nil || !strings.Contains(err.Error(), "schema 1") {
		t.Errorf("legacy index: %v", err)
	}
}

// Disk space: only what is free counts, a failed replacement keeps the
// verified bundle, and abandoned partial downloads are tidied at start.
func TestUpdateDiskAccounting(t *testing.T) {
	fx := setupUpdates(t, "")
	d := fx.d
	s1 := fx.stageNewer(t, "0.9.17-r01", t0)
	u := d.updates.Load()
	p1 := u.pathOf(s1)

	// A newer release that only fits if the staged one were deleted first:
	// refused, and the staged one stays usable.
	b2 := testBundle(t, fx.key, "0.9.17-r02")
	fx.free = uint64(len(b2)) + updateDiskMargin - 1
	fx.srv.publish("0.9.17-r02", b2, t0.Add(time.Hour), nil)
	st, err := d.CheckUpdates(context.Background())
	if err == nil || !strings.Contains(err.Error(), "not enough disk space") {
		t.Fatalf("replacement without space: %v", err)
	}
	if st.Staged == nil || st.Staged.SHA256 != s1.SHA256 || !st.UpdateReady {
		t.Errorf("the verified bundle was lost: %+v", st.Staged)
	}
	if _, err := os.Stat(p1); err != nil {
		t.Errorf("staged file removed: %v", err)
	}

	// The free-space query fails: an explicit error, nothing downloaded.
	u.src.FreeBytes = func(string) (uint64, error) { return 0, errors.New("statfs: injected") }
	if _, err := d.CheckUpdates(context.Background()); err == nil || !strings.Contains(err.Error(), "can't tell how much disk space") {
		t.Errorf("statfs failure: %v", err)
	}

	// The download is cut short: the partial file is removed and the
	// staged bundle stays.
	u.src.FreeBytes = func(string) (uint64, error) { return 1 << 40, nil }
	fx.srv.mu.Lock()
	for k, v := range fx.srv.files {
		if strings.HasSuffix(k, "0.9.17-r02.upgrade") {
			fx.srv.files[k] = v[:len(v)/2]
		}
	}
	fx.srv.mu.Unlock()
	if _, err := d.CheckUpdates(context.Background()); err == nil || !strings.Contains(err.Error(), "bytes") {
		t.Errorf("cut-short download: %v", err)
	}
	if parts, _ := filepath.Glob(filepath.Join(u.incoming(), "*.part")); len(parts) != 0 {
		t.Errorf("partial downloads left: %v", parts)
	}
	if st := d.Updates(); st.Staged == nil || st.Staged.SHA256 != s1.SHA256 {
		t.Error("the staged bundle didn't survive a failed download")
	}

	// A crash mid-download leaves a .part: the next start removes it and
	// keeps the staged bundle.
	os.WriteFile(filepath.Join(u.incoming(), strings.Repeat("ab", 32)+".part"), []byte("half"), 0o600)
	fx.setUpdates()
	if parts, _ := filepath.Glob(filepath.Join(u.incoming(), "*.part")); len(parts) != 0 {
		t.Errorf("abandoned partial download kept: %v", parts)
	}
	if _, err := os.Stat(p1); err != nil {
		t.Errorf("restart removed the staged bundle: %v", err)
	}
}

// A redirect to plain http anywhere in the chain is refused, index or bundle.
func TestUpdateRefusesHTTPRedirect(t *testing.T) {
	fx := setupUpdates(t, "")
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer plain.Close()
	b := testBundle(t, fx.key, "0.9.17-r01")
	fx.srv.publish("0.9.17-r01", b, t0, func(ix *upgrade.Index) {
		ix.Latest.URL = fx.srv.srv.URL + "/redirect-to-http"
	})
	fx.srv.mu.Lock()
	fx.srv.redirects = map[string]string{"/redirect-to-http": plain.URL + "/b.upgrade"}
	fx.srv.mu.Unlock()
	if _, err := fx.d.CheckUpdates(context.Background()); err == nil || !strings.Contains(err.Error(), "must use https") {
		t.Errorf("bundle redirect to http: %v", err)
	}
}

// The web UI's upload (incoming/staged.upgrade) goes once the appliance
// runs its version or a newer one; one waiting for Install, or one that
// doesn't verify (still being written), stays.
func TestTidyRemovesInstalledUpload(t *testing.T) {
	fx := setupUpdates(t, "") // running 0.9.16-r01
	path := filepath.Join(fx.root, upgrade.StateDir, "incoming", "staged.upgrade")
	os.MkdirAll(filepath.Dir(path), 0o700)
	tidy := func() bool {
		u := fx.d.updates.Load()
		u.mu.Lock()
		u.tidyLocked()
		u.mu.Unlock()
		_, err := os.Stat(path)
		return err == nil
	}
	for _, tc := range []struct {
		name string
		data []byte
		keep bool
	}{
		{"newer, waiting for Install", testBundle(t, fx.key, "0.9.17-r01"), true},
		{"installed", testBundle(t, fx.key, "0.9.16-r01"), false},
		{"older", testBundle(t, fx.key, "0.9.15-r01"), false},
		{"not a bundle (still uploading)", []byte("partial"), true},
	} {
		os.WriteFile(path, tc.data, 0o600)
		if got := tidy(); got != tc.keep {
			t.Errorf("%s: kept %v, want %v", tc.name, got, tc.keep)
		}
	}
}
