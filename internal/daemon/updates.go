package daemon

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/stevejboyle/sjb-os/internal/netfetch"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/stevejboyle/sjb-os/internal/accounts"
	"github.com/stevejboyle/sjb-os/internal/config"
	"github.com/stevejboyle/sjb-os/internal/metrics"
	"github.com/stevejboyle/sjb-os/internal/upgrade"
)

// Online updates: the appliance checks its update server daily for a newer
// release, downloads and verifies it, and keeps it staged until an admin
// installs it. Nothing here installs on its own.
//
// The server publishes a signed release index (upgrade.Index); the bundle it
// names is downloaded, checked against the index's size and SHA-256, then
// verified like an uploaded bundle. The checks and downloads never hold d.mu.

// UpdateSource is what online updates need from the appliance.
type UpdateSource struct {
	Installer *upgrade.Installer
	Client    *http.Client // nil: a default with timeouts
	// Start runs the install of a staged bundle (fwctl upgrade apply
	// -expect-sha256 -expect-version in its own unit). Tests fake it.
	Start func(path, sha256, version string) error
	// FreeBytes reports the space available under dir (nil: statfs).
	FreeBytes func(dir string) (uint64, error)
	// UnitActive reports whether an install or rollback ngfwd started (the
	// sjb-upgrade unit) is still running; nil: never.
	UnitActive func() bool
	// ClockSynced reports whether the system clock is synchronized (and
	// why not); nil: assume it is (tests, development).
	ClockSynced func() (bool, string)
}

// StagedUpdate is a downloaded, verified release waiting to be installed.
type StagedUpdate struct {
	Version    string    `json:"version"`
	Size       int64     `json:"size"`
	SHA256     string    `json:"sha256"`
	Notes      string    `json:"notes,omitempty"`
	Downloaded time.Time `json:"downloaded"`
	URL        string    `json:"url,omitempty"`
	Signer     string    `json:"signer,omitempty"`
	// File is the staged bundle's name in incoming/: <sha256>.upgrade, so
	// a later download never overwrites the bundle an admin authorised.
	File string `json:"file,omitempty"`
}

// UpdateCheck is the outcome of the last check, kept across restarts.
type UpdateCheck struct {
	Time   time.Time        `json:"time,omitempty"`
	OK     bool             `json:"ok"`
	Result string           `json:"result,omitempty"`
	Server string           `json:"server,omitempty"`
	Latest *upgrade.Release `json:"latest,omitempty"`
	// Published is the newest index publish time accepted: an index older
	// than that is refused, so an old signed index can't be replayed.
	Published time.Time     `json:"published,omitempty"`
	Staged    *StagedUpdate `json:"staged,omitempty"`
}

// UpdatesStatus is what `show system updates`, the web UI and the status
// API show.
type UpdatesStatus struct {
	Available bool          `json:"available"` // online updates work here
	Enabled   bool          `json:"enabled"`   // system update-check
	Server    string        `json:"server"`
	Installed string        `json:"installed"`
	Checking  bool          `json:"checking"`
	LastCheck UpdateCheck   `json:"last_check"`
	Staged    *StagedUpdate `json:"staged,omitempty"`
	// UpdateReady: a staged release newer than the installed one.
	UpdateReady bool `json:"update_ready"`
}

type updatesState struct {
	src      UpdateSource
	mu       sync.Mutex // guards check and checking (never held with d.mu)
	check    UpdateCheck
	checking bool
}

const (
	updatesCheckFile = "update-check.json"
	// legacyStagedName is where 0.9.17-r01 staged a download.
	legacyStagedName = "auto.upgrade"
	// updateDiskMargin is the space left free beyond a download.
	updateDiskMargin = 64 << 20
)

func (u *updatesState) dir() string {
	return filepath.Join(u.src.Installer.Root, upgrade.StateDir)
}
func (u *updatesState) incoming() string { return filepath.Join(u.dir(), "incoming") }

// stagedPath is where a staged bundle with this SHA-256 lives.
func (u *updatesState) stagedPath(sum string) string {
	return filepath.Join(u.incoming(), sum+".upgrade")
}

// pathOf is the file a staged update is in (legacy name for one staged by
// 0.9.17-r01).
func (u *updatesState) pathOf(s *StagedUpdate) string {
	if s.File == "" {
		return filepath.Join(u.incoming(), legacyStagedName)
	}
	return filepath.Join(u.incoming(), s.File)
}

// tidy removes staged bundles and partial downloads that are neither the
// current staged update nor reserved by an install. Callers hold u.mu.
func (u *updatesState) tidyLocked() {
	keep := map[string]bool{}
	if s := u.check.Staged; s != nil {
		keep[filepath.Base(u.pathOf(s))] = true
	}
	// A reserved bundle is kept until it is installed: once this version
	// (or a newer one) runs, the install has read it, and it goes.
	if r := u.src.Installer.Reserved(); r != nil && r.Path != "" {
		if cur, err := u.src.Installer.CurrentVersion(); err != nil || newer(r.Version, cur) {
			keep[filepath.Base(r.Path)] = true
		}
	}
	ents, _ := os.ReadDir(u.incoming())
	for _, e := range ents {
		n := e.Name()
		if n == "staged.upgrade" { // the web UI's upload
			if !keep[n] && u.uploadDoneLocked(filepath.Join(u.incoming(), n)) {
				os.Remove(filepath.Join(u.incoming(), n))
			}
			continue
		}
		if keep[n] {
			continue
		}
		if strings.HasSuffix(n, ".upgrade") || strings.HasSuffix(n, ".part") {
			os.Remove(filepath.Join(u.incoming(), n))
		}
	}
}

// uploadDoneLocked reports whether the web UI's upload at path has served
// its purpose: it verifies, and the appliance runs its version or a newer
// one (the install happened, or something later replaced it). An upload
// that doesn't verify (still being written, say) or is newer than the
// installed version (waiting for the admin's Install) stays.
func (u *updatesState) uploadDoneLocked(path string) bool {
	in := u.src.Installer
	if in == nil {
		return false
	}
	keys, err := in.Keys()
	if err != nil {
		return false
	}
	b, err := upgrade.Open(path, keys)
	if err != nil {
		return false
	}
	cur, err := in.CurrentVersion()
	return err == nil && !newer(b.Manifest.Version, cur)
}

// SetUpdates turns on online updates. A staged release the appliance
// already runs (or has passed) is removed.
func (d *Daemon) SetUpdates(src UpdateSource) {
	u := &updatesState{src: src}
	if data, err := os.ReadFile(filepath.Join(u.dir(), updatesCheckFile)); err == nil {
		json.Unmarshal(data, &u.check)
	}
	// An install or rollback reserved before a restart that nothing is
	// acting on any more is cleared.
	if o := src.Installer.RecoverReservation(src.UnitActive); o != nil {
		d.log.Warn("cleared an upgrade reservation nothing was acting on (interrupted before it started, or ngfwd restarted)", "operation", o.String())
	}
	if cur, err := src.Installer.CurrentVersion(); err == nil && u.check.Staged != nil && !newer(u.check.Staged.Version, cur) {
		d.log.Info("removing the staged update: this version or a newer one is installed", "staged", u.check.Staged.Version, "installed", cur)
		u.check.Staged = nil
		u.save()
	}
	if s := u.check.Staged; s != nil {
		if sum, err := fileSHA256(u.pathOf(s)); err != nil || sum != s.SHA256 {
			d.log.Warn("the staged update is missing or changed on disk; it will be downloaded again", "version", s.Version)
			u.check.Staged = nil
			u.save()
		}
	}
	u.tidyLocked() // partial downloads and bundles nothing refers to
	d.updates.Store(u)
}

// newer reports whether version a sorts after b (false if either doesn't
// parse).
func newer(a, b string) bool {
	va, err1 := upgrade.ParseVersion(a)
	vb, err2 := upgrade.ParseVersion(b)
	return err1 == nil && err2 == nil && va.Compare(vb) > 0
}

func (u *updatesState) save() error {
	data, _ := json.MarshalIndent(u.check, "", "  ")
	if err := os.MkdirAll(u.dir(), 0o755); err != nil {
		return err
	}
	tmp := filepath.Join(u.dir(), "."+updatesCheckFile)
	if err := os.WriteFile(tmp, append(data, '\n'), 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(u.dir(), updatesCheckFile))
}

// updateSettings reads the update settings from the running config.
func (d *Daemon) updateSettings() (enabled bool, server string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	var sys config.System
	if d.running != nil {
		sys = d.running.System
	}
	return sys.UpdateCheckOn(), sys.UpdateServerURL()
}

// Updates reports the online update state.
func (d *Daemon) Updates() UpdatesStatus {
	enabled, server := d.updateSettings()
	u := d.updates.Load()
	if u == nil {
		return UpdatesStatus{Enabled: enabled, Server: server}
	}
	cur, _ := u.src.Installer.CurrentVersion()
	u.mu.Lock()
	defer u.mu.Unlock()
	st := UpdatesStatus{Available: true, Enabled: enabled, Server: server, Installed: cur, Checking: u.checking, LastCheck: u.check, Staged: u.check.Staged}
	st.UpdateReady = st.Staged != nil && newer(st.Staged.Version, cur)
	return st
}

// errCheckRunning: another check is downloading.
var errCheckRunning = fmt.Errorf("%w: an update check is already running", ErrInvalid)

// CheckUpdates asks the update server for its newest release now and, when
// it is newer than the installed one, downloads and verifies it. It runs
// whether or not update-check is on (that switch only stops the daily
// check).
func (d *Daemon) CheckUpdates(ctx context.Context) (UpdatesStatus, error) {
	u := d.updates.Load()
	if u == nil {
		return UpdatesStatus{}, fmt.Errorf("%w: online updates aren't available here", ErrInvalid)
	}
	if o, busy := u.src.Installer.Busy(); busy {
		return d.Updates(), fmt.Errorf("%w: %s; check again when it's done", upgrade.ErrBusy, o)
	}
	u.mu.Lock()
	if u.checking {
		u.mu.Unlock()
		return d.Updates(), errCheckRunning
	}
	u.checking = true
	prev := u.check
	u.mu.Unlock()

	_, server := d.updateSettings()
	res, err := d.runUpdateCheck(ctx, u, server, prev)
	res.Time = d.Now().UTC()
	res.Server = server
	res.OK = err == nil
	if err != nil {
		res.Result = err.Error()
		d.log.Warn("update check failed", "server", server, "err", err)
	} else {
		d.log.Info("update check", "server", server, "result", res.Result)
	}
	u.mu.Lock()
	u.check = res
	u.checking = false
	if serr := u.save(); serr != nil {
		d.log.Warn("could not save the update check", "err", serr)
	}
	u.tidyLocked() // older bundles, unless an install reserved one
	u.mu.Unlock()
	return d.Updates(), err
}

// runUpdateCheck does one check. The result carries the previous staged
// release and accepted publish time unless this check replaces them; on an
// error, whatever was staged stays staged.
func (d *Daemon) runUpdateCheck(ctx context.Context, u *updatesState, server string, prev UpdateCheck) (UpdateCheck, error) {
	res := UpdateCheck{Latest: prev.Latest, Published: prev.Published, Staged: prev.Staged}
	cur, err := u.src.Installer.CurrentVersion()
	if err != nil {
		return res, fmt.Errorf("installed version: %w", err)
	}
	keys, err := u.src.Installer.Keys()
	if err != nil {
		return res, err
	}
	// https only, every redirect included; an injected client can't skip it.
	client := netfetch.Client(u.src.Client, 30*time.Minute)
	base := strings.TrimRight(server, "/") + "/"
	// Freshness needs a clock to judge it by.
	if u.src.ClockSynced != nil {
		if ok, why := u.src.ClockSynced(); !ok {
			return res, fmt.Errorf("the clock isn't synchronized (%s), so the release index's freshness can't be checked; nothing was downloaded. See show system time", why)
		}
	}
	// The replay state must be readable before anything is accepted.
	trust, err := u.loadTrust()
	if err != nil {
		return res, err
	}
	data, err := updateGet(ctx, client, base+upgrade.IndexV2Path, upgrade.MaxIndexSize, d.version)
	if err != nil {
		return res, err
	}
	sig, err := updateGet(ctx, client, base+upgrade.IndexV2SigPath, 4<<10, d.version)
	if err != nil {
		return res, err
	}
	ix, key, err := upgrade.VerifyIndexKey(data, sig, keys)
	if err != nil {
		return res, err
	}
	signer := key.Name
	// Freshness and replay: the watermark is per server and signing key,
	// kept apart from the check result, and only a verified, fresh index
	// moves it.
	tk := trustKey(server, key)
	next, err := upgrade.CheckFresh(ix, data, trust[tk], d.Now())
	if err != nil {
		return res, err
	}
	if next != trust[tk] {
		trust[tk] = next
		if err := u.saveTrust(trust); err != nil {
			return res, fmt.Errorf("saving the release index's replay state: %w", err)
		}
	}
	rel := ix.Latest
	res.Latest = &rel
	res.Published = ix.Published
	if !newer(rel.Version, cur) {
		if res.Staged != nil && !newer(res.Staged.Version, cur) {
			res.Staged = nil
		}
		res.Result = fmt.Sprintf("up to date (%s; the server's latest is %s)", cur, rel.Version)
		return res, nil
	}
	if err := upgrade.CheckVersion(upgrade.Manifest{Version: rel.Version, MinFromVersion: rel.MinFromVersion}, cur, false); err != nil {
		return res, fmt.Errorf("SJB-OS %s is available but can't install here: %w", rel.Version, err)
	}
	if s := res.Staged; s != nil && s.Version == rel.Version && s.SHA256 == rel.SHA256 {
		if sum, err := fileSHA256(u.pathOf(s)); err == nil && sum == s.SHA256 {
			res.Result = fmt.Sprintf("SJB-OS %s is downloaded and ready to install", rel.Version)
			return res, nil
		}
	}
	bundleSigner, err := d.downloadUpdate(ctx, u, client, rel, keys)
	if err != nil {
		return res, err
	}
	res.Staged = &StagedUpdate{Version: rel.Version, Size: rel.Size, SHA256: rel.SHA256, Notes: rel.Notes, Downloaded: d.Now().UTC(),
		URL: rel.URL, Signer: bundleSigner, File: rel.SHA256 + ".upgrade"}
	res.Result = fmt.Sprintf("downloaded SJB-OS %s (index signed by %s); ready to install", rel.Version, signer)
	return res, nil
}

// downloadUpdate fetches rel's bundle to <sha256>.part, checks its size,
// SHA-256 and signature, then renames it to <sha256>.upgrade. Whatever was
// staged before stays untouched until the caller records the new one, and
// a failure removes the partial file. It returns the bundle's signer.
func (d *Daemon) downloadUpdate(ctx context.Context, u *updatesState, client *http.Client, rel upgrade.Release, keys []upgrade.PublicKey) (string, error) {
	dir := u.incoming()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	free := u.src.FreeBytes
	if free == nil {
		free = statfsFree
	}
	// Only space that is free now counts: a bundle already staged stays on
	// disk until the new one is verified. (Verification reads the bundle
	// into memory, so it needs no disk of its own.)
	need := uint64(rel.Size) + updateDiskMargin
	avail, err := free(dir)
	if err != nil {
		return "", fmt.Errorf("can't tell how much disk space is free for SJB-OS %s: %w", rel.Version, err)
	}
	if avail < need {
		return "", fmt.Errorf("not enough disk space for SJB-OS %s: %d MB needed (the bundle and a %d MB margin), %d MB free", rel.Version, need>>20, updateDiskMargin>>20, avail>>20)
	}
	part := filepath.Join(dir, rel.SHA256+".part")
	os.Remove(part)
	fail := func(e error) (string, error) { os.Remove(part); return "", e }
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rel.URL, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", "SJB-OS/"+d.version)
	resp, err := netfetch.Get(client, req)
	if err != nil {
		return "", fmt.Errorf("download %s: %w", rel.Version, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("download %s: %s", rel.Version, resp.Status)
	}
	f, err := os.OpenFile(part, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return "", err
	}
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, h), io.LimitReader(resp.Body, rel.Size+1))
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	switch {
	case errors.Is(err, syscall.ENOSPC):
		return fail(fmt.Errorf("download %s: the disk filled up; the partial download was removed", rel.Version))
	case err != nil:
		return fail(fmt.Errorf("download %s: %w", rel.Version, err))
	case n != rel.Size:
		return fail(fmt.Errorf("download %s: got %d bytes, the index says %d", rel.Version, n, rel.Size))
	case hex.EncodeToString(h.Sum(nil)) != rel.SHA256:
		return fail(fmt.Errorf("download %s: SHA-256 doesn't match the release index", rel.Version))
	}
	b, err := upgrade.Open(part, keys)
	if err != nil {
		return fail(fmt.Errorf("download %s: %w", rel.Version, err))
	}
	if b.Manifest.Version != rel.Version {
		return fail(fmt.Errorf("download %s: the bundle is SJB-OS %s", rel.Version, b.Manifest.Version))
	}
	if err := os.Rename(part, u.stagedPath(rel.SHA256)); err != nil {
		return fail(err)
	}
	return b.KeyName, nil
}

func statfsFree(dir string) (uint64, error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(dir, &st); err != nil {
		return 0, err
	}
	return st.Bavail * uint64(st.Bsize), nil
}

// updateGet fetches a small file, refusing anything over limit.
func updateGet(ctx context.Context, client *http.Client, url string, limit int64, version string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "SJB-OS/"+version)
	resp, err := netfetch.Get(client, req)
	if err != nil {
		return nil, fmt.Errorf("update server: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("update server: %s: %s", url, resp.Status)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, fmt.Errorf("update server: %w", err)
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("update server: %s is larger than %d bytes", url, limit)
	}
	return data, nil
}

// InstallUpdate installs the staged release an admin chose. It reserves
// that exact bundle (its SHA-256 and version) before anything else, so no
// commit, other install or rollback starts meanwhile and no update check
// removes it; fwctl then installs only a file with that hash and version,
// re-verifying its signature from the bytes it installs. Refused while a
// commit awaits confirmation, during a check, or with nothing staged.
func (d *Daemon) InstallUpdate(c accounts.Caller) (UpdatesStatus, error) {
	u := d.updates.Load()
	if u == nil {
		return UpdatesStatus{}, fmt.Errorf("%w: online updates aren't available here", ErrInvalid)
	}
	u.mu.Lock()
	staged, checking := u.check.Staged, u.checking
	u.mu.Unlock()
	if checking {
		return d.Updates(), errCheckRunning
	}
	if staged == nil {
		return d.Updates(), fmt.Errorf("%w: no update is downloaded; run an update check first", ErrInvalid)
	}
	cur, err := u.src.Installer.CurrentVersion()
	if err != nil {
		return d.Updates(), err
	}
	if !newer(staged.Version, cur) {
		return d.Updates(), fmt.Errorf("%w: SJB-OS %s is already installed", ErrInvalid, cur)
	}
	// An install on a box short of memory can freeze it: refuse first.
	if err := u.src.Installer.CheckMemory(); err != nil {
		return d.Updates(), err
	}
	path := u.pathOf(staged)
	op := upgrade.Operation{Op: "install", By: c.Author(), SHA256: staged.SHA256, Version: staged.Version, Path: path}
	// 1. Reserve: from here commits, other installs and rollbacks refuse.
	if err := u.src.Installer.Reserve(op); err != nil {
		return d.Updates(), err
	}
	release := func() { u.src.Installer.Release(op) }
	// 2. No commit may be waiting for confirmation (a commit that got in
	// before the reservation has finished: it held d.mu).
	d.mu.Lock()
	confirming := d.pending != nil
	d.mu.Unlock()
	if confirming {
		release()
		return d.Updates(), fmt.Errorf("%w: a commit is waiting for confirmation; confirm it (or let it roll back) first", ErrInvalid)
	}
	// 3. The file is still the authorised artifact (fwctl checks it again,
	// signature included, from the bytes it installs).
	if sum, err := fileSHA256(path); err != nil || sum != staged.SHA256 {
		release()
		return d.Updates(), fmt.Errorf("%w: the downloaded bundle changed or is missing; run an update check again", ErrInvalid)
	}
	if u.src.Start == nil {
		release()
		return d.Updates(), errors.New("no installer")
	}
	d.log.Warn("SJB-OS upgrade started from the online update", "by", c.Author(), "from", cur, "to", staged.Version, "sha256", staged.SHA256)
	if err := u.src.Start(path, staged.SHA256, staged.Version); err != nil {
		release()
		return d.Updates(), err
	}
	return d.Updates(), nil
}

func fileSHA256(p string) (string, error) {
	f, err := os.Open(p)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// RunUpdateChecks checks the update server daily while update-check is on.
func (d *Daemon) RunUpdateChecks(ctx context.Context) {
	t := time.NewTicker(time.Hour)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		if !d.updateCheckDue() {
			continue
		}
		d.CheckUpdates(ctx) // logged inside
	}
}

// updateCheckDue: update-check is on, the last check was 23 hours ago or
// more, and no upgrade is under way.
func (d *Daemon) updateCheckDue() bool {
	u := d.updates.Load()
	if u == nil {
		return false
	}
	if enabled, _ := d.updateSettings(); !enabled {
		return false
	}
	if st, err := u.src.Installer.Status(); err == nil && st.InProgress {
		return false
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	return !u.checking && d.Now().Sub(u.check.Time) >= 23*time.Hour
}

// StartUpdateCheck runs a check in the background and waits up to wait for
// it: a download can take minutes, longer than a CLI or browser request
// should. A check still running reports Checking; its outcome shows in the
// status when it ends.
func (d *Daemon) StartUpdateCheck(c accounts.Caller, wait time.Duration) (UpdatesStatus, error) {
	if d.updates.Load() == nil {
		return UpdatesStatus{}, fmt.Errorf("%w: online updates aren't available here", ErrInvalid)
	}
	d.log.Info("update check requested", "by", c.Author())
	type result struct {
		st  UpdatesStatus
		err error
	}
	done := make(chan result, 1)
	go func() {
		st, err := d.CheckUpdates(context.Background())
		done <- result{st, err}
	}()
	select {
	case r := <-done:
		if errors.Is(r.err, errCheckRunning) {
			return r.st, nil // the running check's outcome will show
		}
		if r.err != nil && !errors.Is(r.err, ErrInvalid) {
			r.err = fmt.Errorf("%w: %v", ErrInvalid, r.err)
		}
		return r.st, r.err
	case <-time.After(wait):
		return d.Updates(), nil
	}
}

// updatesMetrics is the update state for monitoring (nil without online
// updates).
func (d *Daemon) updatesMetrics() *metrics.Updates {
	u := d.updates.Load()
	if u == nil {
		return nil
	}
	cur, _ := u.src.Installer.CurrentVersion()
	u.mu.Lock()
	defer u.mu.Unlock()
	m := &metrics.Updates{LastCheckOK: u.check.Time.IsZero() || u.check.OK}
	m.Available = u.check.Staged != nil && newer(u.check.Staged.Version, cur)
	if !u.check.Time.IsZero() {
		a := d.Now().Sub(u.check.Time).Seconds()
		m.CheckAgeSeconds = &a
	}
	return m
}

// upgradeBusy reports an install or rollback reserved or running (never
// without online updates set up).
func (d *Daemon) upgradeBusy() (*upgrade.Operation, bool) {
	u := d.updates.Load()
	if u == nil || u.src.Installer == nil {
		return nil, false
	}
	return u.src.Installer.Busy()
}

// The replay state: the last v2 index accepted per server and signing
// key, in its own file so a failed check never moves or resets it.
const updatesTrustFile = "update-trust.json"

func trustKey(server string, k upgrade.PublicKey) string {
	return strings.TrimRight(server, "/") + " " + upgrade.KeyFingerprint(k)
}

// loadTrust reads the replay state. A missing file is a first check; a
// damaged one is an error (never silently a fresh start, which would
// accept any old index again): root clears it with fwctl upgrade
// reset-trust.
func (u *updatesState) loadTrust() (map[string]upgrade.IndexState, error) {
	t := map[string]upgrade.IndexState{}
	b, err := os.ReadFile(filepath.Join(u.dir(), updatesTrustFile))
	if errors.Is(err, os.ErrNotExist) {
		return t, nil
	}
	if err != nil {
		return nil, fmt.Errorf("reading the release index's replay state: %w", err)
	}
	if err := json.Unmarshal(b, &t); err != nil {
		return nil, fmt.Errorf("the release index's replay state (%s) is damaged (%v): no index is accepted until root clears it with `fwctl upgrade reset-trust`", filepath.Join(u.dir(), updatesTrustFile), err)
	}
	return t, nil
}

func (u *updatesState) saveTrust(t map[string]upgrade.IndexState) error {
	data, _ := json.MarshalIndent(t, "", "  ")
	if err := os.MkdirAll(u.dir(), 0o755); err != nil {
		return err
	}
	tmp := filepath.Join(u.dir(), "."+updatesTrustFile)
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(append(data, '\n'))
	if serr := f.Sync(); err == nil {
		err = serr
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, filepath.Join(u.dir(), updatesTrustFile))
}
