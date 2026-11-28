package daemon

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stevejboyle/sjb-os/internal/accounts"
	"github.com/stevejboyle/sjb-os/internal/geoip"
	"github.com/stevejboyle/sjb-os/internal/nft"
)

// geoFixture: a daemon whose running config denies country:CN, with an
// imported database putting 1.0.1.0/22 in CN.
func geoFixture(t *testing.T) (*Daemon, *nft.Fake, geoip.Store) {
	return geoFixtureAt(t, time.Now)
}

func geoFixtureAt(t *testing.T, now func() time.Time) (*Daemon, *nft.Fake, geoip.Store) {
	t.Helper()
	dir := t.TempDir()
	d, f := setupAt(t, dir)
	d.Now = now
	root := t.TempDir()
	stor := geoip.Store{Shipped: filepath.Join(root, "share"), Local: filepath.Join(root, "var")}
	d.SetGeoIP(stor, nil)
	if _, err := d.ImportGeoIP(accounts.Root, []byte("1.0.1.0,1.0.3.255,CN\n8.8.8.0,8.8.8.255,US\n")); err != nil {
		t.Fatal(err)
	}
	if err := d.SetCandidate(withGeoRule(t)); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Commit("steve", "deny cn", 0); err != nil {
		t.Fatal(err)
	}
	return d, f, stor
}

// newCN is a replacement database moving CN to 2.0.0.0/24.
const newCN = "2.0.0.0,2.0.0.255,CN\n8.8.8.0,8.8.8.255,US\n"

// assertGeoConsistent: what is reported, looked up, saved and enforced all
// say CN is cn.
func assertGeoConsistent(t *testing.T, d *Daemon, f *nft.Fake, stor geoip.Store, cn string) {
	t.Helper()
	if cc, _, _ := d.GeoOf(cn); cc != "CN" {
		t.Errorf("lookups (GeoOf %s) don't use the database in force: %q", cn, cc)
	}
	saved, _ := stor.Current()
	if saved == nil || saved.Lookup(mustAddr(cn)) != "CN" {
		t.Errorf("the saved database doesn't put %s in CN", cn)
	}
	want := map[string]string{"1.0.1.5": "1.0.1.0-1.0.3.255", "2.0.0.5": "2.0.0.0-2.0.0.255"}[cn]
	if !strings.Contains(f.Last(), "add element inet ngfw geo_cn { "+want+" }") {
		t.Errorf("enforcement doesn't use %s:\n%s", want, f.Last())
	}
}

func TestGeoActivationApplyFailureChangesNothing(t *testing.T) {
	d, f, stor := geoFixture(t)
	f.ApplyErr = func(script string) error {
		if strings.Contains(script, "2.0.0.0-2.0.0.255") {
			return errors.New("injected nft failure")
		}
		return nil
	}
	if _, err := d.ImportGeoIP(accounts.Root, []byte(newCN)); err == nil || !strings.Contains(err.Error(), "previous database stays in use") {
		t.Fatalf("import with nft failing: %v", err)
	}
	assertGeoConsistent(t, d, f, stor, "1.0.1.5")
	// The failure doesn't stick: the next try activates it.
	f.ApplyErr = nil
	if _, err := d.ImportGeoIP(accounts.Root, []byte(newCN)); err != nil {
		t.Fatal(err)
	}
	assertGeoConsistent(t, d, f, stor, "2.0.0.5")
}

func TestGeoActivationSaveFailureRestoresRanges(t *testing.T) {
	d, f, stor := geoFixture(t)
	d.geo.save = func(*geoip.DB) error { return errors.New("injected disk failure") }
	if _, err := d.ImportGeoIP(accounts.Root, []byte(newCN)); err == nil || !strings.Contains(err.Error(), "saving the country database") {
		t.Fatalf("import with saving failing: %v", err)
	}
	// The new ranges were applied, then put back.
	assertGeoConsistent(t, d, f, stor, "1.0.1.5")
	if st, _ := d.Status(); st.Recovery != "" {
		t.Errorf("recovery set although the restore worked: %s", st.Recovery)
	}

	// Saving and the restore both fail: an explicit recovery state.
	f.ApplyErr = func(script string) error {
		if strings.Contains(script, "1.0.1.0-1.0.3.255") {
			return errors.New("injected nft failure on restore")
		}
		return nil
	}
	if _, err := d.ImportGeoIP(accounts.Root, []byte(newCN)); err == nil || !strings.Contains(err.Error(), "restoring the previous ranges also failed") {
		t.Fatalf("double failure: %v", err)
	}
	if st, _ := d.Status(); !strings.Contains(st.Recovery, "couldn't be saved") {
		t.Errorf("no recovery state: %q", st.Recovery)
	}
	if cc, _, _ := d.GeoOf("1.0.1.5"); cc != "CN" {
		t.Error("an unsaved database was published")
	}
}

func TestGeoActivationBadCandidate(t *testing.T) {
	d, f, stor := geoFixture(t)
	before := f.Last()
	if _, err := d.ImportGeoIP(accounts.Root, []byte("1.0.1.0,nonsense,CN\n")); err == nil {
		t.Fatal("bad file imported")
	}
	if f.Last() != before {
		t.Error("a bad file changed the ruleset")
	}
	assertGeoConsistent(t, d, f, stor, "1.0.1.5")
}

// A crash after the new ranges were applied but before the meta (the
// commit point) was written: the restart applies what is saved.
func TestGeoActivationCrashBeforeCommit(t *testing.T) {
	dir := t.TempDir()
	d, _ := setupAt(t, dir)
	root := t.TempDir()
	stor := geoip.Store{Shipped: filepath.Join(root, "share"), Local: filepath.Join(root, "var")}
	d.SetGeoIP(stor, nil)
	if _, err := d.ImportGeoIP(accounts.Root, []byte("1.0.1.0,1.0.3.255,CN\n8.8.8.0,8.8.8.255,US\n")); err != nil {
		t.Fatal(err)
	}
	d.SetCandidate(withGeoRule(t))
	if _, err := d.Commit("steve", "deny cn", 0); err != nil {
		t.Fatal(err)
	}
	// Simulate the crash: the new data file is on disk, the meta isn't.
	d.geo.save = func(db *geoip.DB) error {
		return errors.New("crash") // nothing committed
	}
	d.ImportGeoIP(accounts.Root, []byte(newCN))
	d2, f2 := newAt(t, dir)
	d2.SetGeoIP(stor, nil)
	if err := d2.Start(); err != nil {
		t.Fatal(err)
	}
	assertGeoConsistent(t, d2, f2, stor, "1.0.1.5")
}

// A download that finishes after a newer import must not replace it, and
// imports and updates never run at the same time.
func TestGeoConcurrentUpdateAndImport(t *testing.T) {
	geoip.MinRows, geoip.MinCountries = 2, 2
	defer func() { geoip.MinRows, geoip.MinCountries = 200000, 200 }()
	release := make(chan struct{})
	started := make(chan struct{}, 1)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.Contains(r.URL.Path, "dbip-country-lite-2026-11"):
			started <- struct{}{}
			<-release
			w.Write(gzipped("3.0.0.0,3.0.0.255,CN\n8.8.8.0,8.8.8.255,US\n"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	old := geoip.BaseURL
	geoip.BaseURL = srv.URL
	defer func() { geoip.BaseURL = old }()

	// The fixture's import is October's; the download finds November's.
	clock := time.Date(2026, 10, 15, 12, 0, 0, 0, time.UTC)
	d, f, stor := geoFixtureAt(t, func() time.Time { return clock })
	d.geo.client = srv.Client()
	clock = time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
	var wg sync.WaitGroup
	wg.Add(2)
	var updErr, impErr error
	go func() { defer wg.Done(); _, updErr = d.UpdateGeoIP(context.Background()) }()
	<-started // the download is in flight, holding the geo operation lock
	go func() {
		defer wg.Done()
		_, impErr = d.ImportGeoIP(accounts.Root, []byte(newCN)) // this month: 2026-12
	}()
	close(release)
	wg.Wait()
	if impErr != nil {
		t.Fatalf("import: %v", impErr)
	}
	_ = updErr // AS fails (404); the country part is what matters here
	// The update (2026-11) ran first; the import (2026-12) after it wins.
	assertGeoConsistent(t, d, f, stor, "2.0.0.5")
	if g := d.GeoIP(); g.Meta.Origin != "imported" || g.Meta.Month != "2026-12" {
		t.Errorf("in use: %+v", g.Meta)
	}
	// A later update that only finds the older month leaves it alone.
	st, _ := d.UpdateGeoIP(context.Background())
	if !strings.Contains(st.LastCheck.Result, "country up to date (2026-12)") {
		t.Errorf("an older download replaced a newer import: %s", st.LastCheck.Result)
	}
	assertGeoConsistent(t, d, f, stor, "2.0.0.5")
}

func mustAddr(s string) netip.Addr { return netip.MustParseAddr(s) }
