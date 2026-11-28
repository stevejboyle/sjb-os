package daemon

import (
	"context"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stevejboyle/sjb-os/internal/accounts"
	"github.com/stevejboyle/sjb-os/internal/conntrack"
	"github.com/stevejboyle/sjb-os/internal/geoip"
	"github.com/stevejboyle/sjb-os/internal/nft"
	"github.com/stevejboyle/sjb-os/internal/store"
	"github.com/stevejboyle/sjb-os/internal/tags"
)

// withGeoRule is the lab config with a rule denying a country first.
func withGeoRule(t *testing.T) []byte {
	s := string(lab(t))
	return []byte(strings.Replace(s, "rules:\n", "rules:\n  - name: deny-cn\n    from: [users]\n    source: [country:CN]\n    action: deny\n", 1))
}

func TestGeoIPImportRefreshesWithoutRevision(t *testing.T) {
	dir := t.TempDir()
	d, f := setupAt(t, dir)
	root := t.TempDir()
	d.SetGeoIP(geoip.Store{Shipped: filepath.Join(root, "share"), Local: filepath.Join(root, "var")}, nil)
	if err := d.SetCandidate(withGeoRule(t)); err != nil {
		t.Fatal(err)
	}
	// Without a database, a commit naming a country is refused: it would
	// depend on data that can't be resolved.
	if _, err := d.Commit("steve", "geo", 0); err == nil || !strings.Contains(err.Error(), "can't resolve") {
		t.Fatalf("commit without a database: %v", err)
	}
	if strings.Contains(f.Last(), "geo_cn") {
		t.Fatal("a refused commit was applied")
	}
	// An import (partial: two countries) that lists CN resolves it.
	if _, err := d.ImportGeoIP(accounts.Root, []byte("1.0.1.0,1.0.3.255,CN\n8.8.8.0,8.8.8.255,US\n")); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Commit("steve", "geo", 0); err != nil {
		t.Fatal(err)
	}
	revs, _ := d.Revisions()
	policy := d.policy

	st, err := d.ImportGeoIP(accounts.Root, []byte("1.0.1.0,1.0.3.255,CN\n8.8.8.0,8.8.8.255,US\n"))
	if err != nil {
		t.Fatal(err)
	}
	if !st.Available || st.Meta.Origin != "imported" || len(st.InUse) != 1 || st.InUse[0].Code != "CN" || st.InUse[0].Ranges != 1 {
		t.Errorf("status after import: %+v", st)
	}
	if !strings.Contains(f.Last(), "add element inet ngfw geo_cn { 1.0.1.0-1.0.3.255 }") || !strings.Contains(f.Last(), "set geo_cn {") {
		t.Fatalf("the import didn't re-apply the ruleset with the ranges:\n%s", f.Last())
	}
	after, _ := d.Revisions()
	if len(after) != len(revs) {
		t.Errorf("a database refresh made a revision: %d -> %d", len(revs), len(after))
	}
	if d.policy != policy {
		t.Error("the policy (without set elements) changed: conntrack would be flushed for a data refresh")
	}
	if r, err := d.GeoIPLookup("1.0.2.3"); err != nil || r["country"] != "CN" || r["name"] != "China" {
		t.Errorf("lookup %v %v", r, err)
	}
	if _, err := d.GeoIPLookup("not-an-ip"); err == nil {
		t.Error("bad address accepted")
	}

	// A later commit keeps the ranges (same transaction as the ruleset).
	d.SetCandidate(withGeoRule(t))
	if _, err := d.Commit("steve", "again", 0); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(f.Last(), "add element inet ngfw geo_cn") {
		t.Error("a commit dropped the country ranges")
	}

	// An ngfwd restart loads the imported database before the first apply.
	d2, f2 := newAt(t, dir)
	d2.SetGeoIP(geoip.Store{Shipped: filepath.Join(root, "share"), Local: filepath.Join(root, "var")}, nil)
	if err := d2.Start(); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(f2.Last(), "add element inet ngfw geo_cn { 1.0.1.0-1.0.3.255 }") {
		t.Error("after a restart the first ruleset has no country ranges")
	}
}

func TestGeoIPRejectsBadImport(t *testing.T) {
	d, f := setup(t)
	root := t.TempDir()
	d.SetGeoIP(geoip.Store{Shipped: filepath.Join(root, "share"), Local: filepath.Join(root, "var")}, nil)
	n := len(f.Applied)
	if _, err := d.ImportGeoIP(accounts.Root, []byte("garbage")); err == nil {
		t.Fatal("garbage imported")
	}
	if len(f.Applied) != n {
		t.Error("a failed import applied something")
	}
	if st := d.GeoIP(); st.Available {
		t.Errorf("a failed import installed a database: %+v", st)
	}
}

func TestGeoIPUpdateWithoutNetwork(t *testing.T) {
	d, _ := setup(t)
	root := t.TempDir()
	old := geoip.BaseURL
	geoip.BaseURL = "http://127.0.0.1:1" // nothing listens
	defer func() { geoip.BaseURL = old }()
	d.SetGeoIP(geoip.Store{Shipped: filepath.Join(root, "share"), Local: filepath.Join(root, "var")}, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	st, err := d.UpdateGeoIP(ctx)
	if err == nil || st.LastCheck.OK || st.LastCheck.Result == "" {
		t.Errorf("failed update: %v %+v", err, st.LastCheck)
	}
	// The outcome is kept across restarts.
	d.SetGeoIP(geoip.Store{Shipped: filepath.Join(root, "share"), Local: filepath.Join(root, "var")}, nil)
	if st := d.GeoIP(); st.LastCheck.OK || st.LastCheck.Time.IsZero() {
		t.Errorf("last check not kept: %+v", st.LastCheck)
	}
}

// newAt is setupAt without Start: ngfwd's start order can then be followed.
func newAt(t *testing.T, dir string) (*Daemon, *nft.Fake) {
	t.Helper()
	st, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	reg, err := tags.Open(filepath.Join(dir, "tags.json"))
	if err != nil {
		t.Fatal(err)
	}
	f := &nft.Fake{}
	return New(st, reg, f, &conntrack.Fake{}, slog.New(slog.NewTextHandler(io.Discard, nil))), f
}

// withNegatedAllow adds an allow rule for "everything except the US"
// before the lab rules: with US unresolved it must match nothing.
func withNegatedAllow(t *testing.T) []byte {
	s := string(lab(t))
	return []byte(strings.Replace(s, "rules:\n", "rules:\n  - name: not-us\n    from: [users]\n    source: [country:US]\n    source_negate: true\n    action: allow\n", 1))
}

func TestGeoStartupWithoutDatabaseFailsClosed(t *testing.T) {
	dir := t.TempDir()
	d, _ := setupAt(t, dir)
	root := t.TempDir()
	stor := geoip.Store{Shipped: filepath.Join(root, "share"), Local: filepath.Join(root, "var")}
	d.SetGeoIP(stor, nil)
	if _, err := d.ImportGeoIP(accounts.Root, []byte("8.8.8.0,8.8.8.255,US\n1.0.1.0,1.0.3.255,CN\n")); err != nil {
		t.Fatal(err)
	}
	if err := d.SetCandidate(withNegatedAllow(t)); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Commit("steve", "not-us", 0); err != nil {
		t.Fatal(err)
	}
	if st, _ := d.Status(); len(st.GeoDegraded) != 0 {
		t.Fatalf("degraded with a database: %v", st.GeoDegraded)
	}

	// The database is damaged while ngfwd is down; nothing else exists.
	damageGeo(t, stor.Local, func(b []byte) []byte { return []byte("not gzip") })
	d2, f2 := newAt(t, dir)
	d2.SetGeoIP(stor, nil)
	if err := d2.Start(); err != nil {
		t.Fatalf("startup must not fail on a missing database: %v", err)
	}
	applied := f2.Last()
	if strings.Contains(applied, `comment "rule:not-us"`) || !strings.Contains(applied, `# rule "not-us" matches nothing: country:US is unresolved (fail closed)`) {
		t.Fatalf("the negated allow rule wasn't compiled fail closed:\n%s", applied)
	}
	st, _ := d2.Status()
	g := d2.GeoIP()
	if strings.Join(st.GeoDegraded, ",") != "US" || g.State != "unavailable" || strings.Join(g.Unresolved, ",") != "US" {
		t.Errorf("degraded state not reported: status %v, geoip %s %v", st.GeoDegraded, g.State, g.Unresolved)
	}
	// While degraded, commits naming the country are refused...
	d2.SetCandidate(withNegatedAllow(t))
	if _, err := d2.Commit("steve", "again", 0); err == nil {
		t.Error("commit accepted while the country can't be resolved")
	}
	// ...and a database that resolves it restores the rule.
	if _, err := d2.ImportGeoIP(accounts.Root, []byte("8.8.8.0,8.8.8.255,US\n")); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(f2.Last(), `ip saddr != @geo_us`) {
		t.Errorf("the rule wasn't restored after recovery:\n%s", f2.Last())
	}
	if st, _ := d2.Status(); len(st.GeoDegraded) != 0 {
		t.Errorf("still degraded after recovery: %v", st.GeoDegraded)
	}
}

func TestGeoDamagedLocalFallsBackToShipped(t *testing.T) {
	root := t.TempDir()
	stor := geoip.Store{Shipped: filepath.Join(root, "share"), Local: filepath.Join(root, "var")}
	shipped, err := geoip.Parse(strings.NewReader("8.8.8.0,8.8.8.255,US\n"), false)
	if err != nil {
		t.Fatal(err)
	}
	shipped.SetMeta("2026-10", "shipped", time.Now())
	if err := shipped.Save(stor.Shipped); err != nil {
		t.Fatal(err)
	}
	local, _ := geoip.Parse(strings.NewReader("8.8.8.0,8.8.8.255,US\n1.0.1.0,1.0.3.255,CN\n"), false)
	local.SetMeta("2026-11", "imported", time.Now())
	if err := stor.Install(local); err != nil {
		t.Fatal(err)
	}
	if db, probs := stor.Current(); db == nil || db.Meta().Month != "2026-11" || len(probs) != 0 {
		t.Fatalf("newer local copy: %v %v", db, probs)
	}
	// Flip a byte: the checksum catches it, and the shipped copy is used.
	damageGeo(t, stor.Local, func(b []byte) []byte { b[len(b)/2] ^= 0xff; return b })
	db, probs := stor.Current()
	if db == nil || db.Meta().Month != "2026-10" || len(probs) != 1 || !strings.Contains(probs[0].Error(), "damaged") {
		t.Fatalf("damaged local copy: %v %v", db, probs)
	}
	d, _ := setup(t)
	d.SetGeoIP(stor, nil)
	if g := d.GeoIP(); g.Meta.Month != "2026-10" || g.Meta.Origin != "shipped" {
		t.Errorf("the daemon didn't fall back to the shipped copy: %+v", g.Meta)
	}
}

// damageGeo rewrites the country data file a database directory's meta
// names.
func damageGeo(t *testing.T, dir string, f func([]byte) []byte) {
	t.Helper()
	m, err := geoip.ReadMeta(dir)
	if err != nil || m.DataFile == "" {
		t.Fatalf("meta: %+v %v", m, err)
	}
	p := filepath.Join(dir, m.DataFile)
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	os.WriteFile(p, f(b), 0o644)
}
