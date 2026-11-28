package daemon

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/stevejboyle/sjb-os/internal/accounts"
	"github.com/stevejboyle/sjb-os/internal/compiler"
	"github.com/stevejboyle/sjb-os/internal/config"
	"github.com/stevejboyle/sjb-os/internal/geoip"
	"github.com/stevejboyle/sjb-os/internal/logs"
)

// geoState is the country and AS databases in use. Its fields are guarded
// by d.mu; d.geoLookup mirrors db and asn for lock-free lookups.
type geoState struct {
	store  *geoip.Store
	db     *geoip.DB
	asn    *geoip.ASNDB
	client *http.Client
	check  GeoIPCheck // the last update check (both databases)
	// op serialises updates and imports end to end (downloads included,
	// never d.mu), so an older result can't overwrite a newer one.
	op sync.Mutex
	// save and saveASN persist a database (the store's Install; tests
	// inject failures).
	save    func(*geoip.DB) error
	saveASN func(*geoip.ASNDB) error
}

// geoDBs is what GeoOf reads: the databases and their names, published
// together so a lookup's data and the version it reports always match.
type geoDBs struct {
	db            *geoip.DB
	asn           *geoip.ASNDB
	dbName, asnDB string
}

// publishGeoLocked makes the databases in use visible to GeoOf.
func (d *Daemon) publishGeoLocked() {
	g := &geoDBs{db: d.geo.db, asn: d.geo.asn, dbName: "none", asnDB: "none"}
	if g.db != nil {
		g.dbName = geoip.Source + " " + g.db.Meta().Month
	}
	if g.asn != nil {
		g.asnDB = geoip.ASNSource + " " + g.asn.Meta().Month
	}
	d.geoLookup.Store(g)
}

// GeoOf returns the country and AS of an address: "" and 0 for private
// and reserved ranges (DB-IP's ZZ), IPv6, bad input and missing data. It
// never takes d.mu, so reading logs never waits on a commit.
func (d *Daemon) GeoOf(addr string) (country string, asn uint32, org string) {
	g := d.geoLookup.Load()
	if g == nil {
		return "", 0, ""
	}
	return g.lookup(addr)
}

func (g *geoDBs) lookup(addr string) (country string, asn uint32, org string) {
	a, err := netip.ParseAddr(addr)
	if err != nil || !a.Is4() {
		return "", 0, ""
	}
	if cc := g.db.Lookup(a); cc != "ZZ" {
		country = cc
	}
	asn, org = g.asn.Lookup(a)
	return country, asn, org
}

// GeoPair enriches a log entry's source and destination for the logs
// (logs.Journal.Geo): both from one snapshot of the databases, with that
// snapshot's names and the time of the lookup. Lock-free, like GeoOf.
func (d *Daemon) GeoPair(src, dst string) logs.Geo {
	g := d.geoLookup.Load()
	if g == nil {
		return logs.Geo{}
	}
	var out logs.Geo
	out.SrcCountry, out.SrcASN, out.SrcASOrg = g.lookup(src)
	out.DstCountry, out.DstASN, out.DstASOrg = g.lookup(dst)
	out.GeoDB, out.ASNDB = g.dbName, g.asnDB
	out.GeoEnriched = d.Now().UTC().Format(time.RFC3339)
	return out
}

// GeoIPCheck is the outcome of the last update check.
type GeoIPCheck struct {
	Time   time.Time `json:"time,omitempty"`
	OK     bool      `json:"ok"`
	Result string    `json:"result,omitempty"` // "up to date", "updated to 2026-11", or the error
}

const geoCheckFile = "check.json"

// SetGeoIP sets where the country and AS databases live and loads the ones
// in use. client (nil: a default) downloads new months.
func (d *Daemon) SetGeoIP(store geoip.Store, client *http.Client) {
	db, problems := store.Current()
	for _, err := range problems {
		if db != nil {
			d.log.Warn("a country database copy is unusable; using the other (last known good)", "err", err, "using", db.Meta().Origin+" "+db.Meta().Month)
		} else {
			d.log.Error("country database unusable; rules naming countries are enforced fail closed until a usable one is installed", "err", err)
		}
	}
	asn, err := store.CurrentASN()
	if err != nil {
		if asn != nil {
			d.log.Warn("an AS database copy is unusable; using the other", "err", err)
		} else {
			d.log.Warn("AS database unusable; logs show no AS until it is replaced", "err", err)
		}
	}
	var check GeoIPCheck
	if data, err := os.ReadFile(filepath.Join(store.Local, geoCheckFile)); err == nil {
		json.Unmarshal(data, &check)
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	store.Tidy() // what an interrupted save left behind
	d.geo = &geoState{store: &store, db: db, asn: asn, client: client, check: check, save: store.Install, saveASN: store.InstallASN}
	d.publishGeoLocked()
}

// geoSource is the database for a compile (nil, not a nil pointer, when
// there is none). Callers hold d.mu.
func (d *Daemon) geoSource() compiler.GeoSource {
	if d.geo == nil || d.geo.db == nil {
		return nil
	}
	return d.geo.db
}

// GeoIPStatus is what `show geoip` and the web UI show.
type GeoIPStatus struct {
	Available   bool         `json:"available"` // a database is loaded
	Meta        geoip.Meta   `json:"meta"`
	AgeDays     int          `json:"age_days"` // since the database was installed
	AutoUpdate  bool         `json:"auto_update"`
	LastCheck   GeoIPCheck   `json:"last_check"`
	InUse       []GeoCountry `json:"in_use"` // countries the running rules use
	ASN         ASNStatus    `json:"asn"`    // the AS database (logs)
	Attribution string       `json:"attribution"`
	// State is the country database's: ok (full), partial (an import
	// listing only some countries) or unavailable.
	State string `json:"state"`
	// Unresolved are countries the rules in force name that the database
	// can't resolve: those rules are enforced fail closed.
	Unresolved []string `json:"unresolved"`
}

// ASNStatus describes the AS database.
type ASNStatus struct {
	Available bool       `json:"available"`
	Meta      geoip.Meta `json:"meta"`
	AgeDays   int        `json:"age_days"`
}

// GeoCountry is a country the rules use.
type GeoCountry struct {
	Code   string `json:"code"`
	Name   string `json:"name"`
	Ranges int    `json:"ranges"`
}

// GeoIP reports the country database and the countries in use.
func (d *Daemon) GeoIP() GeoIPStatus {
	d.mu.Lock()
	defer d.mu.Unlock()
	st := GeoIPStatus{Attribution: geoip.Attribution, AutoUpdate: true, InUse: []GeoCountry{}, State: d.geoStateLocked(), Unresolved: slices.Clone(d.geoUnresolved)}
	if st.Unresolved == nil {
		st.Unresolved = []string{}
	}
	if d.running != nil {
		st.AutoUpdate = d.running.System.GeoIPAutoUpdateOn()
	}
	if d.geo == nil {
		return st
	}
	st.LastCheck = d.geo.check
	var counts map[string]int
	if db := d.geo.db; db != nil {
		st.Available, st.Meta = true, db.Meta()
		if !st.Meta.Installed.IsZero() {
			st.AgeDays = int(d.Now().Sub(st.Meta.Installed).Hours() / 24)
		}
		counts = db.Countries()
	}
	if a := d.geo.asn; a != nil {
		st.ASN = ASNStatus{Available: true, Meta: a.Meta()}
		if !st.ASN.Meta.Installed.IsZero() {
			st.ASN.AgeDays = int(d.Now().Sub(st.ASN.Meta.Installed).Hours() / 24)
		}
	}
	if d.running != nil {
		for _, cc := range compiler.UsedCountries(d.running) {
			st.InUse = append(st.InUse, GeoCountry{Code: cc, Name: geoip.Names[cc], Ranges: counts[cc]})
		}
	}
	return st
}

// GeoIPLookup returns the country and AS of an IPv4 address.
func (d *Daemon) GeoIPLookup(ip string) (map[string]string, error) {
	a, err := netip.ParseAddr(ip)
	if err != nil || !a.Is4() {
		return nil, fmt.Errorf("%w: %q is not an IPv4 address", ErrInvalid, ip)
	}
	g := d.geoLookup.Load()
	if g == nil || (g.db == nil && g.asn == nil) {
		return nil, fmt.Errorf("%w: there is no country or AS database yet", ErrInvalid)
	}
	cc := g.db.Lookup(a)
	if cc == "ZZ" { // DB-IP's private and reserved ranges
		cc = ""
	}
	out := map[string]string{"ip": ip, "country": cc, "name": geoip.Names[cc]}
	if n, org := g.asn.Lookup(a); n != 0 {
		out["asn"], out["as_org"] = fmt.Sprint(n), org
	}
	return out, nil
}

// installGeoLocked makes db the database in use and re-applies the running
// ruleset with its ranges (one atomic transaction; no new revision).
func (d *Daemon) installGeoLocked(cand *geoip.DB) error {
	// 1. Compile the running config against the candidate without making
	// it the database in use.
	cfg := d.running
	if cfg == nil {
		cfg = &config.Config{}
	}
	uses := len(compiler.UsedCountries(cfg)) > 0
	var res *compiler.Result
	if uses {
		opts := d.compileOpts(cfg)
		opts.Geo = cand
		r, err := compiler.CompileWith(cfg, d.snapshot(), opts)
		if err != nil {
			return fmt.Errorf("compiling with the new country data: %w", err)
		}
		// 2. Apply it (nft -f is atomic: on failure nothing changed).
		if err := d.nft.Apply(r.Script()); err != nil {
			return fmt.Errorf("applying the new country ranges (the previous database stays in use): %w", err)
		}
		res = r
	}
	// 3. Persist it; the meta file is the commit point. If that fails, put
	// the previous ranges back so enforcement matches what is on disk.
	if err := d.geo.save(cand); err != nil {
		if uses {
			if rerr := d.reapplyRunningLocked(); rerr != nil {
				d.recovery = fmt.Sprintf("a new country database was applied but couldn't be saved (%v), and restoring the previous ranges failed (%v): "+
					"enforcement uses %s while the saved database is %s. Restart ngfwd to re-apply the saved database", err, rerr, cand.Meta().Month, d.activeGeoMonthLocked())
				d.log.Error("country database activation failed and could not be undone", "err", err, "restore_err", rerr)
				return fmt.Errorf("saving the country database: %w; restoring the previous ranges also failed: %v (see show status)", err, rerr)
			}
		}
		return fmt.Errorf("saving the country database (the previous one stays in use): %w", err)
	}
	// 4. Publish it for status and the logs, and record what was applied.
	d.geo.db = cand
	d.publishGeoLocked()
	if res != nil {
		d.noteGeoLocked(res)
	}
	return nil
}

func (d *Daemon) activeGeoMonthLocked() string {
	if d.geo == nil || d.geo.db == nil {
		return "none"
	}
	return d.geo.db.Meta().Month
}

// newerThanLocked reports whether a downloaded month would replace the
// database in use: it must be a later month. (An operator's import always
// does.) Callers hold d.mu.
func (d *Daemon) newerThanLocked(month string) bool {
	return d.geo.db == nil || month > d.geo.db.Meta().Month
}

// installASNLocked makes db the AS database in use (logs only: nothing to
// re-apply): saved first, published once saved.
func (d *Daemon) installASNLocked(db *geoip.ASNDB) error {
	if err := d.geo.saveASN(db); err != nil {
		return fmt.Errorf("saving the AS database (the previous one stays in use): %w", err)
	}
	d.geo.asn = db
	d.publishGeoLocked()
	return nil
}

func (d *Daemon) recordGeoCheckLocked(ok bool, result string) {
	d.geo.check = GeoIPCheck{Time: d.Now().UTC(), OK: ok, Result: result}
	if b, err := json.Marshal(d.geo.check); err == nil {
		os.MkdirAll(d.geo.store.Local, 0o755)
		os.WriteFile(filepath.Join(d.geo.store.Local, geoCheckFile), b, 0o644)
	}
}

// UpdateGeoIP downloads newer months of the country and AS databases, if
// there are any, and applies them. Each is checked on its own; the check's
// result says how each went.
func (d *Daemon) UpdateGeoIP(ctx context.Context) (GeoIPStatus, error) {
	d.mu.Lock()
	if d.geo == nil {
		d.mu.Unlock()
		return GeoIPStatus{}, fmt.Errorf("%w: geo-blocking isn't available here", ErrInvalid)
	}
	g := d.geo
	d.mu.Unlock()
	g.op.Lock()
	defer g.op.Unlock()
	d.mu.Lock()
	have, haveASN := "", ""
	if d.geo.db != nil {
		have = d.geo.db.Meta().Month
	}
	if d.geo.asn != nil {
		haveASN = d.geo.asn.Meta().Month
	}
	client := d.geo.client
	d.mu.Unlock()
	// The downloads run without the lock: commits go on meanwhile.
	db, err := geoip.Fetch(ctx, client, d.Now(), have)
	adb, aerr := geoip.FetchASN(ctx, client, d.Now(), haveASN)
	d.mu.Lock()
	var results []string
	var errs []error
	switch {
	case err != nil:
		errs = append(errs, fmt.Errorf("country: %w", err))
		results = append(results, "country: "+err.Error())
	case db == nil:
		results = append(results, "country up to date ("+have+")")
	case !d.newerThanLocked(db.Meta().Month):
		// Something newer was installed while this one downloaded.
		results = append(results, "country up to date ("+d.activeGeoMonthLocked()+")")
	default:
		if err := d.installGeoLocked(db); err != nil {
			errs = append(errs, err)
			results = append(results, "country: "+err.Error())
		} else {
			results = append(results, "country updated to "+db.Meta().Month)
			d.log.Info("country database updated", "month", db.Meta().Month, "countries", db.Meta().Countries)
		}
	}
	switch {
	case aerr != nil:
		errs = append(errs, fmt.Errorf("AS: %w", aerr))
		results = append(results, "AS: "+aerr.Error())
	case adb == nil:
		results = append(results, "AS up to date ("+haveASN+")")
	case d.geo.asn != nil && adb.Meta().Month <= d.geo.asn.Meta().Month:
		results = append(results, "AS up to date ("+d.geo.asn.Meta().Month+")")
	default:
		if err := d.installASNLocked(adb); err != nil {
			errs = append(errs, err)
			results = append(results, "AS: "+err.Error())
		} else {
			results = append(results, "AS updated to "+adb.Meta().Month)
			d.log.Info("AS database updated", "month", adb.Meta().Month, "asns", adb.Meta().ASNs)
		}
	}
	d.recordGeoCheckLocked(len(errs) == 0, strings.Join(results, "; "))
	d.mu.Unlock()
	return d.GeoIP(), errors.Join(errs...)
}

// ImportGeoIP installs a DB-IP country or ASN CSV (gzipped or not; told
// apart by their columns) supplied by the operator, for appliances without
// internet access. It may be partial.
func (d *Daemon) ImportGeoIP(c accounts.Caller, data []byte) (GeoIPStatus, error) {
	if geoip.IsASNCSV(data) {
		return d.importASN(c, data)
	}
	db, err := geoip.Parse(bytes.NewReader(data), false)
	if err != nil {
		return GeoIPStatus{}, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	// It counts as this month's, so it stays in use until a newer month.
	db.SetMeta(d.Now().UTC().Format("2006-01"), "imported", d.Now())
	g := d.geoOp()
	if g == nil {
		return GeoIPStatus{}, fmt.Errorf("%w: geo-blocking isn't available here", ErrInvalid)
	}
	defer g.op.Unlock()
	d.mu.Lock()
	err = d.installGeoLocked(db)
	if err == nil {
		d.recordGeoCheckLocked(true, "imported by "+c.Author())
	}
	d.mu.Unlock()
	if err != nil {
		return GeoIPStatus{}, err
	}
	d.log.Info("country database imported", "by", c.Author(), "rows", db.Meta().Rows, "countries", db.Meta().Countries)
	return d.GeoIP(), nil
}

func (d *Daemon) importASN(c accounts.Caller, data []byte) (GeoIPStatus, error) {
	db, err := geoip.ParseASN(bytes.NewReader(data), false)
	if err != nil {
		return GeoIPStatus{}, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	db.SetMeta(d.Now().UTC().Format("2006-01"), "imported", d.Now())
	g := d.geoOp()
	if g == nil {
		return GeoIPStatus{}, fmt.Errorf("%w: geo-blocking isn't available here", ErrInvalid)
	}
	defer g.op.Unlock()
	d.mu.Lock()
	err = d.installASNLocked(db)
	if err == nil {
		d.recordGeoCheckLocked(true, "AS database imported by "+c.Author())
	}
	d.mu.Unlock()
	if err != nil {
		return GeoIPStatus{}, err
	}
	d.log.Info("AS database imported", "by", c.Author(), "rows", db.Meta().Rows, "asns", db.Meta().ASNs)
	return d.GeoIP(), nil
}

// RunGeoIPUpdates checks daily for newer months while auto-update is on:
// the logs use both databases whether or not rules name countries.
func (d *Daemon) RunGeoIPUpdates(ctx context.Context) {
	t := time.NewTicker(time.Hour)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		d.mu.Lock()
		due := d.geoUpdateDueLocked()
		d.mu.Unlock()
		if !due {
			continue
		}
		if _, err := d.UpdateGeoIP(ctx); err != nil {
			d.log.Warn("country or AS database update failed", "err", err)
		}
	}
}

// geoUpdateDueLocked: auto-update is on and the last check was 23 hours
// ago or more (whether or not rules name countries).
func (d *Daemon) geoUpdateDueLocked() bool {
	return d.geo != nil && d.running != nil && d.running.System.GeoIPAutoUpdateOn() &&
		d.Now().Sub(d.geo.check.Time) >= 23*time.Hour
}

// geoMetricsLocked is the databases' state for monitoring (have false
// without geo support; asnAge nil without an AS database).
func (d *Daemon) geoMetricsLocked() (age float64, ok bool, inUse int, asnAge *float64, have bool) {
	if d.geo == nil {
		return 0, false, 0, nil, false
	}
	if d.geo.asn != nil && !d.geo.asn.Meta().Installed.IsZero() {
		a := d.Now().Sub(d.geo.asn.Meta().Installed).Seconds()
		asnAge = &a
	}
	if d.geo.db != nil && !d.geo.db.Meta().Installed.IsZero() {
		age = d.Now().Sub(d.geo.db.Meta().Installed).Seconds()
	}
	ok = d.geo.check.Time.IsZero() || d.geo.check.OK
	if d.running != nil {
		inUse = len(compiler.UsedCountries(d.running))
	}
	return age, ok, inUse, asnAge, true
}

// noteGeoLocked records which countries the ruleset just applied compiled
// fail closed, and logs a change.
func (d *Daemon) noteGeoLocked(res *compiler.Result) {
	if slices.Equal(d.geoUnresolved, res.GeoUnresolved) {
		return
	}
	if len(res.GeoUnresolved) > 0 {
		d.log.Warn("country policy degraded: rules naming these countries are enforced fail closed (allow rules don't match them; deny and reset rules match any address on that side) until a database that resolves them is installed",
			"countries", countryList(res.GeoUnresolved), "why", d.geoStateReasonLocked())
	} else if len(d.geoUnresolved) > 0 {
		d.log.Info("country policy restored: every country the rules name resolves again", "countries", countryList(d.geoUnresolved))
	}
	d.geoUnresolved = slices.Clone(res.GeoUnresolved)
}

// countryList renders codes as "country:CN, country:RU".
func countryList(ccs []string) string {
	out := make([]string, len(ccs))
	for i, cc := range ccs {
		out[i] = "country:" + cc
	}
	return strings.Join(out, ", ")
}

// geoState says what the country database in use is: "ok" (full),
// "partial" (an import listing only some countries) or "unavailable".
// Callers hold d.mu.
func (d *Daemon) geoStateLocked() string {
	switch {
	case d.geo == nil || d.geo.db == nil:
		return "unavailable"
	case d.geo.db.Partial():
		return "partial"
	}
	return "ok"
}

func (d *Daemon) geoStateReasonLocked() string {
	switch d.geoStateLocked() {
	case "unavailable":
		return "no usable country database"
	case "partial":
		return "the database in use is a partial import"
	}
	return "the database doesn't resolve them"
}

// geoOp takes the geo operation lock (nil without geo support). Callers
// unlock g.op.
func (d *Daemon) geoOp() *geoState {
	d.mu.Lock()
	g := d.geo
	d.mu.Unlock()
	if g == nil {
		return nil
	}
	g.op.Lock()
	return g
}
