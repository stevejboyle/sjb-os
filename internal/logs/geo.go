package logs

import "strconv"

// Geo is where an entry's addresses are: the country and autonomous system
// of the source and of the destination. ngfwd looks them up when the entry
// is read or forwarded (Journal.Geo), not when the connection happened, so
// an old entry read after a monthly refresh shows the newer data. GeoDB,
// ASNDB and GeoEnriched say which data classified it and when: both
// lookups come from one snapshot of the databases. A database that isn't
// there is "none", which tells "no data" apart from "no country" (a blank
// country with a database means a private, reserved or unlisted address).
type Geo struct {
	SrcCountry string `json:"src_country,omitempty"`
	SrcASN     uint32 `json:"src_asn,omitempty"`
	SrcASOrg   string `json:"src_as_org,omitempty"`
	DstCountry string `json:"dst_country,omitempty"`
	DstASN     uint32 `json:"dst_asn,omitempty"`
	DstASOrg   string `json:"dst_as_org,omitempty"`
	// GeoDB and ASNDB name the databases ("dbip-country-lite 2026-11", or
	// "none"); GeoEnriched is when the lookup ran (RFC 3339, UTC).
	GeoDB       string `json:"geo_db,omitempty"`
	ASNDB       string `json:"asn_db,omitempty"`
	GeoEnriched string `json:"geo_enriched,omitempty"`
}

// GeoFunc enriches a source and destination address from one snapshot of
// the databases; nil leaves entries unenriched.
type GeoFunc func(src, dst string) Geo

// fill sets g from f for src and dst, replacing whatever g held (a journal
// line never supplies these). A nil f leaves g empty.
func (g *Geo) fill(f GeoFunc, src, dst string) {
	*g = Geo{}
	if f == nil {
		return
	}
	*g = f(src, dst)
}

// ASText is an AS as the logs show it: "AS15169 Google LLC".
func ASText(asn uint32, org string) string {
	if asn == 0 {
		return ""
	}
	s := "AS" + strconv.FormatUint(uint64(asn), 10)
	if org != "" {
		s += " " + org
	}
	return s
}

// value is a geo column's text; ok is false for other columns. Besides the
// display columns, src_asnum/dst_asnum (the number alone) and
// src_org/dst_org serve queries.
func (g Geo) value(col string) (string, bool) {
	num := func(n uint32) string {
		if n == 0 {
			return ""
		}
		return strconv.FormatUint(uint64(n), 10)
	}
	switch col {
	case "src_country":
		return g.SrcCountry, true
	case "dst_country":
		return g.DstCountry, true
	case "src_asn":
		return ASText(g.SrcASN, g.SrcASOrg), true
	case "dst_asn":
		return ASText(g.DstASN, g.DstASOrg), true
	case "src_asnum":
		return num(g.SrcASN), true
	case "dst_asnum":
		return num(g.DstASN), true
	case "src_org":
		return g.SrcASOrg, true
	case "dst_org":
		return g.DstASOrg, true
	}
	return "", false
}

// geoSchema are the query fields every log with addresses gets.
var geoSchema = Schema{
	"src_country": {kText, []string{"src_country"}, "source country, e.g. src_country = CN"},
	"dst_country": {kText, []string{"dst_country"}, "destination country"},
	"country":     {kText, []string{"src_country", "dst_country"}, "either country"},
	"src_asn":     {kNum, []string{"src_asnum"}, "source AS number, e.g. src_asn = 15169"},
	"dst_asn":     {kNum, []string{"dst_asnum"}, "destination AS number"},
	"asn":         {kNum, []string{"src_asnum", "dst_asnum"}, "either AS number"},
	"src_org":     {kText, []string{"src_org"}, "source AS organisation, e.g. src_org ~ google"},
	"dst_org":     {kText, []string{"dst_org"}, "destination AS organisation"},
	"org":         {kText, []string{"src_org", "dst_org"}, "either AS organisation"},
}

// withGeo returns s plus the geo query fields.
func withGeo(s Schema) Schema {
	for k, v := range geoSchema {
		s[k] = v
	}
	return s
}
