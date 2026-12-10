package compiler

import (
	"flag"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/stevejboyle/sjb-os/internal/appid"
	"github.com/stevejboyle/sjb-os/internal/config"
	"github.com/stevejboyle/sjb-os/internal/geoip"
)

var update = flag.Bool("update", false, "rewrite golden files")

// TestGolden compiles each example config and compares against
// testdata/<name>.nft. Run `go test ./internal/compiler -update` after an
// intended change, then review the diff.
func TestGolden(t *testing.T) {
	tags := map[string][]TagEntry{
		"quarantine": {
			{IP: netip.MustParseAddr("10.10.1.66"), Remaining: 90 * time.Minute},
			{IP: netip.MustParseAddr("10.10.1.20")},
		},
		"unused-tag": {{IP: netip.MustParseAddr("10.9.9.9")}},
	}
	for _, name := range []string{"basic", "lab", "vrf", "routing", "dhcp", "appid", "ips", "decryption", "nat", "lab-dmz-bgp", "vpn"} {
		t.Run(name, func(t *testing.T) {
			cfg, err := config.Load(filepath.Join("..", "..", "examples", name+".yaml"))
			if err != nil {
				t.Fatal(err)
			}
			res, err := Compile(cfg, tags)
			if err != nil {
				t.Fatal(err)
			}
			got := res.Ruleset
			if len(res.Warnings) > 0 {
				got += "\n# warnings:\n# " + strings.Join(res.Warnings, "\n# ") + "\n"
			}
			golden := filepath.Join("testdata", name+".nft")
			if *update {
				if err := os.WriteFile(golden, []byte(got), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			want, err := os.ReadFile(golden)
			if err != nil {
				t.Fatalf("%v (run with -update to create)", err)
			}
			if got != string(want) {
				t.Errorf("ruleset differs from %s; run with -update and review.\n--- got ---\n%s", golden, got)
			}
		})
	}
}

func compile(t *testing.T, c *config.Config) *Result {
	t.Helper()
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	res, err := Compile(c, nil)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func base() *config.Config {
	return &config.Config{
		System: config.System{Hostname: "fw"},
		Zones:  []config.Zone{{Name: "a"}, {Name: "b"}, {Name: "empty"}},
		Interfaces: []config.Interface{
			{Name: "eth1", Zone: "a"}, {Name: "eth2", Zone: "b"}, {Name: "eth3", Zone: "b"},
		},
		Addresses: []config.Address{{Name: "h1", CIDR: "10.0.0.1"}, {Name: "n1", CIDR: "10.1.0.9/16"}},
		AddressGroups: []config.AddressGroup{
			{Name: "bad", Tag: "bad-actors"},
			{Name: "both", Static: []string{"h1", "n1"}},
		},
		Services: []config.Service{
			{Name: "web", Protocol: "tcp", Ports: "80,443"},
			{Name: "alt", Protocol: "tcp", Ports: "443,8080"},
			{Name: "dns", Protocol: "udp", Ports: "53"},
		},
	}
}

func TestExpansion(t *testing.T) {
	c := base()
	c.Rules = []config.Rule{{
		Name: "r", From: []string{"a"}, To: []string{"b"},
		Source:  []string{"h1", "bad"},
		Service: []string{"web", "alt", "dns"},
		Action:  "allow",
	}}
	res := compile(t, c)
	for _, want := range []string{
		`iifname "eth1" oifname { "eth2", "eth3" } ip saddr 10.0.0.1 meta l4proto tcp th dport { 80, 443, 8080 } counter ct mark set ct mark and 0xffffbfff ct label set 1 accept comment "rule:r"`,
		`ip saddr 10.0.0.1 meta l4proto udp th dport 53 counter ct mark set ct mark and 0xffffbfff ct label set 1 accept`,
		`ip saddr @dag_bad_actors meta l4proto tcp th dport { 80, 443, 8080 } counter ct mark set ct mark and 0xffffbfff ct label set 1 accept`,
		`ip saddr @dag_bad_actors meta l4proto udp th dport 53 counter ct mark set ct mark and 0xffffbfff ct label set 1 accept`,
		`set dag_bad_actors {`,
	} {
		if !strings.Contains(res.Ruleset, want) {
			t.Errorf("missing %q in:\n%s", want, res.Ruleset)
		}
	}
	if n := strings.Count(res.Ruleset, `comment "rule:r"`); n != 4 {
		t.Errorf("want 4 expanded lines, got %d", n)
	}
}

func TestStaticGroupMasksPrefix(t *testing.T) {
	c := base()
	c.Rules = []config.Rule{{Name: "r", Destination: []string{"both"}, Action: "deny"}}
	res := compile(t, c)
	if !strings.Contains(res.Ruleset, `ip daddr { 10.0.0.1, 10.1.0.0/16 } counter ct mark set ct mark or 0x4000 ct label set 1 drop`) {
		t.Errorf("unexpected ruleset:\n%s", res.Ruleset)
	}
}

func TestResetVerdicts(t *testing.T) {
	c := base()
	c.Rules = []config.Rule{
		{Name: "any-svc", Action: "reset"},
		{Name: "udp-svc", Service: []string{"dns"}, Action: "reset"},
	}
	res := compile(t, c)
	for _, want := range []string{
		`meta l4proto tcp counter ct mark set ct mark or 0x4000 ct label set 1 reject with tcp reset comment "rule:any-svc"`,
		`counter ct mark set ct mark or 0x4000 ct label set 1 reject with icmpx type admin-prohibited comment "rule:any-svc"`,
		`meta l4proto udp th dport 53 counter ct mark set ct mark or 0x4000 ct label set 1 reject with icmpx type admin-prohibited comment "rule:udp-svc"`,
	} {
		if !strings.Contains(res.Ruleset, want) {
			t.Errorf("missing %q in:\n%s", want, res.Ruleset)
		}
	}
}

func TestSkips(t *testing.T) {
	c := base()
	c.System.AppID = "off" // application rules need App Identification
	c.Rules = []config.Rule{
		{Name: "app", Application: []string{"bittorrent"}, Action: "deny"},
		{Name: "nozone", From: []string{"empty"}, Action: "allow"},
	}
	res := compile(t, c)
	if len(res.Warnings) != 2 {
		t.Fatalf("want 2 warnings, got %v", res.Warnings)
	}
	if strings.Contains(res.Ruleset, `comment "rule:app"`) || strings.Contains(res.Ruleset, `comment "rule:nozone"`) {
		t.Errorf("skipped rules must not compile to nft rules:\n%s", res.Ruleset)
	}
}

func TestIPv6Rejected(t *testing.T) {
	c := base()
	c.Addresses[0].CIDR = "2001:db8::1"
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	if _, err := Compile(c, nil); err == nil || !strings.Contains(err.Error(), "IPv6") {
		t.Fatalf("want IPv6 error, got %v", err)
	}
}

func TestNAT(t *testing.T) {
	c := base()
	c.NAT = []config.NATRule{{Name: "out", From: []string{"a"}, To: []string{"b"}, Source: []string{"h1"}, Type: "masquerade"}}
	res := compile(t, c)
	for _, want := range []string{
		"type nat hook postrouting priority srcnat; policy accept;",
		`iifname "eth1" oifname { "eth2", "eth3" } ip saddr 10.0.0.1 counter masquerade comment "nat:out"`,
	} {
		if !strings.Contains(res.Ruleset, want) {
			t.Errorf("missing %q in:\n%s", want, res.Ruleset)
		}
	}
	if strings.Contains(compile(t, base()).Ruleset, "postrouting") {
		t.Error("no NAT rules should mean no postrouting chain")
	}
}

func TestInputProtectsFirewall(t *testing.T) {
	c := base()
	c.Interfaces = append(c.Interfaces, config.Interface{Name: "mgmt0"})
	c.System.MgmtInterface = "mgmt0"
	res := compile(t, c)
	for _, want := range []string{
		"type filter hook input priority filter; policy accept;",
		`iifname { "eth1", "eth2", "eth3" } meta l4proto icmp accept`,
		`iifname { "eth1", "eth2", "eth3" } counter drop comment "zone-to-firewall"`,
	} {
		if !strings.Contains(res.Ruleset, want) {
			t.Errorf("missing %q in:\n%s", want, res.Ruleset)
		}
	}
	if strings.Contains(res.Ruleset, `"mgmt0"`) {
		t.Error("management interface must never appear in the ruleset")
	}
}

func TestDefaultDenyAndTransaction(t *testing.T) {
	res := compile(t, base())
	for _, want := range []string{
		"table inet ngfw\ndelete table inet ngfw\ntable inet ngfw {",
		"policy drop;",
		"ct state established,related accept",
		`ct mark set ct mark or 0x4000 ct label set 1 counter comment "default-deny"`,
	} {
		if !strings.Contains(res.Ruleset, want) {
			t.Errorf("missing %q", want)
		}
	}
}

func TestAppIDOff(t *testing.T) {
	c := base()
	c.Rules = []config.Rule{{Name: "web", From: []string{"a"}, To: []string{"b"}, Service: []string{"web"}, Action: "allow", Log: true}}
	on := compile(t, c).Ruleset
	if !strings.Contains(on, "chain appid {") || !strings.Contains(on, "queue flags bypass,fanout to 0-1") ||
		!strings.Contains(on, "ct mark set ct mark and 0x0000b7ff or 0x00010800 ct label set 1 accept") {
		t.Fatalf("App Identification on (default):\n%s", on)
	}
	c.System.AppID = "off"
	off := compile(t, c).Ruleset
	// Only the denied bit (deny rules, the default deny) is left in the ct mark.
	if strings.Contains(off, "appid") || strings.Contains(strings.ReplaceAll(strings.ReplaceAll(strings.ReplaceAll(off,
		"ct mark set ct mark or 0x4000", ""), "ct mark and 0x4000 == 0x4000", ""), "ct mark set ct mark and 0xffffbfff", ""), "ct mark") {
		t.Fatalf("App Identification off still queues or marks:\n%s", off)
	}
}

// App policy: application rules act once App Identification names the connection;
// until then allowed connections are re-evaluated, not finalised.
func TestAppPolicy(t *testing.T) {
	c := base()
	c.Rules = []config.Rule{
		{Name: "early", From: []string{"a"}, To: []string{"b"}, Service: []string{"dns"}, Action: "allow"},
		{Name: "no-tube", From: []string{"a"}, To: []string{"b"}, Application: []string{"YouTube", "netflix"}, Action: "deny", Log: true},
		{Name: "ssh-only", From: []string{"a"}, To: []string{"b"}, Application: []string{"ssh", "unknown"}, Action: "allow", Log: true},
		{Name: "rest", From: []string{"a"}, To: []string{"b"}, Action: "allow"},
	}
	rs := compile(t, c).Ruleset
	for _, want := range []string{
		"chain allowed {",
		"ct mark and 0x4000 == 0x4000 ct label 1 drop",
		"ct state established ct mark and 0x2000 == 0x2000 ct label 1 accept",
		"ct state related ct mark set ct mark or 0x2000 accept",
		"ct state established ct direction reply accept",
		// Above every app rule: final at once.
		`meta l4proto udp th dport 53 counter ct mark set ct mark and 0x0000b7ff or 0x00002000 ct label set 1 accept comment "rule:early"`,
		// Deny by app: both apps in one set, denied bit, logged inline.
		`ct mark and 0x7ff { 124, 133 } counter log prefix "ngfw no-tube deny " ct mark set ct mark or 0x4000 ct label set 1 drop comment "rule:no-tube"`,
		// Logged app allow: log once, tag with the rule, then allowed.
		`ct mark and 0x7ff == 92 ct mark and 0x8000 == 0 log prefix "ngfw ssh-only allow " ct mark set ct mark or 0x8000`,
		`ct mark and 0x7ff == 92 counter ct mark set ct mark and 0x0000b7ff or 0x00030800 ct label set 1 jump allowed comment "rule:ssh-only"`,
		// unknown: app 0, classification done.
		`ct mark and 0x17ff == 0x1000 counter ct mark set ct mark and 0x0000b7ff or 0x00030800 ct label set 1 jump allowed`,
		// Not known yet: through, not final, at most AppPendingPackets packets,
		// tagged with the rule.
		`ct mark and 0x17ff == 0 ct packets < 40 counter ct mark set ct mark and 0x0000b7ff or 0x00030800 ct label set 1 accept comment "rule:ssh-only (application pending)"`,
		// Below an app rule: final only via allowed, and its (empty) tag
		// replaces whatever an earlier evaluation wrote.
		`counter ct mark set ct mark and 0x0000b7ff or 0x00000000 ct label set 1 jump allowed comment "rule:rest"`,
	} {
		if !strings.Contains(rs, want) {
			t.Errorf("missing %q in:\n%s", want, rs)
		}
	}
	if strings.Contains(rs, "ct state established,related accept\n\t\tct state invalid") && strings.Contains(rs, "chain forward {\n\t\ttype filter hook forward priority filter; policy drop;\n\t\tct state established,related accept") {
		t.Error("app mode must not fast-accept established connections before the rules")
	}
	// The pending line must come after the app-matched lines of its rule.
	if strings.Index(rs, "rule:ssh-only (application pending)") < strings.Index(rs, `jump allowed comment "rule:ssh-only"`) {
		t.Error("pending line before the app lines")
	}
}

// Application rule with an IPS profile: the packets that pass while the
// application is still unknown carry the rule's tag, so the IPS chain
// queues them under the rule's profile (a signature in the first request is
// inspected), and the pending allowance is bounded, so a stopped or
// overloaded appidd can't make the rule allow unidentified traffic for good.
func TestAppPolicyWithIPS(t *testing.T) {
	c := base()
	c.Rules = []config.Rule{
		{Name: "web-apps", From: []string{"a"}, To: []string{"b"}, Application: []string{"http"}, Action: "allow", IPSProfile: "default"},
		{Name: "rest", From: []string{"a"}, To: []string{"b"}, Action: "allow"},
	}
	rs := compile(t, c).Ruleset
	tag := fmt.Sprintf("0x%08x", 1<<RuleShift)
	pending := fmt.Sprintf(`ct mark and 0x17ff == 0 ct packets < %d counter ct mark set ct mark and 0x0000b7ff or %s ct label set 1 accept comment "rule:web-apps (application pending)"`, AppPendingPackets, tag)
	for _, want := range []string{
		pending,
		// Identified as http: same tag, then allowed.
		"ct mark set ct mark and 0x0000b7ff or " + tag + " ct label set 1 jump allowed comment \"rule:web-apps\"",
		// The IPS queue selects exactly that tag; the profile enforces it.
		"ct mark and 0xffff0000 == " + tag + " queue flags bypass,fanout to 2-3",
		tag + " : jump ips_p0",
		// The rule below clears the tag if the connection ends up there.
		`ct mark set ct mark and 0x0000b7ff or 0x00000000 ct label set 1 jump allowed comment "rule:rest"`,
	} {
		if !strings.Contains(rs, want) {
			t.Errorf("missing %q in:\n%s", want, rs)
		}
	}
}

func TestShadowWarning(t *testing.T) {
	c := base()
	c.Rules = []config.Rule{
		{Name: "all-out", From: []string{"a"}, To: []string{"b"}, Action: "allow"},
		{Name: "no-tube", From: []string{"a"}, To: []string{"b"}, Application: []string{"youtube"}, Action: "deny"},
		{Name: "other-zone", From: []string{"b"}, To: []string{"a"}, Action: "deny"},
	}
	w := strings.Join(compile(t, c).Warnings, "\n")
	if !strings.Contains(w, `rule "no-tube" never matches: rule "all-out" above it`) || strings.Contains(w, "other-zone") {
		t.Fatalf("warnings: %s", w)
	}
	c.Rules[0], c.Rules[1] = c.Rules[1], c.Rules[0] // deny first: fine
	if w := compile(t, c).Warnings; len(w) != 0 {
		t.Fatalf("no shadowing expected: %v", w)
	}
}

func TestAppGroupsAndCategories(t *testing.T) {
	c := base()
	c.ApplicationGroups = []config.ApplicationGroup{{Name: "streaming", Members: []string{"youtube", "netflix"}}}
	c.Rules = []config.Rule{
		{Name: "no-streaming", From: []string{"a"}, To: []string{"b"}, Application: []string{"streaming", "netflix"}, Action: "deny"},
		{Name: "no-vpn", From: []string{"a"}, To: []string{"b"}, Application: []string{"category:vpn"}, Action: "deny"},
		{Name: "rest", From: []string{"a"}, To: []string{"b"}, Action: "allow"},
	}
	rs := compile(t, c).Ruleset
	// Group expanded, duplicate netflix once.
	if !strings.Contains(rs, `ct mark and 0x7ff { 124, 133 } counter ct mark set ct mark or 0x4000 ct label set 1 drop comment "rule:no-streaming"`) {
		t.Errorf("group:\n%s", rs)
	}
	vpn, _ := appid.CategoryApps("category:vpn")
	m := regexp.MustCompile(`ct mark and 0x7ff \{ ([0-9, ]+) \} counter ct mark set ct mark or 0x4000 ct label set 1 drop comment "rule:no-vpn"`).FindStringSubmatch(rs)
	if m == nil || len(strings.Split(m[1], ", ")) != len(vpn) {
		t.Errorf("category:vpn should match all %d VPN apps:\n%s", len(vpn), rs)
	}
}

func TestIPS(t *testing.T) {
	c := base()
	c.IPSProfiles = []config.IPSProfile{{Name: "loose", Major: config.IPSAlert}}
	c.Rules = []config.Rule{
		{Name: "web", From: []string{"a"}, To: []string{"b"}, Service: []string{"web"}, Action: "allow", Log: true, IPSProfile: "loose"},
		{Name: "rest", From: []string{"a"}, To: []string{"b"}, Action: "allow", IPSProfile: "default"},
		{Name: "plain", From: []string{"b"}, To: []string{"a"}, Action: "allow"},
	}
	rs := compile(t, c).Ruleset
	for _, want := range []string{
		"ct mark and 0x4000 == 0x4000 ct label 1 drop",
		// Logged: rule tag and session bit; unlogged with IPS: tag only.
		`ct mark set ct mark and 0x0000b7ff or 0x00010800 ct label set 1 accept comment "rule:web"`,
		`ct mark set ct mark and 0x0000b7ff or 0x00020000 ct label set 1 accept comment "rule:rest"`,
		`counter ct mark set ct mark and 0xffffbfff ct label set 1 accept comment "rule:plain"`,
		"ct mark and 0xffff0000 { 0x00010000, 0x00020000 } queue flags bypass,fanout to 2-3",
		// loose: critical from the default, major alerted.
		`comment "ips:loose critical"`,
		"0x00010000 : jump ips_p0, 0x00020000 : jump ips_p1",
		`comment "ips:default major"`,
	} {
		if !strings.Contains(rs, want) {
			t.Errorf("missing %q in:\n%s", want, rs)
		}
	}
	if strings.Contains(rs, "ips:loose major") || strings.Contains(rs, "minor") {
		t.Errorf("only blocked severities get drop lines:\n%s", rs)
	}

	one := *c
	one.Rules = c.Rules[1:]
	if rs := compile(t, &one).Ruleset; !strings.Contains(rs, "ct mark and 0xffff0000 == 0x00010000 queue") {
		t.Errorf("one IPS rule: an equality, not a set:\n%s", rs)
	}

	c.System.IPS = "off"
	res := compile(t, c)
	if strings.Contains(res.Ruleset, "chain ips") || strings.Contains(res.Ruleset, "0x00020000") || len(res.Warnings) != 2 {
		t.Fatalf("IPS off: %v\n%s", res.Warnings, res.Ruleset)
	}
}

func TestTrunkDropsUntagged(t *testing.T) {
	c := base()
	c.Interfaces = []config.Interface{
		{Name: "eth1"}, // trunk
		{Name: "eth1.150", Zone: "a"},
		{Name: "eth2", Zone: "b"},
	}
	c.Rules = []config.Rule{{Name: "all", Action: "allow"}}
	res := compile(t, c)
	fwd := res.Ruleset[strings.Index(res.Ruleset, "chain forward {"):]
	in := res.Ruleset[strings.Index(res.Ruleset, "chain input {"):]
	drop := `iifname "eth1" counter drop comment "trunk: untagged"`
	if i, r := strings.Index(fwd, drop), strings.Index(fwd, `rule:all`); i < 0 || i > r {
		t.Errorf("forward: want %q before the rules:\n%s", drop, fwd)
	}
	if !strings.Contains(fwd, `oifname "eth1" counter drop comment "trunk: untagged"`) {
		t.Errorf("forward: no drop for traffic routed out of the trunk:\n%s", fwd)
	}
	if !strings.Contains(in[:strings.Index(in, "\n\t}")], drop) {
		t.Errorf("input: want %q:\n%s", drop, in)
	}
	if strings.Contains(compile(t, base()).Ruleset, "trunk: untagged") {
		t.Error("no trunks: no trunk drops")
	}
}

// fakeGeo is a full database: a country it doesn't list has no addresses.
type fakeGeo map[string][]geoip.Range

func (f fakeGeo) Resolve(cc string) ([]geoip.Range, bool) { return f[cc], true }

// partialGeo is a partial import: a country it doesn't list is unknown.
type partialGeo map[string][]geoip.Range

func (f partialGeo) Resolve(cc string) ([]geoip.Range, bool) { return f[cc], len(f[cc]) > 0 }
func (f partialGeo) Partial() bool                           { return true }

func TestCountrySets(t *testing.T) {
	c := base()
	c.AddressGroups = append(c.AddressGroups, config.AddressGroup{Name: "embargo", Static: []string{"country:KP", "h1"}})
	c.Rules = []config.Rule{
		{Name: "deny-cn", From: []string{"a"}, Source: []string{"country:cn", "embargo", "bad"}, Action: "deny"},
		{Name: "us-only", From: []string{"a"}, Source: []string{"country:US", "n1"}, SourceNegate: true, Action: "deny"},
		{Name: "not-to", To: []string{"b"}, Destination: []string{"country:US"}, DestinationNegate: true, Action: "reset"},
		{Name: "allow", Action: "allow"},
	}
	geo := fakeGeo{
		"CN": {{Start: 0x01000100, End: 0x010003ff}},
		"US": {{Start: 0x05000000, End: 0x05000000}, {Start: 0x08080800, End: 0x080808ff}},
		// KP has no ranges: an empty set and a warning.
	}
	res, err := CompileWith(c, nil, Options{Geo: geo})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"set geo_cn {\n\t\ttype ipv4_addr\n\t\tflags interval\n\t\tcomment \"country:CN\"\n\t}",
		"set geo_kp {", "set geo_us {",
		// A positive side: one rule per term (addresses, countries, tag sets).
		`iifname "eth1" ip saddr 10.0.0.1 counter ct mark set ct mark or 0x4000 ct label set 1 drop comment "rule:deny-cn"`,
		`iifname "eth1" ip saddr @geo_cn counter ct mark set ct mark or 0x4000 ct label set 1 drop comment "rule:deny-cn"`,
		`iifname "eth1" ip saddr @geo_kp counter ct mark set ct mark or 0x4000 ct label set 1 drop comment "rule:deny-cn"`,
		`iifname "eth1" ip saddr @dag_bad_actors counter ct mark set ct mark or 0x4000 ct label set 1 drop comment "rule:deny-cn"`,
		// A negated side: one rule excluding every term.
		`iifname "eth1" ip saddr != 10.1.0.0/16 ip saddr != @geo_us counter ct mark set ct mark or 0x4000 ct label set 1 drop comment "rule:us-only"`,
		`ip daddr != @geo_us`,
	} {
		if !strings.Contains(res.Ruleset, want) {
			t.Errorf("missing %q in:\n%s", want, res.Ruleset)
		}
	}
	if n := strings.Count(res.Ruleset, `comment "rule:us-only"`); n != 1 {
		t.Errorf("negated rule expanded to %d lines, want 1", n)
	}
	// The elements are applied with the ruleset, not shown in it.
	if strings.Contains(res.Ruleset, "8.8.8.0-8.8.8.255") {
		t.Error("elements in the readable ruleset")
	}
	for _, want := range []string{
		"add element inet ngfw geo_cn { 1.0.1.0-1.0.3.255 }\n",
		"add element inet ngfw geo_us { 5.0.0.0, 8.8.8.0-8.8.8.255 }\n",
	} {
		if !strings.Contains(res.GeoElements, want) || !strings.Contains(res.Script(), want) {
			t.Errorf("missing %q in elements:\n%s", want, res.GeoElements)
		}
	}
	if !strings.HasPrefix(res.Script(), res.Ruleset) {
		t.Error("Script must apply the ruleset, then the elements")
	}
	if !slicesContains(res.Warnings, "country:KP: the country database has no addresses for it") {
		t.Errorf("no warning for an empty country: %v", res.Warnings)
	}
	if got := strings.Join(UsedCountries(c), " "); got != "CN KP US" {
		t.Errorf("UsedCountries %q", got)
	}
	if len(res.GeoUnresolved) != 0 {
		t.Errorf("a full database resolves every country: %v", res.GeoUnresolved)
	}
	// No database at all: every country unresolved, rules compiled fail
	// closed (TestGeoFailClosed has the details).
	res, err = CompileWith(c, nil, Options{})
	if err != nil || res.GeoElements != "" || strings.Join(res.GeoUnresolved, " ") != "CN KP US" || !slicesContains(res.Warnings, "there is no usable country database") {
		t.Errorf("no database: %v %q %v %v", err, res.GeoElements, res.GeoUnresolved, res.Warnings)
	}
}

// TestGeoFailClosed: a country the database can't resolve never widens an
// allow rule or narrows a deny rule, whether the side is negated or not,
// named directly or through a static group, alone or mixed with addresses.
func TestGeoFailClosed(t *testing.T) {
	us := []geoip.Range{{Start: 0x08080800, End: 0x080808ff}}
	cases := []struct {
		name string
		geo  GeoSource
		rule config.Rule
		want []string // lines with comment "rule:r" (in any order); none: matches nothing
		none bool
	}{
		{name: "missing db, positive allow", rule: config.Rule{Source: []string{"country:US"}, Action: "allow"}, none: true},
		{name: "missing db, positive deny", rule: config.Rule{Source: []string{"country:US"}, Action: "deny"},
			want: []string{`counter ct mark set ct mark or 0x4000 ct label set 1 drop comment "rule:r"`}},
		{name: "missing db, negated allow", rule: config.Rule{Source: []string{"country:US"}, SourceNegate: true, Action: "allow"}, none: true},
		{name: "missing db, negated deny", rule: config.Rule{Source: []string{"country:US"}, SourceNegate: true, Action: "deny"},
			want: []string{`counter ct mark set ct mark or 0x4000 ct label set 1 drop comment "rule:r"`}},
		{name: "missing db, negated reset on destination", rule: config.Rule{Destination: []string{"country:US"}, DestinationNegate: true, Action: "reset"},
			want: []string{`meta l4proto tcp counter ct mark set ct mark or 0x4000 ct label set 1 reject with tcp reset comment "rule:r"`, `counter ct mark set ct mark or 0x4000 ct label set 1 reject with icmpx type admin-prohibited comment "rule:r"`}},
		{name: "missing db, mixed allow keeps the addresses", rule: config.Rule{Source: []string{"country:US", "h1"}, Action: "allow"},
			want: []string{`ip saddr 10.0.0.1 counter ct mark set ct mark and 0xffffbfff ct label set 1 accept comment "rule:r"`}},
		{name: "missing db, mixed negated allow", rule: config.Rule{Source: []string{"country:US", "h1"}, SourceNegate: true, Action: "allow"}, none: true},
		{name: "missing db, mixed deny becomes any", rule: config.Rule{Source: []string{"country:US", "h1"}, Action: "deny"},
			want: []string{`counter ct mark set ct mark or 0x4000 ct label set 1 drop comment "rule:r"`}},
		{name: "missing db, group allow", rule: config.Rule{Source: []string{"geo-grp"}, Action: "allow"},
			want: []string{`ip saddr 10.0.0.1 counter ct mark set ct mark and 0xffffbfff ct label set 1 accept comment "rule:r"`}},
		{name: "missing db, negated group deny", rule: config.Rule{Destination: []string{"geo-grp"}, DestinationNegate: true, Action: "deny"},
			want: []string{`counter ct mark set ct mark or 0x4000 ct label set 1 drop comment "rule:r"`}},
		{name: "partial db without the country, deny", geo: partialGeo{"CN": us}, rule: config.Rule{Source: []string{"country:US"}, Action: "deny"},
			want: []string{`counter ct mark set ct mark or 0x4000 ct label set 1 drop comment "rule:r"`}},
		{name: "partial db without the country, negated allow", geo: partialGeo{"CN": us}, rule: config.Rule{Source: []string{"country:US"}, SourceNegate: true, Action: "allow"}, none: true},
		{name: "partial db with the country", geo: partialGeo{"US": us}, rule: config.Rule{Source: []string{"country:US"}, SourceNegate: true, Action: "allow"},
			want: []string{`ip saddr != @geo_us counter ct mark set ct mark and 0xffffbfff ct label set 1 accept comment "rule:r"`}},
		{name: "full db, country with no addresses (known empty)", geo: fakeGeo{"CN": us}, rule: config.Rule{Source: []string{"country:US"}, Action: "deny"},
			want: []string{`ip saddr @geo_us counter ct mark set ct mark or 0x4000 ct label set 1 drop comment "rule:r"`}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := base()
			c.AddressGroups = append(c.AddressGroups, config.AddressGroup{Name: "geo-grp", Static: []string{"country:US", "h1"}})
			tc.rule.Name = "r"
			c.Rules = []config.Rule{tc.rule}
			res, err := CompileWith(c, nil, Options{Geo: tc.geo})
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, l := range strings.Split(res.Ruleset, "\n") {
				if strings.Contains(l, `comment "rule:r"`) {
					got = append(got, strings.TrimSpace(l))
				}
			}
			if tc.none {
				if len(got) != 0 {
					t.Errorf("want no rule, got %q", got)
				}
				if !strings.Contains(res.Ruleset, `# rule "r" matches nothing: country:US is unresolved (fail closed)`) {
					t.Error("no fail-closed note in the ruleset")
				}
			} else if len(got) != len(tc.want) {
				t.Errorf("got %q, want lines ending %q", got, tc.want)
			} else {
				for i, w := range tc.want {
					if !strings.HasSuffix(got[i], w) {
						t.Errorf("line %d: %q, want it to end %q", i, got[i], w)
					}
				}
			}
			resolved := tc.geo != nil && !strings.HasPrefix(tc.name, "partial db without")
			if !resolved {
				for _, l := range got {
					if strings.Contains(l, "@geo_") {
						t.Errorf("an unresolved country's empty set is matched: %q", l)
					}
				}
			}
			if resolved != (len(res.GeoUnresolved) == 0) {
				t.Errorf("GeoUnresolved %v", res.GeoUnresolved)
			}
		})
	}
}

func TestCountryChunks(t *testing.T) {
	c := base()
	c.Rules = []config.Rule{{Name: "r", Source: []string{"country:US"}, Action: "deny"}}
	var rs []geoip.Range
	for i := uint32(0); i < 4500; i++ {
		rs = append(rs, geoip.Range{Start: 0x0b000000 + i*4, End: 0x0b000000 + i*4 + 1})
	}
	res, err := CompileWith(c, nil, Options{Geo: fakeGeo{"US": rs}})
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(res.GeoElements, "add element inet ngfw geo_us {"); n != 3 {
		t.Errorf("%d add element statements for 4500 ranges, want 3 (2000 each)", n)
	}
	if n := strings.Count(res.GeoElements, "-"); n != 4500 {
		t.Errorf("%d ranges written, want 4500", n)
	}
}

func TestNegationShadowing(t *testing.T) {
	a := config.Rule{Source: []string{"country:US"}, SourceNegate: true}
	b := config.Rule{Source: []string{"country:US"}}
	if covers(a, b) || covers(b, a) {
		t.Error("a negated side never covers, nor is covered by, a positive one")
	}
	if !covers(config.Rule{}, a) {
		t.Error("an any rule covers a negated one")
	}
}

func slicesContains(list []string, sub string) bool {
	for _, s := range list {
		if strings.Contains(s, sub) {
			return true
		}
	}
	return false
}

// A deny, a reset or the default deny marks the connection denied under
// the current policy (denied bit + checked label): dropped both ways at the
// top of forward. A recheck clears the label: the server's packets stay
// dropped, the client's next packet meets the rules again, and an allow
// clears the denied bit, so a connection a later commit allows carries on.
// Both rule modes.
func TestRecheckDeny(t *testing.T) {
	for _, appID := range []string{"off", "on"} {
		c := base()
		c.System.AppID = appID
		c.Rules = []config.Rule{
			{Name: "block", From: []string{"a"}, To: []string{"b"}, Source: []string{"h1"}, Action: "deny"},
			{Name: "rst", From: []string{"a"}, To: []string{"b"}, Source: []string{"bad"}, Action: "reset"}, // tag quarantine
			{Name: "web", From: []string{"a"}, To: []string{"b"}, Service: []string{"web"}, Action: "allow"},
		}
		if appID == "on" { // an application rule: the app policy mode
			c.Rules = append(c.Rules, config.Rule{Name: "no-p2p", From: []string{"a"}, To: []string{"b"}, Application: []string{"bittorrent"}, Action: "deny"})
		}
		fwd := compile(t, c).Ruleset
		fwd = fwd[strings.Index(fwd, "chain forward {"):]
		fwd = fwd[:strings.Index(fwd, "\n\t}\n")]
		at := func(s string) int {
			i := strings.Index(fwd, s)
			if i < 0 {
				t.Fatalf("app_id %s: missing %q in:\n%s", appID, s, fwd)
			}
			return i
		}
		denied := at(`ct mark and 0x4000 == 0x4000 ct label 1 drop comment "denied connection"`)
		pending := at(`ct mark and 0x4000 == 0x4000 ct direction reply drop comment "denied connection, recheck pending"`)
		reply := at("ct state established ct direction reply accept")
		if denied > reply || pending > reply {
			t.Fatalf("app_id %s: denied connections must be dropped before replies pass:\n%s", appID, fwd)
		}
		at(`ip saddr 10.0.0.1 counter ct mark set ct mark or 0x4000 ct label set 1 drop comment "rule:block"`)
		at(`ip saddr @dag_bad_actors meta l4proto tcp counter ct mark set ct mark or 0x4000 ct label set 1 reject with tcp reset comment "rule:rst"`)
		at(`ct mark set ct mark or 0x4000 ct label set 1 counter comment "default-deny"`)
		// The allow clears the denied bit: explicitly (untagged, app_id off)
		// or through keepLow (0xb7ff: bits 11 and 14 cleared).
		if appID == "off" {
			at(`counter ct mark set ct mark and 0xffffbfff ct label set 1 accept comment "rule:web"`)
		} else {
			at(`ct mark set ct mark and 0x0000b7ff or`)
			at(`counter ct mark set ct mark or 0x4000 ct label set 1 drop comment "rule:no-p2p"`)
		}
		// Even with no IPS in use, a connection it blocked earlier stays
		// blocked (0.9.20-r05).
		if i, j := strings.Index(fwd, `ct label 2 drop comment "ips: blocked connection"`), strings.Index(fwd, "ct label 1 accept"); i < 0 || j < 0 || i > j {
			t.Errorf("app_id %s: the IPS-blocked drop must open the forward chain even without the IPS:\n%s", appID, fwd)
		}
	}
}

// The IPS's block is for good: its label (2) is never cleared by a recheck
// and is dropped before any rule could let the connection through again.
func TestIPSBlockSticky(t *testing.T) {
	c := base()
	c.System.AppID = "off"
	c.IPSProfiles = []config.IPSProfile{{Name: "strict", Critical: "block"}}
	c.Rules = []config.Rule{{Name: "web", From: []string{"a"}, To: []string{"b"}, Service: []string{"web"}, Action: "allow", IPSProfile: "strict"}}
	rs := compile(t, c).Ruleset
	fwd := rs[strings.Index(rs, "chain forward {"):]
	if i, j := strings.Index(fwd, `ct label 2 drop comment "ips: blocked connection"`), strings.Index(fwd, "ct label 1 accept"); i < 0 || j < 0 || i > j {
		t.Fatalf("the IPS block must come before the checked fast path:\n%s", fwd)
	}
	if !strings.Contains(rs, "ct mark set ct mark or 0x4000 ct label set 2 counter drop comment \"ips:strict critical\"") {
		t.Fatalf("ips_enforce must label what it blocks:\n%s", rs)
	}
}

// A connection the IPS blocked stays dropped when the last rule stops using
// the IPS, or the IPS is turned off: the label outlives the config.
func TestIPSBlockOutlivesIPS(t *testing.T) {
	for _, tc := range []struct {
		name string
		mod  func(*config.Config)
	}{
		{"no ips rule", func(c *config.Config) { c.Rules[0].IPSProfile = "" }},
		{"ips off", func(c *config.Config) { c.System.IPS = "off" }},
	} {
		c := base()
		c.System.AppID = "off"
		c.IPSProfiles = []config.IPSProfile{{Name: "strict", Critical: "block"}}
		c.Rules = []config.Rule{{Name: "web", From: []string{"a"}, To: []string{"b"}, Service: []string{"web"}, Action: "allow", IPSProfile: "strict"}}
		tc.mod(c)
		if c.IPSActive() {
			t.Fatalf("%s: IPS still active", tc.name)
		}
		rs := compile(t, c).Ruleset
		fwd := rs[strings.Index(rs, "chain forward {"):]
		if i, j := strings.Index(fwd, `ct label 2 drop comment "ips: blocked connection"`), strings.Index(fwd, "ct label 1 accept"); i < 0 || j < 0 || i > j {
			t.Errorf("%s: the IPS-blocked drop must stay ahead of the checked fast path:\n%s", tc.name, fwd)
		}
	}
}
