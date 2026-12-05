package decrypt

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestMatcher(t *testing.T) {
	m := NewMatcher(map[string][]string{
		"banks":  {"bank.example", "*.pay.example", " Upper.Example "},
		"health": {"clinic.example", "bank.example"},
	})
	for name, want := range map[string]string{
		"bank.example": "banks", "www.bank.example": "banks", "a.b.bank.example": "banks",
		"pay.example": "", "x.pay.example": "banks", "upper.example": "banks", "WWW.CLINIC.EXAMPLE.": "health",
		"notbank.example": "", "example": "", "": "", "bank.example.evil": "",
	} {
		if got := m.Match(name); got != want {
			t.Errorf("Match(%q) = %q, want %q", name, got, want)
		}
	}
	var none *Matcher
	if none.Match("x.example") != "" {
		t.Error("nil matcher excludes nothing")
	}
}

func TestReadList(t *testing.T) {
	got := ReadList(strings.NewReader("# banks\nBank.Example\n\n  *.pay.example  # cards\n"))
	if strings.Join(got, ",") != "bank.example,*.pay.example" {
		t.Fatalf("ReadList: %q", got)
	}
}

func TestPolicyRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "policy.json")
	p := Policy{Mode: ModeDecrypt, Builtin: true, Rules: []PolicyRule{{Name: "r", Profile: "default", BadCertificate: "warn"}},
		Exclusions: []Exclusion{{Name: "e", Domains: []string{"a.example"}}}}
	if err := WritePolicy(path, p); err != nil {
		t.Fatal(err)
	}
	got, err := ReadPolicy(path)
	if err != nil || got.Mode != ModeDecrypt || !got.Builtin || got.Rules[0].BadCertificate != "warn" || got.Exclusions[0].Domains[0] != "a.example" {
		t.Fatalf("policy: %+v %v", got, err)
	}
}

func TestLearned(t *testing.T) {
	path := filepath.Join(t.TempDir(), "learned.json")
	t0 := time.Date(2026, 11, 15, 12, 0, 0, 0, time.UTC)
	l := OpenLearned(path, time.Hour)
	l.Add("10.0.0.5", "app.example", "203.0.113.5", t0)
	l.Add("10.0.0.5", "old.example", "203.0.113.6", t0.Add(-50*time.Minute))
	if !l.Has("10.0.0.5", "app.example", "203.0.113.5", t0) || l.Has("10.0.0.5", "app.example", "203.0.113.9", t0) {
		t.Fatal("learned by name and address")
	}
	if l.Has("10.0.0.6", "app.example", "203.0.113.5", t0) {
		t.Fatal("learned for one client only: another client's traffic is still decrypted")
	}
	if l.Has("10.0.0.5", "old.example", "203.0.113.6", t0.Add(11*time.Minute)) {
		t.Fatal("entries expire")
	}
	reopened := OpenLearned(path, time.Hour)
	if es := reopened.List(t0); len(es) != 2 || es[0].ServerName != "old.example" || es[0].Client != "10.0.0.5" {
		t.Fatalf("persisted list: %+v", es)
	}
	if n := reopened.Clear(t0); n != 2 || len(OpenLearned(path, time.Hour).List(t0)) != 0 {
		t.Fatalf("clear: %d", n)
	}
}

// An abandoned handshake (no alert) learns only on the third within the
// window; strikes older than the window don't count.
func TestLearnedStrikes(t *testing.T) {
	l := OpenLearned("", time.Hour)
	t0 := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	for i, at := range []time.Duration{0, StrikeWindow + time.Minute, StrikeWindow + 2*time.Minute} {
		if n, learned := l.Strike("10.0.0.5", "a.example", "203.0.113.5", t0.Add(at)); learned || n != []int{1, 1, 2}[i] {
			t.Fatalf("strike %d: n %d learned %v (the first aged out)", i, n, learned)
		}
	}
	if l.Has("10.0.0.5", "a.example", "203.0.113.5", t0.Add(StrikeWindow+2*time.Minute)) {
		t.Fatal("two strikes must not learn")
	}
	if n, learned := l.Strike("10.0.0.5", "a.example", "203.0.113.5", t0.Add(StrikeWindow+3*time.Minute)); !learned || n != 3 {
		t.Fatalf("third strike: n %d learned %v", n, learned)
	}
	if !l.Has("10.0.0.5", "a.example", "203.0.113.5", t0.Add(StrikeWindow+3*time.Minute)) || l.Has("10.0.0.9", "a.example", "203.0.113.5", t0.Add(StrikeWindow+3*time.Minute)) {
		t.Fatal("learned for that client only")
	}
}

// Entries from before 0.9.20-r04 had no client and covered everyone: they
// are dropped.
func TestLearnedOldEntriesDropped(t *testing.T) {
	path := filepath.Join(t.TempDir(), "learned.json")
	os.WriteFile(path, []byte(`[{"server_name":"shop.example","ip":"10.88.0.2","expires":"2099-01-01T00:00:00Z"}]`), 0o600)
	if es := OpenLearned(path, time.Hour).List(time.Now()); len(es) != 0 {
		t.Fatalf("old global entry kept: %+v", es)
	}
}

// The shipped list parses, holds only valid names, and covers what the
// guide says it does.
func TestBuiltinList(t *testing.T) {
	f, err := os.Open("../../deploy/appliance/rootfs" + BuiltinExclusionsFile)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	list := ReadList(f)
	if len(list) < 50 {
		t.Fatalf("only %d names", len(list))
	}
	for _, d := range list {
		if !validServerName(strings.TrimPrefix(d, "*.")) {
			t.Errorf("invalid name %q", d)
		}
	}
	m := NewMatcher(map[string][]string{"builtin": list})
	for _, n := range []string{"www.irs.gov", "login.chase.com", "www.paypal.com", "mychart.example.mychart.com", "www.nhs.uk"} {
		if m.Match(n) == "" {
			t.Errorf("%s should be excluded", n)
		}
	}
	if m.Match("www.example.com") != "" {
		t.Error("example.com isn't a bank")
	}
}
