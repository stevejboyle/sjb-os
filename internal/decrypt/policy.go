package decrypt

import (
	"bufio"
	"encoding/json"
	"io"
	"os"
	"sort"
	"strings"
	"sync"
	"time"
)

// PolicyFile is where ngfwd writes tlsd's policy (no secrets in it).
const PolicyFile = "/var/lib/sjb-os/tlsd-policy.json"

// BuiltinExclusionsFile is SJB-OS's own list of server names never
// decrypted: banking, payment, health and government. Shipped in bundles.
const BuiltinExclusionsFile = "/usr/share/sjb-os/decryption-exclusions.txt"

// Modes.
const (
	ModeObserve = "observe" // read hellos, decide, log; pass everything through
	ModeDecrypt = "decrypt" // decrypt what the rules say
)

// Policy is what ngfwd tells tlsd.
type Policy struct {
	Mode string `json:"mode"`
	// Rules by position: the mark tlsd reads holds position + 1.
	Rules []PolicyRule `json:"rules"`
	// Exclusions are the operator's server-name patterns.
	Exclusions []Exclusion `json:"exclusions"`
	// Builtin: also apply the built-in exclusion list.
	Builtin bool `json:"builtin"`
}

// PolicyRule is one decryption rule as tlsd needs it.
type PolicyRule struct {
	Name           string `json:"name"`
	Profile        string `json:"profile"`
	BadCertificate string `json:"bad_certificate"` // warn or block
	Unsupported    string `json:"unsupported"`     // pass or block
	Pinned         string `json:"pinned"`          // exclude or block
}

// Exclusion is a named list of server-name patterns.
type Exclusion struct {
	Name    string   `json:"name"`
	Domains []string `json:"domains"`
}

// WritePolicy writes p atomically (mode 0644: tlsd reads it).
func WritePolicy(path string, p Policy) error {
	data, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return err
	}
	return writeFile(path, append(data, '\n'), 0o644, NoOwner)
}

// ReadPolicy reads a policy file.
func ReadPolicy(path string) (Policy, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Policy{}, err
	}
	var p Policy
	err = json.Unmarshal(data, &p)
	return p, err
}

// Matcher matches server names against patterns: "bank.example" is that
// name and everything under it; "*.bank.example" only what's under it.
type Matcher struct {
	exact map[string]string // name -> list it came from
	under map[string]string // suffix (without "*.") -> list
}

// NewMatcher builds a matcher. lists maps a list's name to its patterns.
func NewMatcher(lists map[string][]string) *Matcher {
	m := &Matcher{exact: map[string]string{}, under: map[string]string{}}
	names := make([]string, 0, len(lists))
	for n := range lists {
		names = append(names, n)
	}
	sort.Strings(names) // the first list wins a name both have
	for _, n := range names {
		for _, p := range lists[n] {
			p = strings.ToLower(strings.TrimSpace(p))
			if p == "" {
				continue
			}
			if s, ok := strings.CutPrefix(p, "*."); ok {
				if _, dup := m.under[s]; !dup {
					m.under[s] = n
				}
				continue
			}
			if _, dup := m.exact[p]; !dup {
				m.exact[p] = n
			}
			if _, dup := m.under[p]; !dup {
				m.under[p] = n
			}
		}
	}
	return m
}

// Match reports the list a server name is excluded by ("" = not excluded).
func (m *Matcher) Match(name string) string {
	if m == nil || name == "" {
		return ""
	}
	name = strings.ToLower(strings.TrimSuffix(name, "."))
	if l, ok := m.exact[name]; ok {
		return l
	}
	for s := name; ; {
		i := strings.IndexByte(s, '.')
		if i < 0 {
			return ""
		}
		s = s[i+1:]
		if l, ok := m.under[s]; ok {
			return l
		}
	}
}

// Len is how many patterns the matcher holds.
func (m *Matcher) Len() int { return len(m.exact) + len(m.under) }

// ReadList reads a pattern file: one name per line, # comments.
func ReadList(r io.Reader) []string {
	var out []string
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		line := sc.Text()
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = line[:i]
		}
		if line = strings.TrimSpace(line); line != "" {
			out = append(out, strings.ToLower(line))
		}
	}
	return out
}

// Learned remembers servers whose clients rejected the firewall's
// certificate (pinned apps), so they pass through from then on. Each entry
// is for one client and one server (name and address): one client's
// failure never stops decryption of that server for the others. Entries
// from before 0.9.20-r04 (no client) are dropped when the list is loaded.
type Learned struct {
	mu      sync.Mutex
	path    string
	ttl     time.Duration
	m       map[string]time.Time   // "client|name|ip" -> expiry
	strikes map[string][]time.Time // ambiguous failures, in memory only
}

// LearnedEntry is one learned client and server.
type LearnedEntry struct {
	Client     string    `json:"client"`
	ServerName string    `json:"server_name"`
	IP         string    `json:"ip"`
	Expires    time.Time `json:"expires"`
}

// LearnedTTL is how long a learned server stays excluded.
const LearnedTTL = 24 * time.Hour

// A handshake the client merely abandoned (a disconnect or a reset, no
// certificate alert) says little: a pinned app may do it, but so does a
// client that timed out under load, or one that resets on purpose to get a
// server passed through. Such a client and server are learned only after
// StrikesToLearn of them within StrikeWindow.
const (
	StrikesToLearn = 3
	StrikeWindow   = 10 * time.Minute
)

func learnedKey(client, name, ip string) string { return client + "|" + name + "|" + ip }

// OpenLearned loads the learned list from path ("" = memory only).
func OpenLearned(path string, ttl time.Duration) *Learned {
	l := &Learned{path: path, ttl: ttl, m: map[string]time.Time{}, strikes: map[string][]time.Time{}}
	if path != "" {
		if data, err := os.ReadFile(path); err == nil {
			var es []LearnedEntry
			if json.Unmarshal(data, &es) == nil {
				for _, e := range es {
					if e.Client == "" {
						continue // learned for every client by an older version
					}
					l.m[learnedKey(e.Client, e.ServerName, e.IP)] = e.Expires
				}
			}
		}
	}
	return l
}

// Add learns a client and server at once (the client sent a certificate
// alert).
func (l *Learned) Add(client, name, ip string, now time.Time) {
	l.mu.Lock()
	k := learnedKey(client, name, ip)
	l.m[k] = now.Add(l.ttl)
	delete(l.strikes, k)
	l.saveLocked(now)
	l.mu.Unlock()
}

// Strike counts an abandoned handshake and learns the client and server
// once there have been StrikesToLearn within StrikeWindow. It returns the
// count in the window, and whether that learned it.
func (l *Learned) Strike(client, name, ip string, now time.Time) (int, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	k := learnedKey(client, name, ip)
	var kept []time.Time
	for _, t := range l.strikes[k] {
		if now.Sub(t) < StrikeWindow {
			kept = append(kept, t)
		}
	}
	kept = append(kept, now)
	if len(kept) < StrikesToLearn {
		l.strikes[k] = kept
		// Bound memory: drop other keys whose strikes have all aged out.
		if len(l.strikes) > 4096 {
			for o, ts := range l.strikes {
				if len(ts) == 0 || now.Sub(ts[len(ts)-1]) >= StrikeWindow {
					delete(l.strikes, o)
				}
			}
		}
		return len(kept), false
	}
	delete(l.strikes, k)
	l.m[k] = now.Add(l.ttl)
	l.saveLocked(now)
	return len(kept), true
}

// Has reports whether a client and server are learned and not expired.
func (l *Learned) Has(client, name, ip string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	exp, ok := l.m[learnedKey(client, name, ip)]
	return ok && now.Before(exp)
}

func splitKey(k string) LearnedEntry {
	client, rest, _ := strings.Cut(k, "|")
	name, ip, _ := strings.Cut(rest, "|")
	return LearnedEntry{Client: client, ServerName: name, IP: ip}
}

// List returns the live entries, soonest expiry first.
func (l *Learned) List(now time.Time) []LearnedEntry {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := []LearnedEntry{}
	for k, exp := range l.m {
		if !now.Before(exp) {
			continue
		}
		e := splitKey(k)
		e.Expires = exp
		out = append(out, e)
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].Expires.Equal(out[j].Expires) {
			return out[i].Expires.Before(out[j].Expires)
		}
		return out[i].Client+out[i].ServerName+out[i].IP < out[j].Client+out[j].ServerName+out[j].IP
	})
	return out
}

// Clear forgets everything, strikes included.
func (l *Learned) Clear(now time.Time) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	n := 0
	for _, exp := range l.m {
		if now.Before(exp) {
			n++
		}
	}
	l.m = map[string]time.Time{}
	l.strikes = map[string][]time.Time{}
	l.saveLocked(now)
	return n
}

func (l *Learned) saveLocked(now time.Time) {
	if l.path == "" {
		return
	}
	var es []LearnedEntry
	for k, exp := range l.m {
		if !now.Before(exp) {
			delete(l.m, k)
			continue
		}
		e := splitKey(k)
		e.Expires = exp
		es = append(es, e)
	}
	data, _ := json.Marshal(es)
	writeFile(l.path, data, 0o600, NoOwner)
}
