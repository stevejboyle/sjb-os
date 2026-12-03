package daemon

import (
	"strings"
	"sync"
	"testing"

	"github.com/stevejboyle/sjb-os/internal/lldp"
)

// fakeLLDPD records what ngfwd asks of lldpd.
type fakeLLDPD struct {
	mu           sync.Mutex
	applied      []string
	running      bool
	notInstalled bool
	neighbors    []lldp.Neighbor
}

func (f *fakeLLDPD) Available() bool { f.mu.Lock(); defer f.mu.Unlock(); return !f.notInstalled }
func (f *fakeLLDPD) Running() bool   { f.mu.Lock(); defer f.mu.Unlock(); return f.running }
func (f *fakeLLDPD) Apply(conf string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.applied = append(f.applied, conf)
	f.running = conf != ""
	return nil
}
func (f *fakeLLDPD) Neighbors() ([]lldp.Neighbor, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]lldp.Neighbor{}, f.neighbors...), nil
}
func (f *fakeLLDPD) set(fn func(f *fakeLLDPD)) { f.mu.Lock(); defer f.mu.Unlock(); fn(f) }
func (f *fakeLLDPD) count() int                { f.mu.Lock(); defer f.mu.Unlock(); return len(f.applied) }
func (f *fakeLLDPD) last() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.applied) == 0 {
		return "<none>"
	}
	return f.applied[len(f.applied)-1]
}

func TestLLDPLifecycle(t *testing.T) {
	d, _ := setup(t)
	fake := &fakeLLDPD{notInstalled: true}
	d.SetLLDP(fake)

	if st := d.LLDP(); st.State != lldpOff || len(st.Neighbors) != 0 {
		t.Fatalf("before any config: %+v", st)
	}

	// On, but the package isn't installed yet: waiting, nothing applied.
	d.SetCandidate(append(lab(t), []byte("\nlldp:\n  enabled: \"on\"\n  mode: rx-only\n")...))
	res, err := d.Commit("steve", "lldp on", 0)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(res.Warnings, "\n"), "lldpd isn't installed yet") {
		t.Fatalf("warnings %q, want the waiting one", res.Warnings)
	}
	if st := d.LLDP(); st.State != lldpWaiting || fake.count() != 0 {
		t.Fatalf("not installed: %+v, applied %d", st, fake.count())
	}

	// Installed: the next resync applies it.
	fake.set(func(f *fakeLLDPD) { f.notInstalled = false })
	d.ReconcileRoutes()
	conf := fake.last()
	for _, want := range []string{"configure lldp status rx-only", "configure system interface pattern ", "configure system description \"SJB-OS"} {
		if !strings.Contains(conf, want) {
			t.Fatalf("lldpd config lacks %q:\n%s", want, conf)
		}
	}
	if l := conf[strings.Index(conf, "interface pattern"):]; strings.Contains(l[:strings.Index(l, "\n")], "mgmt") {
		t.Fatalf("mgmt is a port by default:\n%s", conf)
	}
	st := d.LLDP()
	if st.State != lldpRunning || st.Mode != "rx-only" || len(st.Interfaces) == 0 || st.Interval != 30 {
		t.Fatalf("running: %+v", st)
	}

	// Steady: the resync doesn't restart it.
	n := fake.count()
	d.ReconcileRoutes()
	if fake.count() != n {
		t.Fatalf("a resync with no change re-applied lldpd")
	}

	// Neighbours: shown live, and counted after a poll.
	fake.set(func(f *fakeLLDPD) {
		f.neighbors = []lldp.Neighbor{{Interface: st.Interfaces[0], ChassisID: "02:00:00:00:00:01", SystemName: "sw1", PortID: "Gi1/0/1"}}
	})
	if st := d.LLDP(); len(st.Neighbors) != 1 || st.Neighbors[0].SystemName != "sw1" || st.ReadAt == nil {
		t.Fatalf("neighbours: %+v", st)
	}
	if c := d.lldpNeighborCounts(); c != nil {
		t.Fatalf("counts before a poll: %v", c)
	}
	d.PollLLDP()
	if c := d.lldpNeighborCounts(); c[st.Interfaces[0]] != 1 {
		t.Fatalf("counts after a poll: %v", c)
	}

	// lldpd stopped behind ngfwd's back: a commit re-applies it.
	fake.set(func(f *fakeLLDPD) { f.running = false })
	d.ReconcileRoutes()
	if st := d.LLDP(); st.State != lldpFailed {
		t.Fatalf("stopped: %+v", st)
	}
	d.SetCandidate(append(lab(t), []byte("\nlldp:\n  enabled: \"on\"\n  mode: rx-only\n")...))
	if _, err := d.Commit("steve", "again", 0); err != nil {
		t.Fatal(err)
	}
	if st := d.LLDP(); st.State != lldpRunning {
		t.Fatalf("after the commit: %+v", st)
	}

	// Off: stopped and the file removed; status cleared.
	d.SetCandidate(lab(t))
	if _, err := d.Commit("steve", "lldp off", 0); err != nil {
		t.Fatal(err)
	}
	if fake.last() != "" || fake.Running() {
		t.Fatalf("off: last apply %q, running %v", fake.last(), fake.Running())
	}
	if st := d.LLDP(); st.State != lldpOff || len(st.Neighbors) != 0 || d.lldpNeighborCounts() != nil {
		t.Fatalf("off: %+v", st)
	}
}

func TestLLDPNotManaged(t *testing.T) {
	d, _ := setup(t)
	d.SetCandidate(append(lab(t), []byte("\nlldp:\n  enabled: \"on\"\n")...))
	res, err := d.Commit("steve", "lldp on", 0)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(res.Warnings, "\n"), "LLDP isn't available") {
		t.Fatalf("warnings %q", res.Warnings)
	}
}
