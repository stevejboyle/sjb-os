package daemon

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/stevejboyle/sjb-os/internal/lldp"
)

// lldpState is LLDP's part of the daemon. syncLLDPLocked (d.mu held) makes
// lldpd match the running config; readers (show lldp, the web UI, metrics)
// use the published copy under mu and never take d.mu, so a long commit
// doesn't hold them up.
type lldpState struct {
	run     lldp.Runner // nil: LLDP not managed
	written string      // the lldpd config last applied ("" = off)

	mu        sync.Mutex
	status    LLDPStatus
	neighbors []lldp.Neighbor // the last poll's
	polled    time.Time
	pollErr   string
}

// LLDP phases (LLDPStatus.State).
const (
	lldpOff     = "off"
	lldpWaiting = "waiting-install"
	lldpRunning = "running"
	lldpFailed  = "failed"
)

// LLDPStatus is GET /v1/lldp: lldpd's state and the neighbours it has heard.
type LLDPStatus struct {
	State      string          `json:"state"`
	Mode       string          `json:"mode,omitempty"`
	Interfaces []string        `json:"interfaces"` // the physical ports LLDP runs on
	Interval   int             `json:"tx_interval_seconds,omitempty"`
	Error      string          `json:"error,omitempty"`
	Neighbors  []lldp.Neighbor `json:"neighbors"`
	ReadAt     *time.Time      `json:"neighbors_read_at,omitempty"`
	ReadError  string          `json:"neighbors_error,omitempty"`
}

// lldpInterval is lldpd's default transmit interval, which SJB-OS keeps.
const lldpInterval = 30

// SetLLDP sets how lldpd runs. Call before Start.
func (d *Daemon) SetLLDP(r lldp.Runner) { d.lldp.run = r }

// publishLLDPLocked records the state for readers (d.mu held).
func (d *Daemon) publishLLDPLocked(state, msg string) {
	st := LLDPStatus{State: state, Error: msg, Interfaces: []string{}}
	if d.running != nil && d.running.LLDP.On() {
		st.Mode = d.running.LLDP.ModeOf()
		st.Interfaces = append(st.Interfaces, d.running.LLDPPorts()...)
		st.Interval = lldpInterval
	}
	d.lldp.mu.Lock()
	d.lldp.status = st
	if state != lldpRunning {
		d.lldp.neighbors, d.lldp.polled, d.lldp.pollErr = nil, time.Time{}, ""
	}
	d.lldp.mu.Unlock()
}

// syncLLDPLocked makes lldpd match the running config (d.mu held). It runs
// at start, after commits and rollbacks, and every 10 s; retry re-applies
// a failed config (a commit).
func (d *Daemon) syncLLDPLocked(retry bool) []string {
	on := d.running != nil && d.running.LLDP.On()
	r := d.lldp.run
	if r == nil {
		if on {
			d.publishLLDPLocked(lldpFailed, "LLDP isn't available on this system")
			return []string{"lldp: LLDP isn't available on this system"}
		}
		d.publishLLDPLocked(lldpOff, "")
		return nil
	}
	want := lldp.Compile(d.running, d.version)
	if want == "" {
		if d.lldp.written != "" || r.Running() {
			if err := r.Apply(""); err != nil {
				msg := "stopping lldpd: " + err.Error()
				d.publishLLDPLocked(lldpFailed, msg)
				return []string{"lldp: " + msg}
			}
			d.log.Info("LLDP off")
		}
		d.lldp.written = ""
		d.publishLLDPLocked(lldpOff, "")
		return nil
	}
	if !r.Available() {
		msg := "lldpd isn't installed yet (an upgrade installs it in the background)"
		d.publishLLDPLocked(lldpWaiting, msg)
		return []string{"lldp: " + msg}
	}
	if want != d.lldp.written || retry && !r.Running() {
		if err := r.Apply(want); err != nil {
			// Recorded anyway: a failing restart isn't repeated every 10 s;
			// the next commit (retry) or config change tries again.
			d.lldp.written = want
			msg := "starting lldpd: " + err.Error()
			d.publishLLDPLocked(lldpFailed, msg)
			return []string{"lldp: " + msg}
		}
		d.lldp.written = want
		d.log.Info("LLDP on", "mode", d.running.LLDP.ModeOf(), "interfaces", fmt.Sprint(d.running.LLDPPorts()))
	}
	if !r.Running() {
		// systemd restarts it on failure (the drop-in), and a commit
		// re-applies.
		d.publishLLDPLocked(lldpFailed, "lldpd isn't running")
		return []string{"lldp: lldpd isn't running"}
	}
	d.publishLLDPLocked(lldpRunning, "")
	return nil
}

// LLDP returns lldpd's state and the neighbours it has heard. It never
// takes d.mu; while lldpd runs it reads the neighbours fresh.
func (d *Daemon) LLDP() LLDPStatus {
	d.lldp.mu.Lock()
	st := d.lldp.status
	d.lldp.mu.Unlock()
	if st.State == "" {
		st.State = lldpOff
	}
	if st.Interfaces == nil {
		st.Interfaces = []string{}
	}
	st.Neighbors = []lldp.Neighbor{}
	if st.State == lldpRunning && d.lldp.run != nil {
		ns, err := d.lldp.run.Neighbors()
		now := d.Now()
		if err != nil {
			st.ReadError = err.Error()
		} else {
			st.Neighbors, st.ReadAt = ns, &now
		}
	}
	return st
}

// lldpNeighborCounts is the last poll's neighbours per port, for metrics
// (nil when LLDP isn't running or hasn't been polled).
func (d *Daemon) lldpNeighborCounts() map[string]int {
	d.lldp.mu.Lock()
	defer d.lldp.mu.Unlock()
	if d.lldp.status.State != lldpRunning || d.lldp.polled.IsZero() {
		return nil
	}
	out := map[string]int{}
	for _, p := range d.lldp.status.Interfaces {
		out[p] = 0
	}
	for _, n := range d.lldp.neighbors {
		out[n.Interface]++
	}
	return out
}

func neighborKey(n lldp.Neighbor) string {
	return n.Interface + "|" + n.ChassisID + "|" + n.PortID
}

// PollLLDP reads the neighbours once and logs the ones that appeared or
// aged out since the last poll. RunLLDPPoll calls it every 30 s.
func (d *Daemon) PollLLDP() {
	d.lldp.mu.Lock()
	running := d.lldp.status.State == lldpRunning
	old := d.lldp.neighbors
	d.lldp.mu.Unlock()
	if !running || d.lldp.run == nil {
		return
	}
	ns, err := d.lldp.run.Neighbors()
	d.lldp.mu.Lock()
	defer d.lldp.mu.Unlock()
	if d.lldp.status.State != lldpRunning {
		return // turned off meanwhile
	}
	if err != nil {
		if d.lldp.pollErr == "" {
			d.log.Warn("reading LLDP neighbours", "err", err)
		}
		d.lldp.pollErr = err.Error()
		return
	}
	was := map[string]bool{}
	for _, n := range old {
		was[neighborKey(n)] = true
	}
	is := map[string]bool{}
	for _, n := range ns {
		k := neighborKey(n)
		is[k] = true
		if !was[k] {
			d.log.Info("LLDP neighbour heard", "interface", n.Interface, "system", n.SystemName, "chassis", n.ChassisID, "port", n.PortID)
		}
	}
	for _, n := range old {
		if !is[neighborKey(n)] {
			d.log.Info("LLDP neighbour gone", "interface", n.Interface, "system", n.SystemName, "chassis", n.ChassisID, "port", n.PortID)
		}
	}
	d.lldp.neighbors, d.lldp.polled, d.lldp.pollErr = ns, d.Now(), ""
}

// RunLLDPPoll polls the neighbours every 30 s until ctx ends.
func (d *Daemon) RunLLDPPoll(ctx context.Context) {
	tick := time.NewTicker(lldpInterval * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			d.PollLLDP()
		}
	}
}
