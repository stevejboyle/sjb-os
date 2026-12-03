// Package conntrack has existing connections rechecked against the current
// policy. Without this, a host that gets quarantined keeps every session it
// already had, because the ruleset accepts established traffic before any
// rule runs.
//
// Connections aren't deleted (0.9.19-r02; earlier versions flushed
// conntrack): that dropped their NAT and stalled connections where the server
// sends, whose next packet after the flush matched no rule. Instead the
// compiler's forward chain accepts established traffic only while it carries
// the "checked" label (compiler.CheckedLabel), and a recheck clears that label:
// the client's next packet goes through the rules like a new connection's,
// keeping the connection if the policy still allows it and dropping it if
// not.
package conntrack

import (
	"bytes"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
)

// Label is compiler.CheckedLabel's name for conntrack-tools, which names
// label bits in LabelConf.
const (
	Label     = "sjb-checked"
	LabelBit  = 1 // compiler.CheckedLabel
	LabelConf = "/etc/xtables/connlabel.conf"
)

// Flusher has connections rechecked.
type Flusher interface {
	// RecheckAll has every connection rechecked.
	RecheckAll() error
	// RecheckIP has connections where ip is the source or destination
	// rechecked.
	RecheckIP(ip netip.Addr) error
}

// Exec uses the conntrack binary from conntrack-tools.
type Exec struct {
	Path string
	Conf string // default LabelConf
}

func (e Exec) run(args ...string) error {
	path := e.Path
	if path == "" {
		path = "conntrack"
	}
	if err := e.ensureLabel(); err != nil {
		return err
	}
	cmd := exec.Command(path, args...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	err := cmd.Run()
	var exit *exec.ExitError
	// conntrack exits 1 when nothing matched; that is success for us.
	if errors.As(err, &exit) && exit.ExitCode() == 1 && strings.Contains(stderr.String(), "0 flow entries") {
		return nil
	}
	if err != nil {
		return fmt.Errorf("conntrack %s: %v: %s", strings.Join(args, " "), err, strings.TrimSpace(stderr.String()))
	}
	return nil
}

// ensureLabel makes sure conntrack-tools knows the label's name: the line
// "1 sjb-checked" in the label file, added if missing (other lines stay).
func (e Exec) ensureLabel() error {
	conf := e.Conf
	if conf == "" {
		conf = LabelConf
	}
	line := fmt.Sprintf("%d %s", LabelBit, Label)
	data, err := os.ReadFile(conf)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	for _, l := range strings.Split(string(data), "\n") {
		if strings.Join(strings.Fields(l), " ") == line {
			return nil
		}
	}
	if err := os.MkdirAll(filepath.Dir(conf), 0o755); err != nil {
		return err
	}
	if len(data) > 0 && !bytes.HasSuffix(data, []byte("\n")) {
		data = append(data, '\n')
	}
	data = append(data, []byte("# SJB-OS: connections checked under the current policy\n"+line+"\n")...)
	tmp := conf + ".tmp"
	if err := os.WriteFile(tmp, data, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, conf)
}

// RecheckAll implements Flusher.
func (e Exec) RecheckAll() error { return e.run("-U", "--label-del", Label) }

// RecheckIP implements Flusher.
func (e Exec) RecheckIP(ip netip.Addr) error {
	if err := e.run("-U", "-s", ip.String(), "--label-del", Label); err != nil {
		return err
	}
	return e.run("-U", "-d", ip.String(), "--label-del", Label)
}

// Fake records calls. For tests.
type Fake struct {
	mu      sync.Mutex
	All     int
	Flushed []netip.Addr
}

// RecheckAll implements Flusher.
func (f *Fake) RecheckAll() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.All++
	return nil
}

// Count reports how many times RecheckAll ran.
func (f *Fake) Count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.All
}

// RecheckIP implements Flusher.
func (f *Fake) RecheckIP(ip netip.Addr) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.Flushed = append(f.Flushed, ip)
	return nil
}
