package daemon

import (
	"context"
	"fmt"
	"os/exec"
	"strings"
	"time"

	"github.com/stevejboyle/sjb-os/internal/accounts"
	"github.com/stevejboyle/sjb-os/internal/sysdisk"
	"github.com/stevejboyle/sjb-os/internal/upgrade"
)

// growScript grows the root partition and filesystem into an enlarged disk
// and makes the swap file (0.9.18); it also runs at every ngfwd start.
const growScript = "/usr/local/sbin/sjb-migrate"

// diskGrowTimeout bounds a grow: resize2fs on a large disk takes seconds.
const diskGrowTimeout = 2 * time.Minute

// SetDisk points the disk status and growing elsewhere (tests): root is
// where /proc and /sys are read, grow replaces running sjb-migrate grow.
func (d *Daemon) SetDisk(root string, grow func() ([]byte, error)) {
	d.diskRoot, d.diskGrow = root, grow
}

func (d *Daemon) diskRootDir() string {
	if d.diskRoot == "" {
		return "/"
	}
	return d.diskRoot
}

// DiskStatus reports the root disk: its size, what the root partition
// uses, space not in use yet (enlarged in ESXi), free space and swap.
func (d *Daemon) DiskStatus() (sysdisk.Status, error) { return sysdisk.Read(d.diskRootDir()) }

// DiskGrowResult is what a grow did.
type DiskGrowResult struct {
	Log    []string       `json:"log"` // sjb-migrate's lines ("" lines dropped)
	Status sysdisk.Status `json:"status"`
}

// GrowDisk grows the root partition and filesystem into any space the disk
// has gained, and makes the swap file if it can now (sjb-migrate grow).
// It never holds d.mu, and refuses while an install or rollback runs
// (sjb-migrate runs then too). The caller must be allowed to change
// upgrades, like a reboot.
func (d *Daemon) GrowDisk(c accounts.Caller) (DiskGrowResult, error) {
	var res DiskGrowResult
	if o, busy := d.upgradeBusy(); busy {
		return res, fmt.Errorf("%w: %s; grow the disk when it's done", upgrade.ErrBusy, o)
	}
	d.log.Info("disk grow requested", "by", c.Author())
	grow := d.diskGrow
	if grow == nil {
		grow = func() ([]byte, error) {
			ctx, cancel := context.WithTimeout(context.Background(), diskGrowTimeout)
			defer cancel()
			return exec.CommandContext(ctx, growScript, "grow").CombinedOutput()
		}
	}
	out, err := grow()
	for _, l := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		if l = strings.TrimSpace(strings.TrimPrefix(l, "sjb-migrate: ")); l != "" {
			res.Log = append(res.Log, l)
		}
	}
	if err != nil {
		d.log.Error("disk grow failed", "err", err, "output", strings.Join(res.Log, "; "))
		return res, fmt.Errorf("growing the disk: %v: %s", err, strings.Join(res.Log, "; "))
	}
	for _, l := range res.Log {
		d.log.Info("disk grow", "step", l)
	}
	res.Status, err = d.DiskStatus()
	return res, err
}
