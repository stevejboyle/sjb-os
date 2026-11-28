package upgrade

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
)

// MinFreeMemory is what an install needs free (RAM the kernel can hand out
// plus free swap) before it starts. Since 0.9.17-r03 an install itself uses
// a few MB; this keeps a margin for everything else on a loaded appliance,
// which an install also makes busy (ngfwd restarts, the IPS reloads).
const MinFreeMemory = 256 << 20

// ErrLowMemory marks an install refused for lack of free memory.
var ErrLowMemory = errors.New("not enough free memory to install safely")

// meminfoPath is read by FreeMemory (tests point it elsewhere).
var meminfoPath = "/proc/meminfo"

// FreeMemory reports MemAvailable plus SwapFree from /proc/meminfo. ok is
// false where there is no /proc/meminfo (development on a Mac): nothing to
// check there.
func FreeMemory() (free uint64, ok bool, err error) {
	f, err := os.Open(meminfoPath)
	if errors.Is(err, os.ErrNotExist) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, err
	}
	defer f.Close()
	var avail, swap uint64
	var haveAvail bool
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		k, v, found := strings.Cut(sc.Text(), ":")
		if !found {
			continue
		}
		fields := strings.Fields(v)
		if len(fields) == 0 {
			continue
		}
		n, err := strconv.ParseUint(fields[0], 10, 64)
		if err != nil {
			continue
		}
		if len(fields) > 1 && fields[1] == "kB" {
			n <<= 10
		}
		switch k {
		case "MemAvailable":
			avail, haveAvail = n, true
		case "SwapFree":
			swap = n
		}
	}
	if err := sc.Err(); err != nil {
		return 0, false, err
	}
	if !haveAvail {
		return 0, false, fmt.Errorf("%s has no MemAvailable", meminfoPath)
	}
	return avail + swap, true, nil
}

// CheckMemory refuses an install when the appliance is short of memory: an
// install restarts ngfwd and the services around it, and a box that runs out
// with no room left stops responding (it did, 2026-11-28, on 4 GB with the
// IPS and decryption) instead of failing cleanly.
func (in *Installer) CheckMemory() error {
	fm := in.FreeMemory
	if fm == nil {
		fm = FreeMemory
	}
	free, ok, err := fm()
	if err != nil {
		return fmt.Errorf("checking free memory: %w", err)
	}
	if !ok || free >= MinFreeMemory {
		return nil
	}
	return fmt.Errorf("%w (%d MiB available, %d MiB needed): reboot the appliance, or stop what is using memory, then try again", ErrLowMemory, free>>20, MinFreeMemory>>20)
}
