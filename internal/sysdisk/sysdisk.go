// Package sysdisk reports the root disk's size, how much of it the root
// partition uses, the root filesystem's free space and the swap (0.9.18).
// An admin who enlarges the virtual disk in ESXi sees the space that isn't
// in use yet; `sjb-migrate grow` (run at every ngfwd start, and by
// `request system disk grow`) takes it.
package sysdisk

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

// sector is the unit of /sys/class/block sizes, whatever the disk's own.
const sector = 512

// MinUnallocated is ignored below this: GPT keeps its backup table at the
// end of the disk, and partitions are aligned.
const MinUnallocated = 16 << 20

// Status is the root disk's state.
type Status struct {
	Device           string `json:"device"` // the root partition, e.g. /dev/sda1
	Disk             string `json:"disk"`   // its disk, e.g. sda
	DiskBytes        uint64 `json:"disk_bytes"`
	PartitionBytes   uint64 `json:"partition_bytes"`
	UnallocatedBytes uint64 `json:"unallocated_bytes"` // after the root partition, 0 below MinUnallocated
	RootBytes        uint64 `json:"root_bytes"`        // the root filesystem
	RootFreeBytes    uint64 `json:"root_free_bytes"`
	SwapTotalBytes   uint64 `json:"swap_total_bytes"`
	SwapFreeBytes    uint64 `json:"swap_free_bytes"`
}

// Read reports the state under root ("/" on the appliance).
func Read(root string) (Status, error) {
	var s Status
	dev, err := rootDevice(filepath.Join(root, "proc/self/mountinfo"))
	if err != nil {
		return s, err
	}
	s.Device = dev
	part := filepath.Base(dev)
	pdir, err := filepath.EvalSymlinks(filepath.Join(root, "sys/class/block", part))
	if err != nil {
		return s, fmt.Errorf("%s: %w", dev, err)
	}
	if _, err := os.Stat(filepath.Join(pdir, "partition")); err != nil {
		return s, fmt.Errorf("%s is not a partition", dev)
	}
	s.Disk = filepath.Base(filepath.Dir(pdir))
	disk, err := readNum(filepath.Join(filepath.Dir(pdir), "size"))
	if err != nil {
		return s, err
	}
	start, err := readNum(filepath.Join(pdir, "start"))
	if err != nil {
		return s, err
	}
	size, err := readNum(filepath.Join(pdir, "size"))
	if err != nil {
		return s, err
	}
	s.DiskBytes, s.PartitionBytes = disk*sector, size*sector
	if end := (start + size) * sector; s.DiskBytes > end && s.DiskBytes-end >= MinUnallocated {
		s.UnallocatedBytes = s.DiskBytes - end
	}
	var st syscall.Statfs_t
	if err := syscall.Statfs(root, &st); err == nil {
		s.RootBytes = uint64(st.Blocks) * uint64(st.Bsize)
		s.RootFreeBytes = uint64(st.Bavail) * uint64(st.Bsize)
	}
	s.SwapTotalBytes, s.SwapFreeBytes = swap(filepath.Join(root, "proc/meminfo"))
	return s, nil
}

// rootDevice finds what is mounted on / in a mountinfo file.
func rootDevice(p string) (string, error) {
	f, err := os.Open(p)
	if err != nil {
		return "", err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		// 25 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw
		pre, post, ok := strings.Cut(sc.Text(), " - ")
		f := strings.Fields(pre)
		g := strings.Fields(post)
		if !ok || len(f) < 5 || len(g) < 2 || f[4] != "/" {
			continue
		}
		if !strings.HasPrefix(g[1], "/dev/") {
			return "", fmt.Errorf("the root filesystem is %s, not on a disk", g[1])
		}
		return g[1], nil
	}
	return "", fmt.Errorf("no root filesystem in %s", p)
}

func readNum(p string) (uint64, error) {
	b, err := os.ReadFile(p)
	if err != nil {
		return 0, err
	}
	return strconv.ParseUint(strings.TrimSpace(string(b)), 10, 64)
}

func swap(p string) (total, free uint64) {
	b, err := os.ReadFile(p)
	if err != nil {
		return 0, 0
	}
	for _, l := range strings.Split(string(b), "\n") {
		f := strings.Fields(l)
		if len(f) < 2 {
			continue
		}
		n, _ := strconv.ParseUint(f[1], 10, 64)
		switch f[0] {
		case "SwapTotal:":
			total = n << 10
		case "SwapFree:":
			free = n << 10
		}
	}
	return total, free
}

// GB formats bytes as gigabytes for people.
func GB(n uint64) string {
	return strconv.FormatFloat(float64(n)/(1<<30), 'f', 1, 64) + " GB"
}
