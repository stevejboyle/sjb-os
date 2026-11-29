package sysdisk

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// fake lays out /proc and /sys under a temp dir the way the kernel does:
// /sys/class/block/<part> links into /sys/block/<disk>/<part>.
func fake(t *testing.T, dev, disk string, diskSectors, start, size uint64) string {
	t.Helper()
	root := t.TempDir()
	w := func(p, s string) {
		p = filepath.Join(root, p)
		os.MkdirAll(filepath.Dir(p), 0o755)
		if err := os.WriteFile(p, []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	w("proc/self/mountinfo", "22 28 0:20 / /proc rw - proc proc rw\n25 1 8:1 / / rw,relatime shared:1 - ext4 /dev/"+dev+" rw\n")
	w("proc/meminfo", "MemTotal: 6000000 kB\nSwapTotal: 1048572 kB\nSwapFree: 1000000 kB\n")
	w("sys/block/"+disk+"/size", strconv.FormatUint(diskSectors, 10)+"\n")
	w("sys/block/"+disk+"/"+dev+"/partition", "1\n")
	w("sys/block/"+disk+"/"+dev+"/start", strconv.FormatUint(start, 10)+"\n")
	w("sys/block/"+disk+"/"+dev+"/size", strconv.FormatUint(size, 10)+"\n")
	os.MkdirAll(filepath.Join(root, "sys/class/block"), 0o755)
	if err := os.Symlink("../../block/"+disk+"/"+dev, filepath.Join(root, "sys/class/block", dev)); err != nil {
		t.Fatal(err)
	}
	return root
}

func TestRead(t *testing.T) {
	const gib = (1 << 30) / sector
	tests := []struct {
		name               string
		dev, disk          string
		disk_, start, size uint64
		wantUnalloc        uint64
	}{
		// An 8 GB image (root from 262144 to the end, less GPT's 33
		// sectors) on a disk enlarged to 20 GB.
		{"enlarged", "sda1", "sda", 20 * gib, 262144, 8*gib - 262144 - 33, 12*(1<<30) + 33*sector},
		{"already grown", "sda1", "sda", 20 * gib, 262144, 20*gib - 262144 - 33, 0},
		{"a few MB over (alignment)", "sda1", "sda", 20 * gib, 262144, 20*gib - 262144 - 8192, 0},
		{"nvme names", "nvme0n1p1", "nvme0n1", 30 * gib, 2048, 20*gib - 2048, 10 * (1 << 30)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s, err := Read(fake(t, tt.dev, tt.disk, tt.disk_, tt.start, tt.size))
			if err != nil {
				t.Fatal(err)
			}
			if s.Device != "/dev/"+tt.dev || s.Disk != tt.disk || s.DiskBytes != tt.disk_*sector || s.PartitionBytes != tt.size*sector || s.UnallocatedBytes != tt.wantUnalloc {
				t.Fatalf("%+v, want unallocated %d", s, tt.wantUnalloc)
			}
			if s.SwapTotalBytes != 1048572<<10 || s.SwapFreeBytes != 1000000<<10 || s.RootBytes == 0 {
				t.Fatalf("swap/root: %+v", s)
			}
		})
	}
}

func TestReadErrors(t *testing.T) {
	root := t.TempDir()
	os.MkdirAll(filepath.Join(root, "proc/self"), 0o755)
	os.WriteFile(filepath.Join(root, "proc/self/mountinfo"), []byte("1 0 0:1 / / rw - overlay overlay rw\n"), 0o644)
	if _, err := Read(root); err == nil || !strings.Contains(err.Error(), "not on a disk") {
		t.Errorf("overlay root: %v", err)
	}
	os.WriteFile(filepath.Join(root, "proc/self/mountinfo"), []byte("1 0 8:1 / / rw - ext4 /dev/sdz1 rw\n"), 0o644)
	if _, err := Read(root); err == nil {
		t.Error("a missing disk read without error")
	}
	if got := GB(20 << 30); got != "20.0 GB" {
		t.Errorf("GB: %s", got)
	}
}
