package main

import (
	"encoding/json"
	"fmt"
	"io"

	"github.com/stevejboyle/sjb-os/internal/sysdisk"
)

// showDisk: `show system disk`.
func showDisk() error {
	out, err := call("GET", "/v1/system/disk", nil)
	if err != nil {
		return err
	}
	var s sysdisk.Status
	if err := json.Unmarshal(out, &s); err != nil {
		return err
	}
	printDisk(s)
	return nil
}

func printDisk(s sysdisk.Status) {
	fmt.Printf("disk:     %s (%s), root partition %s\n", sysdisk.GB(s.DiskBytes), s.Disk, sysdisk.GB(s.PartitionBytes))
	fmt.Printf("root:     %s, %s free\n", sysdisk.GB(s.RootBytes), sysdisk.GB(s.RootFreeBytes))
	if s.SwapTotalBytes > 0 {
		fmt.Printf("swap:     %s, %s free\n", sysdisk.GB(s.SwapTotalBytes), sysdisk.GB(s.SwapFreeBytes))
	} else {
		fmt.Println("swap:     none (the swap file needs 4 GB of disk free: grow the disk)")
	}
	if s.UnallocatedBytes > 0 {
		fmt.Printf("not used: %s of the disk isn't in the root filesystem yet: request system disk grow\n", sysdisk.GB(s.UnallocatedBytes))
	}
}

// requestDiskGrow: `request system disk grow`.
func requestDiskGrow(in io.Reader) error {
	if !confirmLine(in, "Grow the root filesystem into the rest of the disk (and add the swap file if there's room)? Traffic keeps flowing.") {
		fmt.Println("not grown")
		return nil
	}
	out, err := call("POST", "/v1/system/disk/grow", mustJSON(map[string]any{}))
	if err != nil {
		return err
	}
	var r struct {
		Log    []string       `json:"log"`
		Status sysdisk.Status `json:"status"`
	}
	if err := json.Unmarshal(out, &r); err != nil {
		return err
	}
	if len(r.Log) == 0 {
		fmt.Println("nothing to do: the root filesystem already fills the disk")
	}
	for _, l := range r.Log {
		fmt.Println(l)
	}
	printDisk(r.Status)
	return nil
}
