package sysdisk

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The disk growth itself is sjb-migrate's grow_fs (shell, run as root on
// the appliance). These tests run the real script with stub growpart and
// resize2fs that answer from a script of exit codes and output, and record
// how they were called.

const migrate = "../../deploy/appliance/rootfs/usr/local/sbin/sjb-migrate"

type step struct {
	rc  int
	out string
}

// stubs writes growpart and resize2fs stubs into a new PATH dir. Each call
// takes the next step from its list (the last one repeats) and appends
// its arguments to <tool>.calls.
func stubs(t *testing.T, growpart, resize []step) string {
	t.Helper()
	dir := t.TempDir()
	for name, steps := range map[string][]step{"growpart": growpart, "resize2fs": resize} {
		var cases strings.Builder
		for i, s := range steps {
			fmt.Fprintf(&cases, "%d) printf '%%s\\n' %s; exit %d ;;\n", i+1, ansiC(s.out), s.rc)
		}
		last := steps[len(steps)-1]
		script := fmt.Sprintf(`#!/usr/bin/env bash
echo "$*" >>%[1]q
n=$(wc -l <%[1]q | tr -d ' ')
case $n in
%[2]s*) printf '%%s\n' %[3]s; exit %[4]d ;;
esac
`, filepath.Join(dir, name+".calls"), cases.String(), ansiC(last.out), last.rc)
		if err := os.WriteFile(filepath.Join(dir, name), []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// ansiC quotes s for bash as $'...', so its newlines are real ones (the
// tools print several lines).
func ansiC(s string) string {
	r := strings.NewReplacer(`\`, `\\`, `'`, `\'`, "\n", `\n`)
	return "$'" + r.Replace(s) + "'"
}

func calls(t *testing.T, dir, name string) []string {
	b, _ := os.ReadFile(filepath.Join(dir, name+".calls"))
	return strings.Fields(strings.ReplaceAll(strings.TrimSpace(string(b)), " ", "_"))
}

// growFS runs `sjb-migrate grow-fs sda 1 /dev/sda1` with the stubs first in
// PATH and returns its output and whether it succeeded.
func growFS(t *testing.T, dir string) (string, bool) {
	t.Helper()
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("no bash")
	}
	cmd := exec.Command(bash, migrate, "grow-fs", "sda", "1", "/dev/sda1")
	cmd.Env = append(os.Environ(), "PATH="+dir+":"+os.Getenv("PATH"))
	out, err := cmd.CombinedOutput()
	return string(out), err == nil
}

var (
	grown      = step{0, "CHANGED: partition=1 start=262144 old: size=16515039 end=16777183 new: size=41680863 end=41943007"}
	noChange   = step{1, "NOCHANGE: partition 1 is size 41680863. it cannot be grown"}
	partFailed = step{2, "FAILED: failed to resize partition 1 on /dev/sda: sfdisk failed"}
	resizeOK   = step{0, "resize2fs 1.47.2 (1-Jan-2025)\nFilesystem at /dev/sda1 is mounted on /; on-line resizing required\nThe filesystem on /dev/sda1 is now 5210107 (4k) blocks long."}
	resizeFail = step{1, "resize2fs 1.47.2 (1-Jan-2025)\nresize2fs: Device or resource busy while trying to open /dev/sda1"}
	resizeNone = step{0, "resize2fs 1.47.2 (1-Jan-2025)\nThe filesystem is already 5210107 (4k) blocks long.  Nothing to do!"}
)

// The regression: growpart succeeds, resize2fs fails; the retry gets
// NOCHANGE from growpart and must still grow the filesystem.
func TestGrowFSRetriesResizeAfterPartitionGrew(t *testing.T) {
	dir := stubs(t, []step{grown, noChange}, []step{resizeFail, resizeOK})

	out, ok := growFS(t, dir)
	if ok {
		t.Fatalf("a failed resize2fs was reported as success:\n%s", out)
	}
	for _, want := range []string{"resize2fs /dev/sda1 failed after the partition grew (exit 1)", "Device or resource busy", "request system disk grow"} {
		if !strings.Contains(out, want) {
			t.Errorf("first run: no %q in:\n%s", want, out)
		}
	}

	out, ok = growFS(t, dir)
	if !ok || !strings.Contains(out, "root filesystem grown") || !strings.Contains(out, "into a partition grown earlier") {
		t.Fatalf("the retry didn't finish growing the filesystem (ok %v):\n%s", ok, out)
	}
	if got := calls(t, dir, "resize2fs"); len(got) != 2 || got[1] != "/dev/sda1" {
		t.Fatalf("resize2fs calls %v, want 2 (the failure, then the retry)", got)
	}
	if got := calls(t, dir, "growpart"); len(got) != 2 || got[0] != "/dev/sda_1" {
		t.Fatalf("growpart calls %v", got)
	}
}

func TestGrowFSIdempotent(t *testing.T) {
	// Already grown: growpart NOCHANGE, resize2fs nothing to do. Quiet,
	// successful, every time.
	dir := stubs(t, []step{noChange}, []step{resizeNone})
	for i := 0; i < 3; i++ {
		out, ok := growFS(t, dir)
		if !ok || strings.TrimSpace(out) != "" {
			t.Fatalf("run %d on a grown disk: ok %v, output %q", i+1, ok, out)
		}
	}
	if n := len(calls(t, dir, "resize2fs")); n != 3 {
		t.Fatalf("resize2fs ran %d times, want 3 (cheap no-ops)", n)
	}
}

func TestGrowFSInOneGo(t *testing.T) {
	dir := stubs(t, []step{grown}, []step{resizeOK})
	out, ok := growFS(t, dir)
	if !ok || !strings.Contains(out, "root filesystem grown") || !strings.Contains(out, "(partition and filesystem)") {
		t.Fatalf("ok %v:\n%s", ok, out)
	}
}

// A real growpart failure is not NOCHANGE: it is reported, and the
// filesystem isn't touched.
func TestGrowFSPartitionError(t *testing.T) {
	dir := stubs(t, []step{partFailed}, []step{resizeOK})
	out, ok := growFS(t, dir)
	if ok || !strings.Contains(out, "couldn't grow the root partition /dev/sda 1 (growpart exit 2)") || !strings.Contains(out, "sfdisk failed") {
		t.Fatalf("ok %v:\n%s", ok, out)
	}
	if n := len(calls(t, dir, "resize2fs")); n != 0 {
		t.Fatalf("resize2fs ran %d times after a growpart error", n)
	}
}
