package upgrade

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// tlsSys is a System that also runs TLS decryption.
type tlsSys struct {
	fakeSys
	in       *Installer
	activate []TLSChange
	seen     []string // tlsd's content at each activation
	queued   []TLSChange
	fail     func(n int) error // n: the activation's number, from 1
	order    []string
}

func (s *tlsSys) RestartDaemon() error {
	s.order = append(s.order, "ngfwd")
	return s.fakeSys.RestartDaemon()
}

func (s *tlsSys) ActivateTLS(c TLSChange) (string, error) {
	s.activate = append(s.activate, c)
	s.seen = append(s.seen, read2(s.in, "usr/local/sbin/tlsd"))
	s.order = append(s.order, "tls")
	if s.fail != nil {
		if err := s.fail(len(s.activate)); err != nil {
			return "", err
		}
	}
	return "restarted", nil
}

func (s *tlsSys) QueueTLS(c TLSChange) (string, error) {
	s.queued = append(s.queued, c)
	return "queued", nil
}

func read2(in *Installer, p string) string {
	b, _ := os.ReadFile(in.p(p))
	return string(b)
}

func tlsInstalled(t *testing.T) (*Installer, *tlsSys) {
	t.Helper()
	in, _ := installed(t)
	writeFile(t, in, "usr/local/sbin/tlsd", "tlsd 0.3.0")
	writeFile(t, in, "usr/local/sbin/sjb-decrypt-net", "loop 0.3.0")
	sys := &tlsSys{in: in}
	in.Sys = sys
	return in, sys
}

func with(files map[string]string, extra ...string) map[string]string {
	m := map[string]string{}
	for k, v := range files {
		m[k] = v
	}
	for i := 0; i+1 < len(extra); i += 2 {
		m[extra[i]] = extra[i+1]
	}
	return m
}

func TestTLSActivatedOnlyWhenChanged(t *testing.T) {
	for _, tc := range []struct {
		name  string
		files map[string]string
		want  []TLSChange
	}{
		{"unrelated upgrade", v031, nil},
		{"same tlsd and loop", with(v031, "usr/local/sbin/tlsd", "tlsd 0.3.0", "usr/local/sbin/sjb-decrypt-net", "loop 0.3.0"), nil},
		{"new tlsd", with(v031, "usr/local/sbin/tlsd", "tlsd 0.3.1", "usr/local/sbin/sjb-decrypt-net", "loop 0.3.0"), []TLSChange{{Daemon: true}}},
		{"new tlsd unit", with(v031, "etc/systemd/system/sjb-tlsd.service", "[Service] new"), []TLSChange{{Daemon: true}}},
		{"new loop script", with(v031, "usr/local/sbin/sjb-decrypt-net", "loop 0.3.1"), []TLSChange{{Loop: true}}},
		{"both", with(v031, "usr/local/sbin/tlsd", "tlsd 0.3.1", "usr/local/sbin/sjb-decrypt-net", "loop 0.3.1"), []TLSChange{{Daemon: true, Loop: true}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			priv, keys := key(t)
			in, sys := tlsInstalled(t)
			var logged []string
			in.Log = func(s string) { logged = append(logged, s) }
			b, err := Read(bytes.NewReader(build(t, priv, "0.3.1", tc.files)), keys)
			if err != nil {
				t.Fatal(err)
			}
			if err := in.Apply(b, false); err != nil {
				t.Fatal(err)
			}
			if len(sys.activate) != len(tc.want) || (len(tc.want) == 1 && kinds(sys.activate[0]) != tc.want[0]) {
				t.Fatalf("activations %+v, want %+v", sys.activate, tc.want)
			}
			if len(tc.want) > 0 && sys.activate[0].Since.IsZero() {
				t.Fatal("no operation start time passed to the activation")
			}
			if len(tc.want) > 0 {
				// After ngfwd is back, on the new files, and reported.
				if strings.Join(sys.order, ",") != "ngfwd,tls" || len(logged) != 1 {
					t.Fatalf("order %v, log %v", sys.order, logged)
				}
				if tc.want[0].Daemon && sys.seen[0] != "tlsd 0.3.1" && tc.name != "new tlsd unit" {
					t.Fatalf("activated with tlsd %q on disk", sys.seen[0])
				}
			}
		})
	}
}

// A replacement that doesn't come up fails the install: the previous files
// go back and the previous tlsd is activated again; the history says so.
func TestTLSActivationFailureRestores(t *testing.T) {
	priv, keys := key(t)
	in, sys := tlsInstalled(t)
	sys.fail = func(n int) error {
		if n == 1 {
			return errors.New("the new tlsd isn't running after 30s (tlsd is failed)")
		}
		return nil
	}
	b, _ := Read(bytes.NewReader(build(t, priv, "0.3.1", with(v031, "usr/local/sbin/tlsd", "tlsd 0.3.1"))), keys)
	err := in.Apply(b, false)
	if err == nil || !strings.Contains(err.Error(), "activating TLS decryption") || !strings.Contains(err.Error(), "previous version restored") {
		t.Fatalf("got %v", err)
	}
	if read(t, in, "usr/local/sbin/tlsd") != "tlsd 0.3.0" || read(t, in, "etc/ngfw-version") != "0.3.0\n" {
		t.Fatal("old files not restored")
	}
	if len(sys.activate) != 2 || sys.seen[1] != "tlsd 0.3.0" || !sys.activate[1].Daemon {
		t.Fatalf("activations %+v on %v: want the old tlsd activated again", sys.activate, sys.seen)
	}
	if st, _ := in.Status(); st.History[0].Result != "restored" || st.RollbackTo != "" {
		t.Fatalf("status %+v", st)
	}
}

// If the previous tlsd doesn't come back either, recovery is required.
func TestTLSActivationFailureTwiceIsRecoveryRequired(t *testing.T) {
	priv, keys := key(t)
	in, sys := tlsInstalled(t)
	sys.fail = func(int) error { return errors.New("tlsd is failed") }
	b, _ := Read(bytes.NewReader(build(t, priv, "0.3.1", with(v031, "usr/local/sbin/tlsd", "tlsd 0.3.1"))), keys)
	if err := in.Apply(b, false); err == nil || !strings.Contains(err.Error(), "restoring the previous version also failed") {
		t.Fatalf("got %v", err)
	}
	if j := phase(t, in); j.Phase != PhaseRecoveryRequired {
		t.Fatalf("journal %+v", j)
	}
}

func TestTLSRollbackActivatesPreviousTLSD(t *testing.T) {
	priv, keys := key(t)
	in, sys := tlsInstalled(t)
	b, _ := Read(bytes.NewReader(build(t, priv, "0.3.1", with(v031, "usr/local/sbin/tlsd", "tlsd 0.3.1"))), keys)
	if err := in.Apply(b, false); err != nil {
		t.Fatal(err)
	}
	if _, err := in.Rollback(); err != nil {
		t.Fatal(err)
	}
	if len(sys.activate) != 2 || sys.seen[1] != "tlsd 0.3.0" || kinds(sys.activate[1]) != (TLSChange{Daemon: true}) {
		t.Fatalf("activations %+v on %v", sys.activate, sys.seen)
	}
	// A failing activation fails the rollback (recovery required, with why).
	in2, sys2 := tlsInstalled(t)
	if err := in2.Apply(b, false); err != nil {
		t.Fatal(err)
	}
	sys2.fail = func(int) error { return errors.New("tlsd is failed") }
	if _, err := in2.Rollback(); err == nil || !strings.Contains(err.Error(), "activating TLS decryption") {
		t.Fatalf("rollback with a failed tlsd: %v", err)
	}
}

// Recovery that changes TLS files asks for a restart (it can't wait: it runs
// before ngfwd starts); one that doesn't, doesn't.
func TestTLSRecoveryQueuesRestart(t *testing.T) {
	for _, tc := range []struct {
		name  string
		files map[string]string
		want  int
	}{
		{"tlsd changed", with(v031, "usr/local/sbin/tlsd", "tlsd 0.3.1"), 1},
		{"tlsd unchanged", v031, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			priv, keys := key(t)
			in, sys := tlsInstalled(t)
			b, _ := Read(bytes.NewReader(build(t, priv, "0.3.1", tc.files)), keys)
			if err := in.Apply(b, false); err != nil {
				t.Fatal(err)
			}
			// A crash with the files in, before activation finished.
			in.journal(Journal{Op: "upgrade", From: "0.3.0", To: "0.3.1", Phase: PhaseFilesInstalled})
			in.begin("upgrade", "0.3.0", "0.3.1")
			msg, err := in.Recover()
			if err != nil {
				t.Fatal(err)
			}
			if len(sys.queued) != tc.want || (tc.want == 1 && !strings.Contains(msg, "queued")) {
				t.Fatalf("queued %+v, message %q", sys.queued, msg)
			}
			if read(t, in, "usr/local/sbin/tlsd") != "tlsd 0.3.0" {
				t.Fatal("old tlsd not restored")
			}
		})
	}
}

// kinds is c without its time.
func kinds(c TLSChange) TLSChange { return TLSChange{Daemon: c.Daemon, Loop: c.Loop} }

func writeFile(t *testing.T, in *Installer, p, content string) {
	t.Helper()
	full := in.p(p)
	os.MkdirAll(filepath.Dir(full), 0o755)
	if err := os.WriteFile(full, []byte(content), 0o755); err != nil {
		t.Fatal(err)
	}
}
