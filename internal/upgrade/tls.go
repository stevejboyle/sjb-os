package upgrade

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"io"
	"os"
	"time"
)

// TLS decryption runs as its own services (tlsd and the loop's namespaces),
// which an ngfwd restart leaves running. An install or rollback that changes
// their files must restart them, or the old code keeps running.

// TLSChange says which TLS decryption components an operation changed.
type TLSChange struct {
	Daemon bool `json:"daemon,omitempty"` // tlsd or its unit
	Loop   bool `json:"loop,omitempty"`   // the cleartext loop's script or unit
	// Since is when the operation started: a tlsd started after it (by the
	// new ngfwd, which restarts a tlsd left on a replaced binary) is the
	// replacement already.
	Since time.Time `json:"-"`
}

// Any reports whether anything needs activating.
func (c TLSChange) Any() bool { return c.Daemon || c.Loop }

// tlsFiles are the files of the TLS components, by what they belong to.
var tlsFiles = map[string]string{
	"usr/local/sbin/tlsd":                        "daemon",
	"etc/systemd/system/sjb-tlsd.service":        "daemon",
	"usr/local/sbin/sjb-decrypt-net":             "loop",
	"etc/systemd/system/sjb-decrypt-net.service": "loop",
}

// TLSActivator is implemented by a System that runs TLS decryption.
type TLSActivator interface {
	// ActivateTLS restarts the changed components if tlsd is running (with
	// decryption off nothing runs, and the next start uses the new files),
	// then checks that a new tlsd is running the installed binary and
	// answering. It returns what it did, for the operator.
	ActivateTLS(c TLSChange) (string, error)
	// QueueTLS asks for the same restart without waiting: recovery runs
	// before ngfwd starts, and tlsd is ordered after ngfwd.
	QueueTLS(c TLSChange) (string, error)
}

// note adds path to c if it is a TLS component whose content differs
// between the file installed now (cur) and its replacement (next, "" for
// none: the file is removed).
func (c *TLSChange) note(path, cur, next string) error {
	kind, ok := tlsFiles[path]
	if !ok {
		return nil
	}
	same, err := sameContent(cur, next)
	if err != nil {
		return err
	}
	if !same {
		switch kind {
		case "daemon":
			c.Daemon = true
		case "loop":
			c.Loop = true
		}
	}
	return nil
}

// sameContent compares two files ("" or a missing file counts as absent).
func sameContent(a, b string) (bool, error) {
	ha, err := fileHash(a)
	if err != nil {
		return false, err
	}
	hb, err := fileHash(b)
	if err != nil {
		return false, err
	}
	return bytes.Equal(ha, hb), nil
}

func fileHash(p string) ([]byte, error) {
	if p == "" {
		return nil, nil
	}
	f, err := os.Open(p)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return nil, err
	}
	return h.Sum(nil), nil
}
