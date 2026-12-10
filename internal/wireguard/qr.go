package wireguard

import (
	"bytes"
	"context"
	"fmt"
	"os/exec"
	"strings"
	"time"
)

// QREncode is the qrencode binary (Debian's qrencode package).
var QREncode = "/usr/bin/qrencode"

// QR formats.
const (
	QRTerminal = "ansiutf8" // the CLI
	QRSVG      = "svg"      // the web UI
)

// QR renders text as a QR code. qrencode runs with a fixed argument list
// and reads the text on stdin; nothing goes through a shell.
func QR(ctx context.Context, text, format string) (string, error) {
	switch format {
	case QRTerminal, QRSVG:
	default:
		return "", fmt.Errorf("unknown QR format %q", format)
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, QREncode, "-t", format, "-o", "-")
	cmd.Stdin = strings.NewReader(text)
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("qrencode: %v %s", err, strings.TrimSpace(errb.String()))
	}
	return out.String(), nil
}
