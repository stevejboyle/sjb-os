package main

import (
	"fmt"
	"net"
	"syscall"
	"testing"

	"github.com/stevejboyle/sjb-os/internal/logs"
)

// A loop leg whose address is still in use (an earlier leg's TIME_WAIT) is a
// failure, not the security rules blocking the connection.
func TestLoopFailure(t *testing.T) {
	inUse := &net.OpError{Op: "dial", Net: "tcp4", Err: &net.AddrError{}}
	inUse.Err = fmt.Errorf("connect: %w", syscall.EADDRNOTAVAIL)
	for _, c := range []struct {
		err  error
		want string
	}{
		{inUse, logs.DecFailed},
		{fmt.Errorf("x: %w", syscall.EADDRINUSE), logs.DecFailed},
		{fmt.Errorf("the loop's far end never saw the connection"), logs.DecBlocked},
		{fmt.Errorf("dial: %w", syscall.ECONNREFUSED), logs.DecBlocked},
	} {
		if got, reason := loopFailure(c.err); got != c.want {
			t.Errorf("%v: %s (%s), want %s", c.err, got, reason, c.want)
		}
	}
}
