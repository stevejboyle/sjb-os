package main

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/stevejboyle/sjb-os/internal/decrypt"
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

// A loop leg that meets an earlier leg's TIME_WAIT is tried once more after a
// pause; a second failure is logged as failed, never as blocked.
func TestLoopRetriesAddressInUse(t *testing.T) {
	for _, c := range []struct {
		name     string
		failures int
		want     string
	}{
		{"once", 1, logs.DecDecrypted},
		{"twice", 2, logs.DecFailed},
	} {
		t.Run(c.name, func(t *testing.T) {
			pki := newPKI(t)
			h := newHarness(t, decrypt.ModeDecrypt, pki.leaf(t, "shop.example", time.Now().Add(48*time.Hour)), pki, defaultRule)
			h.p.loopRetryWait = 10 * time.Millisecond
			dial, calls := h.p.dialLoop, 0
			h.p.dialLoop = func(ctx context.Context, client, server netip.AddrPort, dscp int) (net.Conn, error) {
				calls++
				if calls <= c.failures {
					return nil, &net.OpError{Op: "dial", Net: "tcp4", Err: fmt.Errorf("connect: %w", syscall.EADDRNOTAVAIL)}
				}
				return dial(ctx, client, server, dscp)
			}
			body, _, err := h.get(t, "shop.example", roots(h.cas.Trusted.Cert), "/x")
			ev := h.event(t)
			if ev.Decision != c.want || calls != 2 {
				t.Fatalf("decision %s (%s), %d dials; want %s after 2", ev.Decision, ev.Reason, calls, c.want)
			}
			if c.want == logs.DecDecrypted && (err != nil || body != "upstream saw GET /x") {
				t.Fatalf("after the retry: %q, %v", body, err)
			}
			if c.want == logs.DecFailed && (err == nil || !strings.Contains(ev.Reason, "still in use")) {
				t.Fatalf("client err %v, reason %q", err, ev.Reason)
			}
		})
	}
}
