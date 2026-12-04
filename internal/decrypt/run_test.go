package decrypt

import (
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

// TestCallsCloseConnections: each call to tlsd closes its connection. ngfwd
// checks tlsd every 2 s; a connection left open per call piled up on both
// ends (thousands a day) until tlsd hit its memory and file limits.
func TestCallsCloseConnections(t *testing.T) {
	dir, err := os.MkdirTemp("", "tlsd") // short: socket paths are limited
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	sock := filepath.Join(dir, "s")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	var open atomic.Int64
	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.Write([]byte(`{"mode":"decrypt","counts":{}}`))
		}),
		ConnState: func(_ net.Conn, s http.ConnState) {
			switch s {
			case http.StateNew:
				open.Add(1)
			case http.StateClosed, http.StateHijacked:
				open.Add(-1)
			}
		},
	}
	go srv.Serve(l)
	defer srv.Close()

	e := Exec{Socket: sock}
	for i := 0; i < 25; i++ {
		if _, err := e.Status(); err != nil {
			t.Fatalf("call %d: %v", i, err)
		}
		if i%5 == 0 {
			if err := e.Reload(); err != nil {
				t.Fatalf("reload %d: %v", i, err)
			}
		}
	}
	deadline := time.Now().Add(2 * time.Second)
	for open.Load() != 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if n := open.Load(); n != 0 {
		t.Fatalf("%d connections to tlsd still open after the calls; want 0", n)
	}
}
