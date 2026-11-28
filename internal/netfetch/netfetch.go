// Package netfetch is how the appliance downloads from the internet (the
// online update, DB-IP's databases, the IPS signatures): HTTPS only, every
// redirect included, with normal certificate checks and no credentials in
// URLs. Signatures and hashes are still checked on what is downloaded;
// this only keeps the transport from being downgraded or misdirected.
package netfetch

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"time"
)

// MaxRedirects bounds a redirect chain.
const MaxRedirects = 5

// ErrInsecure marks a URL or redirect the rules refuse.
var ErrInsecure = errors.New("refused: downloads must use https")

// CheckURL refuses anything but an https URL with a host and no user
// name or password.
func CheckURL(u *url.URL) error {
	switch {
	case u.Scheme != "https":
		return fmt.Errorf("%w: %s", ErrInsecure, u.Redacted())
	case u.Host == "":
		return fmt.Errorf("%w: no host in %s", ErrInsecure, u.Redacted())
	case u.User != nil:
		return fmt.Errorf("%w: %s holds credentials", ErrInsecure, u.Redacted())
	}
	return nil
}

// checkRedirect applies the rules to each hop. Headers that carry
// credentials are dropped when the host changes (Go drops Authorization
// and Cookie itself for a different domain; this makes it explicit).
func checkRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= MaxRedirects {
		return fmt.Errorf("%w: more than %d redirects", ErrInsecure, MaxRedirects)
	}
	if err := CheckURL(req.URL); err != nil {
		return fmt.Errorf("redirect %w", err)
	}
	if len(via) > 0 && req.URL.Host != via[0].URL.Host {
		req.Header.Del("Authorization")
		req.Header.Del("Cookie")
		req.Header.Del("Proxy-Authorization")
	}
	return nil
}

// Client returns a client that enforces the rules: a copy of base (nil: a
// default with timeout) whose redirect check is replaced, so an injected
// client can't skip it. Its transport keeps base's (default: Go's, with
// certificate and host name verification).
func Client(base *http.Client, timeout time.Duration) *http.Client {
	c := &http.Client{Timeout: timeout}
	if base != nil {
		cp := *base
		c = &cp
		if c.Timeout == 0 {
			c.Timeout = timeout
		}
	}
	c.CheckRedirect = checkRedirect
	return c
}

// Get fetches u with c after checking u itself.
func Get(c *http.Client, req *http.Request) (*http.Response, error) {
	if err := CheckURL(req.URL); err != nil {
		return nil, err
	}
	return c.Do(req)
}
