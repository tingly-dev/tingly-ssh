package sshclient

import (
	"context"
	"fmt"
	"net"
	"net/url"
	"strconv"

	"golang.org/x/net/proxy"
)

// defaultSOCKSPort is used when ProxyURL names no port.
const defaultSOCKSPort = "1080"

// validateProxy checks ProxyURL and ProxyPassword on the config passed to
// Connect or InspectHostKey (the target). A proxy set on a jump host is
// refused: the proxy always carries the chain's first hop.
func (c *Config) validateProxy() *Error {
	// Bounded walk: a cyclic chain is reported by Validate, not looped on here.
	for h, n := c.Jump, 0; h != nil && n <= MaxHops; h, n = h.Jump, n+1 {
		if h.ProxyURL != "" || h.ProxyPassword != "" {
			return newError(ErrInvalidConfig, "ProxyURL is set on the jump host; set it on the target config, it carries the first hop")
		}
	}
	_, err := c.proxyEndpoint()
	return err
}

// proxyTarget is a parsed ProxyURL.
type proxyTarget struct {
	addr string // host:port
	user string
}

// proxyEndpoint parses ProxyURL. It returns nil, nil when no proxy is set.
// Errors never include ProxyPassword.
func (c *Config) proxyEndpoint() (*proxyTarget, *Error) {
	if c.ProxyURL == "" {
		if c.ProxyPassword != "" {
			return nil, newError(ErrInvalidConfig, "ProxyPassword is set without a ProxyURL")
		}
		return nil, nil
	}
	u, err := url.Parse(c.ProxyURL)
	if err != nil || u.Opaque != "" {
		return nil, newError(ErrInvalidConfig, "unsupported proxy scheme: ProxyURL must look like socks5://[user@]host:port")
	}
	switch u.Scheme {
	case "socks5", "socks5h":
	default:
		return nil, newErrorf(ErrInvalidConfig, "unsupported proxy scheme %q: only socks5:// is supported", u.Scheme)
	}
	if _, ok := u.User.Password(); ok {
		return nil, newError(ErrInvalidConfig, "ProxyURL carries a password; pass it in ProxyPassword instead")
	}
	if u.Path != "" && u.Path != "/" || u.RawQuery != "" || u.Fragment != "" {
		return nil, newError(ErrInvalidConfig, "ProxyURL must not have a path, query or fragment")
	}
	host, port := u.Hostname(), u.Port()
	if host == "" {
		return nil, newError(ErrInvalidConfig, "ProxyURL has no host")
	}
	if port == "" {
		port = defaultSOCKSPort
	}
	if n, err := strconv.Atoi(port); err != nil || n <= 0 || n > 65535 {
		return nil, newError(ErrInvalidConfig, "ProxyURL port must be between 1 and 65535")
	}
	t := &proxyTarget{addr: net.JoinHostPort(host, port), user: u.User.Username()}
	if c.ProxyPassword != "" && t.user == "" {
		return nil, newError(ErrInvalidConfig, "ProxyPassword is set but ProxyURL has no user (socks5://user@host:port)")
	}
	return t, nil
}

// tcpDialer opens the first hop's TCP connection: directly, or through the
// SOCKS5 proxy. via names the proxy for error messages ("" when direct).
type tcpDialer struct {
	dial func(ctx context.Context, network, addr string) (net.Conn, error)
	via  string
}

// firstHopDialer builds the dialer for config's first hop. The target name is
// handed to the proxy unresolved, so the proxy does the DNS lookup.
func firstHopDialer(config *Config) (tcpDialer, error) {
	direct := &net.Dialer{}
	t, verr := config.proxyEndpoint()
	if verr != nil {
		return tcpDialer{}, verr
	}
	if t == nil {
		return tcpDialer{dial: direct.DialContext}, nil
	}
	var auth *proxy.Auth
	if t.user != "" {
		auth = &proxy.Auth{User: t.user, Password: config.ProxyPassword}
	}
	d, err := proxy.SOCKS5("tcp", t.addr, auth, direct)
	if err != nil {
		return tcpDialer{}, newErrorf(ErrInvalidConfig, "SOCKS5 proxy %s: %v", t.addr, err)
	}
	cd, ok := d.(proxy.ContextDialer)
	if !ok {
		return tcpDialer{}, newError(ErrUnknown, "SOCKS5 dialer does not support contexts")
	}
	return tcpDialer{dial: cd.DialContext, via: fmt.Sprintf("SOCKS5 proxy %s", t.addr)}, nil
}
