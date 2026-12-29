package sshclient

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// testSOCKS5 is a minimal in-process SOCKS5 server (RFC 1928 CONNECT, with
// RFC 1929 username/password when user is set). Names in resolve are mapped
// to addresses the way a proxy's own DNS would, so a test can tell that the
// client sent the hostname instead of resolving it.
type testSOCKS5 struct {
	ln       net.Listener
	user     string
	pass     string
	resolve  map[string]string
	mu       sync.Mutex
	targets  []string // CONNECT targets as requested, "host:port"
	conns    []net.Conn
	accepted int
}

func newTestSOCKS5(t *testing.T, user, pass string) *testSOCKS5 {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &testSOCKS5{ln: ln, user: user, pass: pass, resolve: map[string]string{}}
	go func() {
		for {
			nc, err := ln.Accept()
			if err != nil {
				return
			}
			s.mu.Lock()
			s.accepted++
			s.conns = append(s.conns, nc)
			s.mu.Unlock()
			go s.serve(nc)
		}
	}()
	t.Cleanup(func() {
		ln.Close()
		s.mu.Lock()
		defer s.mu.Unlock()
		for _, c := range s.conns {
			c.Close()
		}
	})
	return s
}

func (s *testSOCKS5) addr() string { return s.ln.Addr().String() }

func (s *testSOCKS5) requested() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.targets...)
}

func (s *testSOCKS5) serve(nc net.Conn) {
	defer nc.Close()
	buf := make([]byte, 262)
	// Greeting: VER NMETHODS METHODS...
	if _, err := io.ReadFull(nc, buf[:2]); err != nil || buf[0] != 5 {
		return
	}
	methods := buf[2 : 2+int(buf[1])]
	if _, err := io.ReadFull(nc, methods); err != nil {
		return
	}
	want := byte(0x00)
	if s.user != "" {
		want = 0x02
	}
	offered := false
	for _, m := range methods {
		offered = offered || m == want
	}
	if !offered {
		nc.Write([]byte{5, 0xff})
		return
	}
	nc.Write([]byte{5, want})
	if want == 0x02 {
		// VER ULEN UNAME PLEN PASSWD
		if _, err := io.ReadFull(nc, buf[:2]); err != nil {
			return
		}
		name := make([]byte, buf[1])
		io.ReadFull(nc, name)
		io.ReadFull(nc, buf[:1])
		pass := make([]byte, buf[0])
		io.ReadFull(nc, pass)
		if string(name) != s.user || string(pass) != s.pass {
			nc.Write([]byte{1, 1})
			return
		}
		nc.Write([]byte{1, 0})
	}
	// Request: VER CMD RSV ATYP DST.ADDR DST.PORT
	if _, err := io.ReadFull(nc, buf[:4]); err != nil || buf[1] != 1 {
		return
	}
	var host string
	switch buf[3] {
	case 1:
		ip := make([]byte, 4)
		io.ReadFull(nc, ip)
		host = net.IP(ip).String()
	case 3:
		io.ReadFull(nc, buf[:1])
		name := make([]byte, buf[0])
		io.ReadFull(nc, name)
		host = string(name)
	case 4:
		ip := make([]byte, 16)
		io.ReadFull(nc, ip)
		host = net.IP(ip).String()
	default:
		return
	}
	io.ReadFull(nc, buf[:2])
	port := strconv.Itoa(int(binary.BigEndian.Uint16(buf[:2])))
	s.mu.Lock()
	s.targets = append(s.targets, net.JoinHostPort(host, port))
	s.mu.Unlock()
	dial := host
	if mapped, ok := s.resolve[host]; ok {
		dial = mapped
	}
	up, err := net.Dial("tcp", net.JoinHostPort(dial, port))
	if err != nil {
		nc.Write([]byte{5, 5, 0, 1, 0, 0, 0, 0, 0, 0}) // connection refused
		return
	}
	defer up.Close()
	nc.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
	pipeConnections(nc, up)
}

func TestConnectThroughSOCKS5(t *testing.T) {
	srv := newTestSSHServer(t)
	proxy := newTestSOCKS5(t, "", "")
	cfg := &Config{
		Host: "127.0.0.1", Port: srv.port(), Username: "u", PrivateKey: testClientKey(t),
		ProxyURL: "socks5://" + proxy.addr(),
	}
	c := NewClient()
	if err := c.Connect(cfg); err != nil {
		t.Fatalf("connect through proxy: %v", err)
	}
	t.Cleanup(c.Disconnect)
	want := net.JoinHostPort("127.0.0.1", strconv.Itoa(srv.port()))
	if got := proxy.requested(); len(got) != 1 || got[0] != want {
		t.Fatalf("proxy saw CONNECT %v, want [%s]", got, want)
	}
}

func TestConnectThroughSOCKS5WithAuth(t *testing.T) {
	srv := newTestSSHServer(t)
	proxy := newTestSOCKS5(t, "alice", "s3cret")
	cfg := &Config{
		Host: "127.0.0.1", Port: srv.port(), Username: "u", PrivateKey: testClientKey(t),
		ProxyURL: "socks5://alice@" + proxy.addr(), ProxyPassword: "s3cret",
	}
	c := NewClient()
	if err := c.Connect(cfg); err != nil {
		t.Fatalf("connect through authenticated proxy: %v", err)
	}
	t.Cleanup(c.Disconnect)
	if got := len(proxy.requested()); got != 1 {
		t.Fatalf("proxy saw %d CONNECTs, want 1", got)
	}
}

func TestSOCKS5WrongPasswordFails(t *testing.T) {
	srv := newTestSSHServer(t)
	proxy := newTestSOCKS5(t, "alice", "s3cret")
	cfg := &Config{
		Host: "127.0.0.1", Port: srv.port(), Username: "u", PrivateKey: testClientKey(t),
		ProxyURL: "socks5://alice@" + proxy.addr(), ProxyPassword: "wrong",
	}
	err := NewClient().Connect(cfg)
	if errCode(err) != ErrConnectionFailed {
		t.Fatalf("got %v, want ErrConnectionFailed", err)
	}
	if !strings.Contains(err.Error(), "proxy") {
		t.Errorf("error %q should mention the proxy", err)
	}
	if len(proxy.requested()) != 0 {
		t.Error("proxy forwarded a CONNECT despite failed authentication")
	}
}

// The target's name goes to the proxy unresolved (remote DNS, like socks5h):
// "ssh.internal" means nothing locally, only the proxy can resolve it.
func TestSOCKS5SendsHostnameToProxy(t *testing.T) {
	srv := newTestSSHServer(t)
	proxy := newTestSOCKS5(t, "", "")
	proxy.resolve["ssh.internal"] = "127.0.0.1"
	cfg := &Config{
		Host: "ssh.internal", Port: srv.port(), Username: "u", PrivateKey: testClientKey(t),
		ProxyURL: "socks5h://" + proxy.addr(),
	}
	c := NewClient()
	if err := c.Connect(cfg); err != nil {
		t.Fatalf("connect by name through proxy: %v", err)
	}
	t.Cleanup(c.Disconnect)
	want := net.JoinHostPort("ssh.internal", strconv.Itoa(srv.port()))
	if got := proxy.requested(); len(got) != 1 || got[0] != want {
		t.Fatalf("proxy saw CONNECT %v, want [%s]", got, want)
	}
}

// With a jump host the proxy carries the first hop only, like OpenSSH: the
// target is reached through the jump host's direct-tcpip channel.
func TestSOCKS5AppliesToFirstHop(t *testing.T) {
	jump, target := newTestSSHServer(t), newTestSSHServer(t)
	proxy := newTestSOCKS5(t, "", "")
	cfg := jumpConfig(t, jump, target)
	cfg.ProxyURL = "socks5://" + proxy.addr()
	c := NewClient()
	if err := c.Connect(cfg); err != nil {
		t.Fatalf("connect: %v", err)
	}
	t.Cleanup(c.Disconnect)
	want := net.JoinHostPort("127.0.0.1", strconv.Itoa(jump.port()))
	if got := proxy.requested(); len(got) != 1 || got[0] != want {
		t.Fatalf("proxy saw CONNECT %v, want only the jump host [%s]", got, want)
	}
	if got := jump.forwards.Load(); got != 1 {
		t.Fatalf("jump host saw %d forwards, want 1", got)
	}
}

func TestInspectHostKeyThroughSOCKS5(t *testing.T) {
	srv := newTestSSHServer(t)
	proxy := newTestSOCKS5(t, "alice", "s3cret")
	cfg := &Config{
		Host: "127.0.0.1", Port: srv.port(),
		ProxyURL: "socks5://alice@" + proxy.addr(), ProxyPassword: "s3cret",
	}
	fp, err := InspectHostKey(context.Background(), cfg)
	if err != nil {
		t.Fatalf("inspect through proxy: %v", err)
	}
	if fp != srv.fingerprint() {
		t.Fatalf("fingerprint %q, want %q", fp, srv.fingerprint())
	}
	if got := len(proxy.requested()); got != 1 {
		t.Fatalf("proxy saw %d CONNECTs, want 1", got)
	}
}

func TestInspectHostKeyThroughSOCKS5AndJump(t *testing.T) {
	jump, target := newTestSSHServer(t), newTestSSHServer(t)
	proxy := newTestSOCKS5(t, "", "")
	cfg := &Config{
		Host: "127.0.0.1", Port: target.port(), Username: "target",
		ProxyURL: "socks5://" + proxy.addr(),
		Jump:     &Config{Host: "127.0.0.1", Port: jump.port(), Username: "jump", PrivateKey: testClientKey(t)},
	}
	fp, err := InspectHostKey(context.Background(), cfg)
	if err != nil {
		t.Fatalf("inspect: %v", err)
	}
	if fp != target.fingerprint() {
		t.Fatalf("fingerprint %q, want the target's %q", fp, target.fingerprint())
	}
	want := net.JoinHostPort("127.0.0.1", strconv.Itoa(jump.port()))
	if got := proxy.requested(); len(got) != 1 || got[0] != want {
		t.Fatalf("proxy saw CONNECT %v, want only the jump host [%s]", got, want)
	}
}

// A proxy that accepts TCP but never answers the SOCKS greeting is bounded by
// the per-hop connect timeout.
func TestStalledSOCKS5TimesOut(t *testing.T) {
	old := connectTimeout
	connectTimeout = 300 * time.Millisecond
	t.Cleanup(func() { connectTimeout = old })

	cfg := &Config{
		Host: "127.0.0.1", Port: 22, Username: "u", PrivateKey: testClientKey(t),
		ProxyURL: "socks5://127.0.0.1:" + strconv.Itoa(stalledServer(t)),
	}
	if err := waitErr(t, connectAsync(NewClient(), cfg), 3*time.Second); errCode(err) != ErrTimeout {
		t.Fatalf("got %v, want ErrTimeout", err)
	}
	start := time.Now()
	_, err := InspectHostKey(context.Background(), &Config{Host: "127.0.0.1", Port: 22, ProxyURL: cfg.ProxyURL})
	if err == nil || time.Since(start) > 3*time.Second {
		t.Fatalf("inspect through stalled proxy: err %v after %s", err, time.Since(start))
	}
}

func TestDisconnectCancelsConnectViaStalledSOCKS5(t *testing.T) {
	cfg := &Config{
		Host: "127.0.0.1", Port: 22, Username: "u", PrivateKey: testClientKey(t),
		ProxyURL: "socks5://127.0.0.1:" + strconv.Itoa(stalledServer(t)),
	}
	c := NewClient()
	errc := connectAsync(c, cfg)
	time.Sleep(100 * time.Millisecond)
	c.Disconnect()
	if err := waitErr(t, errc, 3*time.Second); errCode(err) != ErrCancelled {
		t.Fatalf("got %v, want ErrCancelled", err)
	}
}

func TestProxyURLValidation(t *testing.T) {
	key := testClientKey(t)
	base := func() *Config {
		return &Config{Host: "h", Port: 22, Username: "u", PrivateKey: key}
	}
	cases := []struct {
		name    string
		url     string
		pass    string
		jump    bool // set the proxy on the jump host instead
		wantErr string
	}{
		{name: "socks5", url: "socks5://127.0.0.1:1080"},
		{name: "socks5h", url: "socks5h://proxy.example:1080"},
		{name: "default port", url: "socks5://proxy.example"},
		{name: "user and password", url: "socks5://alice@proxy:1080", pass: "x"},
		{name: "http rejected", url: "http://proxy:3128", wantErr: "unsupported proxy scheme"},
		{name: "https rejected", url: "https://proxy:3128", wantErr: "unsupported proxy scheme"},
		{name: "no scheme", url: "proxy:1080", wantErr: "unsupported proxy scheme"},
		{name: "password in URL", url: "socks5://alice:x@proxy:1080", wantErr: "ProxyPassword"},
		{name: "password without user", url: "socks5://proxy:1080", pass: "x", wantErr: "user"},
		{name: "password without proxy", pass: "x", wantErr: "ProxyURL"},
		{name: "no host", url: "socks5://:1080", wantErr: "host"},
		{name: "bad port", url: "socks5://proxy:99999", wantErr: "port"},
		{name: "path", url: "socks5://proxy:1080/x", wantErr: "path"},
		{name: "on jump host", url: "socks5://proxy:1080", jump: true, wantErr: "jump"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := base()
			if tc.jump {
				cfg.Jump = base()
				cfg.Jump.ProxyURL, cfg.Jump.ProxyPassword = tc.url, tc.pass
			} else {
				cfg.ProxyURL, cfg.ProxyPassword = tc.url, tc.pass
			}
			err := cfg.Validate()
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) || errCode(err) != ErrInvalidConfig {
				t.Fatalf("got %v, want ErrInvalidConfig containing %q", err, tc.wantErr)
			}
			// InspectHostKey refuses the same configurations.
			if _, ierr := InspectHostKey(context.Background(), cfg); errCode(ierr) != ErrInvalidConfig {
				t.Fatalf("inspect: got %v, want ErrInvalidConfig", ierr)
			}
		})
	}
}

// The password never shows up in an error message.
func TestProxyErrorsHidePassword(t *testing.T) {
	proxy := newTestSOCKS5(t, "alice", "s3cret")
	cfg := &Config{
		Host: "127.0.0.1", Port: 1, Username: "u", PrivateKey: testClientKey(t),
		ProxyURL: "socks5://alice@" + proxy.addr(), ProxyPassword: "topsecret-value",
	}
	err := NewClient().Connect(cfg)
	if err == nil {
		t.Fatal("want an error")
	}
	var e *Error
	if !errors.As(err, &e) || strings.Contains(err.Error(), "topsecret-value") {
		t.Fatalf("error %q leaks the password or is not *Error", err)
	}
}
