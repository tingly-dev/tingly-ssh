package sshclient

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh/agent"
	"golang.org/x/crypto/ssh/knownhosts"
)

func writeKnownHosts(t *testing.T, lines ...string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "known_hosts")
	if err := os.WriteFile(p, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func strictConfig(t *testing.T, srv *testSSHServer, knownHostsFile string) *Config {
	t.Helper()
	return &Config{
		Host:           "127.0.0.1",
		Port:           srv.port(),
		Username:       "u",
		PrivateKey:     testClientKey(t),
		KnownHostsFile: knownHostsFile,
		HostKeyPolicy:  HostKeyPolicyStrict,
	}
}

func TestStrictKnownHostsAccepts(t *testing.T) {
	srv := newTestSSHServer(t)
	c := NewClient()
	if err := c.Connect(strictConfig(t, srv, writeKnownHosts(t, srv.hostKeyLine()))); err != nil {
		t.Fatalf("connect: %v", err)
	}
	c.Disconnect()
}

func TestKnownHostsContentAccepts(t *testing.T) {
	srv := newTestSSHServer(t)
	cfg := strictConfig(t, srv, "")
	cfg.KnownHosts = srv.hostKeyLine()
	c := NewClient()
	if err := c.Connect(cfg); err != nil {
		t.Fatalf("connect: %v", err)
	}
	c.Disconnect()
}

func TestStrictKnownHostsUnknownCarriesFingerprint(t *testing.T) {
	srv := newTestSSHServer(t)
	c := NewClient()
	err := c.Connect(strictConfig(t, srv, filepath.Join(t.TempDir(), "missing")))
	var e *Error
	if !errors.As(err, &e) || e.Code != ErrHostKeyUnknown {
		t.Fatalf("want ErrHostKeyUnknown, got %v", err)
	}
	if e.Fingerprint != srv.fingerprint() {
		t.Fatalf("fingerprint = %q, want %q", e.Fingerprint, srv.fingerprint())
	}
}

func TestStrictKnownHostsMismatch(t *testing.T) {
	srv := newTestSSHServer(t)
	other := newTestSSHServer(t)
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(srv.port()))
	line := knownhosts.Line([]string{addr}, other.hostSigner.PublicKey())
	c := NewClient()
	err := c.Connect(strictConfig(t, srv, writeKnownHosts(t, line)))
	var e *Error
	if !errors.As(err, &e) || e.Code != ErrHostKeyMismatch {
		t.Fatalf("want ErrHostKeyMismatch, got %v", err)
	}
}

type recordingPrompt struct {
	host   string
	fp     string
	accept bool
	calls  int
}

func (p *recordingPrompt) ConfirmHostKey(host, fingerprint string) error {
	p.calls++
	p.host, p.fp = host, fingerprint
	if p.accept {
		return nil
	}
	return errors.New("not trusted")
}

func TestStrictKnownHostsPromptAccepts(t *testing.T) {
	srv := newTestSSHServer(t)
	prompt := &recordingPrompt{accept: true}
	cfg := strictConfig(t, srv, filepath.Join(t.TempDir(), "missing"))
	cfg.HostKeyPrompt = prompt
	c := NewClient()
	if err := c.Connect(cfg); err != nil {
		t.Fatalf("connect: %v", err)
	}
	c.Disconnect()
	if prompt.calls != 1 || prompt.fp != srv.fingerprint() {
		t.Fatalf("prompt = %+v, want one call with %s", prompt, srv.fingerprint())
	}
}

func TestStrictKnownHostsPromptRejects(t *testing.T) {
	srv := newTestSSHServer(t)
	cfg := strictConfig(t, srv, filepath.Join(t.TempDir(), "missing"))
	cfg.HostKeyPrompt = &recordingPrompt{accept: false}
	err := NewClient().Connect(cfg)
	var e *Error
	if !errors.As(err, &e) || e.Code != ErrHostKeyUnknown {
		t.Fatalf("want ErrHostKeyUnknown, got %v", err)
	}
}

func TestPasswordAuth(t *testing.T) {
	srv := newTestSSHServer(t)
	srv.password = "secret"
	c := NewClient()
	if err := c.Connect(&Config{Host: "127.0.0.1", Port: srv.port(), Username: "u", Password: "secret"}); err != nil {
		t.Fatalf("connect: %v", err)
	}
	c.Disconnect()
}

func TestPasswordAuthRejected(t *testing.T) {
	srv := newTestSSHServer(t)
	srv.password = "secret"
	err := NewClient().Connect(&Config{Host: "127.0.0.1", Port: srv.port(), Username: "u", Password: "wrong"})
	var e *Error
	if !errors.As(err, &e) || e.Code != ErrAuthFailed {
		t.Fatalf("want ErrAuthFailed, got %v", err)
	}
}

// startTestAgent serves one in-memory keyring over a unix socket.
func startTestAgent(t *testing.T) string {
	t.Helper()
	sock := filepath.Join(t.TempDir(), "agent.sock")
	if len(sock) >= 100 {
		t.Skipf("unix socket path too long: %s", sock)
	}
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	keyring := agent.NewKeyring()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := keyring.Add(agent.AddedKey{PrivateKey: priv}); err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go agent.ServeAgent(keyring, conn)
		}
	}()
	t.Cleanup(func() { ln.Close() })
	return sock
}

func TestAgentAuth(t *testing.T) {
	srv := newTestSSHServer(t)
	sock := startTestAgent(t)
	c := NewClient()
	if err := c.Connect(&Config{Host: "127.0.0.1", Port: srv.port(), Username: "u", Agent: true, AgentSocket: sock}); err != nil {
		t.Fatalf("connect: %v", err)
	}
	c.Disconnect()
}

func TestInspectHostKey(t *testing.T) {
	srv := newTestSSHServer(t)
	fp, err := InspectHostKey(context.Background(), &Config{Host: "127.0.0.1", Port: srv.port(), Username: "u"})
	if err != nil {
		t.Fatalf("inspect: %v", err)
	}
	if fp != srv.fingerprint() {
		t.Fatalf("fingerprint = %q, want %q", fp, srv.fingerprint())
	}
}

func TestInspectHostKeyRequiresHost(t *testing.T) {
	if _, err := InspectHostKey(context.Background(), &Config{}); err == nil {
		t.Fatal("want an error for a missing host")
	}
}
