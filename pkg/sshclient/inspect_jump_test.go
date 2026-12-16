package sshclient

import (
	"context"
	"strings"
	"testing"
)

// TestInspectHostKeyThroughJump covers a target that is only reachable via its
// jump host: inspection has to authenticate the jump first, then read the
// target's key through it.
func TestInspectHostKeyThroughJump(t *testing.T) {
	jump, target := newTestSSHServer(t), newTestSSHServer(t)
	key := testClientKey(t)

	cfg := &Config{
		Host:     "127.0.0.1",
		Port:     target.port(),
		Username: "target",
		Jump: &Config{
			Host: "127.0.0.1", Port: jump.port(), Username: "jump", PrivateKey: key,
		},
	}
	fingerprint, err := InspectHostKey(context.Background(), cfg)
	if err != nil {
		t.Fatalf("inspect through jump: %v", err)
	}
	if fingerprint != target.fingerprint() {
		t.Fatalf("fingerprint = %q, want the target's %q", fingerprint, target.fingerprint())
	}
	if got := jump.forwards.Load(); got != 1 {
		t.Fatalf("jump host saw %d forwards, want 1", got)
	}
}

// TestInspectHostKeyNamesTheJumpHop: when the jump host refuses, the error
// says so, not just "unable to authenticate" as if it were the target.
func TestInspectHostKeyNamesTheJumpHop(t *testing.T) {
	target := newTestSSHServer(t)
	_, wanted := keyPair(t)
	jumpPort := startKeyOnlyServer(t, wanted)
	other, _ := keyPair(t)
	cfg := &Config{
		Host: "127.0.0.1", Port: target.port(), Username: "target",
		Jump: &Config{
			Host: "127.0.0.1", Port: jumpPort, Username: "jump", PrivateKeys: []string{other},
			HostKeyPolicy: HostKeyPolicyInsecure,
		},
	}
	_, err := InspectHostKey(context.Background(), cfg)
	if err == nil {
		t.Fatal("the jump host should refuse the key")
	}
	if !strings.Contains(err.Error(), "jump host: ") {
		t.Fatalf("error should name the jump hop: %v", err)
	}
}
