package sshclient

import (
	"context"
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
