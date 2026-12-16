package sshclient

import (
	"net"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh/agent"
)

// startEmptyAgent serves an ssh-agent that holds no keys.
func startEmptyAgent(t *testing.T) string {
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

// TestAgentDoesNotHideKeyFiles: ssh offers the agent's keys and the
// IdentityFiles in one publickey attempt. The Go client tries each auth
// method name once, so two publickey methods meant the files were never
// offered once the agent's keys were rejected ("attempted methods [none
// publickey], no supported methods remain").
func TestAgentDoesNotHideKeyFiles(t *testing.T) {
	key, pub := keyPair(t)
	port := startKeyOnlyServer(t, pub)

	for name, sock := range map[string]string{
		"agent with another key": startTestAgent(t),
		"empty agent":            startEmptyAgent(t),
	} {
		t.Run(name, func(t *testing.T) {
			cfg := &Config{
				Host: "127.0.0.1", Port: port, Username: "u",
				Agent: true, AgentSocket: sock,
				PrivateKeys:   []string{key},
				HostKeyPolicy: HostKeyPolicyInsecure,
			}
			c := NewClient()
			if err := c.Connect(cfg); err != nil {
				t.Fatalf("the key file should authenticate: %v", err)
			}
			c.Disconnect()
		})
	}

	// An empty agent with nothing else to offer still says so.
	err := NewClient().Connect(&Config{
		Host: "127.0.0.1", Port: port, Username: "u",
		Agent: true, AgentSocket: startEmptyAgent(t),
		HostKeyPolicy: HostKeyPolicyInsecure,
	})
	if err == nil || !strings.Contains(err.Error(), "agent holds no keys") {
		t.Fatalf("want the empty-agent error, got %v", err)
	}
}
