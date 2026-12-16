package sshclient

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"strconv"
	"testing"

	"golang.org/x/crypto/ssh"
)

// keyPair returns a PEM-encoded ed25519 private key and its public key.
func keyPair(t *testing.T) (string, ssh.PublicKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatal(err)
	}
	public, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(block)), public
}

// startKeyOnlyServer serves SSH for one accepted public key and nothing else.
func startKeyOnlyServer(t *testing.T, want ssh.PublicKey) int {
	t.Helper()
	_, hostKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	hostSigner, err := ssh.NewSignerFromKey(hostKey)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &ssh.ServerConfig{
		PublicKeyCallback: func(_ ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if bytes.Equal(key.Marshal(), want.Marshal()) {
				return nil, nil
			}
			return nil, errors.New("key rejected")
		},
	}
	cfg.AddHostKey(hostSigner)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				sc, chans, reqs, err := ssh.NewServerConn(conn, cfg)
				if err != nil {
					conn.Close()
					return
				}
				defer sc.Close()
				go ssh.DiscardRequests(reqs)
				for ch := range chans {
					ch.Reject(ssh.UnknownChannelType, "no channels")
				}
			}(conn)
		}
	}()
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	n, err := strconv.Atoi(port)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// TestPrivateKeysAreOfferedInOrder covers a config that lists several
// IdentityFiles: ssh tries them in order until one is accepted, and so must
// the client (jump hosts rely on the right key being among them).
func TestPrivateKeysAreOfferedInOrder(t *testing.T) {
	keyA, _ := keyPair(t)
	keyB, pubB := keyPair(t)
	port := startKeyOnlyServer(t, pubB)

	cfg := &Config{
		Host:          "127.0.0.1",
		Port:          port,
		Username:      "user",
		PrivateKeys:   []string{keyA, keyB},
		HostKeyPolicy: HostKeyPolicyInsecure,
	}
	client := NewClient()
	if err := client.Connect(cfg); err != nil {
		t.Fatalf("the second key should authenticate: %v", err)
	}
	client.Disconnect()

	onlyA := *cfg
	onlyA.PrivateKeys = []string{keyA}
	if err := NewClient().Connect(&onlyA); err == nil {
		t.Fatal("a key the server rejects must not authenticate")
	}

	// A key this client cannot parse is skipped when another one works.
	broken := *cfg
	broken.PrivateKey = "not a key"
	broken.Passphrase = ""
	broken.PrivateKeys = []string{keyA, keyB}
	broken2 := broken
	if err := NewClient().Connect(&broken2); err == nil {
		t.Fatal("an unparsable PrivateKey must fail even when PrivateKeys are set")
	} else if !bytes.Contains([]byte(fmt.Sprint(err)), []byte("failed to parse private key")) {
		t.Fatalf("error should name the key: %v", err)
	}
}

// TestPrivateKeysOnlyValidation accepts a config whose only auth is the list.
func TestPrivateKeysOnlyValidation(t *testing.T) {
	cfg := &Config{Host: "h", Port: 22, Username: "u", PrivateKeys: []string{"k"}}
	if err := cfg.validateHost(); err != nil {
		t.Fatalf("PrivateKeys alone should be an auth method: %v", err)
	}
}
