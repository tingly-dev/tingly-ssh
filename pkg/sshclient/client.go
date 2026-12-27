package sshclient

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
	"golang.org/x/crypto/ssh/knownhosts"
)

// Client is the main SSH client providing connection and tunneling functionality
// Thread-safe for concurrent use
type Client struct {
	mu sync.RWMutex

	// Connection state
	client      *ssh.Client
	jumps       []*ssh.Client // hosts client is tunnelled through, outermost first
	config      *Config
	connected   bool
	connectTime time.Time

	// Cancels the Connect in progress, if any
	cancelConnect context.CancelFunc

	// Tunnel state
	tunnelListener     net.Listener
	forwardingListener net.Listener
	tunnelConfig       *TunnelConfig
	tunnelPort         int
	forwardingPort     int

	// Callbacks for status updates (optional)
	onDisconnected func()
	onTunnelClosed func()

	// Notified when the connection drops unexpectedly (not on Disconnect)
	listener ConnectionListener
}

// ConnectionListener receives connection events. Implemented on the Kotlin/Swift side.
type ConnectionListener interface {
	// OnConnectionLost is called when the SSH connection dies on its own
	// (keepalive failure, server closed it, network gone). Tunnels are already closed.
	OnConnectionLost(reason string)
}

const (
	keepaliveInterval = 15 * time.Second
	keepaliveTimeout  = 10 * time.Second
)

// NewClient creates a new SSH client instance
func NewClient() *Client {
	return &Client{}
}

// Connect establishes an SSH connection with the given configuration, going
// through config.Jump first when set.
// Returns error if connection fails or already connected
func (c *Client) Connect(config *Config) error {
	if config == nil {
		return newError(ErrInvalidConfig, "config is nil")
	}

	if err := config.Validate(); err != nil {
		return err
	}
	first, err := firstHopDialer(config)
	if err != nil {
		return err
	}

	c.mu.Lock()
	if c.connected {
		c.mu.Unlock()
		return newError(ErrAlreadyConnected, "already connected, disconnect first")
	}
	if c.cancelConnect != nil {
		c.mu.Unlock()
		return newError(ErrAlreadyConnected, "already connecting, disconnect first")
	}
	// Dial without holding the lock, so Disconnect can cancel a slow connect
	ctx, cancel := context.WithCancel(context.Background())
	c.cancelConnect = cancel
	c.mu.Unlock()

	hops := config.chain()
	client, jumps, err := dialChain(ctx, hops, len(hops), first)

	c.mu.Lock()
	defer c.mu.Unlock()
	cancelled := ctx.Err() != nil
	c.cancelConnect = nil
	cancel()
	if cancelled {
		if err == nil {
			client.Close()
			closeClients(jumps)
		}
		return newError(ErrCancelled, "connection cancelled")
	}
	if err != nil {
		return err
	}

	c.client = client
	c.jumps = jumps
	c.config = config
	c.connected = true
	c.connectTime = time.Now()

	log.Printf("tinglyssh: connected %s@%s (server %s, %d jump)", config.Username,
		net.JoinHostPort(config.Host, strconv.Itoa(config.Port)), client.ServerVersion(), len(jumps))

	go c.monitor(client, jumps)

	return nil
}

// connectTimeout bounds each hop, TCP connect and SSH handshake together.
// A var so tests can shorten it.
var connectTimeout = 30 * time.Second

// dialChain connects through hops in order, returning the last one and the
// jump hosts it goes through. On failure nothing is left open. total is the
// length of the whole chain, so errors name the hop even when only the jump
// hosts are dialled (host-key inspection). first opens the first hop's TCP
// connection (directly or through the proxy).
func dialChain(ctx context.Context, hops []*Config, total int, first tcpDialer) (*ssh.Client, []*ssh.Client, error) {
	var jumps []*ssh.Client
	var via *ssh.Client
	for i, hop := range hops {
		client, err := dialHop(ctx, hop, via, first, hopLabel(i, total))
		if err != nil {
			closeClients(jumps)
			return nil, nil, err
		}
		if i < len(hops)-1 {
			jumps = append(jumps, client)
		}
		via = client
	}
	return via, jumps, nil
}

// dialHop opens one SSH connection: with first (directly or through the
// proxy), or through via when it is set. label prefixes errors so a failure
// names its hop. Gives up when ctx is done.
func dialHop(ctx context.Context, config *Config, via *ssh.Client, first tcpDialer, label string) (*ssh.Client, error) {
	// Authentication: every key (the configured files, then the agent's) in
	// one publickey method, then password. Validate requires at least one.
	// One method matters: the Go client tries each method name once, so a
	// second publickey method would never run after the first was rejected,
	// where ssh offers the agent's keys and the IdentityFiles in one go.
	var signers []ssh.Signer
	if config.PrivateKey != "" {
		var signer ssh.Signer
		var err error
		if config.Passphrase != "" {
			signer, err = ssh.ParsePrivateKeyWithPassphrase([]byte(config.PrivateKey), []byte(config.Passphrase))
		} else {
			signer, err = ssh.ParsePrivateKey([]byte(config.PrivateKey))
		}
		if err != nil {
			return nil, wrapError(ErrKeyInvalid, fmt.Errorf("%sfailed to parse private key: %w", label, err))
		}
		signers = append(signers, signer)
	}
	// Further keys are offered together, in order, like ssh's IdentityFile
	// list. One this client cannot parse (a passphrase-protected key, say,
	// whose copy the agent may hold) does not block the others.
	unparsed := 0
	for _, raw := range config.PrivateKeys {
		signer, err := ssh.ParsePrivateKey([]byte(raw))
		if err != nil {
			unparsed++
			continue
		}
		signers = append(signers, signer)
	}
	var agentConn net.Conn
	var agentErr error
	if config.Agent {
		sock := config.AgentSocket
		if sock == "" {
			sock = os.Getenv("SSH_AUTH_SOCK")
		}
		if sock == "" {
			agentErr = newErrorf(ErrAuthFailed, "%sagent auth requested but SSH_AUTH_SOCK is not set", label)
		} else if conn, err := net.Dial("unix", sock); err != nil {
			agentErr = wrapError(ErrAuthFailed, fmt.Errorf("%sagent: %w", label, err))
		} else if keys, err := agent.NewClient(conn).Signers(); err != nil {
			conn.Close()
			agentErr = wrapError(ErrAuthFailed, fmt.Errorf("%sagent: %w", label, err))
		} else if len(keys) == 0 {
			conn.Close()
			agentErr = newErrorf(ErrAuthFailed, "%sagent holds no keys", label)
		} else {
			// The agent signs during the handshake; keep its connection open
			// until NewClientConn has finished with it.
			agentConn = conn
			defer agentConn.Close()
			signers = append(signers, keys...)
		}
	}
	var auths []ssh.AuthMethod
	if len(signers) > 0 {
		auths = append(auths, ssh.PublicKeys(signers...))
	}
	if config.Password != "" {
		auths = append(auths, ssh.Password(config.Password))
	}
	if len(auths) == 0 {
		// Nothing to offer: say why. The agent is the more specific reason
		// when it was asked for.
		if agentErr != nil {
			return nil, agentErr
		}
		if unparsed > 0 {
			return nil, newErrorf(ErrKeyInvalid, "%snone of the private keys could be parsed (a passphrase-protected key needs the ssh-agent)", label)
		}
	}

	hostKeyCallback, err := hostKeyCallback(config)
	if err != nil {
		return nil, wrapError(ErrInvalidConfig, fmt.Errorf("%s%w", label, err))
	}

	sshConfig := &ssh.ClientConfig{
		User:            config.Username,
		Auth:            auths,
		ClientVersion:   "SSH-2.0-TinglySSH_1.0",
		HostKeyCallback: hostKeyCallback,
	}

	addr := net.JoinHostPort(config.Host, strconv.Itoa(config.Port))
	where := addr
	if via != nil {
		where += " via jump host"
	} else if first.via != "" {
		where += " via " + first.via
	}
	dctx, cancel := context.WithTimeout(ctx, connectTimeout)
	defer cancel()
	// Distinguishes the caller cancelling from this hop running out of time
	abort := func(err error) error {
		if ctx.Err() != nil {
			return newError(ErrCancelled, "connection cancelled")
		}
		if dctx.Err() != nil {
			return newErrorf(ErrTimeout, "%sconnect to %s timed out after %s", label, where, connectTimeout)
		}
		return wrapError(ErrConnectionFailed, fmt.Errorf("%sfailed to connect to %s: %w", label, where, err))
	}

	// Over TCP (directly or through the proxy), or over a direct-tcpip
	// channel through the jump host
	var conn net.Conn
	if via == nil {
		conn, err = first.dial(dctx, "tcp", addr)
	} else {
		conn, err = via.DialContext(dctx, "tcp", addr)
	}
	if err != nil {
		return nil, abort(err)
	}

	// The handshake doesn't take a context; closing the conn is what interrupts it
	type result struct {
		cc    ssh.Conn
		chans <-chan ssh.NewChannel
		reqs  <-chan *ssh.Request
		err   error
	}
	done := make(chan result, 1)
	go func() {
		cc, chans, reqs, err := ssh.NewClientConn(conn, addr, sshConfig)
		done <- result{cc, chans, reqs, err}
	}()
	select {
	case r := <-done:
		if r.err != nil {
			conn.Close()
			return nil, handshakeError(label, where, r.err)
		}
		return ssh.NewClient(r.cc, r.chans, r.reqs), nil
	case <-dctx.Done():
		conn.Close()
		go func() {
			if r := <-done; r.err == nil {
				r.cc.Close()
			}
		}()
		return nil, abort(dctx.Err())
	}
}

// closeClients closes clients innermost-last-opened first
func closeClients(clients []*ssh.Client) {
	for i := len(clients) - 1; i >= 0; i-- {
		clients[i].Close()
	}
}

// SetConnectionListener registers a listener for unexpected connection loss (nil to clear)
func (c *Client) SetConnectionListener(l ConnectionListener) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.listener = l
}

// monitor sends keepalives and watches for the connection to end.
// jumps are the hosts client is tunnelled through: any of them dying ends the
// connection, and each is kept alive on its own.
// If client is still the active connection when it ends, state is reset
// and the listener is notified.
func (c *Client) monitor(client *ssh.Client, jumps []*ssh.Client) {
	closed := make(chan string, 1)
	jumpClosed := make(chan string, len(jumps)+1)
	go func() {
		reason := "connection closed"
		if err := client.Wait(); err != nil {
			reason = err.Error()
		}
		closed <- reason
	}()
	for i, j := range jumps {
		go func(i int, j *ssh.Client) {
			reason := fmt.Sprintf("jump host %d connection closed", i+1)
			if err := j.Wait(); err != nil {
				reason += ": " + err.Error()
			}
			jumpClosed <- reason
		}(i, j)
	}

	ticker := time.NewTicker(keepaliveInterval)
	defer ticker.Stop()

	reason := "connection closed"
	for running := true; running; {
		select {
		case reason = <-closed:
			// A dead jump host also kills the connection through it; prefer naming the jump
			if len(jumps) > 0 {
				select {
				case reason = <-jumpClosed:
				case <-time.After(200 * time.Millisecond):
				}
			}
			running = false
		case reason = <-jumpClosed:
			running = false
		case <-ticker.C:
			for i, j := range jumps {
				if err := sendKeepalive(j); err != nil {
					reason = fmt.Sprintf("jump host %d keepalive failed: %s", i+1, err)
					running = false
					break
				}
			}
			if running {
				if err := sendKeepalive(client); err != nil {
					reason = "keepalive failed: " + err.Error()
					running = false
				}
			}
		}
	}
	client.Close()
	closeClients(jumps)

	c.mu.Lock()
	if c.client != client {
		// Already replaced or disconnected on purpose
		c.mu.Unlock()
		return
	}
	c.closeTunnelsLocked()
	c.client = nil
	c.jumps = nil
	c.connected = false
	c.config = nil
	listener := c.listener
	c.mu.Unlock()

	log.Printf("tinglyssh: connection lost: %s", reason)

	if listener != nil {
		listener.OnConnectionLost(reason)
	}
}

// sendKeepalive sends an OpenSSH keepalive request and waits for the reply
func sendKeepalive(client *ssh.Client) error {
	errc := make(chan error, 1)
	go func() {
		_, _, err := client.SendRequest("keepalive@openssh.com", true, nil)
		errc <- err
	}()
	select {
	case err := <-errc:
		return err
	case <-time.After(keepaliveTimeout):
		return fmt.Errorf("no reply in %s", keepaliveTimeout)
	}
}

// VerifyConnection tests the connection without keeping it open
// Useful for validating credentials before establishing a persistent connection.
// Uses a throwaway client so an active connection on c is left untouched.
func (c *Client) VerifyConnection(config *Config) error {
	probe := NewClient()
	if err := probe.Connect(config); err != nil {
		return err
	}
	probe.Disconnect()
	return nil
}

// Disconnect closes the SSH connection and all tunnels
func (c *Client) Disconnect() {
	c.mu.Lock()
	defer c.mu.Unlock()

	// Abort a Connect still in progress; it returns ErrCancelled
	if c.cancelConnect != nil {
		c.cancelConnect()
	}

	// Close tunnels first
	c.closeTunnelsLocked()

	// Close SSH connection
	if c.client != nil {
		c.client.Close()
		c.client = nil
	}
	closeClients(c.jumps)
	c.jumps = nil

	c.connected = false
	c.config = nil

	// Notify callback
	if c.onDisconnected != nil {
		go c.onDisconnected()
	}
}

// IsConnected returns whether the client is currently connected
func (c *Client) IsConnected() bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.connected && c.client != nil
}

// GetConnectionTime returns when the connection was established
func (c *Client) GetConnectionTime() int64 {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.connected {
		return c.connectTime.Unix()
	}
	return 0
}

// EstablishTunnel creates port forwarding tunnels
// Both SOCKS-like tunnel and direct TCP forwarding can be established
func (c *Client) EstablishTunnel(config *TunnelConfig) (*TunnelState, error) {
	if config == nil {
		return nil, newError(ErrInvalidConfig, "tunnel config is nil")
	}

	if err := config.Validate(); err != nil {
		return nil, err
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	if !c.connected || c.client == nil {
		return nil, newError(ErrNotConnected, "not connected to SSH server")
	}

	// Close existing tunnels
	c.closeTunnelsLocked()

	state := &TunnelState{IsConnected: true}

	// Establish direct TCP forwarding (local -> remote)
	if config.ForwardingLocalPort > 0 {
		port, err := c.setupForwardingLocked(config)
		if err != nil {
			return nil, err
		}
		state.ForwardingPort = port
		c.forwardingPort = port
	} else {
		// Auto-assign port
		port, err := c.setupForwardingLocked(config)
		if err != nil {
			return nil, err
		}
		state.ForwardingPort = port
		c.forwardingPort = port
	}

	// Establish tunnel port (for SOCKS/proxy use)
	if config.TunnelLocalPort > 0 {
		// Use specified port
		ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", config.TunnelLocalPort))
		if err != nil {
			c.closeTunnelsLocked()
			return nil, newErrorf(ErrTunnelFailed, "failed to listen on port %d: %v", config.TunnelLocalPort, err)
		}
		c.tunnelListener = ln
		c.tunnelPort = config.TunnelLocalPort
		state.TunnelPort = config.TunnelLocalPort

		// Start accepting connections
		go acceptAndForward(ln, c.client, config)
	} else {
		// Auto-assign port
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			c.closeTunnelsLocked()
			return nil, wrapError(ErrTunnelFailed, err)
		}
		c.tunnelListener = ln
		c.tunnelPort = ln.Addr().(*net.TCPAddr).Port
		state.TunnelPort = c.tunnelPort

		// Start accepting connections
		go acceptAndForward(ln, c.client, config)
	}

	c.tunnelConfig = config

	return state, nil
}

// setupForwardingLocked sets up direct TCP port forwarding
func (c *Client) setupForwardingLocked(config *TunnelConfig) (int, error) {
	localAddr := "127.0.0.1:0"
	if config.ForwardingLocalPort > 0 {
		localAddr = fmt.Sprintf("127.0.0.1:%d", config.ForwardingLocalPort)
	}

	ln, err := net.Listen("tcp", localAddr)
	if err != nil {
		return 0, newErrorf(ErrTunnelFailed, "failed to listen: %v", err)
	}

	c.forwardingListener = ln
	port := ln.Addr().(*net.TCPAddr).Port

	// Start accepting connections
	go acceptAndForward(ln, c.client, config)

	return port, nil
}

// remoteDialTimeout bounds how long a forwarded connection waits for the SSH server
// to open the remote side (e.g. when the SSH connection silently died)
const remoteDialTimeout = 15 * time.Second

// acceptAndForward accepts local connections and forwards each to the remote target.
// The ssh.Client is captured at setup so a concurrent Disconnect (which nils c.client)
// can't cause a nil dereference; a closed client just makes Dial fail.
func acceptAndForward(ln net.Listener, client *ssh.Client, config *TunnelConfig) {
	remoteAddr := net.JoinHostPort(config.RemoteHost, fmt.Sprint(config.RemotePort))
	for {
		localConn, err := ln.Accept()
		if err != nil {
			// Listener closed
			return
		}

		id := forwardSeq.Add(1)
		go func() {
			defer localConn.Close()

			start := time.Now()
			ctx, cancel := context.WithTimeout(context.Background(), remoteDialTimeout)
			remoteConn, err := client.DialContext(ctx, "tcp", remoteAddr)
			cancel()
			if err != nil {
				log.Printf("tinglyssh: fwd#%d open %s failed after %s: %v", id, remoteAddr, time.Since(start).Round(time.Millisecond), err)
				return
			}
			defer remoteConn.Close()
			log.Printf("tinglyssh: fwd#%d open %s ok in %s", id, remoteAddr, time.Since(start).Round(time.Millisecond))

			// Pipe data bidirectionally
			sent, received := pipeConnections(localConn, remoteConn)
			log.Printf("tinglyssh: fwd#%d closed after %s, sent %dB, received %dB",
				id, time.Since(start).Round(time.Millisecond), sent, received)
		}()
	}
}

// forwardSeq numbers forwarded connections in logs
var forwardSeq atomic.Int64

// CloseTunnel closes the tunnel but keeps the SSH connection
func (c *Client) CloseTunnel() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.closeTunnelsLocked()

	if c.onTunnelClosed != nil {
		go c.onTunnelClosed()
	}
}

// closeTunnelsLocked closes all tunnel listeners (must hold lock)
func (c *Client) closeTunnelsLocked() {
	if c.tunnelListener != nil {
		c.tunnelListener.Close()
		c.tunnelListener = nil
	}
	if c.forwardingListener != nil {
		c.forwardingListener.Close()
		c.forwardingListener = nil
	}
	c.tunnelPort = 0
	c.forwardingPort = 0
	c.tunnelConfig = nil
}

// GetTunnelState returns the current tunnel state
func (c *Client) GetTunnelState() *TunnelState {
	c.mu.RLock()
	defer c.mu.RUnlock()

	return &TunnelState{
		IsConnected:    c.connected,
		TunnelPort:     c.tunnelPort,
		ForwardingPort: c.forwardingPort,
	}
}

// GetTunnelPort returns the assigned tunnel port
func (c *Client) GetTunnelPort() int {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.tunnelPort
}

// GetForwardingPort returns the assigned forwarding port
func (c *Client) GetForwardingPort() int {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.forwardingPort
}

// SetOnDisconnected sets a callback for when connection is lost
func (c *Client) SetOnDisconnected(callback func()) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.onDisconnected = callback
}

// SetOnTunnelClosed sets a callback for when tunnel is closed
func (c *Client) SetOnTunnelClosed(callback func()) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.onTunnelClosed = callback
}

// ExecuteCommand executes a command on the remote server
// Returns the output as a string
func (c *Client) ExecuteCommand(command string) (string, error) {
	c.mu.RLock()
	defer c.mu.RUnlock()

	if !c.connected || c.client == nil {
		return "", newError(ErrNotConnected, "not connected to SSH server")
	}

	session, err := c.client.NewSession()
	if err != nil {
		return "", wrapError(ErrConnectionFailed, err)
	}
	defer session.Close()

	output, err := session.CombinedOutput(command)
	if err != nil {
		return string(output), wrapError(ErrConnectionFailed, err)
	}

	return string(output), nil
}

// ExecuteCommandWithContext executes a command with timeout context
func (c *Client) ExecuteCommandWithContext(ctx context.Context, command string) (string, error) {
	c.mu.RLock()
	defer c.mu.RUnlock()

	if !c.connected || c.client == nil {
		return "", newError(ErrNotConnected, "not connected to SSH server")
	}

	session, err := c.client.NewSession()
	if err != nil {
		return "", wrapError(ErrConnectionFailed, err)
	}
	defer session.Close()

	// Create a channel to receive the result
	type result struct {
		output string
		err    error
	}
	resultChan := make(chan result, 1)

	go func() {
		output, err := session.CombinedOutput(command)
		resultChan <- result{string(output), err}
	}()

	select {
	case <-ctx.Done():
		session.Signal(ssh.SIGKILL)
		return "", newError(ErrTimeout, "command timed out")
	case r := <-resultChan:
		if r.err != nil {
			return r.output, wrapError(ErrConnectionFailed, r.err)
		}
		return r.output, nil
	}
}

// Dial creates a direct TCP connection through the SSH tunnel
// Useful for making arbitrary TCP connections through the SSH server
func (c *Client) Dial(network, addr string) (net.Conn, error) {
	c.mu.RLock()
	defer c.mu.RUnlock()

	if !c.connected || c.client == nil {
		return nil, newError(ErrNotConnected, "not connected to SSH server")
	}

	conn, err := c.client.Dial(network, addr)
	if err != nil {
		return nil, wrapError(ErrConnectionFailed, err)
	}

	return conn, nil
}

// hostKeyCallback builds the verification callback for one hop from its
// KnownHosts content/file and HostKeyPolicy.
func hostKeyCallback(config *Config) (ssh.HostKeyCallback, error) {
	policy := config.HostKeyPolicy
	if policy == "" {
		if config.KnownHosts != "" || config.KnownHostsFile != "" || config.HostKeyPrompt != nil {
			policy = HostKeyPolicyStrict
		} else {
			// Historical behavior: no source and no policy means no
			// verification. Callers that care set a policy or a source.
			policy = HostKeyPolicyInsecure
		}
	}
	if policy == HostKeyPolicyInsecure {
		return ssh.InsecureIgnoreHostKey(), nil
	}
	if policy != HostKeyPolicyStrict {
		return nil, fmt.Errorf("unknown host key policy %q", policy)
	}

	files, cleanup, err := knownHostsFiles(config)
	if err != nil {
		return nil, err
	}
	defer cleanup()

	var verify ssh.HostKeyCallback
	if len(files) > 0 {
		verify, err = knownhosts.New(files...)
		if err != nil {
			return nil, fmt.Errorf("known_hosts: %w", err)
		}
	}

	return func(hostname string, remote net.Addr, key ssh.PublicKey) error {
		fingerprint := ssh.FingerprintSHA256(key)
		if verify != nil {
			err := verify(hostname, remote, key)
			if err == nil {
				return nil
			}
			var keyErr *knownhosts.KeyError
			if !errors.As(err, &keyErr) {
				return err
			}
			if len(keyErr.Want) > 0 {
				want := ssh.FingerprintSHA256(keyErr.Want[0].Key)
				return &Error{
					Code:        ErrHostKeyMismatch,
					Message:     fmt.Sprintf("host key for %s changed: got %s, known %s", hostname, fingerprint, want),
					Fingerprint: fingerprint,
				}
			}
			// An empty Want means the host is simply unknown; fall through to
			// the prompt.
		}
		if config.HostKeyPrompt != nil {
			if err := config.HostKeyPrompt.ConfirmHostKey(hostname, fingerprint); err != nil {
				return &Error{Code: ErrHostKeyUnknown, Message: err.Error(), Fingerprint: fingerprint}
			}
			return nil
		}
		return &Error{
			Code:        ErrHostKeyUnknown,
			Message:     fmt.Sprintf("host key for %s is not in known_hosts (%s); confirm it, add it, or set HostKeyPrompt", hostname, fingerprint),
			Fingerprint: fingerprint,
		}
	}, nil
}

// knownHostsFiles lists the known_hosts files to read. KnownHosts content is
// written to a temporary file just long enough for knownhosts.New to parse it;
// it is public key material, not a secret.
func knownHostsFiles(config *Config) (files []string, cleanup func(), err error) {
	cleanup = func() {}
	if config.KnownHostsFile != "" {
		p := expandHome(config.KnownHostsFile)
		switch _, statErr := os.Stat(p); {
		case statErr == nil:
			files = append(files, p)
		case errors.Is(statErr, os.ErrNotExist):
			// Like OpenSSH, a missing file is empty, not an error.
		default:
			return nil, cleanup, fmt.Errorf("known_hosts %s: %w", p, statErr)
		}
	}
	if config.KnownHosts != "" {
		f, createErr := os.CreateTemp("", "tingly-ssh-known-hosts-*")
		if createErr != nil {
			return nil, cleanup, fmt.Errorf("known_hosts content: %w", createErr)
		}
		name := f.Name()
		cleanup = func() { os.Remove(name) }
		if _, writeErr := f.WriteString(config.KnownHosts); writeErr != nil {
			f.Close()
			cleanup()
			return nil, func() {}, fmt.Errorf("known_hosts content: %w", writeErr)
		}
		if closeErr := f.Close(); closeErr != nil {
			cleanup()
			return nil, func() {}, fmt.Errorf("known_hosts content: %w", closeErr)
		}
		files = append(files, name)
	}
	return files, cleanup, nil
}

// expandHome expands a leading ~ or ~/ in path.
func expandHome(path string) string {
	if path == "~" || strings.HasPrefix(path, "~/") {
		if home, err := os.UserHomeDir(); err == nil {
			if path == "~" {
				return home
			}
			return filepath.Join(home, path[2:])
		}
	}
	return path
}

// handshakeError classifies a failed SSH handshake: our own host-key errors
// pass through, an authentication rejection becomes ErrAuthFailed, and
// anything else is a connection failure.
func handshakeError(label, where string, err error) *Error {
	var own *Error
	if errors.As(err, &own) {
		return own
	}
	msg := err.Error()
	if strings.Contains(msg, "unable to authenticate") || strings.Contains(msg, "no supported methods remain") {
		return wrapError(ErrAuthFailed, fmt.Errorf("%sauthentication failed for %s: %w", label, where, err))
	}
	return wrapError(ErrConnectionFailed, fmt.Errorf("%shandshake with %s failed: %w", label, where, err))
}

// InspectHostKey dials the server, completes the key exchange and returns the
// host key's SHA256 fingerprint without authenticating. It is what a UI calls
// before asking the user to trust a new host. It does not go through
// Config.Jump; the connection is closed.
func InspectHostKey(ctx context.Context, config *Config) (string, error) {
	if config == nil || config.Host == "" || config.Port <= 0 {
		return "", newError(ErrInvalidConfig, "host and port are required")
	}
	if err := config.validateProxy(); err != nil {
		return "", err
	}
	first, err := firstHopDialer(config)
	if err != nil {
		return "", err
	}
	// A target behind jump hosts is only reachable through them: those hops
	// are opened and authenticated first, then the target's key is inspected.
	hops := config.chain()
	var via *ssh.Client
	if len(hops) > 1 {
		var jumps []*ssh.Client
		via, jumps, err = dialChain(ctx, hops[:len(hops)-1], len(hops), first)
		if err != nil {
			return "", err
		}
		defer closeClients(jumps)
		defer via.Close() // dialChain returns the last jump separately
	}
	addr := net.JoinHostPort(config.Host, strconv.Itoa(config.Port))
	dctx, cancel := context.WithTimeout(ctx, connectTimeout)
	defer cancel()
	var conn net.Conn
	if via == nil {
		conn, err = first.dial(dctx, "tcp", addr)
	} else {
		conn, err = via.DialContext(dctx, "tcp", addr)
	}
	if err != nil {
		what := "inspect host key"
		if via == nil && first.via != "" {
			what += " via " + first.via
		}
		return "", wrapError(ErrConnectionFailed, fmt.Errorf("%s: %w", what, err))
	}
	defer conn.Close()

	var fingerprint string
	stop := errors.New("host key inspected")
	user := config.Username
	if user == "" {
		user = "inspect"
	}
	cc := &ssh.ClientConfig{
		User:          user,
		Auth:          []ssh.AuthMethod{ssh.Password("inspect")},
		ClientVersion: "SSH-2.0-TinglySSH_1.0",
		HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
			fingerprint = ssh.FingerprintSHA256(key)
			return stop
		},
	}
	_, _, _, err = ssh.NewClientConn(conn, addr, cc)
	if fingerprint != "" {
		return fingerprint, nil
	}
	if err != nil {
		return "", wrapError(ErrConnectionFailed, fmt.Errorf("inspect host key: %w", err))
	}
	return "", newError(ErrConnectionFailed, "inspect host key: the server presented no host key")
}

// pipeConnections pipes data between two connections bidirectionally.
// Returns once both directions are done; when either side ends, both
// connections are closed to unblock the other direction.
// Returns bytes copied a->b and b->a.
func pipeConnections(a, b net.Conn) (aToB, bToA int64) {
	// Each direction sends exactly once; the channel is never closed,
	// so whichever side finishes last can't send on a closed channel.
	done := make(chan struct{}, 2)

	go func() {
		bToA = copyData(a, b)
		done <- struct{}{}
	}()

	go func() {
		aToB = copyData(b, a)
		done <- struct{}{}
	}()

	// Wait for one direction to complete
	<-done

	// Close both connections to unblock the other direction
	a.Close()
	b.Close()

	// Wait for the other direction
	<-done
	return aToB, bToA
}

// copyData copies data from src to dst, returning the number of bytes written
func copyData(dst, src net.Conn) (total int64) {
	buf := make([]byte, 32*1024)
	for {
		n, err := src.Read(buf)
		if n > 0 {
			w, err2 := dst.Write(buf[:n])
			total += int64(w)
			if err2 != nil {
				return total
			}
		}
		if err != nil {
			return total
		}
	}
}

// GetServerVersion returns the SSH server version string
func (c *Client) GetServerVersion() string {
	c.mu.RLock()
	defer c.mu.RUnlock()

	if c.client != nil {
		return string(c.client.ServerVersion())
	}
	return ""
}

// GetRemoteAddr returns the remote address of the SSH connection
func (c *Client) GetRemoteAddr() string {
	c.mu.RLock()
	defer c.mu.RUnlock()

	if c.client != nil && c.client.Conn != nil {
		return c.client.Conn.RemoteAddr().String()
	}
	return ""
}

// GetLocalAddr returns the local address of the SSH connection
func (c *Client) GetLocalAddr() string {
	c.mu.RLock()
	defer c.mu.RUnlock()

	if c.client != nil && c.client.Conn != nil {
		return c.client.Conn.LocalAddr().String()
	}
	return ""
}

// SendKeepalive sends a keepalive message to keep the connection alive
func (c *Client) SendKeepalive() error {
	c.mu.RLock()
	defer c.mu.RUnlock()

	if !c.connected || c.client == nil {
		return newError(ErrNotConnected, "not connected to SSH server")
	}

	// Send a global request as keepalive
	_, _, err := c.client.SendRequest("keepalive@openssh.com", true, nil)
	if err != nil && !strings.Contains(err.Error(), "unknown request") {
		// Some servers don't respond to keepalive, that's ok
		// But if connection is broken, we'll get a real error
		if strings.Contains(err.Error(), "closed") || strings.Contains(err.Error(), "broken") {
			c.connected = false
			return wrapError(ErrConnectionFailed, err)
		}
	}

	return nil
}
