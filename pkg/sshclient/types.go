package sshclient

import "fmt"

// Config holds SSH connection configuration
// Matches dev.tingly.box_mobile.data.model.Config for easy Kotlin interop
type Config struct {
	Host       string // SSH server hostname or IP
	Port       int    // SSH server port (default: 22)
	Username   string // SSH username
	PrivateKey string // Private key content (PEM format)
	Passphrase string // Passphrase for encrypted private key (optional)
	// PrivateKeys are further private keys (PEM content) offered after
	// PrivateKey, in order, like ssh trying every IdentityFile. A key that
	// cannot be parsed (for example an encrypted one without a passphrase) is
	// skipped as long as another key remains; Passphrase does not apply here.
	PrivateKeys []string
	KnownHosts  string // Known hosts content (optional, for host verification)

	// Password authenticates with a password when set.
	Password string
	// Agent offers the keys held by the ssh-agent at AgentSocket. With Agent
	// set and AgentSocket empty, $SSH_AUTH_SOCK is used.
	Agent       bool
	AgentSocket string
	// KnownHostsFile is an OpenSSH known_hosts file, verified strictly. It is
	// read on Connect; the file stays where it is.
	KnownHostsFile string
	// HostKeyPolicy selects host-key verification: HostKeyPolicyStrict
	// requires a known-hosts source or HostKeyPrompt, and rejects a host that
	// is absent from both; HostKeyPolicyInsecure skips verification. Empty
	// infers strict when KnownHosts, KnownHostsFile or HostKeyPrompt is set,
	// and keeps the historical insecure behavior otherwise.
	HostKeyPolicy string
	// HostKeyPrompt is asked to confirm a host key that strict verification
	// does not know. Returning nil accepts it for this connection; the caller
	// persists it if it wants to. Without a prompt, an unknown key fails with
	// ErrHostKeyUnknown and its Fingerprint.
	HostKeyPrompt HostKeyPrompt

	// Jump is an optional jump host (like OpenSSH ProxyJump): this connection is
	// opened through it. Jump may itself have a Jump, up to MaxHops hosts in total.
	Jump *Config

	// ProxyURL routes the first hop's TCP connection (the jump host when Jump
	// is set, else this host) through a SOCKS5 proxy:
	// "socks5://[user@]host[:port]" (port 1080 by default; "socks5h://" is
	// accepted and means the same). The SSH host name is sent to the proxy
	// unresolved, so the proxy does the DNS lookup. Only socks5 is supported,
	// and only on the config passed to Connect or InspectHostKey, not on a
	// Jump. Environment proxy variables are not read.
	ProxyURL string
	// ProxyPassword is the SOCKS5 password for ProxyURL's user. It is kept out
	// of the URL so the URL can be stored and shown without the secret.
	ProxyPassword string
}

// Host key policies accepted by Config.HostKeyPolicy.
const (
	HostKeyPolicyStrict   = "strict"
	HostKeyPolicyInsecure = "insecure"
)

// HostKeyPrompt decides an unknown host key during strict verification.
// fingerprint is the server key's SHA256 fingerprint (for example
// "SHA256:abc…"), the value OpenSSH prints and known_hosts tooling compares.
type HostKeyPrompt interface {
	ConfirmHostKey(host, fingerprint string) error
}

// MaxHops is the longest supported chain, target included (1 jump + target = 2).
const MaxHops = 2

// chain returns the hosts to connect through, jump hosts first, target last.
func (c *Config) chain() []*Config {
	var hops []*Config
	for h := c; h != nil; h = h.Jump {
		hops = append(hops, h)
		if len(hops) > MaxHops {
			break // guards against cycles; Validate rejects the chain
		}
	}
	for i, j := 0, len(hops)-1; i < j; i, j = i+1, j-1 {
		hops[i], hops[j] = hops[j], hops[i]
	}
	return hops
}

// Validate validates the SSH configuration, including every jump host
func (c *Config) Validate() error {
	hops := c.chain()
	if len(hops) > MaxHops {
		return newErrorf(ErrInvalidConfig, "too many hops: at most %d hosts (%d jump) are supported", MaxHops, MaxHops-1)
	}
	if err := c.validateProxy(); err != nil {
		return err
	}
	for i, h := range hops {
		if err := h.validateHost(); err != nil {
			if len(hops) > 1 {
				err.Message = hopLabel(i, len(hops)) + err.Error()
			}
			return err
		}
	}
	return nil
}

// hopLabel prefixes errors with the hop they belong to; empty for a direct connection.
func hopLabel(i, n int) string {
	switch {
	case n <= 1:
		return ""
	case i < n-1:
		return "jump host: "
	default:
		return "target host: "
	}
}

func (c *Config) validateHost() *Error {
	if c.Host == "" {
		return newError(ErrInvalidConfig, "host is required")
	}
	if c.Port <= 0 || c.Port > 65535 {
		return newError(ErrInvalidConfig, "port must be between 1 and 65535")
	}
	if c.Username == "" {
		return newError(ErrInvalidConfig, "username is required")
	}
	if c.PrivateKey == "" && len(c.PrivateKeys) == 0 && c.Password == "" && !c.Agent {
		return newError(ErrInvalidConfig, "an authentication method is required: set PrivateKey, PrivateKeys, Password or Agent")
	}
	switch c.HostKeyPolicy {
	case "", HostKeyPolicyStrict, HostKeyPolicyInsecure:
	default:
		return newErrorf(ErrInvalidConfig, "unknown host key policy %q (want %q or %q)", c.HostKeyPolicy, HostKeyPolicyStrict, HostKeyPolicyInsecure)
	}
	if c.HostKeyPolicy == HostKeyPolicyInsecure && (c.KnownHosts != "" || c.KnownHostsFile != "" || c.HostKeyPrompt != nil) {
		return newError(ErrInvalidConfig, "host key policy is insecure but a known-hosts source or prompt is set; remove one")
	}
	if c.HostKeyPolicy == HostKeyPolicyStrict && c.KnownHosts == "" && c.KnownHostsFile == "" && c.HostKeyPrompt == nil {
		return newError(ErrInvalidConfig, "strict host key policy needs KnownHosts, KnownHostsFile or HostKeyPrompt")
	}
	return nil
}

// TunnelConfig holds port forwarding configuration
// Matches dev.tingly.box_mobile.data.model.TunnelConfig for easy Kotlin interop
type TunnelConfig struct {
	TunnelLocalPort     int    // Local port for SOCKS tunnel (0 for auto-assign)
	ForwardingLocalPort int    // Local port for direct forwarding (0 for auto-assign)
	RemoteHost          string // Remote host for port forwarding
	RemotePort          int    // Remote port for port forwarding
}

// Validate validates the tunnel configuration
func (c *TunnelConfig) Validate() error {
	if c.TunnelLocalPort < 0 || c.TunnelLocalPort > 65535 {
		return newError(ErrInvalidConfig, "tunnel local port must be between 0 and 65535")
	}
	if c.ForwardingLocalPort < 0 || c.ForwardingLocalPort > 65535 {
		return newError(ErrInvalidConfig, "forwarding local port must be between 0 and 65535")
	}
	if c.RemoteHost == "" {
		return newError(ErrInvalidConfig, "remote host is required")
	}
	if c.RemotePort <= 0 || c.RemotePort > 65535 {
		return newError(ErrInvalidConfig, "remote port must be between 1 and 65535")
	}
	return nil
}

// TunnelState represents the current state of a tunnel
type TunnelState struct {
	IsConnected    bool   // Whether SSH connection is active
	TunnelPort     int    // Assigned local port for tunnel (0 if not active)
	ForwardingPort int    // Assigned local port for forwarding (0 if not active)
	ErrorMessage   string // Last error message (empty if no error)
}

// KeyInfo holds information about a parsed SSH key
type KeyInfo struct {
	Format        string // Key format: "RSA", "Ed25519", "ECDSA", "DSA"
	Bits          int    // Key size in bits
	Fingerprint   string // SHA256 fingerprint
	PublicKey     string // Public key in OpenSSH format
	Comment       string // Key comment (if any)
	HasPassphrase bool   // Whether the key is encrypted
}

// String returns a human-readable representation
func (i *KeyInfo) String() string {
	return fmt.Sprintf("%s-%d %s", i.Format, i.Bits, i.Fingerprint)
}

// KeyInspection describes a private key as far as can be told without its
// passphrase. Produced by KeyParser.InspectKey.
type KeyInspection struct {
	Container   string // "OpenSSH", "PKCS1", "PKCS8", "SEC1", "DSA", "PKCS8-Encrypted", "PuTTY", "PublicKey", "Unknown"
	KeyType     string // "RSA", "Ed25519", "ECDSA", "DSA", "SecurityKey", "Unknown"
	Bits        int    // Key size in bits (0 if unknown)
	Encrypted   bool   // Whether a passphrase is needed to use the key
	Fingerprint string // SHA256 fingerprint; empty when it can't be read without the passphrase
	Unsupported string // Why the key can't be used for connecting; empty when it can
}

// KeyPairResult holds the result of key pair generation
// Used because gomobile only supports max 2 return values (result, error)
type KeyPairResult struct {
	PrivateKey string // The generated private key in PEM format
	PublicKey  string // The generated public key in OpenSSH format
}
