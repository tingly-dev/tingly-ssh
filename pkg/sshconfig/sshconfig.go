// Package sshconfig reads an OpenSSH client configuration (~/.ssh/config) and
// resolves one Host alias to the settings a connection needs.
//
// It supports the parts tingly-box's Remote needs: Host patterns with * and ?
// (and negation), Include, HostName, User, Port, IdentityFile and ProxyJump
// (one hop, like sshclient.MaxHops). "Match all" applies; any other Match
// expression is skipped with a warning, and ProxyCommand is an error: better
// to refuse than to connect somewhere ssh would not have gone.
package sshconfig

import (
	"errors"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// DefaultPath is the OpenSSH client configuration location.
func DefaultPath() string { return filepath.Join(homeDir(), ".ssh", "config") }

// Errors reported by Load and Resolve. Resolve wraps them with the alias and
// the setting that caused them.
var (
	// ErrNoHost is an alias with no settings (or an empty alias).
	ErrNoHost = errors.New("ssh config: host not found")
	// ErrProxyCommand is a host reached with ProxyCommand, which the Go
	// client cannot run.
	ErrProxyCommand = errors.New("ssh config: ProxyCommand is not supported; use ProxyJump")
	// ErrTooManyHops is a jump chain longer than one jump host.
	ErrTooManyHops = errors.New("ssh config: only one jump host is supported")
	// ErrInvalid is a value the config parser or resolver cannot use.
	ErrInvalid = errors.New("ssh config: invalid value")
)

// Resolved is one alias's effective connection settings. Tokens (~, %h, %n,
// %p, %r, %d and %%) are already expanded.
type Resolved struct {
	Alias    string
	HostName string
	User     string
	Port     int
	// IdentityFiles are the IdentityFile values in the order they appear. The
	// caller decides which one to use (the first that exists, like ssh).
	IdentityFiles []string
	// Jump is the single jump host (ProxyJump), resolved the same way.
	Jump *Resolved
	// Warnings are non-fatal problems: Match expressions that were skipped,
	// unreadable Include files, and the like.
	Warnings []string
}

// Summary is one alias as a list in a UI shows it: enough to pick from,
// without the full identity-file list.
type Summary struct {
	Alias     string   `json:"alias"`
	HostName  string   `json:"host_name"`
	User      string   `json:"user"`
	Port      int      `json:"port"`
	ProxyJump string   `json:"proxy_jump,omitempty"`
	Error     string   `json:"error,omitempty"`
	Warnings  []string `json:"warnings,omitempty"`
}

// Config is a parsed ssh_config. Its zero value is an empty configuration.
type Config struct {
	// Path is the file Load read first (DefaultPath when none was given).
	Path      string
	blocks    []block
	warnings  []string
	readFiles []string
}

type directive struct {
	key   string
	value string
}

type block struct {
	patterns []string
	always   bool // Match all
	skip     bool // a Match expression this package does not evaluate
	lines    []directive
}

// Load parses path (DefaultPath when empty) and everything it Includes. A
// missing top-level file is an empty configuration: no config is normal.
func Load(path string) (*Config, error) {
	if strings.TrimSpace(path) == "" {
		path = DefaultPath()
	}
	c := &Config{Path: path}
	c.load(path, 0, map[string]bool{})
	return c, nil
}

// Files lists the files Load read, in order.
func (c *Config) Files() []string { return append([]string{}, c.readFiles...) }

// Warnings lists the non-fatal problems met while parsing.
func (c *Config) Warnings() []string { return append([]string{}, c.warnings...) }

// Hosts lists the concrete aliases (Host blocks without wildcards or negation),
// sorted, each once. Host * is not an alias.
func (c *Config) Hosts() []string {
	seen := map[string]bool{}
	for _, b := range c.blocks {
		if b.skip || b.always {
			continue
		}
		for _, pattern := range b.patterns {
			if strings.HasPrefix(pattern, "!") || strings.ContainsAny(pattern, "*?") {
				continue
			}
			seen[pattern] = true
		}
	}
	out := make([]string, 0, len(seen))
	for alias := range seen {
		out = append(out, alias)
	}
	sort.Strings(out)
	return out
}

// Summaries resolves every alias for a picker. A host whose resolution fails
// carries the error instead of settings.
func (c *Config) Summaries() []Summary {
	hosts := c.Hosts()
	out := make([]Summary, 0, len(hosts))
	for _, alias := range hosts {
		r, err := c.Resolve(alias)
		s := Summary{Alias: alias}
		if err != nil {
			s.Error = err.Error()
			out = append(out, s)
			continue
		}
		s.HostName, s.User, s.Port = r.HostName, r.User, r.Port
		s.Warnings = r.Warnings
		if r.Jump != nil {
			s.ProxyJump = jumpLabel(r.Jump)
		}
		out = append(out, s)
	}
	return out
}

// Resolve returns the effective settings for alias, its ProxyJump included.
func (c *Config) Resolve(alias string) (*Resolved, error) {
	return c.resolve(alias, 0, map[string]bool{})
}

func (c *Config) resolve(alias string, depth int, stack map[string]bool) (*Resolved, error) {
	alias = strings.TrimSpace(alias)
	if alias == "" {
		return nil, fmt.Errorf("%w: empty host", ErrNoHost)
	}
	if depth > 4 {
		return nil, fmt.Errorf("%w: jump chain too deep at %q", ErrTooManyHops, alias)
	}
	if stack[alias] {
		return nil, fmt.Errorf("%w: jump cycle at %q", ErrTooManyHops, alias)
	}
	stack[alias] = true

	raw := c.scan(alias)
	if raw.hasProxyCommand && !strings.EqualFold(strings.TrimSpace(raw.proxyCommand), "none") {
		return nil, fmt.Errorf("%w (host %q)", ErrProxyCommand, alias)
	}

	out := &Resolved{Alias: alias, Port: 22, Warnings: append([]string{}, c.warnings...)}
	hostRaw := alias
	if raw.hasHostName && strings.TrimSpace(raw.hostName) != "" {
		hostRaw = raw.hostName
	}
	// %h while expanding HostName is the alias itself, as in ssh.
	out.HostName = strings.TrimSpace(expand(hostRaw, alias, alias, 0, ""))
	if out.HostName == "" {
		out.HostName = alias
	}
	if raw.hasPort {
		p, err := strconv.Atoi(strings.TrimSpace(expand(raw.port, alias, out.HostName, 0, "")))
		if err != nil || p < 1 || p > 65535 {
			return nil, fmt.Errorf("%w: Port %q for host %q", ErrInvalid, raw.port, alias)
		}
		out.Port = p
	}
	if raw.hasUser && strings.TrimSpace(raw.user) != "" {
		out.User = expand(raw.user, alias, out.HostName, out.Port, "")
	}
	if strings.TrimSpace(out.User) == "" {
		out.User = localUser()
	}
	for _, identity := range raw.identities {
		file := expandTilde(expand(identity, alias, out.HostName, out.Port, out.User))
		if file != "" {
			out.IdentityFiles = append(out.IdentityFiles, file)
		}
	}
	if raw.hasProxyJump {
		jump, err := c.resolveJump(alias, raw.proxyJump, depth, stack)
		if err != nil {
			return nil, err
		}
		out.Jump = jump
	}
	return out, nil
}

// resolveJump turns a ProxyJump value into zero or one resolved jump host.
func (c *Config) resolveJump(alias, value string, depth int, stack map[string]bool) (*Resolved, error) {
	value = strings.TrimSpace(value)
	if value == "" || strings.EqualFold(value, "none") {
		return nil, nil
	}
	parts := strings.Split(value, ",")
	var items []string
	for _, part := range parts {
		if part = strings.TrimSpace(part); part != "" {
			items = append(items, part)
		}
	}
	if len(items) > 1 {
		return nil, fmt.Errorf("%w: host %q jumps through %d hosts", ErrTooManyHops, alias, len(items))
	}
	if len(items) == 0 {
		return nil, nil
	}
	item := items[0]
	if strings.HasPrefix(item, "-") {
		return nil, fmt.Errorf("%w: ProxyJump %q for host %q", ErrInvalid, item, alias)
	}

	// [user@]host[:port]; the host part is resolved through the config like
	// ssh does, so its IdentityFile and defaults apply.
	explicitUser, rest := "", item
	if at := strings.LastIndex(rest, "@"); at >= 0 {
		explicitUser, rest = rest[:at], rest[at+1:]
	}
	explicitPort := 0
	// IPv6 hosts are written [addr]:port; a bare colon is a port separator.
	if strings.HasPrefix(rest, "[") {
		if end := strings.Index(rest, "]"); end >= 0 {
			host := rest[1:end]
			tail := rest[end+1:]
			if strings.HasPrefix(tail, ":") {
				if p, err := strconv.Atoi(tail[1:]); err == nil {
					explicitPort = p
				}
			}
			rest = host
		}
	} else if colon := strings.LastIndex(rest, ":"); colon >= 0 && strings.Count(rest, ":") == 1 {
		if p, err := strconv.Atoi(rest[colon+1:]); err == nil {
			explicitPort, rest = p, rest[:colon]
		}
	}
	jump, err := c.resolve(rest, depth+1, stack)
	if err != nil {
		return nil, err
	}
	if jump.Jump != nil {
		return nil, fmt.Errorf("%w: host %q reaches its jump through %q, a second hop", ErrTooManyHops, alias, rest)
	}
	if explicitUser != "" {
		jump.User = explicitUser
	}
	if explicitPort != 0 {
		if explicitPort < 1 || explicitPort > 65535 {
			return nil, fmt.Errorf("%w: jump port %d for host %q", ErrInvalid, explicitPort, alias)
		}
		jump.Port = explicitPort
	}
	return jump, nil
}

type rawSettings struct {
	hostName        string
	hasHostName     bool
	user            string
	hasUser         bool
	port            string
	hasPort         bool
	identities      []string
	proxyJump       string
	hasProxyJump    bool
	proxyCommand    string
	hasProxyCommand bool
}

// scan applies first-obtained-value-wins per keyword, except IdentityFile,
// which accumulates, exactly as ssh reads the file.
func (c *Config) scan(alias string) rawSettings {
	var raw rawSettings
	for _, b := range c.blocks {
		if !b.matches(alias) {
			continue
		}
		for _, d := range b.lines {
			switch d.key {
			case "hostname":
				if !raw.hasHostName {
					raw.hostName, raw.hasHostName = d.value, true
				}
			case "user":
				if !raw.hasUser {
					raw.user, raw.hasUser = d.value, true
				}
			case "port":
				if !raw.hasPort {
					raw.port, raw.hasPort = d.value, true
				}
			case "identityfile":
				raw.identities = append(raw.identities, d.value)
			case "proxyjump":
				if !raw.hasProxyJump {
					raw.proxyJump, raw.hasProxyJump = d.value, true
				}
			case "proxycommand":
				if !raw.hasProxyCommand {
					raw.proxyCommand, raw.hasProxyCommand = d.value, true
				}
			}
		}
	}
	return raw
}

func (b block) matches(alias string) bool {
	if b.skip {
		return false
	}
	if b.always {
		return true
	}
	matched := false
	for _, pattern := range b.patterns {
		if strings.HasPrefix(pattern, "!") {
			if patternMatch(pattern[1:], alias) {
				return false
			}
			continue
		}
		if patternMatch(pattern, alias) {
			matched = true
		}
	}
	return matched
}

// patternMatch is filepath.Match over a host name; ssh compares these
// case-insensitively.
func patternMatch(pattern, name string) bool {
	ok, err := filepath.Match(strings.ToLower(pattern), strings.ToLower(name))
	return err == nil && ok
}

// load parses one file, appending its blocks. globs in Include are read in
// sorted order; a cycle or a deep chain is stopped with a warning.
func (c *Config) load(path string, depth int, seen map[string]bool) {
	if depth > 8 {
		c.warnf("Include depth exceeded at %s", path)
		return
	}
	abs := expandTilde(path)
	if !filepath.IsAbs(abs) {
		abs = filepath.Join(filepath.Dir(DefaultPath()), abs)
	}
	if real, err := filepath.Abs(abs); err == nil {
		abs = real
	}
	if seen[abs] {
		return
	}
	seen[abs] = true
	data, err := os.ReadFile(abs)
	if err != nil {
		if os.IsNotExist(err) && depth == 0 {
			return // no config is a normal state
		}
		c.warnf("read %s: %v", abs, err)
		return
	}
	c.readFiles = append(c.readFiles, abs)

	current := -1 // index into c.blocks; an Include leaves it alone
	lines := strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n")
	for i := 0; i < len(lines); i++ {
		line := lines[i]
		for strings.HasSuffix(strings.TrimSpace(line), "\\") && i+1 < len(lines) {
			i++
			line = strings.TrimSuffix(strings.TrimSpace(line), "\\") + " " + strings.TrimSpace(lines[i])
		}
		line = strings.TrimSpace(stripComment(line))
		if line == "" {
			continue
		}
		key, value := splitDirective(line)
		switch key {
		case "host":
			c.blocks = append(c.blocks, block{patterns: strings.Fields(value)})
			current = len(c.blocks) - 1
		case "match":
			if strings.EqualFold(strings.TrimSpace(value), "all") {
				c.blocks = append(c.blocks, block{always: true})
			} else {
				c.warnf("%s: Match %q is not supported; its settings are ignored", filepath.Base(abs), value)
				c.blocks = append(c.blocks, block{skip: true})
			}
			current = len(c.blocks) - 1
		case "include":
			for _, pattern := range strings.Fields(value) {
				glob := expandTilde(pattern)
				if !filepath.IsAbs(glob) {
					glob = filepath.Join(filepath.Dir(DefaultPath()), glob)
				}
				matches, err := filepath.Glob(glob)
				if err != nil {
					c.warnf("%s: Include %q: %v", filepath.Base(abs), pattern, err)
					continue
				}
				sort.Strings(matches)
				for _, match := range matches {
					c.load(match, depth+1, seen)
				}
			}
		default:
			if current < 0 {
				continue // a directive before any Host block
			}
			c.blocks[current].lines = append(c.blocks[current].lines, directive{key: key, value: value})
		}
	}
}

func (c *Config) warnf(format string, args ...any) {
	c.warnings = append(c.warnings, fmt.Sprintf(format, args...))
}

// splitDirective splits "Key value", "Key=value" or "Key = value".
func splitDirective(line string) (key, value string) {
	if i := strings.IndexAny(line, " \t="); i >= 0 {
		key = strings.TrimSpace(strings.TrimSuffix(line[:i], "="))
		value = strings.TrimSpace(strings.TrimPrefix(line[i:], "="))
		return strings.ToLower(key), value
	}
	return strings.ToLower(line), ""
}

// stripComment drops a # that starts a word; # inside a word (a path) stays.
func stripComment(line string) string {
	for i := 0; i < len(line); i++ {
		if line[i] == '#' && (i == 0 || line[i-1] == ' ' || line[i-1] == '\t') {
			return line[:i]
		}
	}
	return line
}

// expand replaces the ssh tokens a client config commonly uses. Unknown
// tokens are left as written.
func expand(s, alias, host string, port int, username string) string {
	if !strings.Contains(s, "%") {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] != '%' || i+1 >= len(s) {
			b.WriteByte(s[i])
			continue
		}
		switch s[i+1] {
		case '%':
			b.WriteByte('%')
		case 'h':
			b.WriteString(host)
		case 'n':
			b.WriteString(alias)
		case 'p':
			if port > 0 {
				b.WriteString(strconv.Itoa(port))
			} else {
				b.WriteString("%p")
			}
		case 'r':
			if username != "" {
				b.WriteString(username)
			} else {
				b.WriteString("%r")
			}
		case 'd':
			b.WriteString(homeDir())
		default:
			b.WriteByte('%')
			b.WriteByte(s[i+1])
		}
		i++
	}
	return b.String()
}

func expandTilde(path string) string {
	if path == "~" {
		return homeDir()
	}
	if strings.HasPrefix(path, "~/") {
		return filepath.Join(homeDir(), path[2:])
	}
	return path
}

func homeDir() string {
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		return home
	}
	return ""
}

func localUser() string {
	if name := os.Getenv("USER"); name != "" {
		return name
	}
	if name := os.Getenv("USERNAME"); name != "" {
		return name
	}
	if current, err := user.Current(); err == nil {
		return current.Username
	}
	return ""
}

func jumpLabel(jump *Resolved) string {
	host := jump.HostName
	if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
		host = "[" + host + "]"
	}
	return jump.User + "@" + host + ":" + strconv.Itoa(jump.Port)
}
