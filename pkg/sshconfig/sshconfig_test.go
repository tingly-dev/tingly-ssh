package sshconfig

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// writeConfig writes files under a fresh HOME and returns that HOME.
func writeConfig(t *testing.T, files map[string]string) string {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	for name, body := range files {
		path := filepath.Join(home, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return home
}

func load(t *testing.T) *Config {
	t.Helper()
	cfg, err := Load("")
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

func TestResolveFirstValueWinsAndIdentityAccumulates(t *testing.T) {
	writeConfig(t, map[string]string{
		".ssh/config": `
Host box
	HostName box.example.com
	User alice
	IdentityFile ~/.ssh/id_ed25519

Host *
	User fallback
	Port 2222
	IdentityFile ~/.ssh/id_rsa
`,
	})
	cfg := load(t)
	got, err := cfg.Resolve("box")
	if err != nil {
		t.Fatal(err)
	}
	if got.HostName != "box.example.com" || got.User != "alice" || got.Port != 2222 {
		t.Fatalf("resolved = %+v", got)
	}
	want := []string{filepath.Join(os.Getenv("HOME"), ".ssh/id_ed25519"), filepath.Join(os.Getenv("HOME"), ".ssh/id_rsa")}
	if len(got.IdentityFiles) != 2 || got.IdentityFiles[0] != want[0] || got.IdentityFiles[1] != want[1] {
		t.Fatalf("identity files = %v, want %v", got.IdentityFiles, want)
	}
	// An alias with no block of its own still gets the defaults.
	other, err := cfg.Resolve("elsewhere")
	if err != nil {
		t.Fatal(err)
	}
	if other.HostName != "elsewhere" || other.User != "fallback" || other.Port != 2222 {
		t.Fatalf("defaults = %+v", other)
	}
}

func TestHostPatternsAndNegation(t *testing.T) {
	// First obtained value wins: the specific block has to come first, as in ssh.
	writeConfig(t, map[string]string{
		".ssh/config": `
Host box.lan
	User box

Host *.lan
	User lan

Host * !excluded
	User others
`,
	})
	cfg := load(t)
	for alias, want := range map[string]string{"box.lan": "box", "a.lan": "lan", "elsewhere": "others"} {
		got, err := cfg.Resolve(alias)
		if err != nil {
			t.Fatal(err)
		}
		if got.User != want {
			t.Fatalf("%s user = %q, want %q", alias, got.User, want)
		}
	}
	// A negated pattern keeps the host out of that block.
	excluded, err := cfg.Resolve("excluded")
	if err != nil {
		t.Fatal(err)
	}
	if excluded.User != localUser() {
		t.Fatalf("excluded user = %q, want the local user", excluded.User)
	}
}

func TestIncludeAndTokens(t *testing.T) {
	writeConfig(t, map[string]string{
		".ssh/config": `
Include conf.d/*.conf
Host box
	HostName %n.internal
	IdentityFile ~/.ssh/%n.key
`,
		".ssh/conf.d/work.conf": `
Host build
	User builder
	HostName %h.build.lan
`,
	})
	cfg := load(t)
	box, err := cfg.Resolve("box")
	if err != nil {
		t.Fatal(err)
	}
	if box.HostName != "box.internal" {
		t.Fatalf("hostname = %q", box.HostName)
	}
	if len(box.IdentityFiles) != 1 || box.IdentityFiles[0] != filepath.Join(os.Getenv("HOME"), ".ssh/box.key") {
		t.Fatalf("identity = %v", box.IdentityFiles)
	}
	build, err := cfg.Resolve("build")
	if err != nil {
		t.Fatal(err)
	}
	if build.User != "builder" || build.HostName != "build.build.lan" {
		t.Fatalf("included host = %+v", build)
	}
	if hosts := cfg.Hosts(); len(hosts) != 2 || hosts[0] != "box" || hosts[1] != "build" {
		t.Fatalf("hosts = %v", hosts)
	}
}

func TestProxyJumpResolvesThroughTheConfig(t *testing.T) {
	writeConfig(t, map[string]string{
		".ssh/config": `
Host bastion
	HostName bastion.example.com
	User ops
	Port 2200
	IdentityFile ~/.ssh/bastion

Host box
	HostName box.example.com
	ProxyJump bastion

Host direct
	ProxyJump root@10.0.0.5:2022
`,
	})
	cfg := load(t)
	box, err := cfg.Resolve("box")
	if err != nil {
		t.Fatal(err)
	}
	if box.Jump == nil || box.Jump.HostName != "bastion.example.com" || box.Jump.User != "ops" || box.Jump.Port != 2200 {
		t.Fatalf("jump = %+v", box.Jump)
	}
	if len(box.Jump.IdentityFiles) != 1 {
		t.Fatalf("jump identity = %v", box.Jump.IdentityFiles)
	}
	direct, err := cfg.Resolve("direct")
	if err != nil {
		t.Fatal(err)
	}
	if direct.Jump == nil || direct.Jump.HostName != "10.0.0.5" || direct.Jump.User != "root" || direct.Jump.Port != 2022 {
		t.Fatalf("explicit jump = %+v", direct.Jump)
	}
}

func TestUnsupportedSettingsAreRefused(t *testing.T) {
	writeConfig(t, map[string]string{
		".ssh/config": `
Host two
	ProxyJump a,b

Host cloud
	ProxyCommand cloudflared access ssh --hostname %h
`,
	})
	cfg := load(t)
	if _, err := cfg.Resolve("two"); !errors.Is(err, ErrTooManyHops) {
		t.Fatalf("two hops: %v", err)
	}
	if _, err := cfg.Resolve("cloud"); !errors.Is(err, ErrProxyCommand) {
		t.Fatalf("proxycommand: %v", err)
	}
}

func TestMatchAllAppliesAndOtherMatchesWarn(t *testing.T) {
	writeConfig(t, map[string]string{
		".ssh/config": `
Match all
	User everyone

Match host special
	User nobody

Host box
	HostName box.example.com
`,
	})
	cfg := load(t)
	got, err := cfg.Resolve("box")
	if err != nil {
		t.Fatal(err)
	}
	if got.User != "everyone" {
		t.Fatalf("user = %q", got.User)
	}
	if len(got.Warnings) == 0 {
		t.Fatal("an unsupported Match should warn")
	}
}

func TestMissingFileIsEmpty(t *testing.T) {
	writeConfig(t, map[string]string{})
	cfg := load(t)
	if len(cfg.Hosts()) != 0 || len(cfg.Files()) != 0 {
		t.Fatalf("empty config = %v", cfg)
	}
	if _, err := cfg.Resolve("box"); err != nil {
		t.Fatalf("a missing file still resolves a literal host: %v", err)
	}
}

func TestSummaries(t *testing.T) {
	writeConfig(t, map[string]string{
		".ssh/config": `
Host bastion
	HostName bastion.example.com
	User ops

Host box
	HostName box.example.com
	ProxyJump bastion
`,
	})
	got := load(t).Summaries()
	if len(got) != 2 || got[0].Alias != "bastion" || got[1].Alias != "box" {
		t.Fatalf("summaries = %+v", got)
	}
	if got[1].ProxyJump != "ops@bastion.example.com:22" {
		t.Fatalf("proxy jump label = %q", got[1].ProxyJump)
	}
}
