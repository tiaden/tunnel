package main

import (
	"fmt"
	"net"
	"os"
	"os/signal"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"spedlabs/tunnel"
)

func TestGetRequisiteFile(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)

	if _, err := getRequisiteFile("auth_secret", ""); err == nil || err.Error() != "auth_secret is not present in running directory nor embedded in binary" {
		t.Errorf("no file and nothing embedded: err = %v", err)
	}
	if got, err := getRequisiteFile("auth_secret", "embedded"); err != nil || string(got) != "embedded" {
		t.Errorf("no file: got %q, %v; want the embedded content", got, err)
	}

	if err := os.WriteFile("auth_secret", []byte("local"), 0600); err != nil {
		t.Fatal(err)
	}
	if got, err := getRequisiteFile("auth_secret", "embedded"); err != nil || string(got) != "local" {
		t.Errorf("file in the running directory: got %q, %v; want its content", got, err)
	}

	// A file that is there but cannot be read is an error, not a reason to use the embedded one.
	if err := os.Remove("auth_secret"); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir("auth_secret", 0700); err != nil {
		t.Fatal(err)
	}
	if got, err := getRequisiteFile("auth_secret", "embedded"); err == nil {
		t.Errorf("unreadable file: got %q; want an error", got)
	}

	// A running directory that may not be searched shows no file: the embedded one is used.
	if err := os.Chmod(dir, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(dir, 0700) })
	if got, err := getRequisiteFile("host_secret", "embedded"); err != nil || string(got) != "embedded" {
		t.Errorf("running directory that may not be searched: got %q, %v; want the embedded content", got, err)
	}
}

func TestGetTunnelConfig(t *testing.T) {
	t.Chdir(t.TempDir())

	config, err := getTunnelConfig(`client: {"tunnel_type": "wireguard", "bindings": [{"local": "127.0.0.1:5432", "remote": "10.0.0.5:5432"}]}`)
	if err != nil || config.TunnelType != "wireguard" || len(config.Bindings) != 1 || config.Bindings[0] != (tunnel.Binding{Local: "127.0.0.1:5432", Remote: "10.0.0.5:5432"}) {
		t.Errorf("embedded config: got %+v, %v", config, err)
	}
	config, err = getTunnelConfig(`client: {"tunnel_type": "ssh", "ssh": {"host_sha256_fingerprint": "SHA256:f", "host_url": "bastion:22", "host_user": "user", "auth_method": "key"}}`)
	if err != nil || config.Ssh != (tunnel.SshConfig{HostSha256FingerPrint: "SHA256:f", HostUrl: "bastion:22", HostUser: "user", AuthMethod: "key"}) {
		t.Errorf("settings under ssh: got %+v, %v", config.Ssh, err)
	}
	// The form the README shows: block style, a comment, an IPv6 remote in quotes, a port alone, the server's section beside.
	config, err = getTunnelConfig("client:\n  tunnel_type: wireguard\n  bindings:\n    - local: 127.0.0.1:5432   # dev database\n      remote: \"[fd00::20]:5432\"\n    - local: 127.0.0.1:8080\n      remote: 5432\nserver:\n  wireguard: {}\n")
	want := []tunnel.Binding{{Local: "127.0.0.1:5432", Remote: "[fd00::20]:5432"}, {Local: "127.0.0.1:8080", Remote: "5432"}}
	if err != nil || config.TunnelType != "wireguard" || !slices.Equal(config.Bindings, want) {
		t.Errorf("block style: got %+v, %v", config, err)
	}
	// An IPv6 address in brackets that is not quoted is not YAML.
	if _, err := getTunnelConfig("client:\n  bindings:\n    - local: 127.0.0.1:1\n      remote: [fd00::20]:5432\n"); err == nil {
		t.Error("IPv6 remote without quotes: want an error")
	}
	if _, err := getTunnelConfig(""); err == nil || err.Error() != "tunnel_config.yml is not present in running directory nor embedded in binary" {
		t.Errorf("no config: err = %v", err)
	}
	if _, err := getTunnelConfig("{"); err == nil {
		t.Error("malformed config: want an error")
	}
}

// Every mistake comes back from run as one error, which main prints on one line.
func TestRunFailures(t *testing.T) {
	// The files embedded from this checkout may hold real content: the tests must not use them.
	savedAuthSecret, savedHostSecret, savedTunnelConfig := authSecret, hostSecret, tunnelConfig
	t.Cleanup(func() { authSecret, hostSecret, tunnelConfig = savedAuthSecret, savedHostSecret, savedTunnelConfig })
	authSecret, hostSecret, tunnelConfig = "", "", ""

	tests := []struct {
		name  string
		files map[string]string // content of the running directory
		want  string            // how the error must start
	}{
		{"no files", nil, "Failed to get tunnel configuration: tunnel_config.yml is not present in running directory nor embedded in binary"},
		{"config is not yaml", map[string]string{"tunnel_config.yml": "{"}, "Failed to get tunnel configuration: "},
		{"no auth_secret", map[string]string{"tunnel_config.yml": `client: {"tunnel_type": "ssh"}`}, "Failed to read auth secret: auth_secret is not present in running directory nor embedded in binary"},
		{"no tunnel_type", map[string]string{"tunnel_config.yml": `client: {}`, "auth_secret": "x"}, `tunnel_type in tunnel_config.yml must be "ssh" or "wireguard"`},
		{"unknown tunnel_type", map[string]string{"tunnel_config.yml": `client: {"tunnel_type": "vpn"}`, "auth_secret": "x"}, `tunnel_type in tunnel_config.yml must be "ssh" or "wireguard"`},
		{"ssh without auth_method", map[string]string{"tunnel_config.yml": `client: {"tunnel_type": "ssh"}`, "auth_secret": "x"}, `ssh.auth_method in tunnel_config.yml must be "key" or "password"`},
		{"misspelt auth_method", map[string]string{"tunnel_config.yml": `client: {"tunnel_type": "ssh", "ssh": {"auth_method": "Key"}}`, "auth_secret": "x"}, `ssh.auth_method in tunnel_config.yml must be "key" or "password"`},
		{"auth_method outside ssh", map[string]string{"tunnel_config.yml": `client: {"tunnel_type": "ssh", "auth_method": "password"}`, "auth_secret": "x"}, "Failed to get tunnel configuration: yaml: unmarshal errors:\n  line 1: field auth_method not found"},
		{"ssh without bindings", map[string]string{"tunnel_config.yml": `client: {"tunnel_type": "ssh", "ssh": {"auth_method": "password"}}`, "auth_secret": "x"}, "tunnel_config.yml has no bindings"},
		{"ssh binding without local", map[string]string{"tunnel_config.yml": `client: {"tunnel_type": "ssh", "ssh": {"auth_method": "password"}, "bindings": [{"remote": "10.0.0.5:5432"}]}`, "auth_secret": "x"}, `binding with local "": local must be "ip:port"`},
		{"ssh binding without local port", map[string]string{"tunnel_config.yml": `client: {"tunnel_type": "ssh", "ssh": {"auth_method": "password"}, "bindings": [{"local": "127.0.0.1:", "remote": "10.0.0.5:5432"}]}`, "auth_secret": "x"}, `binding with local "127.0.0.1:": local must be "ip:port"`},
		{"malformed ssh key", map[string]string{"tunnel_config.yml": `client: {"tunnel_type": "ssh", "ssh": {"auth_method": "key"}}`, "auth_secret": "x"}, "Failed to parse authentication secret: "},
		{"today's file, renamed only", map[string]string{"tunnel_config.yml": `{"tunnel_type": "wireguard"}`, "auth_secret": "x"}, "Failed to get tunnel configuration: yaml: unmarshal errors:\n  line 1: field tunnel_type not found in type tunnel.clientFile"},
		{"empty config", map[string]string{"tunnel_config.yml": "", "auth_secret": "x"}, `tunnel_type in tunnel_config.yml must be "ssh" or "wireguard"`},
		{"wireguard without host_secret", map[string]string{"tunnel_config.yml": `client: {"tunnel_type": "wireguard"}`, "auth_secret": "x"}, "Failed to read host secret: host_secret is not present in running directory nor embedded in binary"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Chdir(t.TempDir())
			for name, content := range tt.files {
				if err := os.WriteFile(name, []byte(content), 0600); err != nil {
					t.Fatal(err)
				}
			}
			if err := run(); err == nil || !strings.HasPrefix(err.Error(), tt.want) {
				t.Errorf("run() = %v; want an error starting with %q", err, tt.want)
			}
		})
	}
}

// Ctrl-C or SIGTERM ends run cleanly, and the config reaches the tunnel:
// host_url is where it connects and local is where it listens.
func TestRunSshUntilSignal(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("a process cannot send itself a signal on Windows")
	}
	for _, sig := range []os.Signal{os.Interrupt, syscall.SIGTERM} {
		t.Run(sig.String(), func(t *testing.T) {
			// Stands for the bastion: it takes the connection and stays silent, so run waits there.
			bastion, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer bastion.Close()
			free, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			local := free.Addr().String()
			free.Close()

			t.Chdir(t.TempDir())
			config := fmt.Sprintf(`client: {"tunnel_type": "ssh", "ssh": {"host_url": %q, "auth_method": "password"}, "bindings": [{"local": %q, "remote": "127.0.0.1:1"}]}`, bastion.Addr(), local)
			for name, content := range map[string]string{"tunnel_config.yml": config, "auth_secret": "x"} {
				if err := os.WriteFile(name, []byte(content), 0600); err != nil {
					t.Fatal(err)
				}
			}
			done := make(chan error, 1)
			go func() { done <- run() }()

			bastion.(*net.TCPListener).SetDeadline(time.Now().Add(10 * time.Second))
			conn, err := bastion.Accept()
			if err != nil {
				t.Fatalf("run did not connect to host_url: %v", err)
			}
			defer conn.Close()
			// run now waits for the bastion to answer, with local open.
			if listened, err := net.Dial("tcp", local); err != nil {
				t.Errorf("local is not listened on: %v", err)
			} else {
				listened.Close()
			}

			// Should run not handle the signal, it must fail this test, not kill the test process.
			guard := make(chan os.Signal, 1)
			signal.Notify(guard, sig)
			defer signal.Stop(guard)
			self, _ := os.FindProcess(os.Getpid())
			self.Signal(sig)
			select {
			case err := <-done:
				if err != nil {
					t.Errorf("run after the signal = %v; want nil", err)
				}
			case <-time.After(10 * time.Second):
				t.Fatal("run did not return within 10s of the signal")
			}
		})
	}
}

// keygen leaves the key pair of the configured tunnel type in the running
// directory, and never replaces a file that is already there.
func TestKeygen(t *testing.T) {
	savedTunnelConfig := tunnelConfig
	t.Cleanup(func() { tunnelConfig = savedTunnelConfig })

	read := func(t *testing.T, name string) string {
		t.Helper()
		content, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		return string(content)
	}
	tests := []struct {
		name   string
		config string
		public string // how auth_secret.pub must start
	}{
		{"ssh", `client: {"tunnel_type": "ssh", "ssh": {"auth_method": "key"}}`, "ssh-ed25519 "},
		{"wireguard", `client: {"tunnel_type": "wireguard"}`, "nodekey:"},
	}
	for _, tt := range tests {
		for _, where := range []string{"config in the running directory", "config embedded"} {
			t.Run(tt.name+", "+where, func(t *testing.T) {
				t.Chdir(t.TempDir())
				tunnelConfig = ""
				if where == "config embedded" {
					tunnelConfig = tt.config
				} else if err := os.WriteFile("tunnel_config.yml", []byte(tt.config), 0600); err != nil {
					t.Fatal(err)
				}

				if err := keygen(); err != nil {
					t.Fatalf("keygen() = %v; want nil", err)
				}
				private, public := read(t, "auth_secret"), read(t, "auth_secret.pub")
				if private == "" || !strings.HasPrefix(public, tt.public) {
					t.Errorf("auth_secret holds %d bytes and auth_secret.pub %q; want a private key and a public key starting with %q", len(private), public, tt.public)
				}
				if info, err := os.Stat("auth_secret"); err != nil {
					t.Error(err)
				} else if runtime.GOOS != "windows" && info.Mode().Perm() != 0600 {
					t.Errorf("auth_secret has mode %o; want 600", info.Mode().Perm())
				}
				if tt.name == "ssh" {
					// run gets as far as the bindings: it could read the key.
					if err := run(); err == nil || err.Error() != "tunnel_config.yml has no bindings" {
						t.Errorf("run() with the new key = %v; want it to fail on the missing bindings only", err)
					}
				}

				if err := keygen(); err == nil || !strings.HasPrefix(err.Error(), "auth_secret already exists") {
					t.Errorf("second keygen() = %v; want a refusal that names auth_secret", err)
				}
				if read(t, "auth_secret") != private || read(t, "auth_secret.pub") != public {
					t.Error("the second keygen changed the key")
				}

				// The user removed only the file the refusal named: the public
				// key left behind must not get a private key that is not its own.
				if err := os.Remove("auth_secret"); err != nil {
					t.Fatal(err)
				}
				if err := keygen(); err == nil || !strings.HasPrefix(err.Error(), "auth_secret.pub already exists") {
					t.Errorf("keygen() next to a public key = %v; want a refusal that names auth_secret.pub", err)
				}
				if _, err := os.Lstat("auth_secret"); err == nil {
					t.Error("keygen created auth_secret next to a public key that is not its own")
				}
				if read(t, "auth_secret.pub") != public {
					t.Error("keygen changed the public key that was there")
				}
			})
		}
	}
}

func TestKeygenRefusals(t *testing.T) {
	savedTunnelConfig := tunnelConfig
	t.Cleanup(func() { tunnelConfig = savedTunnelConfig })
	tunnelConfig = ""

	absent := func(t *testing.T, names ...string) {
		t.Helper()
		for _, name := range names {
			if _, err := os.Lstat(name); err == nil {
				t.Errorf("%s was created", name)
			}
		}
	}
	tests := []struct {
		name   string
		config string // content of tunnel_config.yml; no file when empty
		want   string // how the error must start
	}{
		{"no config", "", "Failed to get tunnel configuration: tunnel_config.yml is not present in running directory nor embedded in binary"},
		{"config is not yaml", "{", "Failed to get tunnel configuration: "},
		{"no tunnel_type", "client: {}", `tunnel_type in tunnel_config.yml must be "ssh" or "wireguard"`},
		{"unknown tunnel_type", `client: {"tunnel_type": "vpn"}`, `tunnel_type in tunnel_config.yml must be "ssh" or "wireguard"`},
		{"ssh without auth_method", `client: {"tunnel_type": "ssh"}`, `ssh.auth_method in tunnel_config.yml must be "key" to create a key`},
		{"ssh with a password", `client: {"tunnel_type": "ssh", "ssh": {"auth_method": "password"}}`, `ssh.auth_method in tunnel_config.yml must be "key" to create a key`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Chdir(t.TempDir())
			if tt.config != "" {
				if err := os.WriteFile("tunnel_config.yml", []byte(tt.config), 0600); err != nil {
					t.Fatal(err)
				}
			}
			if err := keygen(); err == nil || !strings.HasPrefix(err.Error(), tt.want) {
				t.Errorf("keygen() = %v; want an error starting with %q", err, tt.want)
			}
			absent(t, "auth_secret", "auth_secret.pub")
		})
	}

	// A link named auth_secret counts as a file wherever it points: no key is written through it.
	t.Run("auth_secret is a link to nothing", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("making a link takes a privilege on Windows")
		}
		t.Chdir(t.TempDir())
		if err := os.WriteFile("tunnel_config.yml", []byte(`client: {"tunnel_type": "wireguard"}`), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("elsewhere", "auth_secret"); err != nil {
			t.Fatal(err)
		}
		if err := keygen(); err == nil || !strings.HasPrefix(err.Error(), "auth_secret already exists") {
			t.Errorf("keygen() = %v; want a refusal that names auth_secret", err)
		}
		absent(t, "elsewhere", "auth_secret.pub")
	})
}
