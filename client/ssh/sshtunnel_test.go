package ssh

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// bastion is an ssh server on loopback. It lets in the user "user" with
// the password "secret" or with key, and opens the connections it is asked for.
type bastion struct {
	addr        string
	fingerprint string       // of the host key
	key         []byte       // the user's private key, as auth_secret holds it
	silent      *atomic.Bool // once set, the bastion answers no request any more
}

func startBastion(t *testing.T) bastion {
	t.Helper()
	_, hostKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	host, err := ssh.NewSignerFromKey(hostKey)
	if err != nil {
		t.Fatal(err)
	}
	keyFile, publicLine, err := NewKey()
	if err != nil {
		t.Fatal(err)
	}
	// What becomes of auth_secret.pub: a line in the authorized_keys of the bastion.
	allowed, _, _, _, err := ssh.ParseAuthorizedKey(publicLine)
	if err != nil {
		t.Fatalf("public key %q is not an authorized_keys line: %v", publicLine, err)
	}

	config := &ssh.ServerConfig{
		PasswordCallback: func(c ssh.ConnMetadata, password []byte) (*ssh.Permissions, error) {
			if c.User() != "user" || string(password) != "secret" {
				return nil, errors.New("wrong user or password")
			}
			return nil, nil
		},
		PublicKeyCallback: func(c ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if c.User() != "user" || !bytes.Equal(key.Marshal(), allowed.Marshal()) {
				return nil, errors.New("wrong user or key")
			}
			return nil, nil
		},
	}
	config.AddHostKey(host)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	silent := new(atomic.Bool)
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go serveBastion(conn, config, silent)
		}
	}()
	return bastion{ln.Addr().String(), ssh.FingerprintSHA256(host.PublicKey()), keyFile, silent}
}

// serveBastion connects every channel a client opens to the target the
// client names (direct-tcpip, RFC 4254 section 7.2).
func serveBastion(conn net.Conn, config *ssh.ServerConfig, silent *atomic.Bool) {
	_, channels, requests, err := ssh.NewServerConn(conn, config)
	if err != nil {
		return
	}
	go func() {
		for request := range requests {
			if !silent.Load() {
				request.Reply(false, nil)
			}
		}
	}()
	for newChannel := range channels {
		var target struct {
			Host       string
			Port       uint32
			OriginHost string
			OriginPort uint32
		}
		if err := ssh.Unmarshal(newChannel.ExtraData(), &target); err != nil {
			newChannel.Reject(ssh.UnknownChannelType, err.Error())
			continue
		}
		backend, err := net.Dial("tcp", net.JoinHostPort(target.Host, strconv.Itoa(int(target.Port))))
		if err != nil {
			newChannel.Reject(ssh.ConnectionFailed, err.Error())
			continue
		}
		channel, channelRequests, err := newChannel.Accept()
		if err != nil {
			backend.Close()
			continue
		}
		go ssh.DiscardRequests(channelRequests)
		go func() {
			io.Copy(channel, backend)
			channel.Close()
		}()
		go func() {
			io.Copy(backend, channel)
			backend.Close()
		}()
	}
}

// startService runs a private service on loopback that sends greeting and hangs up.
func startService(t *testing.T, greeting string) string {
	t.Helper()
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
			io.WriteString(conn, greeting)
			conn.Close()
		}
	}()
	return ln.Addr().String()
}

// startSilentServer listens on loopback, takes every connection and never
// answers. It returns its address and a channel that tells of each connection taken.
func startSilentServer(t *testing.T) (addr string, connected <-chan struct{}) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	took := make(chan struct{}, 1)
	go func() {
		// Held until the end of the test: a connection that is dropped gets closed, and that is an answer.
		var held []net.Conn
		for {
			conn, err := ln.Accept()
			if err != nil {
				for _, conn := range held {
					conn.Close()
				}
				return
			}
			held = append(held, conn)
			took <- struct{}{}
		}
	}()
	return ln.Addr().String(), took
}

// freeAddr returns a loopback address nothing listens on.
func freeAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().String()
}

// binding is one local address and the remote it is forwarded to.
type binding struct{ local, remote string }

// newManager returns the tunnels through b for bindings, set up the way main does.
func newManager(t *testing.T, b bastion, authType string, authSecret []byte, fingerprint string, bindings ...binding) *SshTunnelsManager {
	t.Helper()
	authMethod, err := GetAuthMethod(authSecret, authType)
	if err != nil {
		t.Fatal(err)
	}
	config := GetAuthSshConfigs("user", authMethod, fingerprint)
	manager := &SshTunnelsManager{}
	for _, binding := range bindings {
		manager.Tunnels = append(manager.Tunnels, &SshTunnel{
			Config:           config,
			LocalFrontendUrl: binding.local,
			SshServerUrl:     b.addr,
			RemoteBackendUrl: binding.remote,
		})
	}
	return manager
}

// start runs manager in the background. It returns the function that stops
// it and the channel Launch's result arrives on.
func start(t *testing.T, manager *SshTunnelsManager) (stop func(), done <-chan error) {
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	result := make(chan error, 1)
	go func() { result <- manager.Launch(ctx) }()
	return cancel, result
}

// wait returns Launch's result, or fails the test if it does not arrive in time.
func wait(t *testing.T, done <-chan error) error {
	t.Helper()
	select {
	case err := <-done:
		return err
	case <-time.After(10 * time.Second):
		t.Fatal("Launch did not return within 10s")
		return nil
	}
}

// readThrough connects to a local binding and returns everything the far end sends.
func readThrough(t *testing.T, addr string) string {
	t.Helper()
	var conn net.Conn
	var err error
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		if conn, err = net.Dial("tcp", addr); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("dial %s: %v", addr, err)
		}
	}
	defer conn.Close()
	conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	got, _ := io.ReadAll(conn)
	return string(got)
}

func TestForward(t *testing.T) {
	b := startBastion(t)
	first, second := startService(t, "Hello from the first service\n"), startService(t, "Hello from the second service\n")
	// The password file ends with a newline, the way editors save it (here a Windows one).
	for authType, authSecret := range map[string][]byte{"key": b.key, "password": []byte("secret\r\n")} {
		toFirst, toSecond := freeAddr(t), freeAddr(t)
		stop, done := start(t, newManager(t, b, authType, authSecret, b.fingerprint, binding{toFirst, first}, binding{toSecond, second}))

		if got, want := readThrough(t, toFirst), "Hello from the first service\n"; got != want {
			t.Errorf("auth by %s: got %q; want %q", authType, got, want)
		}
		if got, want := readThrough(t, toSecond), "Hello from the second service\n"; got != want {
			t.Errorf("auth by %s: got %q; want %q", authType, got, want)
		}
		stop()
		if err := wait(t, done); err != nil {
			t.Errorf("auth by %s: Launch after stop = %v; want nil", authType, err)
		}
	}
}

func TestInitFailures(t *testing.T) {
	b := startBastion(t)
	held, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()
	inUse := held.Addr().String()

	tests := []struct {
		name        string
		password    string
		fingerprint string
		local       string
		want        string // text the error must contain
	}{
		{"wrong password", "not the password", b.fingerprint, freeAddr(t), "unable to authenticate"},
		{"host key mismatch", "secret", "SHA256:other", freeAddr(t), "Server " + b.fingerprint + " fingerprint did not match expected SHA256:other fingerprint"},
		{"local port in use", "secret", b.fingerprint, inUse, inUse},
	}
	for _, tt := range tests {
		_, done := start(t, newManager(t, b, "password", []byte(tt.password), tt.fingerprint, binding{tt.local, "127.0.0.1:1"}))
		err := wait(t, done)
		if err == nil || !strings.HasPrefix(err.Error(), "Tunnel init err: ") || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("%s: Launch = %v; want an error starting with %q and containing %q", tt.name, err, "Tunnel init err: ", tt.want)
		}
	}
}

func TestGetAuthMethodRejectsMalformedKey(t *testing.T) {
	if _, err := GetAuthMethod([]byte("not a key"), "key"); err == nil {
		t.Error("GetAuthMethod accepted a malformed key")
	}
}

// The public key is what the administrator receives: one authorized_keys line of an ed25519 key.
func TestNewKey(t *testing.T) {
	private, public, err := NewKey()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(public), "ssh-ed25519 ") || strings.Count(string(public), "\n") != 1 || !strings.HasSuffix(string(public), "\n") {
		t.Errorf("public key = %q; want one ssh-ed25519 line", public)
	}
	if _, err := GetAuthMethod(private, "key"); err != nil {
		t.Errorf("GetAuthMethod of the private key: %v", err)
	}
	// The format of OpenSSH's own key files: the tunnel tests log in with this key.
	if !bytes.HasPrefix(private, []byte("-----BEGIN OPENSSH PRIVATE KEY-----\n")) {
		t.Errorf("private key starts with %.40q; want the OpenSSH format", private)
	}
	if again, _, _ := NewKey(); bytes.Equal(again, private) {
		t.Error("two calls returned the same private key")
	}
}

func TestDialFailureClosesLocalConnection(t *testing.T) {
	b := startBastion(t)
	local, remote := freeAddr(t), freeAddr(t)
	// Nothing listens behind the remote yet.
	stop, done := start(t, newManager(t, b, "password", []byte("secret"), b.fingerprint, binding{local, remote}))

	began := time.Now()
	if got := readThrough(t, local); got != "" {
		t.Errorf("with nothing behind the remote: got %q; want nothing", got)
	}
	if took := time.Since(began); took > 5*time.Second {
		t.Errorf("the local connection stayed open for %v after the dial failed", took)
	}

	// The tunnel is still up: once the service listens, the next connection goes through.
	service, err := net.Listen("tcp", remote)
	if err != nil {
		t.Fatal(err)
	}
	defer service.Close()
	go func() {
		if conn, err := service.Accept(); err == nil {
			io.WriteString(conn, "Hello from the service\n")
			conn.Close()
		}
	}()
	if got, want := readThrough(t, local), "Hello from the service\n"; got != want {
		t.Errorf("after a failed dial: got %q; want %q", got, want)
	}

	stop()
	if err := wait(t, done); err != nil {
		t.Errorf("Launch after stop = %v; want nil", err)
	}
}

// A tunnel that fails once it is open ends Launch with its error: the other tunnels do not keep it running.
func TestListenFailure(t *testing.T) {
	b := startBastion(t)
	toFirst, toSecond := freeAddr(t), freeAddr(t)
	manager := newManager(t, b, "password", []byte("secret"), b.fingerprint,
		binding{toFirst, startService(t, "first\n")}, binding{toSecond, startService(t, "second\n")})
	_, done := start(t, manager)
	// Both tunnels are open once both forward.
	readThrough(t, toFirst)
	readThrough(t, toSecond)

	manager.Tunnels[0].frontendListener.Close()
	if err := wait(t, done); err == nil || !strings.HasPrefix(err.Error(), "Tunnel listen err: ") {
		t.Errorf("Launch = %v; want an error starting with %q", err, "Tunnel listen err: ")
	}
}

// A tunnel is of no use without its connection to the ssh server: its loss ends Launch with an error.
func TestConnectionLost(t *testing.T) {
	losses := map[string]func(b bastion, tunnel *SshTunnel){
		"closed": func(b bastion, tunnel *SshTunnel) { tunnel.sshConn.Close() },
		// A connection can die without a word (sleep, a change of network): no answer in time counts as lost.
		"silent": func(b bastion, tunnel *SshTunnel) { b.silent.Store(true) },
	}
	for name, lose := range losses {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b := startBastion(t)
			local := freeAddr(t)
			manager := newManager(t, b, "password", []byte("secret"), b.fingerprint, binding{local, startService(t, "Hello\n")})
			manager.Tunnels[0].Config.Timeout = time.Second
			_, done := start(t, manager)
			readThrough(t, local) // the tunnel is open once it forwards

			// Idle is not lost: the tunnel stays up for longer than the server may stay silent.
			select {
			case err := <-done:
				t.Fatalf("Launch = %v before the loss", err)
			case <-time.After(2500 * time.Millisecond):
			}

			lose(b, manager.Tunnels[0])
			if err, want := wait(t, done), "Tunnel listen err: connection to "+b.addr+" lost: "; err == nil || !strings.HasPrefix(err.Error(), want) {
				t.Errorf("Launch = %v; want an error starting with %q", err, want)
			}
		})
	}
}

// Ctrl-C ends the wait for a server that took the connection and stays silent.
func TestCancelDuringHandshake(t *testing.T) {
	addr, connected := startSilentServer(t)
	manager := newManager(t, bastion{addr: addr}, "password", []byte("secret"), "", binding{freeAddr(t), "127.0.0.1:1"})
	stop, done := start(t, manager)
	select {
	case <-connected:
	case err := <-done:
		t.Fatalf("Launch = %v before the server took the connection", err)
	}
	stop()
	if err := wait(t, done); err != nil {
		t.Errorf("Launch after stop = %v; want nil", err)
	}
}

// The timeout of the config also ends the wait for a server that stays silent.
func TestHandshakeTimeout(t *testing.T) {
	addr, _ := startSilentServer(t)
	manager := newManager(t, bastion{addr: addr}, "password", []byte("secret"), "", binding{freeAddr(t), "127.0.0.1:1"})
	manager.Tunnels[0].Config.Timeout = 200 * time.Millisecond
	_, done := start(t, manager)
	if err := wait(t, done); err == nil || !strings.HasPrefix(err.Error(), "Tunnel init err: ") || !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Errorf("Launch = %v; want a timeout error starting with %q", err, "Tunnel init err: ")
	}
}

// Ctrl-C hides only what it caused: a tunnel that cannot open is still reported.
func TestCancelKeepsOtherFailures(t *testing.T) {
	b := startBastion(t)
	held, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()
	manager := newManager(t, b, "password", []byte("secret"), b.fingerprint, binding{held.Addr().String(), "127.0.0.1:1"})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := manager.Launch(ctx); err == nil || !strings.HasPrefix(err.Error(), "Tunnel init err: ") {
		t.Errorf("Launch with a cancelled context and a local port in use = %v; want an error starting with %q", err, "Tunnel init err: ")
	}
}

// A Ctrl-C that comes while the tunnels are still being opened must not be lost.
func TestCancelBeforeTunnelsAreOpen(t *testing.T) {
	b := startBastion(t)
	manager := newManager(t, b, "password", []byte("secret"), b.fingerprint, binding{freeAddr(t), "127.0.0.1:1"})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	done := make(chan error, 1)
	go func() { done <- manager.Launch(ctx) }()
	if err := wait(t, done); err != nil {
		t.Errorf("Launch with a cancelled context = %v; want nil", err)
	}
}
