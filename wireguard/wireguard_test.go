package wireguard

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tailscale/tailcat"
	"tailscale.com/envknob"
	"tailscale.com/net/netcheck"
	"tailscale.com/syncs"
	"tailscale.com/tailcfg"
	"tailscale.com/tstest/integration"
	"tailscale.com/types/key"
	"tailscale.com/types/logger"
	"tailscale.com/wgengine/filter"
)

// TestMain keeps the tests off the real network, as the library's own
// TestMain does: the relay test helper links features that probe the
// default gateway and look for captive portals.
func TestMain(m *testing.M) {
	envknob.Setenv("IN_TS_TEST", "true")
	netcheck.HookStartCaptivePortalDetection.SetForTest(func(context.Context, *netcheck.Client, *tailcfg.DERPMap, tailcfg.DERPRegionID, func(bool)) (<-chan struct{}, func()) {
		return syncs.ClosedChan(), func() {}
	})
	os.Exit(m.Run())
}

// startServer runs a relay on loopback and a server on it (see startServerOn).
func startServer(t *testing.T, allow *tailcat.KeySet) *tailcat.Server {
	t.Helper()
	dm := integration.RunDERPAndSTUN(t, logger.Discard, "127.0.0.1")
	return startServerOn(t, dm.Regions[1], key.NewNode(), tailcat.NewPresharedKey(), allow)
}

// startServerOn runs a server that admits only the keys in allow. Its
// port 8080 answers "Hello from port 8080\n", its port 8081 sends back
// what it receives; every ip:port reached through it answers
// "Hello from relay\n". The same region and keys give the same address.
func startServerOn(t *testing.T, region *tailcfg.DERPRegion, serverKey key.NodePrivate, psk tailcat.PresharedKey, allow *tailcat.KeySet) *tailcat.Server {
	t.Helper()
	s := &tailcat.Server{
		Key:          serverKey,
		PresharedKey: psk,
		Logf:         logger.Discard,
		Region:       region,
		AllowClient:  allow.Contains,
		OnTCP: func(port uint16) func(net.Conn) {
			switch port {
			case 8080:
				return func(c net.Conn) {
					io.WriteString(c, "Hello from port 8080\n")
					c.Close()
				}
			case 8081:
				return func(c net.Conn) {
					io.Copy(c, c)
					c.Close()
				}
			}
			return nil
		},
		OnTCPForward: func(netip.AddrPort) func(net.Conn) {
			return func(c net.Conn) {
				io.WriteString(c, "Hello from relay\n")
				c.Close()
			}
		},
	}
	if err := s.Start(); err != nil {
		t.Fatalf("server start: %v", err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

// newKey returns a key file as auth_secret holds it, and its public key,
// read from the line auth_secret.pub holds the way a server reads its list.
func newKey(t *testing.T) ([]byte, key.NodePublic) {
	t.Helper()
	private, publicLine, err := NewKey()
	if err != nil {
		t.Fatal(err)
	}
	var public key.NodePublic
	if err := public.UnmarshalText(bytes.TrimSpace(publicLine)); err != nil {
		t.Fatalf("public key %q is not one a server can list: %v", publicLine, err)
	}
	return private, public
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

// offlineAddr returns a well-formed server address that reaches nothing.
func offlineAddr() []byte {
	pk := tailcat.NewPrivateKey()
	pk.Public.RegionID = 1
	return []byte(pk.Public.Addr())
}

// start runs f in the background and returns the channel Run's result arrives on.
func start(ctx context.Context, f *Forwarder) <-chan error {
	done := make(chan error, 1)
	go func() { done <- f.Run(ctx) }()
	return done
}

// wait returns Run's result, or fails the test if it does not arrive in time.
func wait(t *testing.T, done <-chan error, limit time.Duration) error {
	t.Helper()
	select {
	case err := <-done:
		return err
	case <-time.After(limit):
		t.Fatalf("Run did not return within %v", limit)
		return nil
	}
}

// dialLocal connects to a local binding, waiting for it to listen.
func dialLocal(t *testing.T, addr string) net.Conn {
	t.Helper()
	for deadline := time.Now().Add(20 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		conn, err := net.Dial("tcp", addr)
		if err == nil {
			return conn
		}
		if time.Now().After(deadline) {
			t.Fatalf("dial %s: %v", addr, err)
		}
	}
}

// readThrough connects to a local binding and returns everything the far end sends.
func readThrough(t *testing.T, addr string) string {
	t.Helper()
	conn := dialLocal(t, addr)
	defer conn.Close()
	conn.SetReadDeadline(time.Now().Add(30 * time.Second))
	got, _ := io.ReadAll(conn)
	return string(got)
}

// output collects what the forwarder prints.
type output struct {
	mu   sync.Mutex
	text strings.Builder
}

func (o *output) Write(p []byte) (int, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.text.Write(p)
}

func (o *output) String() string {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.text.String()
}

// leaks reports whether text shows the library's name to the user.
func leaks(text string) bool {
	return strings.Contains(strings.ToLower(text), "tailcat")
}

func TestParseRemote(t *testing.T) {
	good := map[string]remote{
		"10.0.0.5:5432":     {addrPort: netip.MustParseAddrPort("10.0.0.5:5432")},
		"[2001:db8::1]:443": {addrPort: netip.MustParseAddrPort("[2001:db8::1]:443")},
		"8080":              {port: 8080},
		"65535":             {port: 65535},
	}
	for in, want := range good {
		got, err := parseRemote(in)
		if err != nil || got != want {
			t.Errorf("parseRemote(%q) = %+v, %v; want %+v", in, got, err, want)
		}
	}

	bad := []string{"", "0", "65536", "10.0.0.5:0", "localhost:5432", "10.0.0.5", " 8080", "abc"}
	for _, in := range bad {
		if got, err := parseRemote(in); err == nil {
			t.Errorf("parseRemote(%q) = %+v; want an error", in, got)
		}
	}
}

func TestParseKey(t *testing.T) {
	pk := tailcat.NewPrivateKey()
	// What upstream's key tool writes to disk.
	data, err := json.MarshalIndent(pk, "", "\t")
	if err != nil {
		t.Fatal(err)
	}
	got, err := parseKey(data)
	if err != nil {
		t.Fatalf("parseKey of a generated key file: %v", err)
	}
	if got.Public() != pk.Private.Public() {
		t.Errorf("parseKey public key = %v; want %v", got.Public(), pk.Private.Public())
	}

	for _, in := range []string{"", "not json", "{}"} {
		_, err := parseKey([]byte(in))
		if err == nil {
			t.Errorf("parseKey(%q): want an error", in)
			continue
		}
		if leaks(err.Error()) {
			t.Errorf("parseKey(%q) error shows the library's name: %v", in, err)
		}
	}
}

func TestNewKey(t *testing.T) {
	private, public, err := NewKey()
	if err != nil {
		t.Fatal(err)
	}
	got, err := parseKey(private)
	if err != nil {
		t.Fatalf("parseKey of the private key: %v", err)
	}
	if want := got.Public().String() + "\n"; string(public) != want {
		t.Errorf("public key = %q; want %q", public, want)
	}
	if leaks(string(private) + string(public)) {
		t.Errorf("the key files show the library's name:\n%s\n%s", private, public)
	}
}

func TestClean(t *testing.T) {
	if got := clean(errors.New("connection refused")); got != "connection refused" {
		t.Errorf("clean kept %q; want the error's own text", got)
	}
	got := clean(errors.New("legacy Tailcat address lacks a key"))
	if got == "" || leaks(got) {
		t.Errorf("clean = %q; want a text without the library's name", got)
	}
}

func TestNewValidation(t *testing.T) {
	authSecret, _ := newKey(t)
	good := []Binding{{Local: "127.0.0.1:1", Remote: "80"}}
	tests := []struct {
		name       string
		hostSecret []byte
		authSecret []byte
		bindings   []Binding
		want       []string // texts the error must contain
	}{
		{"empty address", []byte(" \n"), authSecret, good, []string{"host_secret"}},
		{"garbage address", []byte("garbage"), authSecret, good, []string{"host_secret"}},
		{"no bindings", offlineAddr(), authSecret, nil, []string{"bindings"}},
		{"bad remote", offlineAddr(), authSecret, []Binding{{Local: "127.0.0.1:1", Remote: "localhost:80"}}, []string{"127.0.0.1:1", "localhost:80"}},
		{"empty key", offlineAddr(), []byte(""), good, []string{"auth_secret"}},
		// A misspelt "local" key reaches us as an empty string, which would listen on every interface.
		{"no local", offlineAddr(), authSecret, []Binding{{Local: "", Remote: "80"}}, []string{"local"}},
		{"local without ip", offlineAddr(), authSecret, []Binding{{Local: "5432", Remote: "80"}}, []string{"local", "5432"}},
	}
	for _, tt := range tests {
		_, err := New(tt.hostSecret, tt.authSecret, tt.bindings)
		if err == nil {
			t.Errorf("%s: New returned no error", tt.name)
			continue
		}
		for _, want := range tt.want {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("%s: error %q does not contain %q", tt.name, err, want)
			}
		}
		if leaks(err.Error()) {
			t.Errorf("%s: error shows the library's name: %v", tt.name, err)
		}
	}

	if _, err := New(offlineAddr(), authSecret, good); err != nil {
		t.Errorf("New with valid input: %v", err)
	}
}

// Packages below the library write to the standard logger, not to the client's.
func TestNewSilencesStandardLogger(t *testing.T) {
	var seen output
	log.SetOutput(&seen)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })

	authSecret, _ := newKey(t)
	if _, err := New(offlineAddr(), authSecret, []Binding{{Local: "127.0.0.1:1", Remote: "80"}}); err != nil {
		t.Fatal(err)
	}
	log.Print("a line from a dependency")
	if got := seen.String(); got != "" {
		t.Errorf("the standard logger still prints: %q", got)
	}
}

func TestRunPortInUse(t *testing.T) {
	held, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()
	addr := held.Addr().String()

	authSecret, _ := newKey(t)
	f, err := New(offlineAddr(), authSecret, []Binding{{Local: freeAddr(t), Remote: "80"}, {Local: addr, Remote: "80"}})
	if err != nil {
		t.Fatal(err)
	}
	err = wait(t, start(context.Background(), f), 2*time.Second)
	if err == nil || !strings.Contains(err.Error(), addr) {
		t.Errorf("Run = %v; want an error naming %s", err, addr)
	}
}

func TestForward(t *testing.T) {
	var allow tailcat.KeySet
	s := startServer(t, &allow)
	authSecret, public := newKey(t)
	allow.Add(public)

	viaPort, viaIP := freeAddr(t), freeAddr(t)
	// A file saved by an editor: stray space, Windows line ending.
	f, err := New([]byte(" "+string(s.TailcatAddr())+"\r\n"), authSecret, []Binding{
		{Local: viaPort, Remote: "8080"},
		{Local: viaIP, Remote: "192.0.2.1:123"},
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := start(ctx, f)

	if got, want := readThrough(t, viaPort), "Hello from port 8080\n"; got != want {
		t.Errorf("through a server port: got %q; want %q", got, want)
	}
	if got, want := readThrough(t, viaIP), "Hello from relay\n"; got != want {
		t.Errorf("through an ip:port: got %q; want %q", got, want)
	}

	cancel()
	if err := wait(t, done, 10*time.Second); err != nil {
		t.Errorf("Run after cancel = %v; want nil", err)
	}
}

// A dial that the remote leaves unanswered ends after the dial timeout and
// does not end Run.
func TestDialFailureKeepsRunning(t *testing.T) {
	var allow tailcat.KeySet
	authSecret, public := newKey(t)
	allow.Add(public)
	dm := integration.RunDERPAndSTUN(t, logger.Discard, "127.0.0.1")
	s := &tailcat.Server{
		Key:         key.NewNode(),
		Logf:        logger.Discard,
		Region:      dm.Regions[1],
		AllowClient: allow.Contains,
		// The server drops what is sent to its ports below 10 without a word.
		ServedTCPPorts: []filter.PortRange{{First: 10, Last: 65535}},
	}
	if err := s.Start(); err != nil {
		t.Fatalf("server start: %v", err)
	}
	t.Cleanup(func() { s.Close() })

	local := freeAddr(t)
	f, err := New([]byte(s.TailcatAddr()), authSecret, []Binding{{Local: local, Remote: "9"}})
	if err != nil {
		t.Fatal(err)
	}
	f.dialTimeout = 2 * time.Second
	var printed output
	f.out = &printed
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := start(ctx, f)

	began := time.Now()
	if got := readThrough(t, local); got != "" {
		t.Errorf("through a port that stays silent: got %q; want nothing", got)
	}
	if took := time.Since(began); took > 10*time.Second {
		t.Errorf("the local connection stayed open for %v after the dial failed", took)
	}
	select {
	case err := <-done:
		t.Errorf("Run returned %v after one failed dial; want it to keep running", err)
	case <-time.After(2500 * time.Millisecond):
	}
	if got := printed.String(); strings.Count(got, "Backend dial error: remote 9: ") != 1 || leaks(got) {
		t.Errorf("printed %q; want one line starting with %q", got, "Backend dial error: remote 9: ")
	}
}

// Run keeps an eye on the server. An answer to its quick look tells it the
// path of the tunnel, which it says once, and that the server is there. With
// no answer to the quick look, as on a slow link that is busy, a connection
// attempt per round settles it: the server's refusal counts as an answer.
func TestServerWatched(t *testing.T) {
	var allow tailcat.KeySet
	dm := integration.RunDERPAndSTUN(t, logger.Discard, "127.0.0.1")
	var attempts atomic.Int32
	s := &tailcat.Server{
		Key:         key.NewNode(),
		Logf:        logger.Discard,
		Region:      dm.Regions[1],
		AllowClient: allow.Contains,
		OnTCP: func(uint16) func(net.Conn) {
			attempts.Add(1)
			return nil // refused
		},
	}
	if err := s.Start(); err != nil {
		t.Fatalf("server start: %v", err)
	}
	t.Cleanup(func() { s.Close() })

	// watched runs a forwarder for a few rounds, checks that it first printed its
	// binding, and returns it with what it printed after that.
	watched := func(t *testing.T, lookTimeout time.Duration) (*Forwarder, string) {
		authSecret, public := newKey(t)
		allow.Add(public)
		local := freeAddr(t)
		f, err := New([]byte(s.TailcatAddr()), authSecret, []Binding{{Local: local, Remote: "8080"}})
		if err != nil {
			t.Fatal(err)
		}
		f.dialTimeout = 2 * time.Second
		if lookTimeout != 0 {
			f.lookTimeout = lookTimeout
		}
		var printed output
		f.out = &printed
		ctx, cancel := context.WithCancel(context.Background())
		t.Cleanup(cancel)
		attempts.Store(0)
		select {
		case err := <-start(ctx, f):
			t.Fatalf("Run returned %v; want it to keep running", err)
		case <-time.After(3500 * time.Millisecond):
		}
		forwarding := "forwarding " + local + " -> remote 8080\n"
		if got := printed.String(); !strings.HasPrefix(got, forwarding) {
			t.Errorf("printed %q; want it to start with %q", got, forwarding)
		}
		return f, strings.TrimPrefix(printed.String(), forwarding)
	}

	t.Run("quick look answered", func(t *testing.T) {
		f, printed := watched(t, 0)
		if want := "Path to the server: direct\n"; printed != want {
			t.Errorf("printed %q; want %q, once", printed, want)
		}
		if n := attempts.Load(); n != 0 {
			t.Errorf("the server saw %d connection attempts; want none while it answers the quick look", n)
		}
		if !f.answers(context.Background()) || attempts.Load() != 1 {
			t.Errorf("a connection attempt that the server refuses (it saw %d) must count as an answer", attempts.Load())
		}
	})

	t.Run("quick look unanswered", func(t *testing.T) {
		_, printed := watched(t, time.Nanosecond)
		if printed != "" {
			t.Errorf("printed %q; want nothing: the path is not known", printed)
		}
		// One round when Run starts, then one per half dial timeout.
		if n := attempts.Load(); n < 3 || n > 8 {
			t.Errorf("the server saw %d connection attempts; want one per second", n)
		}
	})
}

// A server that stops, or that restarts and so has forgotten the client,
// ends Run with an error, and with it the connections being forwarded.
func TestServerLost(t *testing.T) {
	for _, restarts := range []bool{false, true} {
		name := "stopped"
		if restarts {
			name = "restarted"
		}
		t.Run(name, func(t *testing.T) {
			dm := integration.RunDERPAndSTUN(t, logger.Discard, "127.0.0.1")
			serverKey, psk := key.NewNode(), tailcat.NewPresharedKey()
			var allow tailcat.KeySet
			authSecret, public := newKey(t)
			allow.Add(public)
			s := startServerOn(t, dm.Regions[1], serverKey, psk, &allow)

			local := freeAddr(t)
			f, err := New([]byte(s.TailcatAddr()), authSecret, []Binding{{Local: local, Remote: "8081"}})
			if err != nil {
				t.Fatal(err)
			}
			f.dialTimeout, f.lookTimeout = 2*time.Second, 2*time.Second
			var printed output
			f.out = &printed
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			done := start(ctx, f)

			// A connection in use that, from here on, only waits for data.
			conn := dialLocal(t, local)
			defer conn.Close()
			conn.SetDeadline(time.Now().Add(30 * time.Second))
			io.WriteString(conn, "x")
			if _, err := io.ReadFull(conn, make([]byte, 1)); err != nil {
				t.Fatalf("through the tunnel: %v", err)
			}

			s.Close()
			stopped := time.Now()
			if restarts {
				startServerOn(t, dm.Regions[1], serverKey, psk, &allow)
			}
			// A connection attempt made once the connection attempt that will
			// settle it has begun: it is still waiting for the server when Run gives up.
			time.Sleep(time.Until(stopped.Add(3500 * time.Millisecond)))
			waiting := dialLocal(t, local)
			defer waiting.Close()

			err = wait(t, done, 15*time.Second)
			if want := "Tunnel listen err: connection to the server lost: no answer for 2s"; err == nil || err.Error() != want {
				t.Fatalf("Run = %v; want %q", err, want)
			}
			if _, err := conn.Read(make([]byte, 1)); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
				t.Errorf("the forwarded connection is still open after Run returned (read: %v)", err)
			}
			waiting.SetReadDeadline(time.Now().Add(10 * time.Second))
			waiting.Read(make([]byte, 1)) // returns once the attempt has been given up
			if got := printed.String(); strings.Contains(got, "Backend dial error") {
				t.Errorf("printed %q; want no dial error: Run itself cut the waiting attempt short", got)
			}
		})
	}
}

// When Run ends, the server is told that the connections still open are
// over: left alone, it would keep them until its own timeouts.
func TestServerToldWhenRunEnds(t *testing.T) {
	var allow tailcat.KeySet
	authSecret, public := newKey(t)
	allow.Add(public)
	dm := integration.RunDERPAndSTUN(t, logger.Discard, "127.0.0.1")
	over := make(chan struct{})
	s := &tailcat.Server{
		Key:         key.NewNode(),
		Logf:        logger.Discard,
		Region:      dm.Regions[1],
		AllowClient: allow.Contains,
		OnTCP: func(port uint16) func(net.Conn) {
			if port != 8081 {
				return nil
			}
			return func(c net.Conn) {
				io.Copy(c, c) // returns once the server sees the connection end
				c.Close()
				close(over)
			}
		},
	}
	if err := s.Start(); err != nil {
		t.Fatalf("server start: %v", err)
	}
	t.Cleanup(func() { s.Close() })

	local := freeAddr(t)
	f, err := New([]byte(s.TailcatAddr()), authSecret, []Binding{{Local: local, Remote: "8081"}})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := start(ctx, f)

	conn := dialLocal(t, local)
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(30 * time.Second))
	io.WriteString(conn, "x")
	if _, err := io.ReadFull(conn, make([]byte, 1)); err != nil {
		t.Fatalf("through the tunnel: %v", err)
	}

	cancel()
	if err := wait(t, done, 10*time.Second); err != nil {
		t.Errorf("Run after cancel = %v; want nil", err)
	}
	select {
	case <-over:
	case <-time.After(5 * time.Second):
		t.Error("the server still holds the connection 5s after Run ended")
	}
}

func TestKeyNotAllowed(t *testing.T) {
	var allow tailcat.KeySet // admits nobody
	s := startServer(t, &allow)
	authSecret, public := newKey(t)

	f, err := New([]byte(s.TailcatAddr()), authSecret, []Binding{{Local: freeAddr(t), Remote: "8080"}})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	err = wait(t, start(ctx, f), 15*time.Second)
	if err == nil {
		t.Fatal("Run returned nil for a key the server does not know")
	}
	if !strings.Contains(err.Error(), public.String()) {
		t.Errorf("error %q does not show the public key %s", err, public)
	}
	if leaks(err.Error()) {
		t.Errorf("error shows the library's name: %v", err)
	}
}

func TestCancelDuringStartupCheck(t *testing.T) {
	var allow tailcat.KeySet // admits nobody, so the startup check keeps waiting
	s := startServer(t, &allow)
	authSecret, _ := newKey(t)

	f, err := New([]byte(s.TailcatAddr()), authSecret, []Binding{{Local: freeAddr(t), Remote: "8080"}})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := start(ctx, f)
	time.Sleep(300 * time.Millisecond)
	cancel()
	if err := wait(t, done, 5*time.Second); err != nil {
		t.Errorf("Run after cancel = %v; want nil", err)
	}
}
