package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tailscale/tailcat"
	"spedlabs/tunnel"
	"tailscale.com/envknob"
	"tailscale.com/net/netcheck"
	"tailscale.com/syncs"
	"tailscale.com/tailcfg"
	"tailscale.com/tstest/integration"
	"tailscale.com/types/key"
	"tailscale.com/types/logger"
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

// output collects what the server logs.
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

// count returns how many lines of text start with prefix.
func count(text, prefix string) int {
	n := 0
	for line := range strings.Lines(text) {
		if strings.HasPrefix(line, prefix) {
			n++
		}
	}
	return n
}

// relayKey runs a relay on loopback and returns a new server key fixed to it.
func relayKey(t *testing.T) *tailcat.PrivateKey {
	t.Helper()
	dm := integration.RunDERPAndSTUN(t, logger.Discard, "127.0.0.1")
	pk, err := newKey(dm.Regions[1])
	if err != nil {
		t.Fatal(err)
	}
	return pk
}

// offlineKey returns a new server key fixed to a relay that is never reached.
func offlineKey(t *testing.T) *tailcat.PrivateKey {
	t.Helper()
	pk, err := newKey(&tailcfg.DERPRegion{RegionID: 900})
	if err != nil {
		t.Fatal(err)
	}
	return pk
}

// newSide returns the wireguard side of a server with key pk, not started,
// with the rules of a in force, and what it logs.
func newSide(t *testing.T, pk *tailcat.PrivateKey, a Access) (*wireguard, *output) {
	t.Helper()
	out := &output{}
	w := newWireguard(pk, func(format string, args ...any) { fmt.Fprintf(out, format+"\n", args...) })
	rules, _ := newRules(a)
	w.reload(rules)
	return w, out
}

// start starts w's node until the test ends.
func start(t *testing.T, w *wireguard) {
	t.Helper()
	if err := w.node.Start(); err != nil {
		t.Fatalf("server start: %v", err)
	}
	t.Cleanup(func() { w.node.Close() })
}

// user returns a client of the server at addr that holds k, closed when the test ends.
func user(t *testing.T, addr tailcat.Addr, k key.NodePrivate) *tailcat.Client {
	c := &tailcat.Client{Server: addr, Key: k, Logf: logger.Discard}
	t.Cleanup(func() { c.Close() })
	return c
}

// ping registers c with its server, waiting limit at most.
func ping(c *tailcat.Client, limit time.Duration) error {
	ctx, cancel := context.WithTimeout(context.Background(), limit)
	defer cancel()
	_, err := c.Ping(ctx)
	return err
}

// serve runs a service on addr that handles each connection with handle,
// until the test ends, and returns the service's address.
func serve(t *testing.T, addr string, handle func(net.Conn)) string {
	t.Helper()
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go handle(c)
		}
	}()
	return ln.Addr().String()
}

// say returns a service that writes text and closes.
func say(text string) func(net.Conn) {
	return func(c net.Conn) {
		io.WriteString(c, text)
		c.Close()
	}
}

// echo is a service that sends back what it receives.
func echo(c net.Conn) {
	io.Copy(c, c)
	c.Close()
}

// readAll returns what a connection just made receives until end of stream.
func readAll(conn net.Conn, err error) (string, error) {
	if err != nil {
		return "", err
	}
	defer conn.Close()
	conn.SetReadDeadline(time.Now().Add(15 * time.Second))
	got, err := io.ReadAll(conn)
	return string(got), err
}

// echoes tells whether a byte sent on c comes back.
func echoes(c net.Conn) bool {
	c.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := c.Write([]byte("x")); err != nil {
		return false
	}
	_, err := io.ReadFull(c, make([]byte, 1))
	return err == nil
}

// ended tells whether a read on c ends within 5 s, other than by the time limit.
func ended(c net.Conn) bool {
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	_, err := c.Read(make([]byte, 1))
	return err != nil && !errors.Is(err, os.ErrDeadlineExceeded)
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

func TestRoutes(t *testing.T) {
	a, b, down := serve(t, "127.0.0.1:0", say("a")), serve(t, "127.0.0.1:0", say("b")), freeAddr(t)
	alice, bob, carol := key.NewNode(), key.NewNode(), key.NewNode()
	w, out := newSide(t, relayKey(t), Access{
		Services: map[string]string{"a": a, "b": b, "down": down},
		Ports:    map[string]string{"5001": "a", "5002": "b", "5003": "down"},
		Roles:    map[string][]string{"ra": {"a", "down"}, "rb": {"b"}},
		Keys: []KeyEntry{
			{Name: "alice", Roles: []string{"ra", "rb"}, Wireguard: alice.Public().String()},
			{Name: "bob", Roles: []string{"ra"}, Wireguard: bob.Public().String()},
		},
	})
	start(t, w)
	addr := w.node.TailcatAddr()
	asAlice, asBob := user(t, addr, alice), user(t, addr, bob)
	for name, c := range map[string]*tailcat.Client{"alice": asAlice, "bob": asBob} {
		if err := ping(c, 10*time.Second); err != nil {
			t.Fatalf("ping by %s: %v", name, err)
		}
	}
	ctx := t.Context()
	toA, toB := netip.MustParseAddrPort(a), netip.MustParseAddrPort(b)

	if got, err := readAll(asBob.DialTCPPort(ctx, 5001)); got != "a" || err != nil {
		t.Errorf("bob, port 5001: read %q, %v; want %q", got, err, "a")
	}
	if got, err := readAll(asBob.DialTCP(ctx, toA)); got != "a" || err != nil {
		t.Errorf("bob, the address of a: read %q, %v; want %q", got, err, "a")
	}
	if got, err := readAll(asBob.DialTCPPort(ctx, 5002)); got != "" || err != nil {
		t.Errorf("bob, port 5002: read %q, %v; want nothing, then end of stream", got, err)
	}
	if got, err := readAll(asBob.DialTCP(ctx, toB)); got != "" || err != nil {
		t.Errorf("bob, the address of b: read %q, %v; want nothing, then end of stream", got, err)
	}
	if got, err := readAll(asAlice.DialTCPPort(ctx, 5002)); got != "b" || err != nil {
		t.Errorf("alice, port 5002: read %q, %v; want %q", got, err, "b")
	}
	if got, err := readAll(asBob.DialTCPPort(ctx, 5003)); got != "" || err != nil {
		t.Errorf("bob, port 5003 (down): read %q, %v; want nothing, then end of stream", got, err)
	}
	for _, port := range []uint16{5999, tunnel.WireguardReservedPort} {
		if conn, err := asBob.DialTCPPort(ctx, port); err == nil {
			conn.Close()
			t.Errorf("bob, port %d: connected; want an error", port)
		}
	}
	if conn, err := asBob.DialTCP(ctx, netip.MustParseAddrPort("127.0.0.1:9")); err == nil {
		conn.Close()
		t.Error("bob, 127.0.0.1:9: connected; want an error")
	}
	if got, err := readAll(asBob.DialTCPPort(ctx, 5001)); got != "a" || err != nil {
		t.Errorf("bob, port 5001 after a failed connection: read %q, %v; want %q", got, err, "a")
	}
	if err := ping(user(t, addr, carol), 3*time.Second); err == nil {
		t.Error("ping by carol, who is not listed, succeeded")
	}

	logged := out.String()
	for prefix, want := range map[string]int{
		"open bob -> a " + a + "\n":                           3,
		"denied bob -> b " + b + "\n":                         2,
		"open alice -> b " + b + "\n":                         1,
		"failed bob -> down " + down + ": ":                   1,
		"refused " + carol.Public().String() + ": not listed": 1,
	} {
		if got := count(logged, prefix); got != want {
			t.Errorf("the log holds %d lines starting with %q; want %d", got, prefix, want)
		}
	}
	if n := strings.Count(logged, "\n"); n != 8 {
		t.Errorf("the log holds %d lines; want 8, none for the refused ports and address:\n%s", n, logged)
	}
	if leaks(logged) {
		t.Errorf("the log shows the library's name:\n%s", logged)
	}
}

func TestServiceOnIPv6Loopback(t *testing.T) {
	ln, err := net.Listen("tcp", "[::1]:0")
	if err != nil {
		t.Skipf("no IPv6 loopback here: %v", err)
	}
	ln.Close()
	v6 := serve(t, "[::1]:0", say("v6"))
	alice := key.NewNode()
	w, _ := newSide(t, relayKey(t), Access{
		Services: map[string]string{"v6": v6},
		Ports:    map[string]string{"5001": "v6"},
		Roles:    map[string][]string{"r": {"v6"}},
		Keys:     []KeyEntry{{Name: "alice", Roles: []string{"r"}, Wireguard: alice.Public().String()}},
	})
	start(t, w)
	if got, err := readAll(user(t, w.node.TailcatAddr(), alice).DialTCPPort(t.Context(), 5001)); got != "v6" || err != nil {
		t.Errorf("port 5001 to %s: read %q, %v; want %q", v6, got, err, "v6")
	}
}

func TestReload(t *testing.T) {
	a, b := serve(t, "127.0.0.1:0", echo), serve(t, "127.0.0.1:0", echo)
	alice := key.NewNode()
	data := func(roles ...string) Access {
		d := Access{
			Services: map[string]string{"a": a, "b": b},
			Ports:    map[string]string{"5001": "a"},
			Roles:    map[string][]string{"ra": {"a"}, "rb": {"b"}},
		}
		if roles != nil {
			d.Keys = []KeyEntry{{Name: "alice", Roles: roles, Wireguard: alice.Public().String()}}
		}
		return d
	}
	w, out := newSide(t, relayKey(t), data("ra", "rb"))
	start(t, w)
	asAlice := user(t, w.node.TailcatAddr(), alice)
	if err := ping(asAlice, 10*time.Second); err != nil {
		t.Fatalf("ping by alice: %v", err)
	}
	ctx := t.Context()
	connA, err := asAlice.DialTCPPort(ctx, 5001)
	if err != nil {
		t.Fatal(err)
	}
	defer connA.Close()
	connB, err := asAlice.DialTCP(ctx, netip.MustParseAddrPort(b))
	if err != nil {
		t.Fatal(err)
	}
	defer connB.Close()
	if !echoes(connA) || !echoes(connB) {
		t.Fatal("a byte sent to an echo service did not come back")
	}

	// 1. alice keeps ra only.
	rules, _ := newRules(data("ra"))
	if cut, dropped := w.reload(rules); cut != 1 || dropped != 0 {
		t.Errorf("reload without rb = (%d, %d); want (1, 0)", cut, dropped)
	}
	if !ended(connB) {
		t.Error("the connection to b is still open after its role was removed")
	}
	if !echoes(connA) {
		t.Error("the connection to a, whose role is kept, no longer echoes")
	}
	if logged := out.String(); !strings.Contains(logged, "cut alice -> b ") {
		t.Errorf("the log has no cut line for b:\n%s", logged)
	}
	if got, err := readAll(asAlice.DialTCP(ctx, netip.MustParseAddrPort(b))); got != "" || err != nil {
		t.Errorf("a new connection to b: read %q, %v; want nothing, then end of stream", got, err)
	}
	if logged := out.String(); count(logged, "denied alice -> b ") != 1 {
		t.Errorf("the log has no denied line for the new connection to b:\n%s", logged)
	}

	// 2. alice is no longer listed.
	rules, _ = newRules(data())
	if cut, dropped := w.reload(rules); cut != 1 || dropped != 1 {
		t.Errorf("reload without alice = (%d, %d); want (1, 1)", cut, dropped)
	}
	if !ended(connA) {
		t.Error("the connection to a is still open after alice was removed")
	}
	logged := out.String()
	for _, want := range []string{"cut alice -> a ", "dropped alice\n"} {
		if !strings.Contains(logged, want) {
			t.Errorf("the log does not hold %q:\n%s", want, logged)
		}
	}
	// A new client: the first one's Ping returns at once once it was answered.
	if err := ping(user(t, w.node.TailcatAddr(), alice), 3*time.Second); err == nil {
		t.Error("ping by alice succeeded after she was removed")
	}
}

func TestAddAndReload(t *testing.T) {
	k := key.NewNode().Public()
	x := netip.MustParseAddrPort("192.0.2.1:1")
	data := func(roles ...string) Access {
		return Access{
			Services: map[string]string{"x": x.String(), "y": "192.0.2.2:2"},
			Roles:    map[string][]string{"rx": {"x"}, "ry": {"y"}},
			Keys:     []KeyEntry{{Name: "k", Roles: roles, Wireguard: k.String()}},
		}
	}
	w, _ := newSide(t, offlineKey(t), data("rx", "ry"))
	onlyY, _ := newRules(data("ry"))

	// The link first, then the reload.
	tunnelEnd, tunnelFar := net.Pipe()
	serviceEnd, serviceFar := net.Pipe()
	if !w.add(&link{key: k, to: x, who: "k -> x", tunnel: tunnelEnd, service: serviceEnd}) {
		t.Fatal("add of a link that the rules allow = false")
	}
	if cut, dropped := w.reload(onlyY); cut != 1 || dropped != 0 {
		t.Errorf("reload = (%d, %d); want (1, 0)", cut, dropped)
	}
	for name, far := range map[string]net.Conn{"tunnel": tunnelFar, "service": serviceFar} {
		far.SetReadDeadline(time.Now().Add(5 * time.Second))
		if _, err := far.Read(make([]byte, 1)); err != io.EOF {
			t.Errorf("the far end of the %s pipe read %v; want end of stream", name, err)
		}
	}

	// The reload first, then the link.
	tunnelEnd, _ = net.Pipe()
	serviceEnd, _ = net.Pipe()
	if w.add(&link{key: k, to: x, who: "k -> x", tunnel: tunnelEnd, service: serviceEnd}) {
		t.Error("add of a link that the rules no longer allow = true")
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if len(w.links) != 0 {
		t.Errorf("%d links recorded; want none", len(w.links))
	}
}

func TestRefusedKeysLogged(t *testing.T) {
	dave := key.NewNode().Public()
	w, out := newSide(t, offlineKey(t), Access{Keys: []KeyEntry{{Name: "dave", Wireguard: dave.String()}}})

	unlisted := key.NewNode().Public()
	for i := range 5 {
		if w.node.AllowClient(unlisted) {
			t.Fatalf("registration %d of an unlisted key admitted", i+1)
		}
	}
	if n := count(out.String(), "refused "); n != 1 {
		t.Errorf("%d refused lines for one key refused five times; want 1:\n%s", n, out)
	}
	if w.node.AllowClient(dave) {
		t.Error("dave, whose roles lead to no service, is admitted")
	}
	if want := "refused " + dave.String() + `: key "dave": its roles lead to no service: not admitted` + "\n"; !strings.Contains(out.String(), want) {
		t.Errorf("the log does not hold %q:\n%s", want, out)
	}

	for range 150 {
		w.node.AllowClient(key.NewNode().Public())
	}
	logged := out.String()
	if n := count(logged, "refused nodekey:"); n != 100 {
		t.Errorf("%d keys logged as refused within a minute; want 100", n)
	}
	if limit := "refused keys: 100 in a minute, the next ones are not logged\n"; count(logged, limit) != 1 || !strings.HasSuffix(logged, limit) {
		t.Errorf("want %q once, after the hundredth key; the log ends with:\n%s", limit, logged[max(0, len(logged)-300):])
	}

	w.mu.Lock()
	w.saidAt = w.saidAt.Add(-2 * time.Minute)
	w.mu.Unlock()
	w.node.AllowClient(unlisted)
	if n := count(out.String(), "refused "+unlisted.String()+": not listed\n"); n != 2 {
		t.Errorf("%d refused lines for the first key once the minute is over; want 2", n)
	}
}

func TestSameAddressAfterRestart(t *testing.T) {
	pk := relayKey(t)
	if len(pk.Public.Region) != 1 {
		t.Fatalf("the key holds %d regions; want 1", len(pk.Public.Region))
	}
	alice := key.NewNode()
	data := Access{
		Services: map[string]string{"a": "192.0.2.1:1"},
		Roles:    map[string][]string{"r": {"a"}},
		Keys:     []KeyEntry{{Name: "alice", Roles: []string{"r"}, Wireguard: alice.Public().String()}},
	}

	first, _ := newSide(t, pk, data)
	start(t, first)
	if got := first.node.TailcatAddr(); got != pk.Public.Addr() {
		t.Errorf("first start: address %s; want the key's %s", got, pk.Public.Addr())
	}
	first.node.Close()

	second, _ := newSide(t, pk, data)
	start(t, second)
	if got := second.node.TailcatAddr(); got != pk.Public.Addr() {
		t.Errorf("second start: address %s; want the key's %s", got, pk.Public.Addr())
	}
	if err := ping(user(t, pk.Public.Addr(), alice), 10*time.Second); err != nil {
		t.Errorf("ping by alice after the restart: %v", err)
	}
}

// Packages below the library write to the standard logger, not to the server's log.
func TestStandardLoggerSilenced(t *testing.T) {
	var seen output
	log.SetOutput(&seen)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })

	newWireguard(offlineKey(t), func(string, ...any) {})
	log.Print("a line from a dependency")
	if got := seen.String(); got != "" {
		t.Errorf("the standard logger still prints: %q", got)
	}
}
