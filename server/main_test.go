package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/tailscale/tailcat"
	"spedlabs/tunnel"
	client "spedlabs/tunnel/client/wireguard"
	"tailscale.com/tailcfg"
	"tailscale.com/tstest/integration"
	"tailscale.com/types/key"
	"tailscale.com/types/logger"
)

func TestNoPing(t *testing.T) {
	if p, err := exec.LookPath("ping"); err == nil {
		t.Errorf("ping found at %s", p)
	}
}

// inDir runs the test in a new directory holding tunnel_config.yml with content, when given.
func inDir(t *testing.T, content *string) {
	t.Helper()
	t.Chdir(t.TempDir())
	if content != nil {
		if err := os.WriteFile("tunnel_config.yml", []byte(*content), 0644); err != nil {
			t.Fatal(err)
		}
	}
}

const (
	ownClient = "client:\n  tunnel_type: ssh\n  anything: [1, 2]\n"
	ownRegion = "server:\n  wireguard:\n    region:\n      RegionID: 900\n      RegionCode: own\n      Nodes:\n        - Name: 900a\n          HostName: relay.example.org\n"
	ownJSON   = `{"RegionID": 900, "RegionCode": "own", "Nodes": [{"Name": "900a", "HostName": "relay.example.org"}]}`
)

func TestReadRegion(t *testing.T) {
	str := func(s string) *string { return &s }
	none := []struct {
		name string
		file *string
	}{
		{"no file", nil},
		{"empty file", str("")},
		{"server only", str("server:")},
		{"wireguard empty", str("server:\n  wireguard: {}")},
		{"client only", str(ownClient)},
	}
	for _, c := range none {
		t.Run(c.name, func(t *testing.T) {
			inDir(t, c.file)
			if r, err := readRegion(); r != nil || err != nil {
				t.Errorf("got %v, %v; want nil, nil", r, err)
			}
		})
	}

	same := []struct{ name, file string }{
		{"mapping", ownRegion},
		{"json", "server:\n  wireguard:\n    region: " + ownJSON + "\n"},
		{"lower case", `server: {wireguard: {region: {regionid: 900, regioncode: own, nodes: [{name: 900a, hostname: relay.example.org}]}}}`},
		{"with client", ownClient + ownRegion},
	}
	for _, c := range same {
		t.Run(c.name, func(t *testing.T) {
			inDir(t, &c.file)
			r, err := readRegion()
			if err != nil {
				t.Fatal(err)
			}
			if r == nil || r.RegionID != 900 || len(r.Nodes) != 1 || r.Nodes[0].HostName != "relay.example.org" {
				t.Errorf("got %+v; want region 900 with one node at relay.example.org", r)
			}
		})
	}

	refused := []struct{ name, file string }{
		{"sever", "sever:\n  wireguard: {}"},
		{"regoin", "server:\n  wireguard:\n    regoin: {}"},
		{"tunnel_type at the top", "tunnel_type: wireguard"},
		{"HostNme", "server:\n  wireguard:\n    region: {Nodes: [{HostNme: a}]}"},
		{"host_name", "server:\n  wireguard:\n    region: {Nodes: [{host_name: a}]}"},
		{"region is a string", "server:\n  wireguard:\n    region: fra"},
		{"no nodes", "server:\n  wireguard:\n    region: {RegionID: 900}"},
		{"node without HostName", "server:\n  wireguard:\n    region: {Nodes: [{Name: a}]}"},
		{"empty node", "server:\n  wireguard:\n    region: {Nodes: [~]}"},
	}
	for _, c := range refused {
		t.Run(c.name, func(t *testing.T) {
			inDir(t, &c.file)
			if r, err := readRegion(); err == nil || !strings.HasPrefix(err.Error(), "tunnel_config.yml: ") {
				t.Errorf("got %v, %v; want an error starting with tunnel_config.yml: ", r, err)
			}
		})
	}
}

func TestReadKey(t *testing.T) {
	inDir(t, nil)
	const missing = "server_secret is not present in the running directory: create it with tunnel-server keygen"
	if _, err := readKey(); err == nil || err.Error() != missing {
		t.Errorf("no file: got %v; want %q", err, missing)
	}

	pk := offlineKey(t)
	write := func(v any) {
		j, err := json.MarshalIndent(v, "", "\t")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile("server_secret", j, 0600); err != nil {
			t.Fatal(err)
		}
	}
	write(pk)
	got, err := readKey()
	if err != nil || !got.Private.Equal(pk.Private) {
		t.Fatalf("complete key: got %v, %v; want the key written", got, err)
	}

	const incomplete = "server_secret does not hold a complete server key: create a new one with tunnel-server keygen"
	damaged := map[string]func(pk *tailcat.PrivateKey){
		"no private key":    func(pk *tailcat.PrivateKey) { pk.Private = key.NodePrivate{} },
		"no pre-shared key": func(pk *tailcat.PrivateKey) { pk.Public.PresharedKey = tailcat.PresharedKey{} },
		"no region":         func(pk *tailcat.PrivateKey) { pk.Public.Region = nil },
		"two regions":       func(pk *tailcat.PrivateKey) { pk.Public.Region = append(pk.Public.Region, pk.Public.Region[0]) },
	}
	for name, damage := range damaged {
		c := *pk
		damage(&c)
		write(&c)
		if _, err := readKey(); err == nil || err.Error() != incomplete {
			t.Errorf("%s: got %v; want %q", name, err, incomplete)
		}
	}
	for _, content := range []string{"{}", "x"} {
		os.WriteFile("server_secret", []byte(content), 0600)
		if _, err := readKey(); err == nil || err.Error() != incomplete {
			t.Errorf("content %q: got %v; want %q", content, err, incomplete)
		}
	}
}

func TestKeygen(t *testing.T) {
	dm := integration.RunDERPAndSTUN(t, logger.Discard, "127.0.0.1")
	region, err := json.Marshal(dm.Regions[1])
	if err != nil {
		t.Fatal(err)
	}
	config := ownClient + "server:\n  wireguard:\n    region: " + string(region) + "\n"
	inDir(t, &config)

	if err := keygen(); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		for _, name := range []string{"server_secret", "host_secret"} {
			if fi, err := os.Stat(name); err != nil || fi.Mode().Perm() != 0600 {
				t.Errorf("%s: %v, %v; want mode 0600", name, fi, err)
			}
		}
	}
	pk, err := readKey()
	if err != nil {
		t.Fatal(err)
	}
	if got, want := pk.Public.Region[0].Nodes[0].HostName, dm.Regions[1].Nodes[0].HostName; got != want {
		t.Errorf("host name %q; want the relay's %q", got, want)
	}
	host, err := os.ReadFile("host_secret")
	if err != nil || string(host) != string(pk.Public.Addr())+"\n" {
		t.Errorf("host_secret %q, %v; want the key's address and a newline", host, err)
	}
	w, _ := newSide(t, pk, Access{})
	start(t, w)
	if got := w.node.TailcatAddr(); got != pk.Public.Addr() {
		t.Errorf("server address %s; want %s", got, pk.Public.Addr())
	}

	before, _ := os.ReadFile("server_secret")
	if err := keygen(); err == nil || !strings.HasPrefix(err.Error(), "server_secret already exists") {
		t.Errorf("second keygen: %v; want server_secret already exists", err)
	}
	after, _ := os.ReadFile("server_secret")
	host2, _ := os.ReadFile("host_secret")
	if string(before) != string(after) || string(host) != string(host2) {
		t.Error("the second keygen changed a file")
	}

	os.Remove("server_secret")
	if err := keygen(); err == nil || !strings.HasPrefix(err.Error(), "host_secret already exists") {
		t.Errorf("keygen without server_secret: %v; want host_secret already exists", err)
	}
	if _, err := os.Lstat("server_secret"); err == nil {
		t.Error("server_secret was created")
	}
}

func TestKeygenRefusals(t *testing.T) {
	config := "sever: {}"
	inDir(t, &config)
	if err := keygen(); err == nil || !strings.HasPrefix(err.Error(), "tunnel_config.yml: ") {
		t.Errorf("keygen: %v; want an error starting with tunnel_config.yml: ", err)
	}
	for _, name := range []string{"server_secret", "host_secret"} {
		if _, err := os.Lstat(name); err == nil {
			t.Errorf("%s exists", name)
		}
	}

	if runtime.GOOS == "windows" {
		return
	}
	inDir(t, nil)
	if err := os.Symlink("nothing", "server_secret"); err != nil {
		t.Fatal(err)
	}
	if err := keygen(); err == nil || !strings.HasPrefix(err.Error(), "server_secret already exists") {
		t.Errorf("keygen: %v; want server_secret already exists", err)
	}
	for _, name := range []string{"nothing", "host_secret"} {
		if _, err := os.Lstat(name); err == nil {
			t.Errorf("%s exists", name)
		}
	}
}

// testSource is a source that gives what the test put in it.
type testSource struct {
	access Access
	err    error
}

func (s *testSource) Read() (Access, error) { return s.access, s.err }

func TestStep(t *testing.T) {
	alice, bob := key.NewNode().Public(), key.NewNode().Public()
	data := func(keys ...KeyEntry) Access {
		return Access{Services: map[string]string{"a": "192.0.2.1:1"}, Roles: map[string][]string{"r": {"a"}}, Keys: keys}
	}
	asAlice := KeyEntry{Name: "alice", Roles: []string{"r"}, Wireguard: alice.String()}
	asBob := KeyEntry{Name: "bob", Roles: []string{"r"}, Wireguard: bob.String()}
	a1, a2, a3, a4 := data(asAlice), data(asAlice, asBob), data(asBob), data()
	appliedA2 := []string{
		"access data applied: 0 connections cut, 0 keys dropped",
		"rules in effect: keys admitted: 2, services: 1, tunnel ports: 0",
		"  alice: a 192.0.2.1:1",
		"  bob: a 192.0.2.1:1",
	}

	var logged []string
	logf := func(format string, args ...any) { logged = append(logged, fmt.Sprintf(format, args...)) }
	source := &testSource{access: a1}
	s, err := newServer(offlineKey(t), source, logf)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"access data applied: 0 connections cut, 0 keys dropped", "rules in effect: keys admitted: 1, services: 1, tunnel ports: 0", "  alice: a 192.0.2.1:1"}
	if !slices.Equal(logged, want) {
		t.Errorf("1. newServer logged %q; want %q", logged, want)
	}

	now := time.Date(2026, 12, 5, 10, 0, 0, 0, time.Local)
	const tick = 2 * time.Second
	// step has the source give access and err, steps after the given time
	// and returns what that step logged.
	step := func(after time.Duration, access Access, err error) []string {
		now = now.Add(after)
		*source = testSource{access, err}
		logged = nil
		s.step(now)
		return logged
	}
	admits := func(k key.NodePublic) bool { return s.wireguard.inForce().Admits(k) }

	if got := step(tick, a1, nil); got != nil {
		t.Errorf("1. a step on the data applied logged %q", got)
	}

	if got := step(tick, a2, nil); got != nil || admits(bob) {
		t.Errorf("2. the first read of new data logged %q, admits bob: %v; want nothing, bob not admitted", got, admits(bob))
	}
	appliedAt := now.Add(tick)
	if got := step(tick, a2, nil); !slices.Equal(got, appliedA2) || !admits(bob) {
		t.Errorf("2. the second read logged %q, admits bob: %v; want %q, bob admitted", got, admits(bob), appliedA2)
	}

	for i, a := range []Access{a3, a4, a3, a4} {
		if got := step(tick, a, nil); got != nil {
			t.Errorf("3. read %d of data that changes at every read logged %q", i+1, got)
		}
	}
	if !admits(alice) {
		t.Error("3. data that changes at every read was applied")
	}

	e := errors.New("E")
	if got := step(tick, Access{}, e); got != nil {
		t.Errorf("4. one refused read logged %q", got)
	}
	if got := step(tick, a2, nil); got != nil {
		t.Errorf("4. the data applied after one refused read logged %q", got)
	}

	if got := step(tick, Access{}, e); got != nil {
		t.Errorf("5. the first refused read logged %q", got)
	}
	refusedE := "access data refused: E. The rules applied at " + appliedAt.Format(time.DateTime) + " stay in force"
	if got := step(tick, Access{}, e); !slices.Equal(got, []string{refusedE}) || !admits(bob) {
		t.Errorf("5. the second refused read logged %q, admits bob: %v; want %q, bob admitted", got, admits(bob), refusedE)
	}
	for range 29 {
		if got := step(tick, Access{}, e); got != nil {
			t.Errorf("5. a refused read within the minute logged %q", got)
		}
	}
	if got := step(3*time.Second, Access{}, e); !slices.Equal(got, []string{refusedE}) {
		t.Errorf("5. a refused read 61 s after the refusal logged %q; want %q", got, refusedE)
	}

	refusedE2 := "access data refused: E2. The rules applied at " + appliedAt.Format(time.DateTime) + " stay in force"
	if got := step(tick, Access{}, errors.New("E2")); !slices.Equal(got, []string{refusedE2}) {
		t.Errorf("6. another refusal logged %q; want %q", got, refusedE2)
	}

	if got := step(tick, a2, nil); got != nil {
		t.Errorf("7. the first read of the data applied after a refusal logged %q", got)
	}
	if got := step(tick, a2, nil); !slices.Equal(got, appliedA2) {
		t.Errorf("7. the second read of the data applied after a refusal logged %q; want %q", got, appliedA2)
	}
	if got := step(61*time.Second, a2, nil); got != nil {
		t.Errorf("7. a read 61 s later logged %q", got)
	}

	// bob expires while the source is refused.
	until := now.Add(3 * tick)
	asBob.Expires = &until
	a5 := data(asAlice, asBob)
	step(tick, a5, nil)
	if step(tick, a5, nil); !admits(bob) {
		t.Error("8. bob is not admitted before the deadline")
	}
	want = []string{
		"key \"bob\": expired at " + until.UTC().Format(time.RFC3339) + ": not admitted",
		"access data applied: 0 connections cut, 0 keys dropped",
		"rules in effect: keys admitted: 1, services: 1, tunnel ports: 0",
		"  alice: a 192.0.2.1:1",
	}
	if got := step(tick, Access{}, e); !slices.Equal(got, want) || admits(bob) {
		t.Errorf("8. the step at the deadline logged %q, admits bob: %v; want %q, bob not admitted", got, admits(bob), want)
	}
	if step(-tick, Access{}, e); !admits(bob) {
		t.Error("8. bob is still not admitted after the clock was set back")
	}
	// A renewal read once before the deadline and once after: bob never loses access.
	renewed := until.Add(time.Hour)
	asBob.Expires = &renewed
	a6 := data(asAlice, asBob)
	step(tick/2, a6, nil)
	if got := strings.Join(step(tick, a6, nil), "\n"); !admits(bob) || strings.Contains(got, "expired") {
		t.Errorf("8. the second read of bob's renewal logged %q, admits bob: %v; want no expiration", got, admits(bob))
	}

	if _, err := newServer(offlineKey(t), &testSource{err: e}, logf); !errors.Is(err, e) {
		t.Errorf("9. newServer on a refused read: %v; want %v", err, e)
	}
}

func TestRunRefusesToStart(t *testing.T) {
	secret, err := json.Marshal(offlineKey(t))
	if err != nil {
		t.Fatal(err)
	}
	pk := string(secret)
	// Every row stops before the loop: a run that gets that far returns at once.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	for _, c := range []struct {
		name  string
		files map[string]string
		want  string
	}{
		{"no server_secret", nil, "server_secret is not present"},
		{"incomplete server_secret", map[string]string{"server_secret": "{}"}, "server_secret does not hold"},
		{"sever", map[string]string{"server_secret": pk, "tunnel_config.yml": "sever: {}"}, "tunnel_config.yml: "},
		{"no tunnel_access.yml", map[string]string{"server_secret": pk}, "Failed to read the access data: "},
		{"tunnel_access.yml not YAML", map[string]string{"server_secret": pk, "tunnel_access.yml": "tunnel_services: ["}, "Failed to read the access data: "},
		{"no tunnel_keys", map[string]string{"server_secret": pk, "tunnel_access.yml": "tunnel_services: {}"}, "Failed to read the access data: "},
	} {
		t.Run(c.name, func(t *testing.T) {
			inDir(t, nil)
			for name, content := range c.files {
				if err := os.WriteFile(name, []byte(content), 0600); err != nil {
					t.Fatal(err)
				}
			}
			var out output
			if err := run(ctx, &out); err == nil || !strings.HasPrefix(err.Error(), c.want) {
				t.Errorf("run: %v; want an error starting with %q; log:\n%s", err, c.want, &out)
			}
		})
	}
}

// holds tells whether the log holds text within 10 s.
func holds(out *output, text string) bool {
	for range 1000 {
		if strings.Contains(out.String(), text) {
			return true
		}
		time.Sleep(10 * time.Millisecond)
	}
	return false
}

// runServer runs the server in the running directory until stop or the end
// of the test, and returns once its log holds ready.
func runServer(t *testing.T) (out *output, stop func() error) {
	t.Helper()
	out = &output{}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	var err error
	go func() {
		err = run(ctx, out)
		close(done)
	}()
	stop = func() error {
		cancel()
		select {
		case <-done:
			return err
		case <-time.After(10 * time.Second):
			return errors.New("run did not return within 10 s")
		}
	}
	t.Cleanup(func() { stop() })
	if !holds(out, " ready\n") {
		t.Fatalf("no ready line within 10 s; run: %v; log:\n%s", stop(), out)
	}
	return out, stop
}

// dial connects to addr, waiting 5 s at most for something to listen there.
func dial(t *testing.T, addr string) net.Conn {
	t.Helper()
	for range 100 {
		if c, err := net.Dial("tcp", addr); err == nil {
			t.Cleanup(func() { c.Close() })
			return c
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("nothing listens on %s", addr)
	return nil
}

func TestRun(t *testing.T) {
	dm := integration.RunDERPAndSTUN(t, logger.Discard, "127.0.0.1")
	region, err := json.Marshal(dm.Regions[1])
	if err != nil {
		t.Fatal(err)
	}
	config := "server:\n  wireguard:\n    region: " + string(region) + "\n"
	inDir(t, &config)
	if err := keygen(); err != nil {
		t.Fatal(err)
	}
	service := serve(t, "127.0.0.1:0", echo)
	private, public, err := client.NewKey()
	if err != nil {
		t.Fatal(err)
	}
	access := func(role string) {
		content := fmt.Sprintf("tunnel_services:\n  echo: %q\ntunnel_ports_services:\n  7001: echo\ntunnel_roles:\n  r: [echo]\n  none: []\ntunnel_keys:\n  - name: alice\n    roles: [%s]\n    wireguard:\n      key: %q\n",
			service, role, strings.TrimSpace(string(public)))
		if err := os.WriteFile("tunnel_access.yml", []byte(content), 0644); err != nil {
			t.Fatal(err)
		}
	}
	access("r")

	// 1. Start.
	out, stop := runServer(t)
	for _, want := range []string{
		" rules in effect: keys admitted: 1, services: 1, tunnel ports: 1\n",
		"   alice: echo " + service + " (tunnel port 7001)\n",
	} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("1. the log does not hold %q:\n%s", want, out)
		}
	}

	// 2. The real client, by tunnel port and by address.
	host, err := os.ReadFile("host_secret")
	if err != nil {
		t.Fatal(err)
	}
	byPort, byAddr := freeAddr(t), freeAddr(t)
	f, err := client.New(host, private, []tunnel.Binding{{Local: byPort, Remote: "7001"}, {Local: byAddr, Remote: service}})
	if err != nil {
		t.Fatal(err)
	}
	go f.Run(t.Context())
	conns := []net.Conn{dial(t, byPort), dial(t, byAddr)}
	for i, c := range conns {
		if !echoes(c) {
			t.Fatalf("2. a byte sent through binding %d did not come back; log:\n%s", i+1, out)
		}
	}

	// 3. alice loses her services.
	access("none")
	if !holds(out, " access data applied: 2 connections cut, 1 keys dropped\n") {
		t.Fatalf("3. no reload within 10 s:\n%s", out)
	}
	for i, c := range conns {
		if !ended(c) {
			t.Errorf("3. the connection through binding %d is still open", i+1)
		}
	}
	for _, want := range []string{" cut alice -> echo ", " dropped alice\n"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("3. the log does not hold %q:\n%s", want, out)
		}
	}

	// 4. Stop.
	if err := stop(); err != nil {
		t.Errorf("4. run returned %v; want nil", err)
	}
	logged := out.String()
	if !strings.HasSuffix(logged, " stopped\n") {
		t.Errorf("4. the last log line does not end with stopped:\n%s", logged)
	}
	if leaks(logged) {
		t.Errorf("the log shows the library's name:\n%s", logged)
	}
}

func TestRunRegion(t *testing.T) {
	dm := integration.RunDERPAndSTUN(t, logger.Discard, "127.0.0.1")
	pk, err := newKey(dm.Regions[1])
	if err != nil {
		t.Fatal(err)
	}
	secret, err := json.Marshal(pk)
	if err != nil {
		t.Fatal(err)
	}
	alice := key.NewNode()
	access := fmt.Sprintf("tunnel_services: {a: \"192.0.2.1:1\"}\ntunnel_roles: {r: [a]}\ntunnel_keys: [{name: alice, roles: [r], wireguard: {key: %q}}]\n", alice.Public().String())
	inDir(t, nil)
	for name, content := range map[string][]byte{"server_secret": secret, "tunnel_access.yml": []byte(access)} {
		if err := os.WriteFile(name, content, 0600); err != nil {
			t.Fatal(err)
		}
	}
	// config writes tunnel_config.yml with the relay's region, its node changed by change.
	config := func(change func(n *tailcfg.DERPNode)) {
		r := *dm.Regions[1]
		n := *r.Nodes[0]
		change(&n)
		r.Nodes = []*tailcfg.DERPNode{&n}
		j, err := json.Marshal(&r)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile("tunnel_config.yml", []byte("server:\n  wireguard:\n    region: "+string(j)+"\n"), 0644); err != nil {
			t.Fatal(err)
		}
	}
	const differs = " the region in tunnel_config.yml differs from the one of server_secret: the saved one is kept. A new region needs a new key (tunnel-server keygen)\n"

	config(func(n *tailcfg.DERPNode) { n.RegionID = 0 }) // a number that keygen filled in
	out, stop := runServer(t)
	if logged := out.String(); strings.Contains(logged, "region") {
		t.Errorf("the relay's own region: the log has a line about the region:\n%s", logged)
	}
	if err := stop(); err != nil {
		t.Fatal(err)
	}

	// The relay client dials IPv4 when it is set: a closed DERPPort is what
	// makes the given region unreachable.
	closed := int(netip.MustParseAddrPort(freeAddr(t)).Port())
	config(func(n *tailcfg.DERPNode) { n.HostName, n.DERPPort = "relay.example.org", closed })
	out, _ = runServer(t)
	if logged := out.String(); !strings.Contains(logged, differs) {
		t.Errorf("another region: the log does not hold %q:\n%s", differs, logged)
	}
	if err := ping(user(t, pk.Public.Addr(), alice), 10*time.Second); err != nil {
		t.Errorf("ping by alice with the saved region kept: %v", err)
	}
}
