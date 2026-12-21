package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"os"
	"os/signal"
	"reflect"
	"syscall"
	"time"

	"github.com/tailscale/tailcat"
	"spedlabs/tunnel"
	"tailscale.com/tailcfg"
)

const usage = `usage: tunnel-server          run the server
       tunnel-server keygen   create the key of the server: server_secret and host_secret in the running directory
       tunnel-server version  print the version and the system that the program was built for`

// The server runs no other program, and the stack below must not find the host's ping.
func init() { os.Unsetenv("PATH") }

// readRegion returns the relay region of tunnel_config.yml in the running
// directory, or nil when the file or the option is absent.
func readRegion() (*tailcfg.DERPRegion, error) {
	content, err := os.ReadFile("tunnel_config.yml")
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("tunnel_config.yml: %w", err)
	}
	c, err := tunnel.ParseServerConfig(content)
	if err != nil {
		return nil, fmt.Errorf("tunnel_config.yml: %w", err)
	}
	if c.Wireguard.Region == nil {
		return nil, nil
	}

	// Through JSON, so that the names are matched as a relay map writes them.
	j, err := json.Marshal(c.Wireguard.Region)
	if err != nil {
		return nil, fmt.Errorf("tunnel_config.yml: %w", err)
	}
	var region tailcfg.DERPRegion
	jd := json.NewDecoder(bytes.NewReader(j))
	jd.DisallowUnknownFields()
	if err := jd.Decode(&region); err != nil {
		return nil, fmt.Errorf("tunnel_config.yml: server.wireguard.region: %w", err)
	}
	if len(region.Nodes) == 0 {
		return nil, errors.New("tunnel_config.yml: server.wireguard.region has no nodes")
	}
	for _, n := range region.Nodes {
		// A node written empty is nil: the library's Expand would stop the program on it.
		if n == nil || n.HostName == "" {
			return nil, errors.New("tunnel_config.yml: every node of server.wireguard.region needs a HostName")
		}
	}
	return &region, nil
}

// readKey returns the key in server_secret of the running directory.
func readKey() (*tailcat.PrivateKey, error) {
	data, err := os.ReadFile("server_secret")
	if errors.Is(err, fs.ErrNotExist) {
		return nil, errors.New("server_secret is not present in the running directory: create it with tunnel-server keygen")
	}
	if err != nil {
		return nil, err
	}
	var pk tailcat.PrivateKey
	// The library would make up what is missing, and the address would no longer be the one users hold.
	if json.Unmarshal(data, &pk) != nil || pk.Private.IsZero() || pk.Public.PresharedKey.IsZero() ||
		len(pk.Public.Region) != 1 || pk.Public.Region[0] == nil {
		return nil, errors.New("server_secret does not hold a complete server key: create a new one with tunnel-server keygen")
	}
	return &pk, nil
}

// keygen creates server_secret, which the server reads, and host_secret, the
// file that every user needs, in the running directory.
func keygen() error {
	for _, name := range []string{"server_secret", "host_secret"} {
		// Lstat: a link counts as a file, wherever it points.
		if _, err := os.Lstat(name); err == nil {
			return errors.New(name + " already exists: remove it to create a new key")
		}
	}
	region, err := readRegion()
	if err != nil {
		return err
	}
	source := "given in tunnel_config.yml"
	if region == nil {
		if region, err = nearestRegion(); err != nil {
			return errors.New("Failed to pick a relay region: " + err.Error() + ". Check the network, or give a region in tunnel_config.yml")
		}
		source = fmt.Sprintf("%s (%s), the nearest public one, picked from this host", region.RegionCode, region.RegionName)
	}
	pk, err := newKey(region)
	if err != nil {
		return errors.New("Failed to create key: " + tunnel.Clean(err))
	}
	secret, err := json.MarshalIndent(pk, "", "\t")
	if err != nil {
		return err
	}
	if err := os.WriteFile("server_secret", secret, 0600); err != nil {
		return fmt.Errorf("Failed to write key: %w", err)
	}
	if err := os.WriteFile("host_secret", []byte(pk.Public.Addr()+"\n"), 0600); err != nil {
		return fmt.Errorf("Failed to write key: %w", err)
	}
	fmt.Fprintf(os.Stderr, "Created the server key:\n  server_secret  key of the server: keep it here, never send it\n  host_secret    address of the server: the file that every user needs\nRelay region: %s\n", source)
	return nil
}

// server is the running program: the access data it follows and the side that applies it.
type server struct {
	source    Source
	wireguard *wireguard
	logf      func(format string, args ...any)

	previous reading   // the last read: loaded once a second read agrees with it
	applied  Access    // the data whose rules are in force
	since    time.Time // when they were applied
	refused  string    // why the data now in the source is refused; "" when it is applied
	reported time.Time // when that refusal was last logged
}

// reading is what one read of the source gave: the data, or a failure.
type reading struct {
	access Access
	failed bool
}

// newServer reads the source once and applies it. Nothing listens yet.
func newServer(pk *tailcat.PrivateKey, source Source, logf func(format string, args ...any)) (*server, error) {
	access, err := source.Read()
	if err != nil {
		return nil, err
	}
	s := &server{source: source, wireguard: newWireguard(pk, logf), logf: logf, previous: reading{access: access}}
	s.apply(access, time.Now())
	return s, nil
}

// step is one read of the source, then a look at what has expired.
func (s *server) step(now time.Time) {
	access, err := s.source.Read()
	read := reading{access: access}
	if err != nil {
		read = reading{failed: true} // whatever the reason: its text may differ from one read to the next
	}
	settled := reflect.DeepEqual(read, s.previous)
	s.previous = read
	switch {
	case !settled: // a change may be half written: wait for a second read that agrees
	case err != nil:
		if err.Error() != s.refused || now.Sub(s.reported) >= time.Minute {
			s.refused, s.reported = err.Error(), now
			s.logf("access data refused: %s. The rules applied at %s stay in force", s.refused, s.since.Format(time.DateTime))
		}
	case s.refused != "" || !reflect.DeepEqual(access, s.applied):
		s.refused = ""
		s.apply(access, now)
	}
	// The same data gives other rules once an entry has expired. This comes
	// last, so that a renewal applied above keeps its tunnels open.
	if rules, _ := newRules(s.applied, now); !reflect.DeepEqual(rules, s.wireguard.inForce()) {
		s.apply(s.applied, now)
	}
}

// apply builds the rules of access and puts them in force.
func (s *server) apply(access Access, now time.Time) {
	rules, problems := newRules(access, now)
	for _, p := range problems {
		s.logf("%s", p)
	}
	cut, dropped := s.wireguard.reload(rules)
	s.applied, s.since = access, now
	s.logf("access data applied: %d connections cut, %d keys dropped", cut, dropped)
	for _, line := range rules.Lines() {
		s.logf("%s", line)
	}
}

// follow steps every 2 s until ctx is done.
func (s *server) follow(ctx context.Context) {
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			s.step(now)
		}
	}
}

// run serves from the running directory until ctx is done, logging to out.
func run(ctx context.Context, out io.Writer) error {
	logger := log.New(out, "", log.LstdFlags)
	pk, err := readKey()
	if err != nil {
		return err
	}
	region, err := readRegion()
	if err != nil {
		return err
	}
	if region != nil {
		given := tailcat.ConnInfo{Region: []*tailcfg.DERPRegion{region}}
		// As in newKey: with a region, Expand only fills in its numbers and cannot fail.
		given.Expand(ctx, tailcat.ExpandForServer)
		if !reflect.DeepEqual(region, pk.Public.Region[0]) {
			logger.Print("the region in tunnel_config.yml differs from the one of server_secret: the saved one is kept. A new region needs a new key (tunnel-server keygen)")
		}
	}
	s, err := newServer(pk, accessFile("tunnel_access.yml"), logger.Printf)
	if err != nil {
		return fmt.Errorf("Failed to read the access data: %w", err)
	}
	if err := s.wireguard.node.Start(); err != nil {
		return errors.New("Failed to start: " + tunnel.Clean(err))
	}
	logger.Print("ready")
	s.follow(ctx)
	s.wireguard.node.Close()
	logger.Print("stopped")
	return nil
}

func main() {
	var err error
	switch {
	case len(os.Args) == 1:
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		err = run(ctx, os.Stderr)
	case len(os.Args) == 2 && os.Args[1] == "keygen":
		err = keygen()
	case len(os.Args) == 2 && os.Args[1] == "version":
		fmt.Println(tunnel.Version())
	default:
		err = errors.New(usage)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
