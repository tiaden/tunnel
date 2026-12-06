// Package wireguard forwards local ports through a WireGuard tunnel
// that reaches its server over a relay.
package wireguard

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/tailscale/tailcat"
	"spedlabs/tunnel"
	"tailscale.com/types/key"
)

// Binding is one entry of the bindings in tunnel_config.yml.
type Binding struct {
	Local  string
	Remote string
}

// Forwarder forwards the local end of every binding to its remote
// through one tunnel that all bindings share.
type Forwarder struct {
	client      *tailcat.Client
	bindings    []Binding
	remotes     []remote // parsed Remote of the binding at the same index
	dialTimeout time.Duration
	lookTimeout time.Duration // for the quick look at the server (see path)
	out         io.Writer     // where the bindings, failed dials and the path of the tunnel are reported
}

// New checks the content of host_secret (the server address), the
// content of auth_secret (the user's private key) and the bindings.
// It opens nothing.
func New(hostSecret, authSecret []byte, bindings []Binding) (*Forwarder, error) {
	addr := tailcat.Addr(strings.TrimSpace(string(hostSecret)))
	if addr == "" {
		return nil, errors.New("host_secret is empty: it must contain the address of the server")
	}
	if info, err := tailcat.ParseAddr(addr); err != nil || info.ServerDiscoPublic.IsZero() {
		return nil, errors.New("host_secret does not contain a valid server address")
	}
	if len(bindings) == 0 {
		return nil, errors.New("tunnel_config.yml has no bindings")
	}
	// A connection attempt asks the server again after 1, 3, 7, 15 and 31s:
	// 35s leaves room for an answer to the last of these.
	// The library allows the answer to a quick look 5s, no more.
	f := &Forwarder{bindings: bindings, dialTimeout: 35 * time.Second, lookTimeout: 5 * time.Second, out: os.Stderr}
	for _, b := range bindings {
		// An empty local would listen on every interface, on a port picked by the system.
		if _, port, err := net.SplitHostPort(b.Local); err != nil || port == "" {
			return nil, fmt.Errorf(`binding with local %q: local must be "ip:port"`, b.Local)
		}
		r, err := parseRemote(b.Remote)
		if err != nil {
			return nil, fmt.Errorf("binding with local %q: remote %q %v", b.Local, b.Remote, err)
		}
		f.remotes = append(f.remotes, r)
	}
	private, err := parseKey(authSecret)
	if err != nil {
		return nil, err
	}
	f.client = &tailcat.Client{Server: addr, Key: private, Logf: func(string, ...any) {}}
	// Packages below the library write to the standard logger instead of Logf.
	log.SetOutput(io.Discard)
	return f, nil
}

// Run opens the local listeners, checks that the server answers, then
// forwards connections until ctx is cancelled (it then returns nil),
// something fails, or the server stops answering (see watch).
func (f *Forwarder) Run(ctx context.Context) error {
	defer f.client.Close()
	// What Run starts ends with it: a dial that it cuts short on its way
	// out is not a failure to report.
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	var listeners []net.Listener
	defer func() {
		for _, ln := range listeners {
			ln.Close()
		}
	}()
	for _, b := range f.bindings {
		ln, err := net.Listen("tcp", b.Local)
		if err != nil {
			return fmt.Errorf("Tunnel init err: %s", err)
		}
		listeners = append(listeners, ln)
	}

	// The client registers with the server once, here. A server that restarts
	// has forgotten it: watch then ends Run, and the next start registers again.
	if _, err := f.client.Ping(ctx); err != nil {
		if ctx.Err() == context.Canceled {
			return nil
		}
		return fmt.Errorf("The server did not answer (%s). It is either unreachable or does not know your key yet.\nYour public key: %s", clean(err), f.client.PublicKey())
	}

	// On the way out, tell the server that the connections still open are over:
	// left alone, it would keep them until its own timeouts. The program ends
	// right after Run, so Run waits, two seconds at most, for the server to take
	// note. Not before this point: DrainTCP needs a client in use.
	defer func() {
		cancel() // closes the tunnel side of those connections (see forward)
		drain, stop := context.WithTimeout(context.Background(), 2*time.Second)
		defer stop()
		f.client.DrainTCP(drain)
	}()

	failed := make(chan error, len(listeners)+1)
	for i, ln := range listeners {
		fmt.Fprintf(f.out, "forwarding %s -> remote %s\n", ln.Addr(), f.bindings[i].Remote)
		go func() { failed <- f.serve(ctx, ln, i) }()
	}
	go func() { failed <- f.watch(ctx) }()
	select {
	case <-ctx.Done():
		return nil
	case err := <-failed:
		if ctx.Err() != nil {
			return nil
		}
		return fmt.Errorf("Tunnel listen err: %s", err)
	}
}

// watch says which path the tunnel takes, whenever that changes, and returns
// once the server gives no answer: it cannot be reached, or it restarted and
// has forgotten this client. A forwarded connection that only receives would
// never notice.
func (f *Forwarder) watch(ctx context.Context) error {
	var announced string
	for ctx.Err() == nil {
		// A quick look that is answered shows the path, and that the server is
		// there. One that is not settles nothing, as a slow link that is busy
		// answers too late for it: the patient attempt then decides.
		path := f.path(ctx)
		if ctx.Err() != nil {
			break // Run is over and has closed the client: nothing more to ask it
		}
		if path == "" && !f.answers(ctx) {
			return fmt.Errorf("connection to the server lost: no answer for %s", f.dialTimeout)
		}
		if path != "" && path != announced {
			announced = path
			fmt.Fprintf(f.out, "Path to the server: %s\n", path)
		}
		time.Sleep(f.dialTimeout / 2)
	}
	return nil
}

// path asks the server which way its answers come back: "direct", "relayed",
// or "" when none came in time.
func (f *Forwarder) path(ctx context.Context) string {
	for try := 1; ctx.Err() == nil; try++ {
		look, cancel := context.WithTimeout(ctx, f.lookTimeout)
		answer, err := f.client.DiscoPing(look)
		cancel()
		switch {
		case err != nil:
			return ""
		case answer.Endpoint != "":
			return "direct"
		case try == 2:
			return "relayed"
		}
		// A direct path is only looked for once something is sent, so a first
		// answer through the relay may mean no more than that: look again.
		time.Sleep(time.Second)
	}
	return ""
}

// answers reports whether the server answers a connection attempt within the
// dial timeout. The attempt asks for the reserved port, so the server
// refuses, and a refusal is an answer; a server set up to drop such attempts
// without a word would count as lost.
func (f *Forwarder) answers(ctx context.Context) bool {
	attempt, cancel := context.WithTimeout(ctx, f.dialTimeout)
	defer cancel()
	if conn, err := f.client.DialTCPPort(attempt, tunnel.WireguardReservedPort); err == nil {
		conn.Close()
	}
	return attempt.Err() == nil
}

// serve accepts connections on ln, the listener of binding i, until it fails or is closed.
func (f *Forwarder) serve(ctx context.Context, ln net.Listener, i int) error {
	for {
		conn, err := ln.Accept()
		if err != nil {
			return err
		}
		go f.forward(ctx, conn, i)
	}
}

// forward connects conn to the remote end of binding i and copies both ways until both sides are done.
func (f *Forwarder) forward(ctx context.Context, conn net.Conn, i int) {
	r := f.remotes[i]
	dialCtx, cancel := context.WithTimeout(ctx, f.dialTimeout)
	var backend net.Conn
	var err error
	if r.addrPort.IsValid() {
		backend, err = f.client.DialTCP(dialCtx, r.addrPort)
	} else {
		backend, err = f.client.DialTCPPort(dialCtx, r.port)
	}
	cancel()
	if err != nil {
		if ctx.Err() == nil {
			fmt.Fprintf(f.out, "Backend dial error: remote %s: %s\n", f.bindings[i].Remote, clean(err))
		}
		conn.Close()
		return
	}
	// When Run ends, closing the tunnel side tells the server that this connection is over.
	stop := context.AfterFunc(ctx, func() { backend.Close() })
	defer stop()
	tailcat.ProxyConns(conn, backend)
}

// remote is the far end of a binding. Exactly one field is set.
type remote struct {
	addrPort netip.AddrPort // "ip:port": reached through the server
	port     uint16         // "port": served by the server itself
}

func parseRemote(s string) (remote, error) {
	if ap, err := netip.ParseAddrPort(s); err == nil && ap.Port() != 0 {
		return remote{addrPort: ap}, nil
	}
	if p, err := strconv.ParseUint(s, 10, 16); err == nil && p != 0 {
		return remote{port: uint16(p)}, nil
	}
	return remote{}, errors.New(`must be "ip:port" or "port"`)
}

// NewKey returns a new private key as auth_secret holds it, in the form the
// library's own key tool writes, and its public key as a line for the server
// to list among the keys it admits.
func NewKey() (private, public []byte, err error) {
	file := tailcat.NewPrivateKey()
	private, err = json.MarshalIndent(file, "", "\t")
	return private, []byte(file.Private.Public().String() + "\n"), err
}

// parseKey reads the user's private key from the content of auth_secret.
func parseKey(data []byte) (key.NodePrivate, error) {
	var file tailcat.PrivateKey
	if err := json.Unmarshal(data, &file); err != nil || file.Private.IsZero() {
		return key.NodePrivate{}, errors.New("auth_secret does not contain a valid key")
	}
	return file.Private, nil
}

// clean returns the text of err when it is fit to show to the user.
func clean(err error) string {
	if strings.Contains(strings.ToLower(err.Error()), "tailcat") {
		return "internal error"
	}
	return err.Error()
}
