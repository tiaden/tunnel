package main

import (
	"context"
	"errors"
	"io"
	"log"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/tailscale/tailcat"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
)

// wireguard is the wireguard side of the server: it admits keys and forwards
// connections as the rules in force allow.
type wireguard struct {
	node *tailcat.Server // hooks set; Start and Close are the caller's
	logf func(format string, args ...any)

	mu     sync.Mutex              // one lock for what follows: a reload swaps the rules and cuts in one step
	rules  *Rules                  // in force
	links  map[*link]struct{}      // the connections being forwarded
	said   map[key.NodePublic]bool // refused keys logged since saidAt
	saidAt time.Time
}

// link is one connection being forwarded.
type link struct {
	key             key.NodePublic
	to              netip.AddrPort
	who             string // "alice -> dev_db 10.0.0.20:5432", for the log
	tunnel, service net.Conn
}

// maxLoggedRefusals bounds the refused keys logged in a minute. A refused
// client retries every second, and anyone who holds the server's address can
// register under keys of their own: the log must not fill, nor said grow
// without bound.
const maxLoggedRefusals = 100

// newWireguard returns the wireguard side of a server with key pk. It admits
// nobody until a reload puts rules in force.
func newWireguard(pk *tailcat.PrivateKey, logf func(format string, args ...any)) *wireguard {
	w := &wireguard{logf: logf, rules: &Rules{}, links: map[*link]struct{}{}}
	w.node = &tailcat.Server{
		Key:          pk.Private,
		PresharedKey: pk.Public.PresharedKey,
		Region:       pk.Public.Region[0],
		Logf:         func(string, ...any) {},
		AllowClient:  w.allow,
		OnTCP: func(port uint16) func(net.Conn) {
			if to, ok := w.inForce().Port(port); ok {
				return w.forward(to)
			}
			return nil
		},
		OnTCPForward: func(to netip.AddrPort) func(net.Conn) {
			if w.inForce().Serves(to) {
				return w.forward(to)
			}
			return nil
		},
	}
	// Packages below the library write to the standard logger instead of Logf.
	log.SetOutput(io.Discard)
	return w
}

// inForce returns the rules in force. They never change once built: the
// caller asks them with the lock released.
func (w *wireguard) inForce() *Rules {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.rules
}

// allow admits the keys that the rules in force admit, and logs a refusal.
func (w *wireguard) allow(k key.NodePublic) bool {
	r := w.inForce()
	if r.Admits(k) {
		return true
	}
	if w.firstRefusal(k) {
		w.logf("refused %v: %s", k, r.Why(k))
	}
	return false
}

// firstRefusal records that k was refused, reporting whether this is the
// first refusal of k to be logged within the minute.
func (w *wireguard) firstRefusal(k key.NodePublic) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	if time.Since(w.saidAt) >= time.Minute {
		w.said, w.saidAt = map[key.NodePublic]bool{}, time.Now()
	}
	if w.said[k] || len(w.said) > maxLoggedRefusals {
		return false
	}
	w.said[k] = true
	if len(w.said) > maxLoggedRefusals {
		w.logf("refused keys: %d in a minute, the next ones are not logged", maxLoggedRefusals)
		return false
	}
	return true
}

// forward returns the handler of a connection to the service at to.
func (w *wireguard) forward(to netip.AddrPort) func(net.Conn) {
	return func(tunnel net.Conn) {
		k, _ := w.node.PeerKey(tunnel.RemoteAddr()) // not found: the zero key, which no rules admit
		r := w.inForce()
		who := r.Name(k) + " -> " + r.Service(to)
		if !r.MayReach(k, to) {
			w.logf("denied %s", who)
			tunnel.Close()
			return
		}
		service, err := net.DialTimeout("tcp", to.String(), 10*time.Second)
		if err != nil {
			w.logf("failed %s: %v", who, err)
			tunnel.Close()
			return
		}
		l := &link{key: k, to: to, who: who, tunnel: tunnel, service: service}
		if !w.add(l) {
			w.logf("denied %s", who)
			tunnel.Close()
			service.Close()
			return
		}
		w.logf("open %s", who)
		// The tunnel's connection as received: wrapped in a type of ours, the
		// library no longer recognises it and the end of the stream can be lost.
		tailcat.ProxyConns(tunnel, service)
		w.mu.Lock()
		delete(w.links, l)
		w.mu.Unlock()
	}
}

// add records l if the rules in force let l.key reach l.to. Under the lock
// that reload takes, the check and the recording are one step: a reload
// during the dial to the service cannot miss l.
func (w *wireguard) add(l *link) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	if !w.rules.MayReach(l.key, l.to) {
		return false
	}
	w.links[l] = struct{}{}
	return true
}

// reload puts rules in force, cuts the connections they deny and drops the
// connected keys they no longer admit. It returns how many of each.
func (w *wireguard) reload(rules *Rules) (cut, dropped int) {
	w.mu.Lock()
	old := w.rules
	w.rules = rules
	for l := range w.links {
		if !rules.MayReach(l.key, l.to) {
			// The tunnel side alone would leave the copy from a silent service blocked.
			l.tunnel.Close()
			l.service.Close()
			delete(w.links, l)
			w.logf("cut %s", l.who)
			cut++
		}
	}
	w.mu.Unlock()

	gone := slices.DeleteFunc(old.Admitted(), rules.Admits)
	if len(gone) > 0 {
		// Dropped at once, some of a key's connections stay hanging on the user's side.
		time.Sleep(time.Second)
	}
	for _, k := range gone {
		if w.node.DisconnectClient(k) {
			w.logf("dropped %s", old.Name(k))
			dropped++
		}
	}
	return cut, dropped
}

// newKey returns a new server key fixed to region.
func newKey(region *tailcfg.DERPRegion) (*tailcat.PrivateKey, error) {
	pk := tailcat.NewPrivateKey()
	pk.Public.Region = []*tailcfg.DERPRegion{region}
	// Expand only fills in the region's numbers, in place: no network.
	if err := pk.Public.Expand(context.Background(), tailcat.ExpandForServer); err != nil {
		return nil, err
	}
	return pk, nil
}

// nearestRegion returns the region of the public relay map with the lowest
// latency from this host. The library's own pick, in Expand, falls back to a
// random region when no relay answers; this one fails instead.
func nearestRegion() (*tailcfg.DERPRegion, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	dm, err := tailcat.FetchDERPMap(ctx, tailcat.ExpandForServer)
	if err != nil {
		return nil, errors.New("the public relay map could not be reached")
	}
	id, err := tailcat.PickBestRegion(ctx, dm)
	if err != nil || id == 0 {
		return nil, errors.New("no relay of the public relay map answered")
	}
	return dm.Regions[id], nil
}

// clean returns the text of err when it is fit to show to the user.
func clean(err error) string {
	if strings.Contains(strings.ToLower(err.Error()), "tailcat") {
		return "internal error"
	}
	return err.Error()
}
