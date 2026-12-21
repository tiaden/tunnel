package main

import (
	"cmp"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"spedlabs/tunnel"

	"tailscale.com/types/key"
)

// Source is the backend of the access data: the file tunnel_access.yml today
// (accessfile.go); a database can be another.
type Source interface {
	// Read returns the whole access data as it stands now, as written:
	// nothing in it is checked. An error means that there is no data to
	// give: the server then keeps the rules it has, or does not start
	// when it has none yet.
	//
	// The server calls Read every 2 s, one call at a time, keeps what it
	// gets, and applies data once two reads in a row give the same
	// (reflect.DeepEqual). A backend therefore:
	//   - gives equal data, in the same order, for as long as nothing
	//     changed. When it knows that nothing changed, it may skip its
	//     own reading and hand over the same copy again;
	//   - does not modify data that it has handed over;
	//   - keeps the text of a failure the same while its cause is the
	//     same: the server logs a failure again when its text changes;
	//   - sets a time limit on its own reading: while Read waits, nothing
	//     is applied, no key expires and the server does not stop.
	Read() (Access, error)
}

// Access is the access data as its backend holds it.
type Access struct {
	Services map[string]string   // service name -> "ip:port"
	Ports    map[string]string   // tunnel port -> service name
	Roles    map[string][]string // role -> service names
	Keys     []KeyEntry          // name, roles, expiration, wireguard key
	Problems []string            // entries the backend could not read and left out: one line each, for the log
}

type KeyEntry struct {
	Name      string
	Roles     []string
	Expires   *time.Time // nil: permanent access
	Wireguard string     // the public key as written; "" when the entry has no wireguard part
}

// Rules is who may reach what: built once from an Access, never changed afterwards.
type Rules struct {
	admitted map[key.NodePublic]entry
	why      map[key.NodePublic]string // the problem line of a listed key that is not admitted
	ports    map[uint16]netip.AddrPort // tunnel port -> service
	services map[netip.AddrPort]string // address -> its Service text
}

// entry is what an admitted key holds.
type entry struct {
	name    string
	expires *time.Time // nil: permanent access
	reach   map[netip.AddrPort]bool
}

// The tunnel carries IPv4 in this form: a service there could not be told
// apart from the IPv4 address it stands for.
var nat64 = netip.MustParsePrefix("64:ff9b::/96")

// parseService reads "ip:port" as an address the server can connect to.
func parseService(text string) (netip.AddrPort, error) {
	ap, err := netip.ParseAddrPort(text)
	if err != nil || ap.Port() == 0 {
		return netip.AddrPort{}, errors.New("is not an ip:port")
	}
	ip := ap.Addr().Unmap()
	if ip.IsUnspecified() || ip.IsMulticast() || ap.Addr().Zone() != "" || nat64.Contains(ip) { // Unmap drops the zone
		return netip.AddrPort{}, errors.New("cannot be a destination")
	}
	return netip.AddrPortFrom(ip, ap.Port()), nil
}

// newRules builds the rules that a gives at the time now, and returns them
// with the problems: a.Problems first, then its own, sorted. It only reads a.
func newRules(a Access, now time.Time) (*Rules, []string) {
	r := &Rules{
		admitted: map[key.NodePublic]entry{},
		why:      map[key.NodePublic]string{},
		ports:    map[uint16]netip.AddrPort{},
		services: map[netip.AddrPort]string{},
	}
	var problems []string

	services := map[string]netip.AddrPort{}
	names := map[netip.AddrPort][]string{}
	for name, text := range a.Services {
		to, err := parseService(text)
		if err != nil {
			problems = append(problems, fmt.Sprintf("service %q: %q %v: the service does not exist", name, text, err))
			continue
		}
		services[name] = to
		names[to] = append(names[to], name)
	}
	for to, n := range names {
		slices.Sort(n)
		r.services[to] = strings.Join(n, ",") + " " + to.String()
	}

	for text, name := range a.Ports {
		n, err := strconv.ParseUint(text, 10, 16)
		if err != nil || n == 0 || n >= tunnel.WireguardReservedPort || strconv.FormatUint(n, 10) != text {
			problems = append(problems, fmt.Sprintf("tunnel port %s: not a port from 1 to %d written without a leading zero: not served", text, tunnel.WireguardReservedPort-1))
			continue
		}
		to, ok := services[name]
		if !ok {
			problems = append(problems, fmt.Sprintf("tunnel port %s: service %q does not exist: not served", text, name))
			continue
		}
		r.ports[uint16(n)] = to
	}

	roles := map[string][]netip.AddrPort{}
	for role, list := range a.Roles {
		for _, name := range list {
			to, ok := services[name]
			if !ok {
				problems = append(problems, fmt.Sprintf("role %q: service %q does not exist", role, name))
				continue
			}
			roles[role] = append(roles[role], to)
		}
	}

	first := map[key.NodePublic]string{} // the entry that holds a key first
	for i, e := range a.Keys {
		if e.Wireguard == "" {
			continue
		}
		name, who := e.Name, fmt.Sprintf("key %q", e.Name)
		if name == "" {
			name = fmt.Sprintf("key entry %d", i+1)
			who = name
		}
		var k key.NodePublic
		if k.UnmarshalText([]byte(strings.TrimSpace(e.Wireguard))) != nil || k.IsZero() {
			problems = append(problems, who+": its wireguard key is not a key: not admitted")
			continue
		}
		reach := map[netip.AddrPort]bool{}
		for _, role := range e.Roles {
			if _, ok := a.Roles[role]; !ok {
				problems = append(problems, fmt.Sprintf("%s: role %q does not exist", who, role))
			}
			for _, to := range roles[role] {
				reach[to] = true
			}
		}
		if f, ok := first[k]; ok {
			r.why[k] = f + " and " + who + ": the same wireguard key: neither is admitted"
			problems = append(problems, r.why[k])
			delete(r.admitted, k)
			continue
		}
		first[k] = who
		if e.Expires != nil && !now.Before(*e.Expires) {
			r.why[k] = who + ": expired at " + e.Expires.UTC().Format(time.RFC3339) + ": not admitted"
			problems = append(problems, r.why[k])
			continue
		}
		if len(reach) == 0 {
			r.why[k] = who + ": its roles lead to no service: not admitted"
			problems = append(problems, r.why[k])
			continue
		}
		r.admitted[k] = entry{name, e.Expires, reach}
	}

	slices.Sort(problems)
	return r, slices.Concat(a.Problems, problems)
}

// Admits tells whether k is listed and its roles lead to a service.
func (r *Rules) Admits(k key.NodePublic) bool {
	_, ok := r.admitted[k]
	return ok
}

// Admitted returns every key that Admits.
func (r *Rules) Admitted() []key.NodePublic {
	return slices.SortedFunc(maps.Keys(r.admitted), key.NodePublic.Compare)
}

// Port returns the service that a tunnel port gives.
func (r *Rules) Port(port uint16) (to netip.AddrPort, ok bool) {
	to, ok = r.ports[port]
	return to, ok
}

// Serves tells whether to is the address of a service.
func (r *Rules) Serves(to netip.AddrPort) bool {
	_, ok := r.services[to]
	return ok
}

// MayReach tells whether a role of k lists a service at exactly to.
func (r *Rules) MayReach(k key.NodePublic, to netip.AddrPort) bool {
	return r.admitted[k].reach[to]
}

// Name returns the name of k's entry, or k itself when k is not admitted.
func (r *Rules) Name(k key.NodePublic) string {
	return cmp.Or(r.admitted[k].name, k.String())
}

// Why returns why k is not admitted.
func (r *Rules) Why(k key.NodePublic) string {
	return cmp.Or(r.why[k], "not listed")
}

// Service returns the names and the address of the service at to, as
// "dev_db 10.0.0.20:5432".
func (r *Rules) Service(to netip.AddrPort) string {
	return cmp.Or(r.services[to], to.String())
}

// Lines returns the printed form of the rules: a line of counts, then a line
// per admitted key with its expiration, if any, and the services it reaches.
func (r *Rules) Lines() []string {
	lines := []string{fmt.Sprintf("rules in effect: keys admitted: %d, services: %d, tunnel ports: %d", len(r.admitted), len(r.services), len(r.ports))}
	ports := map[netip.AddrPort][]string{}
	for _, p := range slices.Sorted(maps.Keys(r.ports)) {
		ports[r.ports[p]] = append(ports[r.ports[p]], strconv.Itoa(int(p)))
	}
	keys := slices.SortedFunc(maps.Keys(r.admitted), func(a, b key.NodePublic) int {
		return cmp.Or(strings.Compare(r.admitted[a].name, r.admitted[b].name), a.Compare(b))
	})
	for _, k := range keys {
		reach := slices.SortedFunc(maps.Keys(r.admitted[k].reach), func(a, b netip.AddrPort) int {
			return strings.Compare(r.services[a], r.services[b])
		})
		var services []string
		for _, to := range reach {
			s := r.services[to]
			if p := ports[to]; p != nil {
				s += " (tunnel port " + strings.Join(p, ", ") + ")"
			}
			services = append(services, s)
		}
		name := r.admitted[k].name
		if until := r.admitted[k].expires; until != nil {
			name += " (until " + until.UTC().Format(time.RFC3339) + ")"
		}
		lines = append(lines, "  "+name+": "+strings.Join(services, ", "))
	}
	return lines
}
