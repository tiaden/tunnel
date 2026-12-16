package main

import (
	"fmt"
	"net/netip"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"spedlabs/tunnel"

	"tailscale.com/types/key"
)

const aliceKey = "nodekey:dc728ca34193373454195ae1699bb7925f2f7bc86309e9e237ea28a179d00230"

func example() Access {
	return Access{
		Services: map[string]string{"dev_ssh": "10.0.0.20:22", "dev_db": "10.0.0.20:5432", "qa_db": "10.0.0.30:5432", "home": "127.0.0.1:8080", "v6": "[fd00::20]:5432"},
		Ports:    map[string]string{"2222": "dev_ssh", "5432": "dev_db", "5433": "qa_db"},
		Roles:    map[string][]string{"devbox": {"dev_ssh"}, "dev": {"dev_db"}, "qa": {"qa_db"}},
		Keys: []KeyEntry{
			{Name: "alice", Roles: []string{"devbox", "dev"}, Wireguard: aliceKey},
			{Name: "bob", Roles: []string{"dev", "qa"}}, // ssh only
		},
	}
}

var (
	devDB  = netip.MustParseAddrPort("10.0.0.20:5432")
	devSSH = netip.MustParseAddrPort("10.0.0.20:22")
	qaDB   = netip.MustParseAddrPort("10.0.0.30:5432")
)

func TestNewRules(t *testing.T) {
	var alice key.NodePublic
	if err := alice.UnmarshalText([]byte(aliceKey)); err != nil {
		t.Fatal(err)
	}
	other := key.NewNode().Public()
	a := example()
	r, problems := newRules(a, time.Now())
	if len(problems) != 0 {
		t.Errorf("problems: %q", problems)
	}

	if !r.Admits(alice) || !slices.Equal(r.Admitted(), []key.NodePublic{alice}) {
		t.Errorf("Admits(alice) = %v, Admitted() = %v", r.Admits(alice), r.Admitted())
	}
	for port, want := range map[uint16]netip.AddrPort{5432: devDB, 5433: qaDB} {
		if to, ok := r.Port(port); !ok || to != want {
			t.Errorf("Port(%d) = %v, %v", port, to, ok)
		}
	}
	if to, ok := r.Port(9); ok {
		t.Errorf("Port(9) = %v", to)
	}
	for to, want := range map[string]bool{"10.0.0.20:22": true, "127.0.0.1:8080": true, "[fd00::20]:5432": true, "10.0.0.20:23": false} {
		if r.Serves(netip.MustParseAddrPort(to)) != want {
			t.Errorf("Serves(%s) != %v", to, want)
		}
	}
	for _, c := range []struct {
		k    key.NodePublic
		to   netip.AddrPort
		want bool
	}{{alice, devDB, true}, {alice, devSSH, true}, {alice, qaDB, false}, {other, devDB, false}, {key.NodePublic{}, devDB, false}} {
		if r.MayReach(c.k, c.to) != c.want {
			t.Errorf("MayReach(%v, %v) != %v", c.k, c.to, c.want)
		}
	}
	if r.Name(alice) != "alice" || r.Name(other) != other.String() || r.Why(other) != "not listed" {
		t.Errorf("Name(alice) = %q, Name(other) = %q, Why(other) = %q", r.Name(alice), r.Name(other), r.Why(other))
	}
	if s := r.Service(devDB); s != "dev_db 10.0.0.20:5432" {
		t.Errorf("Service = %q", s)
	}
	want := []string{
		"rules in effect: keys admitted: 1, services: 5, tunnel ports: 3",
		"  alice: dev_db 10.0.0.20:5432 (tunnel port 5432), dev_ssh 10.0.0.20:22 (tunnel port 2222)",
	}
	if lines := r.Lines(); !slices.Equal(lines, want) {
		t.Errorf("Lines() = %q", lines)
	}

	none := &Rules{}
	if _, ok := none.Port(5432); ok || none.Admits(alice) || len(none.Admitted()) != 0 || none.Serves(devDB) {
		t.Error("&Rules{} admits or serves")
	}
	if lines := none.Lines(); !slices.Equal(lines, []string{"rules in effect: keys admitted: 0, services: 0, tunnel ports: 0"}) {
		t.Errorf("(&Rules{}).Lines() = %q", lines)
	}

	if !reflect.DeepEqual(a, example()) {
		t.Errorf("newRules changed its data: %+v", a)
	}
}

func TestNewRulesMistakes(t *testing.T) {
	var alice key.NodePublic
	if err := alice.UnmarshalText([]byte(aliceKey)); err != nil {
		t.Fatal(err)
	}
	holds := func(problems []string, text string) bool {
		return slices.ContainsFunc(problems, func(p string) bool { return strings.Contains(p, text) })
	}
	now := time.Date(2027, 3, 31, 17, 0, 0, 0, time.UTC)
	later := now.Add(time.Second)
	type row struct {
		name   string
		change func(a *Access)
		want   string // a text that one problem line holds; "": no problem at all
		check  func(t *testing.T, r *Rules, problems []string)
	}
	var rows []row

	devDBGone := func(t *testing.T, r *Rules, problems []string) {
		if _, ok := r.Port(5432); ok || !holds(problems, `tunnel port 5432: service "dev_db" does not exist: not served`) {
			t.Errorf("tunnel port 5432 served: %q", problems)
		}
		if !r.Admits(alice) || !r.MayReach(alice, devSSH) {
			t.Error("alice lost dev_ssh")
		}
	}
	for _, text := range []string{"db.internal:5432", "10.0.0.20", "10.0.0.20:0", ""} {
		rows = append(rows, row{"service " + text, func(a *Access) { a.Services["dev_db"] = text },
			fmt.Sprintf(`service "dev_db": %q is not an ip:port: the service does not exist`, text), devDBGone})
	}
	for _, text := range []string{"0.0.0.0:80", "[::]:80", "224.0.0.1:80", "[ff02::1]:80", "[fe80::1%eth0]:80", "[64:ff9b::a00:14]:80", "[::ffff:10.0.0.20%eth0]:5432"} {
		rows = append(rows, row{"service " + text, func(a *Access) { a.Services["dev_db"] = text },
			fmt.Sprintf(`service "dev_db": %q cannot be a destination: the service does not exist`, text), devDBGone})
	}
	rows = append(rows,
		row{"mapped IPv4", func(a *Access) { a.Services["dev_db"] = "[::ffff:10.0.0.20]:5432" }, "",
			func(t *testing.T, r *Rules, _ []string) {
				if !r.Serves(devDB) {
					t.Error("10.0.0.20:5432 not served")
				}
			}},
		row{"IPv6 written in full", func(a *Access) { a.Services["v6"] = "[FD00:0:0:0:0:0:0:20]:5432" }, "",
			func(t *testing.T, r *Rules, _ []string) {
				if !r.Serves(netip.MustParseAddrPort("[fd00::20]:5432")) {
					t.Error("[fd00::20]:5432 not served")
				}
			}},
		row{"two names for one address", func(a *Access) {
			a.Services["alias_db"] = "10.0.0.20:5432"
			a.Ports["5440"] = "alias_db"
			a.Roles["dev"] = []string{"alias_db"}
			a.Roles["devbox"] = []string{"dev_ssh", "home"}
		}, "", func(t *testing.T, r *Rules, _ []string) {
			if !r.MayReach(alice, devDB) || r.Service(devDB) != "alias_db,dev_db 10.0.0.20:5432" {
				t.Errorf("MayReach = %v, Service = %q", r.MayReach(alice, devDB), r.Service(devDB))
			}
			want := []string{
				"rules in effect: keys admitted: 1, services: 5, tunnel ports: 4",
				"  alice: alias_db,dev_db 10.0.0.20:5432 (tunnel port 5432, 5440), dev_ssh 10.0.0.20:22 (tunnel port 2222), home 127.0.0.1:8080",
			}
			if lines := r.Lines(); !slices.Equal(lines, want) {
				t.Errorf("Lines() = %q", lines)
			}
		}},
	)
	for _, text := range []string{"05432", "0", "65536", "+80", "x", strconv.Itoa(tunnel.WireguardReservedPort)} {
		rows = append(rows, row{"tunnel port " + text, func(a *Access) { a.Ports = map[string]string{text: "dev_db"} },
			fmt.Sprintf("tunnel port %s: not a port from 1 to %d written without a leading zero: not served", text, tunnel.WireguardReservedPort-1),
			func(t *testing.T, r *Rules, _ []string) {
				if line := r.Lines()[0]; !strings.HasSuffix(line, "tunnel ports: 0") {
					t.Errorf("served: %q", line)
				}
			}})
	}
	rows = append(rows,
		row{"tunnel port below the reserved one", func(a *Access) { a.Ports = map[string]string{strconv.Itoa(tunnel.WireguardReservedPort - 1): "dev_db"} }, "",
			func(t *testing.T, r *Rules, _ []string) {
				if to, ok := r.Port(tunnel.WireguardReservedPort - 1); !ok || to != devDB {
					t.Errorf("Port = %v, %v", to, ok)
				}
			}},
		row{"role with an unknown service", func(a *Access) { a.Roles["dev"] = []string{"nope", "dev_db"} }, `role "dev": service "nope" does not exist`,
			func(t *testing.T, r *Rules, _ []string) {
				if !r.MayReach(alice, devDB) {
					t.Error("alice lost dev_db")
				}
			}},
		row{"entry with an unknown role", func(a *Access) { a.Keys[0].Roles = []string{"nope", "dev"} }, `key "alice": role "nope" does not exist`,
			func(t *testing.T, r *Rules, _ []string) {
				if !r.Admits(alice) || !r.MayReach(alice, devDB) {
					t.Error("alice lost dev_db")
				}
			}},
	)
	noService := func(t *testing.T, r *Rules, _ []string) {
		if r.Admits(alice) || !strings.Contains(r.Why(alice), `key "alice"`) {
			t.Errorf("Admits(alice) = %v, Why(alice) = %q", r.Admits(alice), r.Why(alice))
		}
	}
	for name, roles := range map[string][]string{"no role": nil, "unknown role": {"nope"}, "role without service": {"empty"}} {
		rows = append(rows, row{name, func(a *Access) { a.Roles["empty"] = []string{}; a.Keys[0].Roles = roles },
			`key "alice": its roles lead to no service: not admitted`, noService})
	}
	notAdmitted := func(t *testing.T, r *Rules, _ []string) {
		if r.Admits(alice) {
			t.Error("alice admitted")
		}
	}
	for _, text := range []string{"nodekey:zz", "ssh-ed25519 AAAA", "nodekey:" + strings.Repeat("0", 64)} {
		rows = append(rows, row{"key " + text, func(a *Access) { a.Keys[0].Wireguard = text },
			`key "alice": its wireguard key is not a key: not admitted`, notAdmitted})
	}
	same := `key "alice" and key "bob": the same wireguard key: neither is admitted`
	rows = append(rows,
		row{"key with spaces and a line end", func(a *Access) { a.Keys[0].Wireguard = " " + aliceKey + "\r\n" }, "",
			func(t *testing.T, r *Rules, _ []string) {
				if !r.Admits(alice) {
					t.Error("alice not admitted")
				}
			}},
		row{"same key twice", func(a *Access) { a.Keys[1].Wireguard = aliceKey }, same,
			func(t *testing.T, r *Rules, _ []string) {
				if r.Admits(alice) || r.Why(alice) != same {
					t.Errorf("Admits(alice) = %v, Why(alice) = %q", r.Admits(alice), r.Why(alice))
				}
			}},
		row{"same key three times", func(a *Access) {
			a.Keys[1].Wireguard = aliceKey
			a.Keys = append(a.Keys, KeyEntry{Name: "carol", Roles: []string{"dev"}, Wireguard: aliceKey})
		}, "neither is admitted", notAdmitted},
		row{"same key twice, the first expired", func(a *Access) { a.Keys[0].Expires = &now; a.Keys[1].Wireguard = aliceKey }, same, notAdmitted},
		row{"same key twice, the second expired", func(a *Access) { a.Keys[1].Expires = &now; a.Keys[1].Wireguard = aliceKey }, same, notAdmitted},
		row{"expired", func(a *Access) { a.Keys[0].Expires = &now }, `key "alice": expired at 2027-03-31T17:00:00Z: not admitted`,
			func(t *testing.T, r *Rules, problems []string) {
				if r.Admits(alice) || r.Why(alice) != problems[0] {
					t.Errorf("Admits(alice) = %v, Why(alice) = %q", r.Admits(alice), r.Why(alice))
				}
			}},
		row{"not expired yet", func(a *Access) { a.Keys[0].Expires = &later }, "",
			func(t *testing.T, r *Rules, _ []string) {
				if line := r.Lines()[1]; !r.Admits(alice) || !strings.HasPrefix(line, "  alice (until 2027-03-31T17:00:01Z): ") {
					t.Errorf("Admits(alice) = %v, line %q", r.Admits(alice), line)
				}
			}},
		row{"same key, the second without service", func(a *Access) { a.Keys[1] = KeyEntry{Name: "bob", Wireguard: aliceKey} }, same, notAdmitted},
		row{"entry without name nor service", func(a *Access) {
			a.Keys = append(a.Keys, KeyEntry{Wireguard: key.NewNode().Public().String()})
		}, "key entry 3: its roles lead to no service: not admitted", func(t *testing.T, r *Rules, problems []string) {
			if !slices.ContainsFunc(problems, func(p string) bool { return strings.HasPrefix(p, "key entry 3") }) {
				t.Errorf("problems: %q", problems)
			}
		}},
		row{"problems of the backend", func(a *Access) {
			a.Problems = []string{"line 3: left out"}
			a.Keys[0].Roles = []string{"nope", "dev"}
		}, `key "alice": role "nope" does not exist`, func(t *testing.T, r *Rules, problems []string) {
			if problems[0] != "line 3: left out" {
				t.Errorf("problems: %q", problems)
			}
		}},
		row{"six mistakes", func(a *Access) {
			a.Services["dev_db"] = "db.internal:5432"
			a.Services["any"] = "0.0.0.0:80"
			a.Ports["0"] = "qa_db"
			a.Roles["qa"] = []string{"nope", "qa_db"}
			a.Keys[0].Roles = []string{"nope", "dev"}
			a.Keys = append(a.Keys, KeyEntry{Name: "carol", Wireguard: "nodekey:zz"})
		}, "is not an ip:port", func(t *testing.T, r *Rules, problems []string) {
			if len(problems) < 6 {
				t.Errorf("problems: %q", problems)
			}
		}},
	)

	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			a := example()
			row.change(&a)
			r, problems := newRules(a, now)
			if _, again := newRules(a, now); !slices.Equal(problems, again) {
				t.Errorf("two calls, two answers:\n%q\n%q", problems, again)
			}
			if row.want == "" && len(problems) != 0 {
				t.Errorf("problems: %q", problems)
			}
			if row.want != "" && !holds(problems, row.want) {
				t.Errorf("no problem holds %q: %q", row.want, problems)
			}
			row.check(t, r, problems)
		})
	}
}
