package main

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

const exampleFile = `# an access file that other tools read too, with names of their own
tunnel_user: tunnel
admin_public_ips: [203.0.113.7, 198.51.100.9]

tunnel_services:             # name -> exact ip:port
  dev_db: "10.0.0.20:5432"
  v6: "[fd00::20]:5432"
tunnel_ports_services:       # port offered by the server -> service
  5432: "dev_db"
tunnel_roles:                # role -> services
  dev: [dev_db, v6]
tunnel_keys:
  - name: alice
    roles: [dev]
    ssh:
      key: "ssh-ed25519 AAAA"
    wireguard:
      key: "nodekey:00"      # the content of the user's auth_secret.pub
  - name: bob
    roles: [dev]
    ssh:
      key: "ssh-ed25519 BBBB"
`

var exampleAccess = Access{
	Services: map[string]string{"dev_db": "10.0.0.20:5432", "v6": "[fd00::20]:5432"},
	Ports:    map[string]string{"5432": "dev_db"},
	Roles:    map[string][]string{"dev": {"dev_db", "v6"}},
	Keys: []KeyEntry{
		{Name: "alice", Roles: []string{"dev"}, Wireguard: "nodekey:00"},
		{Name: "bob", Roles: []string{"dev"}},
	},
}

func TestParseAccess(t *testing.T) {
	for _, content := range []string{exampleFile, strings.ReplaceAll(exampleFile, "\n", "\r\n")} {
		got, err := parseAccess([]byte(content))
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(got, exampleAccess) {
			t.Errorf("got %+v, want %+v", got, exampleAccess)
		}
	}
}

func TestParseAccessRefused(t *testing.T) {
	for name, content := range map[string]string{
		"not yaml":           "tunnel_services: [",
		"services is a list": "tunnel_services: [a, b]\ntunnel_keys: []",
		"keys is a map":      "tunnel_keys: {name: x}",
		"section twice":      "tunnel_roles: {}\ntunnel_roles: {}\ntunnel_keys: []",
		"service twice":      "tunnel_services: {a: \"1.1.1.1:1\", a: \"1.1.1.1:2\"}\ntunnel_keys: []",
		"tunnel port twice":  "tunnel_ports_services: {5432: a, \"5432\": b}\ntunnel_keys: []",
		"role twice":         "tunnel_roles: {dev: [a], dev: [b]}\ntunnel_keys: []",
		"no keys":            "tunnel_services: {}",
		"keys without value": "tunnel_keys:",
		"empty":              "",
		"unquoted ipv6":      "tunnel_services:\n  v6: [fd00::20]:5432\ntunnel_keys: []",
	} {
		if _, err := parseAccess([]byte(content)); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	got, err := parseAccess([]byte("tunnel_keys: []"))
	if err != nil || len(got.Keys) != 0 {
		t.Errorf("tunnel_keys: []: got %+v, %v", got, err)
	}
}

func TestParseAccessEntries(t *testing.T) {
	for name, tc := range map[string]struct{ content, problem string }{
		"roles a text":     {"tunnel_keys:\n  - name: a\n    roles: dev", "line 2: key entry: a value of the wrong kind, or an option given twice: left out"},
		"entry a text":     {"tunnel_keys:\n  - alice", "line 2: key entry: a value of the wrong kind, or an option given twice: left out"},
		"roles twice":      {"tunnel_keys:\n  - roles: [a]\n    roles: [b]", "line 2: key entry: a value of the wrong kind, or an option given twice: left out"},
		"service a list":   {"tunnel_services:\n  dev_db: [a]\ntunnel_keys: []", `line 2: service "dev_db": not a text: left out`},
		"port a list":      {"tunnel_ports_services:\n  5432: [a]\ntunnel_keys: []", "line 2: tunnel port 5432: not a service name: left out"},
		"role a text":      {"tunnel_roles:\n  dev:\n    a: b\ntunnel_keys: []", `line 3: role "dev": not a list of services: left out`},
		"wireguard empty":  {"tunnel_keys:\n  - name: alice\n    wireguard: {}", `line 2: key "alice": wireguard without a key: left out`},
		"wireguard a text": {"tunnel_keys:\n  - name: a\n    wireguard: \"nodekey:00\"", "line 2: key entry: a value of the wrong kind, or an option given twice: left out"},
	} {
		got, err := parseAccess([]byte(tc.content))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if !reflect.DeepEqual(got.Problems, []string{tc.problem}) || len(got.Keys) != 0 || len(got.Services) != 0 || len(got.Ports) != 0 || len(got.Roles) != 0 {
			t.Errorf("%s: got %+v", name, got)
		}
	}

	got, err := parseAccess([]byte("tunnel_ports_services:\n  \"5432\": a\n  05432: b\ntunnel_keys:\n  - name: a\n    wireguard:\n  - name: b\n    ssh: [not, read]\n    wireguard: {key: \"nodekey:00\"}\n"))
	want := Access{
		Services: map[string]string{},
		Ports:    map[string]string{"5432": "a", "05432": "b"},
		Roles:    map[string][]string{},
		Keys:     []KeyEntry{{Name: "a"}, {Name: "b", Wireguard: "nodekey:00"}},
	}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("kept as written: got %+v, %v", got, err)
	}

	mixed := []byte(`tunnel_services:
  a: [x]
  b: [y]
tunnel_ports_services:
  1: [x]
tunnel_roles:
  r: text
tunnel_keys:
  - name: k
    wireguard: {}
  - zzz
`)
	first, _ := parseAccess(mixed)
	second, _ := parseAccess(mixed)
	if len(first.Problems) != 6 || !reflect.DeepEqual(first, second) {
		t.Errorf("two reads differ or miss problems: %+v, %+v", first, second)
	}
}

func TestParseExpires(t *testing.T) {
	parse := func(value string) Access {
		got, err := parseAccess([]byte("tunnel_keys: [{name: a, expires: " + value + "}]"))
		if err != nil {
			t.Fatalf("expires %s: %v", value, err)
		}
		return got
	}
	for text, want := range map[string]time.Time{
		"2027-03-31T17:00:00Z": time.Date(2027, 3, 31, 17, 0, 0, 0, time.UTC),
		"2027-03-31T17:00:59Z": time.Date(2027, 3, 31, 17, 0, 59, 0, time.UTC),
		"2028-02-29T00:00:00Z": time.Date(2028, 2, 29, 0, 0, 0, 0, time.UTC),
		"20270331":             time.Date(2027, 3, 31, 0, 0, 0, 0, time.Local),
		"202703311700":         time.Date(2027, 3, 31, 17, 0, 0, 0, time.Local),
		"20270331170059":       time.Date(2027, 3, 31, 17, 0, 59, 0, time.Local),
		"20270331Z":            time.Date(2027, 3, 31, 0, 0, 0, 0, time.UTC),
		"202703311700Z":        time.Date(2027, 3, 31, 17, 0, 0, 0, time.UTC),
		"20270331170059Z":      time.Date(2027, 3, 31, 17, 0, 59, 0, time.UTC),
	} {
		if got := parse(`"` + text + `"`); len(got.Keys) != 1 || got.Keys[0].Expires == nil || *got.Keys[0].Expires != want {
			t.Errorf("expires %s: got %+v, want %v", text, got, want)
		}
	}
	for _, text := range []string{
		"", "null", `""`, "[]", "{}", "true", "20270229", "2027033", "2027033117", "202703312400", "20270331z", "2027-03-31", "202703311700+0100", "secret",
		`"2027-03-31T17:00:00+00:00"`, `"2027-03-31T18:00:00+01:00"`, // an offset
		`"2027-03-31T17:00:00.5Z"`, `"2027-03-31T17:00:00,5Z"`, `"2027-03-31T17:00:00.000Z"`, // a fraction of a second
		`"2027-03-31T17:00:00"`, `"2027-03-31T17:00Z"`, `"2027-03-31T7:00:00Z"`, `"2027-03-31 17:00:00Z"`, `"2027-03-31t17:00:00z"`, `" 2027-03-31T17:00:00Z"`, // no Z, no seconds, another spelling
		`"2027-02-29T00:00:00Z"`, `"2027-03-31T24:00:00Z"`, `"0000-01-01T00:00:00Z"`, // not in the calendar, the year 0
		`"20270331170059.5Z"`, `"20270331170059,5Z"`, `"20270331170059.5"`, `"20270331170059.0Z"`, `"00000101Z"`, `"00000101"`, // the same in a compact date
	} {
		if got := parse(text); len(got.Keys) != 0 || len(got.Problems) != 1 || !strings.HasPrefix(got.Problems[0], `line 1: key "a": expires is not a date `) || strings.Contains(got.Problems[0], "secret") {
			t.Errorf("expires %s: got %+v", text, got)
		}
	}

	// A bad or misplaced expires costs its entry only, and an entry without one is permanent.
	got, err := parseAccess([]byte(`tunnel_keys:
  - {name: a, expires: "2027-03-31", wireguard: {key: "nodekey:0a"}}
  - {name: b, wireguard: {key: "nodekey:0b", expires: "2027-03-31T17:00:00Z"}}
  - {name: c, ssh: {expires: "2027-03-31T17:00:00Z"}, wireguard: {key: "nodekey:0c"}}
  - {name: d, expires: "2027-03-31T17:00:00Z", ssh: {expires: }, wireguard: {key: "nodekey:0d"}}
  - {name: e, expires: "2027-03-31T17:00:00Z", wireguard: {key: "nodekey:0e"}}
  - {name: f, wireguard: {key: "nodekey:0f"}}
`))
	deadline := time.Date(2027, 3, 31, 17, 0, 0, 0, time.UTC)
	want := Access{
		Services: map[string]string{},
		Ports:    map[string]string{},
		Roles:    map[string][]string{},
		Keys:     []KeyEntry{{Name: "e", Expires: &deadline, Wireguard: "nodekey:0e"}, {Name: "f", Wireguard: "nodekey:0f"}},
		Problems: []string{
			`line 2: key "a": expires is not a date like "2027-03-31T17:00:00Z": left out`,
			`line 3: key "b": expires belongs beside roles, not inside ssh or wireguard: left out`,
			`line 4: key "c": expires belongs beside roles, not inside ssh or wireguard: left out`,
			`line 5: key "d": expires belongs beside roles, not inside ssh or wireguard: left out`,
		},
	}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("six entries: got %+v, %v", got, err)
	}
}

func TestAccessFileRead(t *testing.T) {
	dir := t.TempDir()
	name := filepath.Join(dir, "tunnel_access.yml")
	if _, err := accessFile(name).Read(); err == nil || !strings.Contains(err.Error(), name) {
		t.Errorf("missing file: %v", err)
	}
	if _, err := accessFile(dir).Read(); err == nil {
		t.Error("directory: no error")
	}

	if err := os.WriteFile(name, []byte("tunnel_services: ["), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := accessFile(name).Read(); err == nil || !strings.HasPrefix(err.Error(), name+": ") {
		t.Errorf("refused file: %v", err)
	}

	if err := os.WriteFile(name, []byte(exampleFile), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := accessFile(name).Read()
	if err != nil || !reflect.DeepEqual(got, exampleAccess) {
		t.Errorf("valid file: got %+v, %v", got, err)
	}
}
