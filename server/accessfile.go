package main

import (
	"errors"
	"fmt"
	"os"
	"slices"
	"time"

	"go.yaml.in/yaml/v3"
)

// accessFile is the path of the access file, tunnel.yml.
type accessFile string

// shortcut: the file is parsed at every read (14 ms at 1,000 keys, 150 ms at 10,000); beyond a few thousand keys, keep the last bytes and skip the parse when they are the same.
func (name accessFile) Read() (Access, error) {
	content, err := os.ReadFile(string(name))
	if err != nil {
		return Access{}, err
	}
	a, err := parseAccess(content)
	if err != nil {
		return Access{}, fmt.Errorf("%s: %w", name, err)
	}
	return a, nil
}

// parseAccess reads the four sections as raw entries and decodes each on its
// own, so that one entry of the wrong kind costs that entry, not the file.
func parseAccess(content []byte) (Access, error) {
	var file struct {
		Services map[string]yaml.Node `yaml:"tunnel_services"`
		Ports    map[string]yaml.Node `yaml:"tunnel_ports_services"`
		Roles    map[string]yaml.Node `yaml:"tunnel_roles"`
		Keys     []yaml.Node          `yaml:"tunnel_keys"`
	}
	if err := yaml.Unmarshal(content, &file); err != nil {
		return Access{}, err
	}
	if file.Keys == nil {
		return Access{}, errors.New("no tunnel_keys section: the file is empty or cut short")
	}

	a := Access{Services: map[string]string{}, Ports: map[string]string{}, Roles: map[string][]string{}}
	for name, node := range file.Services {
		var service string
		if node.Decode(&service) != nil {
			a.Problems = append(a.Problems, fmt.Sprintf("line %d: service %q: not a text: left out", node.Line, name))
			continue
		}
		a.Services[name] = service
	}
	for port, node := range file.Ports {
		var service string
		if node.Decode(&service) != nil {
			a.Problems = append(a.Problems, fmt.Sprintf("line %d: tunnel port %s: not a service name: left out", node.Line, port))
			continue
		}
		a.Ports[port] = service
	}
	for name, node := range file.Roles {
		var services []string
		if node.Decode(&services) != nil {
			a.Problems = append(a.Problems, fmt.Sprintf("line %d: role %q: not a list of services: left out", node.Line, name))
			continue
		}
		a.Roles[name] = services
	}
	for _, node := range file.Keys {
		var entry struct {
			Name      string    `yaml:"name"`
			Roles     []string  `yaml:"roles"`
			Expires   yaml.Node `yaml:"expires"` // a node: left empty, it must not pass for absent
			Wireguard *struct {
				Key string `yaml:"key"`
			} `yaml:"wireguard"`
		}
		if node.Decode(&entry) != nil {
			a.Problems = append(a.Problems, fmt.Sprintf("line %d: key entry: a value of the wrong kind, or an option given twice: left out", node.Line))
			continue
		}
		k := KeyEntry{Name: entry.Name, Roles: entry.Roles}
		if !entry.Expires.IsZero() {
			if k.Expires = parseExpires(entry.Expires); k.Expires == nil {
				a.Problems = append(a.Problems, fmt.Sprintf("line %d: key %q: expires is not a date like 20270331Z or 202703311700Z: left out", entry.Expires.Line, entry.Name))
				continue
			}
		}
		if entry.Wireguard != nil {
			if entry.Wireguard.Key == "" {
				a.Problems = append(a.Problems, fmt.Sprintf("line %d: key %q: wireguard without a key: left out", node.Line, entry.Name))
				continue
			}
			k.Wireguard = entry.Wireguard.Key
		}
		a.Keys = append(a.Keys, k)
	}
	slices.Sort(a.Problems) // the maps have no order, and two reads of one content must be identical
	return a, nil
}

// parseExpires reads a date in the format of sshd's expiry-time, which gets
// the same text: in UTC with a Z, else in local time. It returns nil for
// anything else.
func parseExpires(node yaml.Node) *time.Time {
	var text string
	node.Decode(&text) // "" when it is not a text
	for _, layout := range []string{"20060102", "200601021504", "20060102150405"} {
		if t, err := time.Parse(layout+"Z", text); err == nil {
			return &t
		}
		if t, err := time.ParseInLocation(layout, text, time.Local); err == nil {
			return &t
		}
	}
	return nil
}
