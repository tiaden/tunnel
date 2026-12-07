package tunnel

import (
	"errors"
	"runtime"
	"strings"
	"testing"
)

func TestClean(t *testing.T) {
	if got := Clean(errors.New("connection refused")); got != "connection refused" {
		t.Errorf("Clean kept %q; want the error's own text", got)
	}
	got := Clean(errors.New("legacy Tailcat address lacks a key"))
	if got == "" || strings.Contains(strings.ToLower(got), "tailcat") {
		t.Errorf("Clean = %q; want a text without the library's name", got)
	}
}

// What only this test checks. The rest of the format is tested where the file
// is read: client/main_test.go and server/main_test.go.
func TestParseConfig(t *testing.T) {
	// A later server may add names to its section: the client leaves it unread.
	c, err := ParseClientConfig([]byte("client:\n  tunnel_type: ssh\nserver:\n  later: [1, 2]\n"))
	if err != nil || c.TunnelType != "ssh" {
		t.Errorf("client beside an unknown server name: got %+v, %v", c, err)
	}
	// A second document would go unread, with whatever it holds.
	if _, err := ParseServerConfig([]byte("client:\n  tunnel_type: ssh\n---\nserver:\n  wireguard: {}\n")); err == nil {
		t.Error("a second document: want an error")
	}
}

// A test is not built from a tag: only the system is known here. A tag is
// checked by building one, as the release does.
func TestVersion(t *testing.T) {
	version, system, found := strings.Cut(Version(), " ")
	if !found || version == "" || system != runtime.GOOS+"/"+runtime.GOARCH {
		t.Errorf("Version() = %q; want a version, a space and %s/%s", Version(), runtime.GOOS, runtime.GOARCH)
	}
}
