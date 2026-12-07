// Package tunnel holds what the client and the server share: the format of
// tunnel_config.yml (config.go), the reserved port, Clean and Version.
package tunnel

import (
	"runtime"
	"runtime/debug"
	"strings"
)

// WireguardReservedPort is the tunnel port that the wireguard server never
// serves. The client's check that the server is alive asks for it and counts
// on being refused: served, each check would open a connection to a service.
const WireguardReservedPort = 65535

// Clean returns the text of err when it is fit to show to the user.
func Clean(err error) string {
	if strings.Contains(strings.ToLower(err.Error()), "tailcat") {
		return "internal error"
	}
	return err.Error()
}

// Version returns the version that the build wrote into the program, and the
// system it was built for. The version is the tag when the program was built
// from one, else it names the commit.
// shortcut: Go writes only a tag of the form v0.x.y or v1.x.y, a tag v2.x.y needs the module path to end in /v2.
func Version() string {
	info, _ := debug.ReadBuildInfo() // there in every program that is built from a module
	return info.Main.Version + " " + runtime.GOOS + "/" + runtime.GOARCH
}
