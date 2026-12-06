// Package tunnel holds what the client and the server share: the format of
// tunnel_config.yml (config.go), the reserved port and Clean.
package tunnel

import "strings"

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
