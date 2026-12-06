// Package tunnel holds what the client and the server must agree on.
package tunnel

// WireguardReservedPort is the tunnel port that the wireguard server never
// serves. The client's check that the server is alive asks for it and counts
// on being refused: served, each check would open a connection to a service.
const WireguardReservedPort = 65535
