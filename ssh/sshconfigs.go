package ssh

import (
	"fmt"
	"net"
	"time"

	"golang.org/x/crypto/ssh"
)

func GetAuthSshConfigs(sshUser string, authMethod ssh.AuthMethod, sha256Fingerprint string) *ssh.ClientConfig {
	return &ssh.ClientConfig{
		User: sshUser,
		Auth: []ssh.AuthMethod{
			authMethod,
		},
		HostKeyCallback: func(hostname string, remote net.Addr, key ssh.PublicKey) error {
			hostFingerprint := ssh.FingerprintSHA256(key)
			if hostFingerprint != sha256Fingerprint {
				return fmt.Errorf("Server %s fingerprint did not match expected %s fingerprint", hostFingerprint, sha256Fingerprint)
			}
			return nil
		},
		// How long the connect may take, and how long the server may then stay silent (see dial).
		Timeout: 30 * time.Second,
	}
}
