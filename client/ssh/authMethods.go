package ssh

import (
	"crypto/ed25519"
	"encoding/pem"
	"strings"

	"golang.org/x/crypto/ssh"
)

func GetAuthMethod(authSecret []byte, authType string) (ssh.AuthMethod, error) {
	if authType == "key" {
		signer, err := ssh.ParsePrivateKey(authSecret)
		if err != nil {
			return nil, err
		}
		return ssh.PublicKeys(signer), nil
	}

	// Without the newline an editor leaves at the end of the file.
	return ssh.Password(strings.TrimRight(string(authSecret), "\r\n")), nil
}

// NewKey returns a new private key as GetAuthMethod reads it with authType "key",
// and its public key as a line for the authorized_keys of the user to be sshed as.
func NewKey() (private, public []byte, err error) {
	publicKey, privateKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		return nil, nil, err
	}
	// Without passphrase: GetAuthMethod could not open the key otherwise.
	block, err := ssh.MarshalPrivateKey(privateKey, "")
	if err != nil {
		return nil, nil, err
	}
	authorizedKey, err := ssh.NewPublicKey(publicKey)
	if err != nil {
		return nil, nil, err
	}
	return pem.EncodeToMemory(block), ssh.MarshalAuthorizedKey(authorizedKey), nil
}
