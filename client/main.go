//go:generate go run generate/generate.go

package main

import (
	"context"
	_ "embed"
	"errors"
	"fmt"
	"net"
	"os"
	"os/signal"
	"syscall"

	"spedlabs/tunnel"
	"spedlabs/tunnel/client/ssh"
	"spedlabs/tunnel/client/wireguard"
)

// getRequisiteFile returns the content of fileName in the running directory,
// or fallbackVal (what the binary embeds) when no such file is to be seen there.
func getRequisiteFile(fileName string, fallbackVal string) ([]byte, error) {
	// Stat first, as this always did: a running directory that may not be searched counts as holding no file.
	if _, err := os.Stat(fileName); err != nil {
		if fallbackVal == "" {
			return nil, errors.New(fileName + " is not present in running directory nor embedded in binary")
		}
		return []byte(fallbackVal), nil
	}
	return os.ReadFile(fileName)
}

func getTunnelConfig(fallbackVal string) (tunnel.ClientConfig, error) {
	buffer, err := getRequisiteFile("tunnel_config.yml", fallbackVal)
	if err != nil {
		return tunnel.ClientConfig{}, err
	}
	return tunnel.ParseClientConfig(buffer)
}

var (
	//go:embed auth_secret
	authSecret string
	//go:embed host_secret
	hostSecret string
	//go:embed tunnel_config.yml
	tunnelConfig string
)

func launchWireguard(ctx context.Context, tunnelConfig tunnel.ClientConfig, authSecretAsBytes []byte) error {
	hostSecretAsBytes, err := getRequisiteFile("host_secret", hostSecret)
	if err != nil {
		return fmt.Errorf("Failed to read host secret: %w", err)
	}

	forwarder, err := wireguard.New(hostSecretAsBytes, authSecretAsBytes, tunnelConfig.Bindings)
	if err != nil {
		return err
	}
	return forwarder.Run(ctx)
}

func launchSsh(ctx context.Context, tunnelConfig tunnel.ClientConfig, authSecretAsBytes []byte) error {
	// Anything else must not fall back to password: a private key would be sent to the server as one.
	if tunnelConfig.Ssh.AuthMethod != "key" && tunnelConfig.Ssh.AuthMethod != "password" {
		return errors.New("ssh.auth_method in tunnel_config.yml must be \"key\" or \"password\"")
	}
	authMethod, err := ssh.GetAuthMethod(authSecretAsBytes, tunnelConfig.Ssh.AuthMethod)
	if err != nil {
		return fmt.Errorf("Failed to parse authentication secret: %w", err)
	}

	sshConfig := ssh.GetAuthSshConfigs(tunnelConfig.Ssh.HostUser, authMethod, tunnelConfig.Ssh.HostSha256FingerPrint)

	if len(tunnelConfig.Bindings) == 0 {
		return errors.New("tunnel_config.yml has no bindings")
	}
	tunnels := []*ssh.SshTunnel{}
	for _, binding := range tunnelConfig.Bindings {
		// An empty local would listen on every interface, on a port picked by the system.
		if _, port, err := net.SplitHostPort(binding.Local); err != nil || port == "" {
			return fmt.Errorf("binding with local %q: local must be \"ip:port\"", binding.Local)
		}
		tunnels = append(
			tunnels,
			&ssh.SshTunnel{
				Config:           sshConfig,
				LocalFrontendUrl: binding.Local,
				SshServerUrl:     tunnelConfig.Ssh.HostUrl,
				RemoteBackendUrl: binding.Remote,
			},
		)
	}
	manager := &ssh.SshTunnelsManager{Tunnels: tunnels}
	return manager.Launch(ctx)
}

// run reads the requisite files, then runs the tunnel until Ctrl-C or SIGTERM
// (it then returns nil) or until something fails.
func run() error {
	tunnelConfig, err := getTunnelConfig(tunnelConfig)
	if err != nil {
		return fmt.Errorf("Failed to get tunnel configuration: %w", err)
	}

	authSecretAsBytes, err := getRequisiteFile("auth_secret", authSecret)
	if err != nil {
		return fmt.Errorf("Failed to read auth secret: %w", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	switch tunnelConfig.TunnelType {
	case "ssh":
		return launchSsh(ctx, tunnelConfig, authSecretAsBytes)
	case "wireguard":
		return launchWireguard(ctx, tunnelConfig, authSecretAsBytes)
	default:
		return errors.New("tunnel_type in tunnel_config.yml must be \"ssh\" or \"wireguard\"")
	}
}

// keygen creates the key pair of the tunnel type in tunnel_config.yml, in the
// running directory: auth_secret, which the tunnel reads there, and
// auth_secret.pub, the only file to send to the administrator.
func keygen() error {
	tunnelConfig, err := getTunnelConfig(tunnelConfig)
	if err != nil {
		return fmt.Errorf("Failed to get tunnel configuration: %w", err)
	}

	var private, public []byte
	switch tunnelConfig.TunnelType {
	case "ssh":
		// A login by password has no key.
		if tunnelConfig.Ssh.AuthMethod != "key" {
			return errors.New("ssh.auth_method in tunnel_config.yml must be \"key\" to create a key")
		}
		private, public, err = ssh.NewKey()
	case "wireguard":
		private, public, err = wireguard.NewKey()
	default:
		return errors.New("tunnel_type in tunnel_config.yml must be \"ssh\" or \"wireguard\"")
	}
	if err != nil {
		return fmt.Errorf("Failed to create key: %w", err)
	}

	for _, fileName := range []string{"auth_secret", "auth_secret.pub"} {
		// Lstat: a link counts as a file, wherever it points.
		if _, err := os.Lstat(fileName); err == nil {
			return errors.New(fileName + " already exists: remove it to create a new key")
		}
	}
	if err := os.WriteFile("auth_secret", private, 0600); err != nil {
		return fmt.Errorf("Failed to write key: %w", err)
	}
	if err := os.WriteFile("auth_secret.pub", public, 0644); err != nil {
		return fmt.Errorf("Failed to write key: %w", err)
	}
	fmt.Fprintf(os.Stderr, "Created your %s key:\n  auth_secret      private key: keep it here, never send it\n  auth_secret.pub  public key: send this file to your administrator\n", tunnelConfig.TunnelType)
	return nil
}

const usage = `usage: tunnel-client          open the tunnel
       tunnel-client keygen   create a key: auth_secret and auth_secret.pub in the running directory
       tunnel-client version  print the version and the system that the program was built for`

func main() {
	var err error
	switch {
	case len(os.Args) < 2:
		err = run()
	case len(os.Args) == 2 && os.Args[1] == "keygen":
		err = keygen()
	case len(os.Args) == 2 && os.Args[1] == "version":
		fmt.Println(tunnel.Version())
	default:
		err = errors.New(usage)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
