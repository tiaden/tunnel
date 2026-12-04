package ssh

import (
	"context"
	"errors"
	"fmt"
	"os"
)

type SshTunnelsManager struct {
	Tunnels []*SshTunnel
}

func (manager *SshTunnelsManager) Close() {
	for _, tunnel := range manager.Tunnels {
		tunnel.Close()
	}
}

// Launch opens every tunnel, then forwards connections until ctx is
// cancelled (it then returns nil) or a tunnel fails.
func (manager *SshTunnelsManager) Launch(ctx context.Context) error {
	defer manager.Close()
	for _, tunnel := range manager.Tunnels {
		if err := tunnel.Init(ctx); err != nil {
			// Ctrl-C while a tunnel was being opened is not a failure.
			if errors.Is(err, context.Canceled) {
				return nil
			}
			return fmt.Errorf("Tunnel init err: %w", err)
		}
	}
	// Set once every tunnel is open: Close must not run while Init does.
	stop := context.AfterFunc(ctx, manager.Close)
	defer stop()

	done := make(chan error)
	for _, tunnel := range manager.Tunnels {
		fmt.Fprintf(os.Stderr, "forwarding %s -> remote %s\n", tunnel.frontendListener.Addr(), tunnel.RemoteBackendUrl)
		go func() {
			listenErr := tunnel.Listen()
			if listenErr != nil {
				manager.Close()
			}
			done <- listenErr
		}()
	}

	var errs []error
	for range manager.Tunnels {
		if err := <-done; err != nil {
			errs = append(errs, fmt.Errorf("Tunnel listen err: %w", err))
		}
	}
	return errors.Join(errs...)
}
