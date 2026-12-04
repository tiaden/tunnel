package ssh

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/ssh"
)

type SshTunnel struct {
	LocalFrontendUrl string
	SshServerUrl     string
	RemoteBackendUrl string
	Config           *ssh.ClientConfig
	frontendListener net.Listener
	sshConn          *ssh.Client
	listening        atomic.Bool
}

// Close closes an open tunnel. Only the first call does: Ctrl-C and a tunnel
// that failed may both get here at once.
func (tunnel *SshTunnel) Close() {
	if tunnel.listening.CompareAndSwap(true, false) {
		tunnel.frontendListener.Close()
		tunnel.sshConn.Close()
	}
}

func (tunnel *SshTunnel) Init(ctx context.Context) error {
	var err error

	tunnel.frontendListener, err = net.Listen("tcp", tunnel.LocalFrontendUrl)
	if err != nil {
		return err
	}

	tunnel.sshConn, err = dial(ctx, tunnel.SshServerUrl, tunnel.Config)
	if err != nil {
		tunnel.frontendListener.Close()
		return err
	}
	tunnel.listening.Store(true)

	return nil
}

// silenceLimit is a connection that fails once its far end has sent nothing for timeout.
type silenceLimit struct {
	net.Conn
	timeout time.Duration
}

func (c silenceLimit) Read(p []byte) (int, error) {
	// For writes too: one that waits on a dead connection would keep the ssh library from closing it.
	c.SetDeadline(time.Now().Add(c.timeout))
	return c.Conn.Read(p)
}

// dial is ssh.Dial with two differences: the server may never stay silent for
// longer than config.Timeout, during the handshake or later (ssh.Dial only
// limits the connect), and a connect or handshake ends as soon as ctx does.
func dial(ctx context.Context, addr string, config *ssh.ClientConfig) (*ssh.Client, error) {
	dialer := net.Dialer{Timeout: config.Timeout}
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	// Closing the connection is the only way to end a handshake.
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	clientConn, channels, requests, err := ssh.NewClientConn(silenceLimit{conn, config.Timeout}, addr, config)
	if !stop() {
		return nil, fmt.Errorf("ssh: handshake with %s: %w", addr, ctx.Err())
	}
	if err != nil {
		return nil, err
	}
	return ssh.NewClient(clientConn, channels, requests), nil
}

func (tunnel *SshTunnel) Listen() error {
	// A tunnel is of no use without its connection to the ssh server:
	// once that is lost, closing the listener ends the loop below.
	lost := make(chan error, 1)
	go func() {
		lost <- tunnel.sshConn.Wait()
		tunnel.frontendListener.Close()
	}()
	go tunnel.keepAlive()

	for {
		frontendConn, err := tunnel.frontendListener.Accept()
		if err != nil {
			if !tunnel.listening.Load() {
				return nil
			}
			select {
			case cause := <-lost:
				return fmt.Errorf("connection to %s lost: %w", tunnel.SshServerUrl, cause)
			default:
				return err
			}
		}
		go tunnel.forwardFrontendToBackend(frontendConn)
	}
}

// keepAlive makes the ssh server answer twice per Timeout of the config, so
// that an idle connection does not fall silent and count as lost (see silenceLimit).
func (tunnel *SshTunnel) keepAlive() {
	for {
		time.Sleep(tunnel.Config.Timeout / 2)
		if _, _, err := tunnel.sshConn.SendRequest("keepalive@openssh.com", true, nil); err != nil {
			return
		}
	}
}

func pipeConn(writer net.Conn, reader net.Conn, c chan error) {
	defer writer.Close()
	defer reader.Close()

	_, err := io.Copy(writer, reader)
	c <- err
}

func (tunnel *SshTunnel) forwardFrontendToBackend(frontendConn net.Conn) {
	backendConn, err := tunnel.sshConn.Dial("tcp", tunnel.RemoteBackendUrl)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Backend dial error: %s\n", err)
		frontendConn.Close()
		return
	}

	pipeErrChan := make(chan error)

	go pipeConn(frontendConn, backendConn, pipeErrChan)
	go pipeConn(backendConn, frontendConn, pipeErrChan)
	for range 2 {
		if err := <-pipeErrChan; err != nil && !errors.Is(err, net.ErrClosed) {
			fmt.Fprintln(os.Stderr, err)
		}
	}
}
