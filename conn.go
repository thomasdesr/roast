package roast

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"sync"
	"time"

	"github.com/thomasdesr/roast/internal/errorutil"
)

type Conn struct {
	// The raw conn until the handshake succeeds, then the TLS conn over it.
	// Listener.Accept runs the handshake in its own goroutine, so reading this
	// field while the handshake may be running races with the swap; Conn's
	// own methods read it under mu.
	net.Conn

	Peer *PeerMetadata

	mu sync.Mutex // guards the swap of the embedded Conn

	handshake     sync.Once
	handshakeFunc func(ctx context.Context, c net.Conn) (*tls.Conn, *PeerMetadata, error)
	handshakeErr  error
}

func (c *Conn) HandshakeContext(ctx context.Context) error {
	c.handshake.Do(func() {
		// sync.Once counts a panicking func as done, so the handshake is a
		// failure until it returns a TLS conn.
		c.handshakeErr = errHandshakeIncomplete

		// Swap out our "Conn" for a TLS conn
		conn, peer, err := c.handshakeFunc(ctx, c.conn())
		if err != nil {
			c.handshakeErr = err

			return
		}

		c.mu.Lock()
		c.Conn = conn
		c.mu.Unlock()

		c.Peer, c.handshakeErr = peer, nil
	})

	return c.handshakeErr
}

var errHandshakeIncomplete = errors.New("failed to complete the roast handshake")

func (c *Conn) Read(b []byte) (int, error) {
	if err := c.HandshakeContext(context.Background()); err != nil {
		return 0, err
	}

	return c.conn().Read(b)
}

func (c *Conn) Write(b []byte) (int, error) {
	if err := c.HandshakeContext(context.Background()); err != nil {
		return 0, err
	}

	return c.conn().Write(b)
}

// Close closes the TLS conn once the handshake has succeeded, and the raw conn
// before then, which also ends a handshake in progress.
func (c *Conn) Close() error {
	if err := c.conn().Close(); err != nil {
		return errorutil.Wrap(err, "failed to close roast conn")
	}

	return nil
}

// The raw conn and the TLS conn share one socket, so the addresses and
// deadlines below are the same whichever of them the embedded field holds.

// LocalAddr returns the local network address.
func (c *Conn) LocalAddr() net.Addr {
	return c.conn().LocalAddr()
}

// RemoteAddr returns the remote network address.
func (c *Conn) RemoteAddr() net.Addr {
	return c.conn().RemoteAddr()
}

// SetDeadline sets the read and write deadlines on the underlying conn. A
// deadline set while the handshake runs applies to the handshake too.
func (c *Conn) SetDeadline(t time.Time) error {
	if err := c.conn().SetDeadline(t); err != nil {
		return errorutil.Wrap(err, "failed to set deadline")
	}

	return nil
}

// SetReadDeadline sets the read deadline on the underlying conn. A deadline
// set while the handshake runs applies to the handshake too.
func (c *Conn) SetReadDeadline(t time.Time) error {
	if err := c.conn().SetReadDeadline(t); err != nil {
		return errorutil.Wrap(err, "failed to set read deadline")
	}

	return nil
}

// SetWriteDeadline sets the write deadline on the underlying conn. A deadline
// set while the handshake runs applies to the handshake too.
func (c *Conn) SetWriteDeadline(t time.Time) error {
	if err := c.conn().SetWriteDeadline(t); err != nil {
		return errorutil.Wrap(err, "failed to set write deadline")
	}

	return nil
}

// conn returns the embedded conn. The lock covers only the read of the field,
// so Close and the deadline setters can interrupt a Read or Write in progress.
func (c *Conn) conn() net.Conn {
	c.mu.Lock()
	defer c.mu.Unlock()

	return c.Conn
}
