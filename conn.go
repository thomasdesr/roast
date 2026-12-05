package roast

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

type Conn struct {
	Peer *PeerMetadata

	// conn holds the raw conn until the handshake succeeds, then the TLS conn
	// over it. Listener.Accept runs the handshake in its own goroutine while
	// the caller uses the Conn, so every method loads it atomically.
	conn atomic.Pointer[net.Conn]

	handshake     sync.Once
	handshakeFunc func(ctx context.Context, c net.Conn) (*tls.Conn, *PeerMetadata, error)
	handshakeErr  error
}

var _ net.Conn = (*Conn)(nil)

// newConn returns a Conn over raw that runs handshake before its first Read
// or Write.
func newConn(raw net.Conn, handshake func(ctx context.Context, c net.Conn) (*tls.Conn, *PeerMetadata, error)) *Conn {
	c := &Conn{handshakeFunc: handshake}
	c.conn.Store(&raw)

	return c
}

func (c *Conn) HandshakeContext(ctx context.Context) error {
	c.handshake.Do(func() {
		// sync.Once counts a panicking func as done, so the handshake is a
		// failure until it returns a TLS conn.
		c.handshakeErr = errHandshakeIncomplete

		conn, peer, err := c.handshakeFunc(ctx, c.current())
		if err != nil {
			c.handshakeErr = err

			return
		}

		var swapped net.Conn = conn
		c.conn.Store(&swapped)

		c.Peer, c.handshakeErr = peer, nil
	})

	return c.handshakeErr
}

var errHandshakeIncomplete = errors.New("failed to complete the roast handshake")

// Read reads from the TLS conn, running the handshake first if it has not
// run. It returns the handshake's error if the handshake failed.
func (c *Conn) Read(b []byte) (int, error) {
	if err := c.HandshakeContext(context.Background()); err != nil {
		return 0, err
	}

	return c.current().Read(b)
}

// Write writes to the TLS conn, running the handshake first if it has not
// run. It returns the handshake's error if the handshake failed.
func (c *Conn) Write(b []byte) (int, error) {
	if err := c.HandshakeContext(context.Background()); err != nil {
		return 0, err
	}

	return c.current().Write(b)
}

// Close closes the TLS conn once the handshake has succeeded, and the raw conn
// before then, which also ends a handshake in progress.
func (c *Conn) Close() error {
	return c.current().Close()
}

// The raw conn and the TLS conn share one socket, so the addresses and
// deadlines below are the same whichever of them the Conn holds.

// LocalAddr returns the local network address.
func (c *Conn) LocalAddr() net.Addr {
	return c.current().LocalAddr()
}

// RemoteAddr returns the remote network address.
func (c *Conn) RemoteAddr() net.Addr {
	return c.current().RemoteAddr()
}

// SetDeadline sets the read and write deadlines on the underlying conn. A
// deadline set while the handshake runs applies to the handshake too.
func (c *Conn) SetDeadline(t time.Time) error {
	return c.current().SetDeadline(t)
}

// SetReadDeadline sets the read deadline on the underlying conn. A deadline
// set while the handshake runs applies to the handshake too.
func (c *Conn) SetReadDeadline(t time.Time) error {
	return c.current().SetReadDeadline(t)
}

// SetWriteDeadline sets the write deadline on the underlying conn. A deadline
// set while the handshake runs applies to the handshake too.
func (c *Conn) SetWriteDeadline(t time.Time) error {
	return c.current().SetWriteDeadline(t)
}

// current returns the conn the Conn holds now.
func (c *Conn) current() net.Conn {
	return *c.conn.Load()
}
