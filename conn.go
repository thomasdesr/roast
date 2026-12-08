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

// Conn is a connection whose roast handshake runs on first use or on
// HandshakeContext. Read and Write return the handshake error until it has
// succeeded.
type Conn struct {
	// raw is the connection underneath TLS. It is never replaced, so the
	// address and deadline methods may use it while the handshake runs.
	raw net.Conn

	Peer *PeerMetadata

	handshake     sync.Once
	handshakeFunc func(ctx context.Context, c net.Conn) (*tls.Conn, *PeerMetadata, error)
	handshakeErr  error

	// tlsConn is set once the handshake has succeeded.
	tlsConn atomic.Pointer[tls.Conn]
}

var _ net.Conn = (*Conn)(nil)

func (c *Conn) HandshakeContext(ctx context.Context) error {
	c.handshake.Do(func() {
		// sync.Once counts a panicking func as done, so the handshake is a
		// failure until it returns a TLS conn.
		c.handshakeErr = errHandshakeIncomplete

		conn, peer, err := c.handshakeFunc(ctx, c.raw)
		if err != nil {
			c.handshakeErr = err

			return
		}

		c.Peer, c.handshakeErr = peer, nil
		c.tlsConn.Store(conn)
	})

	return c.handshakeErr
}

var errHandshakeIncomplete = errors.New("failed to complete the roast handshake")

func (c *Conn) Read(b []byte) (int, error) {
	if err := c.HandshakeContext(context.Background()); err != nil {
		return 0, err
	}

	return c.tlsConn.Load().Read(b)
}

func (c *Conn) Write(b []byte) (int, error) {
	if err := c.HandshakeContext(context.Background()); err != nil {
		return 0, err
	}

	return c.tlsConn.Load().Write(b)
}

// Close closes the TLS connection if the handshake has succeeded, and the
// connection underneath otherwise, which also ends a handshake in progress.
func (c *Conn) Close() error {
	if t := c.tlsConn.Load(); t != nil {
		return t.Close()
	}

	return c.raw.Close()
}

// LocalAddr returns the local network address.
func (c *Conn) LocalAddr() net.Addr { return c.raw.LocalAddr() }

// RemoteAddr returns the remote network address.
func (c *Conn) RemoteAddr() net.Addr { return c.raw.RemoteAddr() }

// SetDeadline sets the read and write deadlines of the connection underneath.
func (c *Conn) SetDeadline(t time.Time) error { return c.raw.SetDeadline(t) }

// SetReadDeadline sets the read deadline of the connection underneath.
func (c *Conn) SetReadDeadline(t time.Time) error { return c.raw.SetReadDeadline(t) }

// SetWriteDeadline sets the write deadline of the connection underneath.
func (c *Conn) SetWriteDeadline(t time.Time) error { return c.raw.SetWriteDeadline(t) }
