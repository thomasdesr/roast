package roast

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"sync"
	"sync/atomic"
)

// Conn is a connection whose roast handshake runs on first use or on
// HandshakeContext. Read and Write return the handshake error until it has
// succeeded.
type Conn struct {
	// Conn is the connection underneath TLS for the Conn's whole life, never
	// the *tls.Conn. Reading or writing it directly bypasses TLS: use the
	// Conn's own Read and Write. The methods that do not need the handshake
	// (the addresses and deadlines) may be called while it runs.
	net.Conn

	Peer *PeerMetadata

	handshake     sync.Once
	handshakeFunc func(ctx context.Context, c net.Conn) (*tls.Conn, *PeerMetadata, error)
	handshakeErr  error

	// tlsConn is set once the handshake has succeeded.
	tlsConn atomic.Pointer[tls.Conn]
}

func (c *Conn) HandshakeContext(ctx context.Context) error {
	c.handshake.Do(func() {
		// sync.Once counts a panicking func as done, so the handshake is a
		// failure until it returns a TLS conn.
		c.handshakeErr = errHandshakeIncomplete

		conn, peer, err := c.handshakeFunc(ctx, c.Conn)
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

	return c.Conn.Close()
}
