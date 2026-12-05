package roast

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"sync"
)

type Conn struct {
	net.Conn

	Peer *PeerMetadata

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
		conn, peer, err := c.handshakeFunc(ctx, c.Conn)
		if err != nil {
			c.handshakeErr = err

			return
		}

		c.Conn, c.Peer, c.handshakeErr = conn, peer, nil
	})

	return c.handshakeErr
}

var errHandshakeIncomplete = errors.New("failed to complete the roast handshake")

func (c *Conn) Read(b []byte) (int, error) {
	if err := c.HandshakeContext(context.Background()); err != nil {
		return 0, err
	}

	return c.Conn.Read(b)
}

func (c *Conn) Write(b []byte) (int, error) {
	if err := c.HandshakeContext(context.Background()); err != nil {
		return 0, err
	}

	return c.Conn.Write(b)
}
