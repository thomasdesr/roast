package roast_test

import (
	"context"
	"net"
	"testing"
	"time"

	roast "github.com/thomasdesr/roast"
)

// acceptFromRawDial connects to l without speaking roast and accepts the
// connection, so the server's handshake waits on the returned raw conn.
func acceptFromRawDial(t *testing.T, l *roast.Listener) (*roast.Conn, net.Conn) {
	t.Helper()

	raw, err := net.Dial(l.Addr().Network(), l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}

	c, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}

	rc, ok := c.(*roast.Conn)
	if !ok {
		t.Fatalf("Accept returned a %T, want a *roast.Conn", c)
	}

	return rc, raw
}

// acceptPipe makes l accept one end of a net.Pipe, for a test in a synctest
// bubble, and returns the accepted conn and the peer's end.
//
// Accept starts the handshake in the background, and HandshakeContext waits
// for it on a mutex, which a bubble does not count as blocked: call it only
// once the background handshake is done, or the bubble's clock stops.
func acceptPipe(t *testing.T, l *roast.Listener) (*roast.Conn, net.Conn) {
	t.Helper()

	server, peer := net.Pipe()
	l.Listener = pipeListener{conn: server}

	c, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}

	rc, ok := c.(*roast.Conn)
	if !ok {
		t.Fatalf("Accept returned a %T, want a *roast.Conn", c)
	}

	return rc, peer
}

// pipeListener accepts conn; its other methods are unset.
type pipeListener struct {
	net.Listener

	conn net.Conn
}

func (l pipeListener) Accept() (net.Conn, error) { return l.conn, nil }

// clientHandshake is a roast client handshake running in its own goroutine;
// done closes when it returns.
type clientHandshake struct {
	done chan struct{}
	conn net.Conn
	err  error
}

// upgradeInBackground runs d's client handshake over raw in a new goroutine.
func upgradeInBackground(d *roast.Dialer, raw net.Conn) *clientHandshake {
	h := &clientHandshake{done: make(chan struct{})}

	go func() {
		defer close(h.done)

		h.conn, _, h.err = d.UpgradeClientConn(context.Background(), raw)
	}()

	return h
}

// check waits for the client handshake and fails t if it did not succeed.
// The client conn is closed when t ends.
func (h *clientHandshake) check(t *testing.T) {
	t.Helper()

	<-h.done

	if h.err != nil {
		t.Fatalf("client handshake: %v", h.err)
	}

	t.Cleanup(func() { h.conn.Close() })
}

func setHandshakeTimeout(t *testing.T, l *roast.Listener, timeout time.Duration) {
	t.Helper()

	if err := roast.WithHandshakeTimeout[roast.Listener](timeout)(l); err != nil {
		t.Fatal(err)
	}
}

// handshakeWithin returns the handshake's result, and fails t if the handshake
// takes longer than limit.
func handshakeWithin(t *testing.T, c *roast.Conn, limit time.Duration) error {
	t.Helper()

	errc := make(chan error, 1)

	go func() { errc <- c.HandshakeContext(context.Background()) }()

	select {
	case err := <-errc:
		return err
	case <-time.After(limit):
		t.Fatalf("handshake still running after %v", limit)

		return nil
	}
}
