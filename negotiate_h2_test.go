package roast_test

import (
	"context"
	"net"
	"testing"

	roast "github.com/thomasdesr/roast"
)

// TestNegotiatesH2 checks that both ends of a roast handshake negotiate ALPN
// h2.
func TestNegotiatesH2(t *testing.T) {
	t.Parallel()

	l, d := localValidListenerAndDialer(t)
	server, client := handshakePair(t, l, d)

	if got := roast.NegotiatedProtocol(server); got != "h2" {
		t.Errorf("listener negotiated %q, want h2", got)
	}

	if got := roast.NegotiatedProtocol(client); got != "h2" {
		t.Errorf("dialer negotiated %q, want h2", got)
	}
}

// handshakePair dials l with d and returns both ends once their handshakes
// have succeeded. Both are closed when t ends.
func handshakePair(t *testing.T, l *roast.Listener, d *roast.Dialer) (server, client *roast.Conn) {
	t.Helper()

	type dialResult struct {
		conn net.Conn
		err  error
	}

	dialed := make(chan dialResult, 1)

	go func() {
		c, err := d.DialContext(context.Background(), l.Addr().Network(), l.Addr().String())
		dialed <- dialResult{c, err}
	}()

	accepted, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}

	server = asRoastConn(t, accepted)
	serverErr := server.HandshakeContext(context.Background())

	dial := <-dialed
	if dial.err != nil {
		t.Fatalf("dial: %v (server handshake: %v)", dial.err, serverErr)
	}

	client = asRoastConn(t, dial.conn)

	if serverErr != nil {
		t.Fatalf("server handshake: %v", serverErr)
	}

	return server, client
}

// asRoastConn returns c as a *roast.Conn, closed when t ends.
func asRoastConn(t *testing.T, c net.Conn) *roast.Conn {
	t.Helper()
	t.Cleanup(func() { c.Close() })

	rc, ok := c.(*roast.Conn)
	if !ok {
		t.Fatalf("got a %T, want a *roast.Conn", c)
	}

	return rc
}
