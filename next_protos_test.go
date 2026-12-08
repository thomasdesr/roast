package roast_test

import (
	"context"
	"net"
	"testing"

	roast "github.com/thomasdesr/roast"
)

// TestNextProtos checks the ALPN protocol a roast handshake negotiates for
// each side's WithNextProtos. A side without the option offers none, so the
// other side's offer alone negotiates nothing, and the handshake still
// succeeds.
func TestNextProtos(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name             string
		listener, dialer []string
		want             string
	}{
		{name: "both offer h2", listener: []string{"h2"}, dialer: []string{"h2"}, want: "h2"},
		{name: "only the listener offers", listener: []string{"h2"}},
		{name: "only the dialer offers", dialer: []string{"h2"}},
		{name: "neither offers"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			l, d := localValidListenerAndDialer(t)

			if tc.listener != nil {
				if err := roast.WithNextProtos[roast.Listener](tc.listener...)(l); err != nil {
					t.Fatal(err)
				}
			}

			if tc.dialer != nil {
				if err := roast.WithNextProtos[roast.Dialer](tc.dialer...)(d); err != nil {
					t.Fatal(err)
				}
			}

			server, client := handshakePair(t, l, d)

			if got := roast.NegotiatedProtocol(server); got != tc.want {
				t.Errorf("listener negotiated %q, want %q", got, tc.want)
			}

			if got := roast.NegotiatedProtocol(client); got != tc.want {
				t.Errorf("dialer negotiated %q, want %q", got, tc.want)
			}
		})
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
