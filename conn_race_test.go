package roast_test

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"testing"
	"time"

	"golang.org/x/net/http2"

	roast "github.com/thomasdesr/roast"
)

// The tests in this file check that an accepted Conn can be used from the
// goroutine that accepted it while Accept's background handshake runs and
// after the handshake swaps in the TLS conn. The unsynchronised access they
// look for shows only under the race detector: run them with -race.

// TestAcceptedConnMethodsDuringHandshake calls each method a Conn takes from
// the conn underneath, over and over, while the handshake runs and after it
// completes.
func TestAcceptedConnMethodsDuringHandshake(t *testing.T) {
	far := time.Now().Add(time.Hour)

	methods := []struct {
		name string
		call func(net.Conn) error
	}{
		{"LocalAddr", func(c net.Conn) error {
			_ = c.LocalAddr().String()

			return nil
		}},
		{"RemoteAddr", func(c net.Conn) error {
			_ = c.RemoteAddr().String()

			return nil
		}},
		{"SetDeadline", func(c net.Conn) error { return c.SetDeadline(far) }},
		{"SetReadDeadline", func(c net.Conn) error { return c.SetReadDeadline(far) }},
		{"SetWriteDeadline", func(c net.Conn) error { return c.SetWriteDeadline(far) }},
	}

	for _, m := range methods {
		t.Run(m.name, func(t *testing.T) {
			l, d := localValidListenerAndDialer(t)
			accepted, raw := acceptFromRawDial(t, l)
			client := upgradeInBackground(d, raw)

			// The server swaps in the TLS conn after the client's handshake
			// returns, so keep calling for a while after that.
			var afterClient <-chan time.Time

			for afterClient == nil || !ready(afterClient) {
				if err := m.call(accepted); err != nil {
					t.Fatalf("%s during the handshake: %v", m.name, err)
				}

				if afterClient == nil && ready(client.done) {
					afterClient = time.After(100 * time.Millisecond)
				}
			}

			client.check(t)

			if err := accepted.HandshakeContext(context.Background()); err != nil {
				t.Fatalf("server handshake: %v", err)
			}
		})
	}
}

// TestAcceptedConnCloseAfterHandshake checks that Close, called from the
// accepting goroutine once the handshake has completed in the background,
// closes the conn: the peer reads EOF, and a second Close reports the conn
// already closed.
func TestAcceptedConnCloseAfterHandshake(t *testing.T) {
	l, d := localValidListenerAndDialer(t)
	accepted, raw := acceptFromRawDial(t, l)
	client := upgradeInBackground(d, raw)
	client.check(t)

	// Nothing orders this goroutine after the server's swap, and the test is
	// for exactly that case, so wait for the swap instead of synchronising.
	time.Sleep(100 * time.Millisecond)

	if err := accepted.Close(); err != nil {
		t.Fatalf("Close after the handshake: %v", err)
	}

	if err := accepted.Close(); err == nil {
		t.Error("second Close = nil, want an error")
	}

	if n, err := client.conn.Read(make([]byte, 1)); n != 0 || !errors.Is(err, io.EOF) {
		t.Errorf("peer Read after Close = %d, %v; want 0, EOF", n, err)
	}
}

// TestAcceptedConnCloseRacesHandshake closes accepted conns at points spread
// across the handshake and checks each conn refuses a Write afterwards,
// wherever the Close landed.
func TestAcceptedConnCloseRacesHandshake(t *testing.T) {
	l, d := localValidListenerAndDialer(t)

	for delay := time.Duration(0); delay < 50*time.Millisecond; delay += 5 * time.Millisecond {
		accepted, raw := acceptFromRawDial(t, l)
		client := upgradeInBackground(d, raw)

		time.Sleep(delay)

		if err := accepted.Close(); err != nil {
			t.Fatalf("Close %v into the handshake: %v", delay, err)
		}

		if _, err := accepted.Write([]byte("after close")); err == nil {
			t.Errorf("Write after a Close %v into the handshake = nil error", delay)
		}

		<-client.done
		raw.Close()
	}
}

// TestAcceptedConnCloseInterruptsHandshake checks that Close stops a
// handshake waiting on a peer that never sends its hello.
func TestAcceptedConnCloseInterruptsHandshake(t *testing.T) {
	l, _ := localValidListenerAndDialer(t)
	setHandshakeTimeout(t, l, time.Minute)

	accepted, silent := acceptFromRawDial(t, l)
	defer silent.Close()

	if err := accepted.Close(); err != nil {
		t.Fatal(err)
	}

	if err := handshakeWithin(t, accepted, 10*time.Second); err == nil {
		t.Error("handshake after Close = nil, want an error")
	}
}

// TestHTTP2ServeConnOnAcceptedConn serves HTTP/2 on an accepted conn the way
// rhttp2.Server does: ServeConn reads the conn's addresses before anything
// waits for the handshake.
func TestHTTP2ServeConnOnAcceptedConn(t *testing.T) {
	l, d := localValidListenerAndDialer(t)

	accepted, raw := acceptFromRawDial(t, l)
	defer accepted.Close()

	served := make(chan struct{})

	go func() {
		defer close(served)

		(&http2.Server{}).ServeConn(accepted, &http2.ServeConnOpts{
			Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusNoContent)
			}),
		})
	}()

	client := upgradeInBackground(d, raw)
	client.check(t)

	cc, err := (&http2.Transport{}).NewClientConn(client.conn)
	if err != nil {
		t.Fatalf("http2 client conn: %v", err)
	}

	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, "https://roast.test/", nil)
	if err != nil {
		t.Fatal(err)
	}

	resp, err := cc.RoundTrip(req)
	if err != nil {
		t.Fatalf("round trip: %v", err)
	}

	resp.Body.Close()

	if resp.StatusCode != http.StatusNoContent {
		t.Errorf("status = %d, want %d", resp.StatusCode, http.StatusNoContent)
	}

	cc.Close()
	client.conn.Close()
	<-served
}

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

// ready reports whether a receive from c would not block, taking the value if
// there is one.
func ready[T any](c <-chan T) bool {
	select {
	case <-c:
		return true
	default:
		return false
	}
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
