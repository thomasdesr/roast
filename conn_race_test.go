package roast_test

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"testing"
	"time"

	"golang.org/x/net/http2"

	roast "github.com/thomasdesr/roast"
	"github.com/thomasdesr/roast/internal/testutils"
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
// handshake that is already blocked reading from a peer that never sends its
// hello.
func TestAcceptedConnCloseInterruptsHandshake(t *testing.T) {
	l, _, reads := readSignalListenerAndDialer(t)
	setHandshakeTimeout(t, l, time.Minute)

	accepted, silent := acceptFromRawDial(t, l)
	defer silent.Close()

	waitFor(t, reads, "the handshake to read from the conn")

	if err := accepted.Close(); err != nil {
		t.Fatal(err)
	}

	if err := handshakeWithin(t, accepted, 10*time.Second); err == nil {
		t.Error("handshake after Close = nil, want an error")
	}
}

// TestAcceptedConnCloseInterruptsRead checks that Close ends a Read blocked
// after the handshake.
func TestAcceptedConnCloseInterruptsRead(t *testing.T) {
	accepted, reads := blockedReadAfterHandshake(t)

	waitFor(t, reads, "Read to read from the conn")

	if err := accepted.conn.Close(); err != nil {
		t.Fatal(err)
	}

	if err := within(t, 10*time.Second, accepted.wait); err == nil {
		t.Error("Read after Close = nil error, want an error")
	}
}

// TestAcceptedConnDeadlineInterruptsRead checks that a read deadline ends a
// Read blocked after the handshake.
func TestAcceptedConnDeadlineInterruptsRead(t *testing.T) {
	accepted, reads := blockedReadAfterHandshake(t)

	waitFor(t, reads, "Read to read from the conn")

	if err := accepted.conn.SetReadDeadline(time.Now()); err != nil {
		t.Fatal(err)
	}

	if err := within(t, 10*time.Second, accepted.wait); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Errorf("Read past its deadline = %v, want os.ErrDeadlineExceeded", err)
	}
}

// TestAcceptedConnCloseSendsCloseNotify checks that Close after the handshake
// closes the TLS conn, which sends the peer a close_notify alert, rather than
// only the socket underneath.
func TestAcceptedConnCloseSendsCloseNotify(t *testing.T) {
	l, d := localValidListenerAndDialer(t)
	accepted, raw := acceptFromRawDial(t, l)
	upgradeInBackground(d, raw).check(t)

	if err := accepted.HandshakeContext(context.Background()); err != nil {
		t.Fatalf("server handshake: %v", err)
	}

	// Discard what the server sent after the handshake, such as session
	// tickets, so that only what Close sends is counted.
	if err := raw.SetReadDeadline(time.Now().Add(100 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}

	if _, err := io.Copy(io.Discard, raw); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("draining the client's socket = %v, want it to time out", err)
	}

	if err := raw.SetReadDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatal(err)
	}

	if err := accepted.Close(); err != nil {
		t.Fatalf("Close after the handshake: %v", err)
	}

	n, err := io.Copy(io.Discard, raw)
	if err != nil {
		t.Fatalf("reading the client's socket to EOF: %v", err)
	}

	if n == 0 {
		t.Error("Close sent the client nothing, want a close_notify alert")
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

// readSignalListenerAndDialer returns a roast listener and dialer whose
// accepted conns send on reads, without blocking, each time something starts
// a Read on the conn underneath the roast Conn.
func readSignalListenerAndDialer(t *testing.T) (*roast.Listener, *roast.Dialer, <-chan struct{}) {
	t.Helper()

	listener, dialCtx := testutils.ListenerDialer(t)
	signal := &readSignalListener{Listener: listener, reads: make(chan struct{}, 1)}
	l, d := validListenerAndDialer(t, signal, dialCtx)

	return l, d, signal.reads
}

type readSignalListener struct {
	net.Listener

	reads chan struct{}
}

func (l *readSignalListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}

	return &readSignalConn{Conn: c, reads: l.reads}, nil
}

type readSignalConn struct {
	net.Conn

	reads chan struct{}
}

func (c *readSignalConn) Read(b []byte) (int, error) {
	select {
	case c.reads <- struct{}{}:
	default:
	}

	return c.Conn.Read(b)
}

// blockedRead is a Read on an accepted conn running in its own goroutine.
type blockedRead struct {
	conn *roast.Conn
	errc chan error
}

func (r *blockedRead) wait() error { return <-r.errc }

// blockedReadAfterHandshake completes a handshake on an accepted conn, then
// starts a Read on it that blocks because the peer sends nothing. reads
// receives once that Read reaches the conn underneath.
func blockedReadAfterHandshake(t *testing.T) (r *blockedRead, reads <-chan struct{}) {
	t.Helper()

	l, d, reads := readSignalListenerAndDialer(t)
	accepted, raw := acceptFromRawDial(t, l)
	upgradeInBackground(d, raw).check(t)

	if err := accepted.HandshakeContext(context.Background()); err != nil {
		t.Fatalf("server handshake: %v", err)
	}

	// The handshake's own reads are done, so drop their signal.
	ready(reads)

	r = &blockedRead{conn: accepted, errc: make(chan error, 1)}

	go func() {
		_, err := accepted.Read(make([]byte, 1))
		r.errc <- err
	}()

	return r, reads
}

// waitFor fails t if nothing arrives on c within a few seconds.
func waitFor(t *testing.T, c <-chan struct{}, what string) {
	t.Helper()

	select {
	case <-c:
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for %s", what)
	}
}

// within returns f's result, and fails t if f takes longer than limit.
func within(t *testing.T, limit time.Duration, f func() error) error {
	t.Helper()

	errc := make(chan error, 1)

	go func() { errc <- f() }()

	select {
	case err := <-errc:
		return err
	case <-time.After(limit):
		t.Fatalf("still running after %v", limit)

		return nil
	}
}
