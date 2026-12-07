package roast_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	roast "github.com/thomasdesr/roast"
	"github.com/thomasdesr/roast/internal/testutils"
)

// TestDialerHandshakeTimeoutNamesStalledStep checks that the dialer's
// handshake timeout ends a client handshake stalled at each step, the signer
// and verifier calls included, through both UpgradeClientConn and
// DialContext. The error names the step and matches os.ErrDeadlineExceeded
// rather than reporting the conn the timeout closed, and the peer sees the
// conn closed.
func TestDialerHandshakeTimeoutNamesStalledStep(t *testing.T) {
	tests := []struct {
		name string
		// conns returns the client's end of a connection and the peer's.
		conns func(t testing.TB) (client, peer net.Conn)
		// setUp changes the dialer and starts the peer's side. serverHello is
		// a server hello the dialer's verifier accepts.
		setUp func(d *roast.Dialer, peer net.Conn, serverHello []byte)
		step  string
		// timeout is the dialer's handshake timeout. A step after the hello's
		// write is reached only if the timeout has not yet passed, and the
		// client's work before the write, which generates its CA, has taken
		// over 100 ms under -race on a loaded machine. The signer and the
		// write report their own step either way.
		timeout time.Duration
	}{
		{
			name:  "signer blocks",
			conns: testutils.ConnPipe,
			setUp: func(d *roast.Dialer, _ net.Conn, _ []byte) {
				d.Signer = blockingSigner{}
			},
			step:    "failed to sign client hello",
			timeout: 100 * time.Millisecond,
		},
		{
			// net.Pipe has no buffer, so the client hello's write blocks until
			// the peer reads it, which this peer never does.
			name: "peer never reads",
			conns: func(testing.TB) (net.Conn, net.Conn) {
				return net.Pipe()
			},
			setUp:   func(*roast.Dialer, net.Conn, []byte) {},
			step:    "failed to write client handshake",
			timeout: 100 * time.Millisecond,
		},
		{
			// The client hello fits in the socket's buffer, so the client
			// moves on to read a server hello that never comes.
			name:    "silent peer",
			conns:   testutils.ConnPipe,
			setUp:   func(*roast.Dialer, net.Conn, []byte) {},
			step:    "failed to read server handshake",
			timeout: 300 * time.Millisecond,
		},
		{
			name:  "verifier blocks",
			conns: testutils.ConnPipe,
			setUp: func(d *roast.Dialer, peer net.Conn, serverHello []byte) {
				d.Verifier = blockingVerifier{}

				go peer.Write(serverHello)
			},
			step:    "failed to verify server hello",
			timeout: 300 * time.Millisecond,
		},
		{
			// The peer sends a valid server hello and never answers the TLS
			// handshake that follows.
			name:  "peer stalls TLS",
			conns: testutils.ConnPipe,
			setUp: func(_ *roast.Dialer, peer net.Conn, serverHello []byte) {
				go peer.Write(serverHello)
			},
			step:    "failed to complete a tls handshake",
			timeout: 300 * time.Millisecond,
		},
	}

	for _, tt := range tests {
		for entry, handshake := range clientEntryPoints {
			t.Run(tt.name+"/"+entry, func(t *testing.T) {
				l, d := localValidListenerAndDialer(t)
				serverHello := captureServerHello(t, l, captureClientHello(t, d))

				client, peer := tt.conns(t)
				defer peer.Close()

				setDialerHandshakeTimeout(t, d, tt.timeout)
				tt.setUp(d, peer, serverHello)

				err := clientHandshakeWithin(context.Background(), t, handshake, d, client)

				checkHandshakeTimeout(t, err, tt.step)
				checkPeerSeesClose(t, peer)
			})
		}
	}
}

// checkPeerSeesClose fails t unless reading peer reaches EOF: the client has
// closed its end of the conn.
func checkPeerSeesClose(t *testing.T, peer net.Conn) {
	t.Helper()

	// net.Pipe refuses a deadline once either end is closed, which is what
	// this checks for; its reads then reach EOF at once.
	if err := peer.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil && !errors.Is(err, io.ErrClosedPipe) {
		t.Fatal(err)
	}

	if _, err := io.Copy(io.Discard, peer); err != nil {
		t.Errorf("peer reading to EOF after the handshake failed: %v, want the client to have closed the conn", err)
	}
}

// checkHandshakeTimeout fails t unless err is the dialer's handshake timeout
// naming step.
func checkHandshakeTimeout(t *testing.T, err error, step string) {
	t.Helper()

	if !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Errorf("handshake error = %v, want it to match os.ErrDeadlineExceeded", err)
	}

	if netErr, ok := errors.AsType[net.Error](err); !ok || !netErr.Timeout() {
		t.Errorf("handshake error = %v, want a net.Error whose Timeout() is true", err)
	}

	if err != nil && !strings.Contains(err.Error(), step) {
		t.Errorf("handshake error = %q, want it to name the step %q", err, step)
	}

	if errors.Is(err, net.ErrClosed) {
		t.Errorf("handshake error = %q, want the timeout rather than the closed conn", err)
	}

	if _, ok := errors.AsType[*net.OpError](err); ok {
		t.Errorf("handshake error = %q, want the handshake timeout rather than an error from the conn", err)
	}
}

// TestUpgradeClientConnKeepsCallerDeadline checks that a deadline the caller
// set on the conn before the client handshake is the conn's deadline once the
// handshake is done.
func TestUpgradeClientConnKeepsCallerDeadline(t *testing.T) {
	l, d := localValidListenerAndDialer(t)

	raw, serverRaw := testutils.ConnPipe(t)
	defer serverRaw.Close()

	go func() {
		if tlsConn, _, err := l.UpgradeServerConn(context.Background(), serverRaw); err == nil {
			defer tlsConn.Close()

			// Hold the conn open until the client hangs up.
			_, _ = io.Copy(io.Discard, tlsConn)
		}
	}()

	client := &deadlineConn{Conn: raw}

	want := time.Now().Add(time.Hour)
	if err := client.SetDeadline(want); err != nil {
		t.Fatal(err)
	}

	tlsConn, _, err := d.UpgradeClientConn(context.Background(), client)
	if err != nil {
		t.Fatalf("client handshake: %v", err)
	}
	defer tlsConn.Close()

	read, write := client.deadlines()
	if !read.Equal(want) || !write.Equal(want) {
		t.Errorf("deadlines after the handshake = read %v, write %v; want both %v", read, write, want)
	}
}

// TestUpgradeClientConnCallerDeadlineInterruptsHandshake checks that a
// deadline the caller set on the conn stops a client handshake waiting on a
// silent peer, well before the handshake timeout.
func TestUpgradeClientConnCallerDeadlineInterruptsHandshake(t *testing.T) {
	_, d := localValidListenerAndDialer(t)
	setDialerHandshakeTimeout(t, d, time.Minute)

	client, silent := testutils.ConnPipe(t)
	defer silent.Close()

	if err := client.SetDeadline(time.Now().Add(50 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}

	// The conn's own deadline fails its read with a *net.OpError; the
	// handshake timeout's error carries none.
	err := clientHandshakeWithin(context.Background(), t, clientEntryPoints[upgradeEntry], d, client)

	_, fromConn := errors.AsType[*net.OpError](err)
	if !errors.Is(err, os.ErrDeadlineExceeded) || !fromConn {
		t.Errorf("handshake past its deadline = %v, want the conn's deadline exceeded", err)
	}
}

// TestDialerReportsCallerContextEnd checks that a client handshake ended by
// the caller's context, before the handshake timeout, reports that context's
// error and not the timeout's.
func TestDialerReportsCallerContextEnd(t *testing.T) {
	wantPrefix := map[string]string{
		upgradeEntry: "",
		dialEntry:    dialFailed,
	}

	for _, tt := range callerContextEndings {
		for entry, handshake := range clientEntryPoints {
			t.Run(tt.name+"/"+entry, func(t *testing.T) {
				_, d := localValidListenerAndDialer(t)
				setDialerHandshakeTimeout(t, d, time.Minute)

				client, silent := testutils.ConnPipe(t)
				defer silent.Close()

				ctx, cancel := tt.ctx()
				defer cancel()

				want := wantPrefix[entry] + tt.want

				err := clientHandshakeWithin(ctx, t, handshake, d, client)
				if err == nil || err.Error() != want {
					t.Errorf("handshake error = %v, want %q", err, want)
				}

				checkPeerSeesClose(t, silent)
			})
		}
	}
}

// TestDialerReportsCallerCancelDuringTLS checks that a caller cancelling its
// context while the TLS handshake stalls gets the cancellation, not the
// handshake timeout.
func TestDialerReportsCallerCancelDuringTLS(t *testing.T) {
	for entry, handshake := range clientEntryPoints {
		t.Run(entry, func(t *testing.T) {
			l, d := localValidListenerAndDialer(t)
			setDialerHandshakeTimeout(t, d, time.Minute)

			serverHello := captureServerHello(t, l, captureClientHello(t, d))

			client, peer := testutils.ConnPipe(t)
			defer peer.Close()

			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()

			go func() {
				dec := json.NewDecoder(peer)

				var clientHello json.RawMessage
				if err := dec.Decode(&clientHello); err != nil {
					return
				}

				if _, err := peer.Write(serverHello); err != nil {
					return
				}

				// Cancel once the client's TLS handshake has sent its first
				// byte, which the peer never answers.
				if _, err := io.ReadFull(io.MultiReader(dec.Buffered(), peer), make([]byte, 1)); err != nil {
					return
				}

				cancel()
			}()

			err := clientHandshakeWithin(ctx, t, handshake, d, client)
			if !errors.Is(err, context.Canceled) || errors.Is(err, os.ErrDeadlineExceeded) {
				t.Errorf("handshake error = %v, want context.Canceled and not the handshake timeout", err)
			}

			if err != nil && !strings.Contains(err.Error(), "tls handshake") {
				t.Errorf("handshake error = %q, want it from the TLS handshake", err)
			}

			// The peer's goroutine made its last read before it cancelled.
			checkPeerSeesClose(t, peer)
		})
	}
}

// dialFailed prefixes each error DialContext returns from a failed handshake.
const dialFailed = "failed to complete a roast handshake: "

// clientEntryPoints runs a dialer's client handshake over a conn, through
// each of the dialer's two entry points, and returns its error.
var clientEntryPoints = map[string]func(ctx context.Context, d *roast.Dialer, c net.Conn) error{
	upgradeEntry: func(ctx context.Context, d *roast.Dialer, c net.Conn) error {
		tlsConn, _, err := d.UpgradeClientConn(ctx, c)
		if err == nil {
			tlsConn.Close()
		}

		return err
	},
	dialEntry: func(ctx context.Context, d *roast.Dialer, c net.Conn) error {
		d.Dialer = func(context.Context, string, string) (net.Conn, error) { return c, nil }

		conn, err := d.DialContext(ctx, "tcp", "peer")
		if err == nil {
			conn.Close()
		}

		return err
	},
}

// The names of the dialer's two entry points in clientEntryPoints.
const (
	upgradeEntry = "UpgradeClientConn"
	dialEntry    = "DialContext"
)

// clientHandshakeWithin runs handshake over c and returns its error, failing
// t if it takes longer than 10 seconds, far longer than any handshake under
// test should run.
func clientHandshakeWithin(
	ctx context.Context,
	t *testing.T,
	handshake func(context.Context, *roast.Dialer, net.Conn) error,
	d *roast.Dialer,
	c net.Conn,
) error {
	t.Helper()

	const limit = 10 * time.Second

	errc := make(chan error, 1)

	go func() { errc <- handshake(ctx, d, c) }()

	select {
	case err := <-errc:
		return err
	case <-time.After(limit):
		t.Fatalf("client handshake still running after %v", limit)

		return nil
	}
}

func setDialerHandshakeTimeout(t *testing.T, d *roast.Dialer, timeout time.Duration) {
	t.Helper()

	if err := roast.WithHandshakeTimeout[roast.Dialer](timeout)(d); err != nil {
		t.Fatal(err)
	}
}
