package roast_test

import (
	"cmp"
	"context"
	"errors"
	"io"
	"net"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	roast "github.com/thomasdesr/roast"
	"github.com/thomasdesr/roast/gcisigner"
	"github.com/thomasdesr/roast/internal/testutils"
)

// TestHandshakeTimeoutNamesStalledStep checks that the listener's handshake
// timeout ends a handshake stalled at each step of the hello, including the
// signer and verifier calls, and that the error names the step and matches
// os.ErrDeadlineExceeded rather than reporting the conn the timeout closed.
//
// The peer sends its hello, unless silent, and reads nothing until the
// handshake returns, so the server's hello stalls on net.Pipe's missing
// buffer when the signer and verifier do not.
func TestHandshakeTimeoutNamesStalledStep(t *testing.T) {
	tests := []struct {
		name     string
		silent   bool
		signer   gcisigner.Signer
		verifier gcisigner.Verifier
		step     string
	}{
		{name: "silent peer", silent: true, step: "failed to read client handshake"},
		{name: "verifier blocks", verifier: blockingVerifier{}, step: "failed to verify client hello"},
		{name: "signer blocks", signer: blockingSigner{}, step: "failed to sign server hello"},
		{name: "peer never reads", step: "failed to write server handshake"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			l, d := validListenerAndDialer(t, nil, nil)
			hello := captureClientHello(t, d)

			setHandshakeTimeout(t, l, time.Second)
			l.Signer, l.Verifier = cmp.Or(tt.signer, l.Signer), cmp.Or(tt.verifier, l.Verifier)

			synctest.Test(t, func(t *testing.T) {
				server, peer := net.Pipe()
				defer peer.Close()

				if !tt.silent {
					go peer.Write(hello)
				}

				start := time.Now()
				_, _, err := l.UpgradeServerConn(context.Background(), server)

				if elapsed := time.Since(start); elapsed != time.Second {
					t.Errorf("handshake ended after %v, want the 1s handshake timeout", elapsed)
				}

				if !errors.Is(err, os.ErrDeadlineExceeded) {
					t.Errorf("handshake error = %v, want it to match os.ErrDeadlineExceeded", err)
				}

				if err != nil && !strings.Contains(err.Error(), tt.step) {
					t.Errorf("handshake error = %q, want it to name the step %q", err, tt.step)
				}

				if errors.Is(err, io.ErrClosedPipe) {
					t.Errorf("handshake error = %q, want the timeout rather than the closed conn", err)
				}

				if _, err := io.Copy(io.Discard, peer); err != nil {
					t.Errorf("peer reading to EOF after the timeout: %v, want the server to have closed the conn", err)
				}
			})
		})
	}
}

// TestUpgradeServerConnReportsCallerCancelDuringTLS checks that a caller
// cancelling its context while the TLS handshake stalls gets the
// cancellation, not the handshake timeout.
func TestUpgradeServerConnReportsCallerCancelDuringTLS(t *testing.T) {
	l, d := localValidListenerAndDialer(t)
	setHandshakeTimeout(t, l, time.Minute)

	hello := captureClientHello(t, d)

	raw, peer := testutils.ConnPipe(t)
	defer peer.Close()

	server := &readAfterWriteConn{Conn: raw, reads: make(chan struct{}, 1)}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	go func() {
		if _, err := peer.Write(hello); err != nil {
			return
		}

		// Cancel once the TLS handshake is reading, which the peer never
		// answers.
		<-server.reads
		cancel()
	}()

	err := upgradeWithin(ctx, t, l, server, 10*time.Second)
	if !errors.Is(err, context.Canceled) || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Errorf("handshake error = %v, want context.Canceled and not the handshake timeout", err)
	}

	if err != nil && !strings.Contains(err.Error(), "tls handshake") {
		t.Errorf("handshake error = %q, want it from the TLS handshake", err)
	}
}

// TestUpgradeServerConnReportsCallerContextEnd checks that a handshake ended
// by the caller's context, before the handshake timeout, reports that
// context's error and not the timeout's.
func TestUpgradeServerConnReportsCallerContextEnd(t *testing.T) {
	tests := []struct {
		name string
		ctx  func() (context.Context, context.CancelFunc)
		want string
	}{
		{
			name: "cancelled with a cause",
			ctx: func() (context.Context, context.CancelFunc) {
				ctx, cancel := context.WithCancelCause(context.Background())

				time.AfterFunc(time.Second, func() { cancel(errCallerGaveUp) })

				return ctx, func() { cancel(nil) }
			},
			want: helloCanceled,
		},
		{
			// The cause the listener's own timeout reports with.
			name: "cancelled with os.ErrDeadlineExceeded",
			ctx: func() (context.Context, context.CancelFunc) {
				ctx, cancel := context.WithCancelCause(context.Background())

				time.AfterFunc(time.Second, func() { cancel(os.ErrDeadlineExceeded) })

				return ctx, func() { cancel(nil) }
			},
			want: helloCanceled,
		},
		{
			name: "deadline",
			ctx: func() (context.Context, context.CancelFunc) {
				return context.WithTimeout(context.Background(), time.Second)
			},
			want: "hello exchange interrupted: context deadline exceeded",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			l, _ := validListenerAndDialer(t, nil, nil)
			setHandshakeTimeout(t, l, time.Minute)

			synctest.Test(t, func(t *testing.T) {
				server, silent := net.Pipe()
				defer silent.Close()

				ctx, cancel := tt.ctx()
				defer cancel()

				start := time.Now()
				_, _, err := l.UpgradeServerConn(ctx, server)

				if elapsed := time.Since(start); elapsed != time.Second {
					t.Errorf("handshake ended after %v, want it to end with the context after 1s", elapsed)
				}

				if err == nil || err.Error() != tt.want {
					t.Errorf("handshake error = %v, want %q", err, tt.want)
				}
			})
		})
	}
}

// readAfterWriteConn sends on reads, without blocking, each time a Read
// starts after the first Write. On the server's side of a handshake that is
// the first read of TLS: the server writes nothing before its hello.
type readAfterWriteConn struct {
	net.Conn

	wrote atomic.Bool
	reads chan struct{}
}

func (c *readAfterWriteConn) Write(b []byte) (int, error) {
	c.wrote.Store(true)

	return c.Conn.Write(b)
}

func (c *readAfterWriteConn) Read(b []byte) (int, error) {
	if c.wrote.Load() {
		select {
		case c.reads <- struct{}{}:
		default:
		}
	}

	return c.Conn.Read(b)
}

// helloCanceled is the error for a hello ended by a cancelled caller context.
const helloCanceled = "hello exchange interrupted: context canceled"

var errCallerGaveUp = errors.New("caller gave up")

// blockingVerifier waits for ctx to end and reports its error.
type blockingVerifier struct{}

func (blockingVerifier) Verify(ctx context.Context, _ *gcisigner.UnverifiedMessage) (*gcisigner.VerifiedMessage, error) {
	<-ctx.Done()

	return nil, ctx.Err()
}

// blockingSigner waits for ctx to end and reports its error.
type blockingSigner struct{}

func (blockingSigner) Sign(ctx context.Context, _ []byte) (*gcisigner.SignedMessage, error) {
	<-ctx.Done()

	return nil, ctx.Err()
}

// upgradeWithin runs l's server handshake over c and returns its error,
// failing t if it takes longer than limit.
func upgradeWithin(ctx context.Context, t *testing.T, l *roast.Listener, c net.Conn, limit time.Duration) error {
	t.Helper()

	errc := make(chan error, 1)

	go func() {
		_, _, err := l.UpgradeServerConn(ctx, c)
		errc <- err
	}()

	select {
	case err := <-errc:
		return err
	case <-time.After(limit):
		t.Fatalf("server handshake still running after %v", limit)

		return nil
	}
}
