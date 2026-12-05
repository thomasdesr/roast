package roast_test

import (
	"context"
	"errors"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	roast "github.com/thomasdesr/roast"
	"github.com/thomasdesr/roast/gcisigner"
	"github.com/thomasdesr/roast/internal/testutils"
)

// TestHandshakeTimeoutNamesStalledStep checks that the listener's handshake
// timeout ends a handshake stalled at each step of the hello, including the
// signer and verifier calls, and that the error names the step and matches
// os.ErrDeadlineExceeded rather than reporting the conn the timeout closed.
func TestHandshakeTimeoutNamesStalledStep(t *testing.T) {
	tests := []struct {
		name string
		// conns returns the server's end of a connection and the peer's.
		conns func(t testing.TB) (server, peer net.Conn)
		// setUp changes the listener and starts the peer's side.
		setUp func(l *roast.Listener, peer net.Conn, hello []byte)
		step  string
	}{
		{
			name:  "silent peer",
			conns: testutils.ConnPipe,
			setUp: func(*roast.Listener, net.Conn, []byte) {},
			step:  "failed to read client handshake",
		},
		{
			name:  "verifier blocks",
			conns: testutils.ConnPipe,
			setUp: func(l *roast.Listener, peer net.Conn, hello []byte) {
				l.Verifier = blockingVerifier{}

				go peer.Write(hello)
			},
			step: "failed to verify client hello",
		},
		{
			name:  "signer blocks",
			conns: testutils.ConnPipe,
			setUp: func(l *roast.Listener, peer net.Conn, hello []byte) {
				l.Signer = blockingSigner{}

				go peer.Write(hello)
			},
			step: "failed to sign server hello",
		},
		{
			// net.Pipe has no buffer, so the server hello's write blocks until
			// the peer reads it, which this peer never does.
			name: "peer never reads",
			conns: func(testing.TB) (net.Conn, net.Conn) {
				return net.Pipe()
			},
			setUp: func(_ *roast.Listener, peer net.Conn, hello []byte) {
				go peer.Write(hello)
			},
			step: "failed to write server handshake",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			l, d := localValidListenerAndDialer(t)
			hello := captureClientHello(t, d)

			server, peer := tt.conns(t)
			defer peer.Close()

			setHandshakeTimeout(t, l, 100*time.Millisecond)
			tt.setUp(l, peer, hello)

			err := upgradeWithin(context.Background(), t, l, server, 10*time.Second)

			if !errors.Is(err, os.ErrDeadlineExceeded) {
				t.Errorf("handshake error = %v, want it to match os.ErrDeadlineExceeded", err)
			}

			if err != nil && !strings.Contains(err.Error(), tt.step) {
				t.Errorf("handshake error = %q, want it to name the step %q", err, tt.step)
			}

			if errors.Is(err, net.ErrClosed) {
				t.Errorf("handshake error = %q, want the timeout rather than the closed conn", err)
			}
		})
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
			name: "cancelled",
			ctx: func() (context.Context, context.CancelFunc) {
				ctx, cancel := context.WithCancel(context.Background())
				time.AfterFunc(50*time.Millisecond, cancel)

				return ctx, cancel
			},
			want: helloCanceled,
		},
		{
			name: "cancelled with a cause",
			ctx: func() (context.Context, context.CancelFunc) {
				ctx, cancel := context.WithCancelCause(context.Background())

				time.AfterFunc(50*time.Millisecond, func() { cancel(errCallerGaveUp) })

				return ctx, func() { cancel(nil) }
			},
			want: helloCanceled,
		},
		{
			// The cause the listener's own timeout reports with.
			name: "cancelled with os.ErrDeadlineExceeded",
			ctx: func() (context.Context, context.CancelFunc) {
				ctx, cancel := context.WithCancelCause(context.Background())

				time.AfterFunc(50*time.Millisecond, func() { cancel(os.ErrDeadlineExceeded) })

				return ctx, func() { cancel(nil) }
			},
			want: helloCanceled,
		},
		{
			name: "deadline",
			ctx: func() (context.Context, context.CancelFunc) {
				return context.WithTimeout(context.Background(), 50*time.Millisecond)
			},
			want: "hello exchange interrupted: context deadline exceeded",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			l, _ := localValidListenerAndDialer(t)
			setHandshakeTimeout(t, l, time.Minute)

			server, silent := testutils.ConnPipe(t)
			defer silent.Close()

			ctx, cancel := tt.ctx()
			defer cancel()

			err := upgradeWithin(ctx, t, l, server, 10*time.Second)
			if err == nil || err.Error() != tt.want {
				t.Errorf("handshake error = %v, want %q", err, tt.want)
			}
		})
	}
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
