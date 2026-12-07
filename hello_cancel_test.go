package roast_test

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"golang.org/x/sync/errgroup"

	roast "github.com/thomasdesr/roast"
	"github.com/thomasdesr/roast/internal/errorutil"
)

// TestHelloStopsWhenContextEnds checks that ending the context interrupts a
// hello exchange whose peer never answers, well before the handshake timeout.
func TestHelloStopsWhenContextEnds(t *testing.T) {
	t.Parallel()

	const (
		handshakeTimeout = time.Minute
		returnWithin     = 5 * time.Second
	)

	type upgradeFunc func(context.Context, net.Conn) (*tls.Conn, *roast.PeerMetadata, error)

	upgrades := map[string]func(t *testing.T) upgradeFunc{
		"client": func(t *testing.T) upgradeFunc {
			d, err := roast.NewDialer(nil, roast.WithHandshakeTimeout[roast.Dialer](handshakeTimeout))
			if err != nil {
				t.Fatal(err)
			}

			d.Signer, d.Verifier = &fakeGCIS{}, &fakeGCIS{}

			return d.UpgradeClientConn
		},
		"server": func(t *testing.T) upgradeFunc {
			l, err := roast.NewListener(nil, nil, roast.WithHandshakeTimeout[roast.Listener](handshakeTimeout))
			if err != nil {
				t.Fatal(err)
			}

			l.Signer, l.Verifier = &fakeGCIS{}, &fakeGCIS{}

			return l.UpgradeServerConn
		},
	}

	endings := map[string]struct {
		ctx  func() (context.Context, context.CancelFunc)
		want error
	}{
		"canceled": {
			ctx: func() (context.Context, context.CancelFunc) {
				ctx, cancel := context.WithCancel(context.Background())
				time.AfterFunc(50*time.Millisecond, cancel)

				return ctx, cancel
			},
			want: context.Canceled,
		},
		"deadline": {
			ctx: func() (context.Context, context.CancelFunc) {
				return context.WithTimeout(context.Background(), 50*time.Millisecond)
			},
			want: context.DeadlineExceeded,
		},
	}

	for side, newUpgrade := range upgrades {
		for ending, tc := range endings {
			t.Run(side+"/"+ending, func(t *testing.T) {
				t.Parallel()

				upgrade := newUpgrade(t)
				conn := silentPeerConn(t)

				ctx, cancel := tc.ctx()
				defer cancel()

				errc := make(chan error, 1)

				go func() {
					_, _, err := upgrade(ctx, conn)
					errc <- err
				}()

				select {
				case err := <-errc:
					if !errors.Is(err, tc.want) {
						t.Errorf("expected an error matching %v, got: %v", tc.want, err)
					}
				case <-time.After(returnWithin):
					t.Errorf("handshake still blocked %v after the context ended", returnWithin)
					conn.Close()
					<-errc
				}
			})
		}
	}
}

// silentPeerConn returns one end of a pipe whose far end reads and discards
// everything and never writes, so a hello exchange on it never completes.
func silentPeerConn(t *testing.T) net.Conn {
	t.Helper()

	near, far := net.Pipe()

	done := make(chan struct{})

	go func() {
		defer close(done)

		_, _ = io.Copy(io.Discard, far)
	}()

	t.Cleanup(func() {
		near.Close()
		far.Close()
		<-done
	})

	return near
}

// TestConnSurvivesCancelAfterHandshake checks that ending the context after a
// successful handshake leaves the conn usable on both sides.
func TestConnSurvivesCancelAfterHandshake(t *testing.T) {
	t.Parallel()

	l, d := localValidListenerAndDialer(t)

	testCtx, testCancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer testCancel()

	message := []byte("still here")

	var g errgroup.Group

	g.Go(func() error { // Server side: handshake, cancel, then echo once.
		c, err := l.Accept()
		if err != nil {
			return errorutil.Wrap(err, "accept failed")
		}
		defer c.Close()

		ctx, cancel := context.WithCancel(testCtx)
		err = c.(*roast.Conn).HandshakeContext(ctx)
		cancel()

		if err != nil {
			return errorutil.Wrap(err, "server handshake failed")
		}

		buf := make([]byte, len(message))
		if _, err := io.ReadFull(c, buf); err != nil {
			return errorutil.Wrap(err, "server read after cancel failed")
		}

		if _, err := c.Write(buf); err != nil {
			return errorutil.Wrap(err, "server write after cancel failed")
		}

		return nil
	})

	g.Go(func() error { // Client side: dial, cancel, then round-trip.
		ctx, cancel := context.WithCancel(testCtx)
		c, err := d.DialContext(ctx, l.Addr().Network(), l.Addr().String())
		cancel()

		if err != nil {
			return errorutil.Wrap(err, "dial failed")
		}
		defer c.Close()

		// Give a close run by the cancel time to land before the conn is used.
		time.Sleep(50 * time.Millisecond)

		if _, err := c.Write(message); err != nil {
			return errorutil.Wrap(err, "client write after cancel failed")
		}

		buf := make([]byte, len(message))
		if _, err := io.ReadFull(c, buf); err != nil {
			return errorutil.Wrap(err, "client read after cancel failed")
		}

		if string(buf) != string(message) {
			return errors.New("echoed data does not match: " + string(buf))
		}

		return nil
	})

	if err := g.Wait(); err != nil {
		t.Error(err)
	}
}
