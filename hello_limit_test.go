package roast_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	roast "github.com/thomasdesr/roast"
)

// TestOversizedHelloIsRejected checks that a peer sending a hello larger than
// the limit fails the handshake with the limit error, and that the handshake
// stops reading the conn at the limit.
func TestOversizedHelloIsRejected(t *testing.T) {
	const returnWithin = 5 * time.Second

	type upgradeFunc func(context.Context, net.Conn) (*tls.Conn, *roast.PeerMetadata, error)

	upgrades := map[string]func(t *testing.T) upgradeFunc{
		"UpgradeClientConn": func(t *testing.T) upgradeFunc {
			t.Helper()

			d, err := roast.NewDialer(nil)
			if err != nil {
				t.Fatal(err)
			}

			d.Signer, d.Verifier = &fakeGCIS{}, &fakeGCIS{}

			return d.UpgradeClientConn
		},
		"UpgradeServerConn": func(t *testing.T) upgradeFunc {
			t.Helper()

			l, err := roast.NewListener(nil, nil)
			if err != nil {
				t.Fatal(err)
			}

			l.Signer, l.Verifier = &fakeGCIS{}, &fakeGCIS{}

			return l.UpgradeServerConn
		},
	}

	for name, newUpgrade := range upgrades {
		t.Run(name, func(t *testing.T) {
			upgrade := newUpgrade(t)
			conn, stop := floodingPeerConn(t)

			errc := make(chan error, 1)

			go func() {
				_, _, err := upgrade(context.Background(), conn)
				errc <- err
			}()

			select {
			case err := <-errc:
				if !errors.Is(err, roast.ErrHelloTooLarge) {
					t.Errorf("expected an error matching %v, got: %v", roast.ErrHelloTooLarge, err)
				}
			case <-time.After(returnWithin):
				t.Fatalf("handshake still reading the hello after %v", returnWithin)
			}

			if got := stop(); got > roast.HelloLimit {
				t.Errorf("handshake read %d bytes of the peer's hello, want at most %d", got, roast.HelloLimit)
			}
		})
	}
}

// floodingPeerConn returns one end of a pipe whose far end discards what it
// reads and writes the start of a hello whose Body string never ends. stop
// closes the pipe and returns how many of those bytes the near end read. The
// far end gives up after floodLimit bytes, so a handshake that never stops
// reading ends with an EOF instead of hanging or growing without bound.
func floodingPeerConn(t *testing.T) (conn net.Conn, stop func() int64) {
	t.Helper()

	const floodLimit = 16 * roast.HelloLimit

	near, far := net.Pipe()

	var (
		wg      sync.WaitGroup
		written atomic.Int64
	)

	wg.Go(func() {
		_, _ = io.Copy(io.Discard, far)
	})

	wg.Go(func() {
		defer far.Close()

		n, err := far.Write([]byte(`{"Body":"`))
		written.Add(int64(n))

		chunk := bytes.Repeat([]byte("A"), 4096)
		for err == nil && written.Load() < floodLimit {
			n, err = far.Write(chunk)
			written.Add(int64(n))
		}
	})

	// net.Pipe has no buffer: a Write counts only the bytes the near end read,
	// and closing the pipe ends a Write that is waiting for a reader.
	stop = sync.OnceValue(func() int64 {
		near.Close()
		far.Close()
		wg.Wait()

		return written.Load()
	})

	t.Cleanup(func() { stop() })

	return near, stop
}
