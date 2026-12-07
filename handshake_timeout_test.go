package roast_test

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"testing"
	"testing/synctest"
	"time"

	roast "github.com/thomasdesr/roast"
)

// TestSilentPeerCannotHoldHandshakeOpen checks that a handshake with a peer
// that connects and then sends nothing ends at the handshake timeout, on
// either side. The handshake runs under context.Background(), so the timeout
// is the only thing that can end it.
func TestSilentPeerCannotHoldHandshakeOpen(t *testing.T) {
	t.Parallel()

	const timeout = time.Second

	t.Run("Listener", func(t *testing.T) {
		t.Parallel()

		l, _ := validListenerAndDialer(t, nil, nil)
		setHandshakeTimeout(t, l, timeout)

		synctest.Test(t, func(t *testing.T) {
			start := time.Now()

			accepted, silent := acceptPipe(t, l)
			defer silent.Close()

			if _, err := io.Copy(io.Discard, silent); err != nil {
				t.Errorf("silent peer reading to EOF: %v, want the timeout to have closed the conn", err)
			}

			if elapsed := time.Since(start); elapsed != timeout {
				t.Errorf("Listener closed the conn after %v, want the %v handshake timeout", elapsed, timeout)
			}

			if err := accepted.HandshakeContext(context.Background()); !errors.Is(err, os.ErrDeadlineExceeded) {
				t.Errorf("Listener handshake with a silent peer ended with %v, want the %v handshake timeout's deadline exceeded", err, timeout)
			}
		})
	})

	t.Run("Dialer", func(t *testing.T) {
		t.Parallel()

		_, d := validListenerAndDialer(t, nil, nil)
		if err := roast.WithHandshakeTimeout[roast.Dialer](timeout)(d); err != nil {
			t.Fatal(err)
		}

		synctest.Test(t, func(t *testing.T) {
			client, silent := net.Pipe()
			defer silent.Close()

			d.Dialer = func(context.Context, string, string) (net.Conn, error) { return client, nil }

			// The silent peer reads the client's hello and never answers.
			go io.Copy(io.Discard, silent)

			start := time.Now()
			_, err := d.DialContext(context.Background(), "", "")

			if elapsed := time.Since(start); elapsed != timeout {
				t.Errorf("Dialer handshake with a silent peer ended after %v, want the %v handshake timeout", elapsed, timeout)
			}

			if !errors.Is(err, os.ErrDeadlineExceeded) {
				t.Errorf("Dialer handshake with a silent peer ended with %v, want the %v handshake timeout's deadline exceeded", err, timeout)
			}
		})
	})
}
