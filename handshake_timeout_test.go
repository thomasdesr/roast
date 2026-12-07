package roast_test

import (
	"context"
	"errors"
	"net"
	"os"
	"testing"
	"time"

	roast "github.com/thomasdesr/roast"
	"github.com/thomasdesr/roast/internal/testutils"
)

// TestSilentPeerCannotHoldHandshakeOpen checks that a handshake with a peer
// that connects and then sends nothing ends at the handshake timeout, on
// either side. The handshake runs under context.Background(), so the timeout
// is the only thing that can end it.
func TestSilentPeerCannotHoldHandshakeOpen(t *testing.T) {
	t.Parallel()

	// stuckAfter is far longer than timeout, so a slow machine cannot fail
	// the test.
	const timeout, stuckAfter = 100 * time.Millisecond, 5 * time.Second

	for name, start := range map[string]func(t *testing.T, timeout time.Duration) (handshake func() error, hangUp func()){
		"Listener": startAcceptedHandshake,
		"Dialer":   startDialedHandshake,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			handshake, hangUp := start(t, timeout)

			done := make(chan error, 1)

			go func() { done <- handshake() }()

			select {
			case err := <-done:
				if !errors.Is(err, os.ErrDeadlineExceeded) {
					t.Errorf("%s handshake with a silent peer ended with %v, want the %v handshake timeout's deadline exceeded",
						name, err, timeout)
				}
			case <-time.After(stuckAfter):
				t.Errorf("%s handshake with a silent peer still open after %v, with a %v handshake timeout", name, stuckAfter, timeout)
				hangUp()
				<-done
			}
		})
	}
}

// startAcceptedHandshake returns the handshake of a conn a roast listener
// accepted from a silent peer, and a func that hangs the peer up.
func startAcceptedHandshake(t *testing.T, timeout time.Duration) (handshake func() error, hangUp func()) {
	t.Helper()

	listener, dial := testutils.ListenerDialer(t)
	t.Cleanup(func() { listener.Close() })

	rl, _ := validListenerAndDialer(t, listener, dial)
	if err := roast.WithHandshakeTimeout[roast.Listener](timeout)(rl); err != nil {
		t.Fatal(err)
	}

	silent, err := dial(context.Background(), "", "")
	if err != nil {
		t.Fatal(err)
	}

	hangUp = func() { silent.Close() }
	t.Cleanup(hangUp)

	accepted, err := rl.Accept()
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { accepted.Close() })

	conn, ok := accepted.(*roast.Conn)
	if !ok {
		t.Fatalf("Accept returned a %T, want a *roast.Conn", accepted)
	}

	return func() error { return conn.HandshakeContext(context.Background()) }, hangUp
}

// startDialedHandshake returns the handshake of a roast dial to a silent
// peer, and a func that hangs the peer up.
func startDialedHandshake(t *testing.T, timeout time.Duration) (handshake func() error, hangUp func()) {
	t.Helper()

	listener, dial := testutils.ListenerDialer(t)

	_, rd := validListenerAndDialer(t, listener, dial)
	if err := roast.WithHandshakeTimeout[roast.Dialer](timeout)(rd); err != nil {
		t.Fatal(err)
	}

	// The silent peer accepts the dial on the plain listener and never
	// writes.
	silent := make(chan net.Conn, 1)

	go func() {
		defer close(silent)

		if c, err := listener.Accept(); err == nil {
			silent <- c
		}
	}()

	hangUp = func() {
		listener.Close()

		for c := range silent {
			c.Close()
		}
	}
	t.Cleanup(hangUp)

	return func() error {
		_, err := rd.DialContext(context.Background(), "", "")

		return err
	}, hangUp
}
