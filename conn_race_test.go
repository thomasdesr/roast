package roast_test

import (
	"context"
	"testing"
)

// TestAcceptedConnMethodsDuringHandshake checks that the methods a caller may
// use on an accepted conn before its handshake is done are safe to call while
// Accept's background handshake runs. It fails under -race when the handshake
// writes a field those methods read.
func TestAcceptedConnMethodsDuringHandshake(t *testing.T) {
	t.Parallel()

	l, d := localValidListenerAndDialer(t)
	accepted, raw := acceptFromRawDial(t, l)

	client := upgradeInBackground(d, raw)

	// The address methods take no lock of their own, so nothing orders these
	// calls against the handshake goroutine and the race detector sees both.
	handshake := make(chan error, 1)
	go func() { handshake <- accepted.HandshakeContext(context.Background()) }()

	for {
		_ = accepted.LocalAddr()
		_ = accepted.RemoteAddr()

		select {
		case err := <-handshake:
			if err != nil {
				t.Fatalf("server handshake: %v", err)
			}

			client.check(t)

			return
		default:
		}
	}
}
