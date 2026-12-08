package roast_test

import (
	"context"
	"io"
	"testing"
	"testing/synctest"
	"time"
)

// TestAcceptedConnCloseSendsCloseNotify checks that Close after a successful
// handshake closes the TLS conn, which writes a close_notify record before it
// closes the conn underneath. Closing only the conn underneath writes nothing.
func TestAcceptedConnCloseSendsCloseNotify(t *testing.T) {
	t.Parallel()

	l, d := localValidListenerAndDialer(t)
	accepted, raw := acceptFromRawDial(t, l)

	client := upgradeInBackground(d, raw)

	if err := accepted.HandshakeContext(context.Background()); err != nil {
		t.Fatalf("server handshake: %v", err)
	}

	client.check(t)

	// The client's TLS read of this reply consumes everything the server sent
	// before it, such as session tickets, so raw holds only what Close sends.
	if _, err := accepted.Write([]byte("x")); err != nil {
		t.Fatal(err)
	}

	if _, err := client.conn.Read(make([]byte, 1)); err != nil {
		t.Fatal(err)
	}

	if err := accepted.Close(); err != nil {
		t.Fatal(err)
	}

	if n, err := io.Copy(io.Discard, raw); err != nil || n == 0 {
		t.Errorf("client read %d bytes, %v after the server's Close; want a close_notify record and EOF", n, err)
	}
}

// TestAcceptedConnCloseEndsHandshake checks that Close before the handshake is
// done closes the conn underneath at once, rather than leaving the handshake
// to wait out its timeout.
func TestAcceptedConnCloseEndsHandshake(t *testing.T) {
	l, _ := validListenerAndDialer(t, nil, nil)
	setHandshakeTimeout(t, l, time.Second)

	synctest.Test(t, func(t *testing.T) {
		start := time.Now()

		accepted, silent := acceptPipe(t, l)
		defer silent.Close()

		if err := accepted.Close(); err != nil {
			t.Fatal(err)
		}

		if _, err := io.Copy(io.Discard, silent); err != nil {
			t.Errorf("silent peer reading to EOF: %v, want Close to have closed the conn", err)
		}

		if elapsed := time.Since(start); elapsed != 0 {
			t.Errorf("conn closed after %v, want at once on Close", elapsed)
		}
	})
}
