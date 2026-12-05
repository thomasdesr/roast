package roast

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"testing"
	"time"
)

// TestConnFailsClosedWhenHandshakeGivesNoTLSConn checks that a Conn whose
// handshake did not return a TLS conn never lets Read or Write reach the conn
// underneath: not after the handshake returned an error, not after it
// panicked, and not when the Conn has no handshake function at all.
//
// A handshake function can panic through a caller-supplied Signer or
// Verifier, and Conn is exported, so a caller can build one without a
// handshake function. A caller that recovers the panic still holds the Conn.
func TestConnFailsClosedWhenHandshakeGivesNoTLSConn(t *testing.T) {
	tests := []struct {
		name      string
		handshake func(context.Context, net.Conn) (*tls.Conn, *PeerMetadata, error)
		wantPanic bool
	}{
		{
			name: "returns an error",
			handshake: func(context.Context, net.Conn) (*tls.Conn, *PeerMetadata, error) {
				return nil, nil, errRejected
			},
		},
		{
			name: "panics",
			handshake: func(context.Context, net.Conn) (*tls.Conn, *PeerMetadata, error) {
				panic("signer failed")
			},
			wantPanic: true,
		},
		{
			name:      "is nil",
			handshake: nil,
			wantPanic: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			raw, received := unauthenticatedPeer(t)
			conn := &Conn{Conn: raw, handshakeFunc: tt.handshake}

			buf := make([]byte, 64)

			// The first Read runs the handshake.
			panicked := panics(func() { _, _ = conn.Read(buf) })
			if panicked != tt.wantPanic {
				t.Fatalf("first Read panicked = %v, want %v", panicked, tt.wantPanic)
			}

			handshakeErr := conn.HandshakeContext(context.Background())
			if handshakeErr == nil {
				t.Error("HandshakeContext after a handshake that returned no TLS conn = nil, want an error")
			}

			if !tt.wantPanic && !errors.Is(handshakeErr, errRejected) {
				t.Errorf("HandshakeContext = %v, want the handshake's error", handshakeErr)
			}

			for call := range 2 {
				if n, err := conn.Read(buf); n != 0 || err == nil || !errors.Is(err, handshakeErr) {
					t.Errorf("Read %d = %d bytes %q, %v; want 0 bytes and the handshake error", call+1, n, buf[:n], err)
				}

				if n, err := conn.Write([]byte("reply to an unauthenticated peer")); n != 0 || err == nil || !errors.Is(err, handshakeErr) {
					t.Errorf("Write %d = %d, %v; want 0 and the handshake error", call+1, n, err)
				}
			}

			if sent := received(); len(sent) != 0 {
				t.Errorf("Conn sent %q to a peer it never authenticated", sent)
			}
		})
	}
}

var errRejected = errors.New("peer rejected")

// unauthenticatedPeer returns one end of a pipe whose other end offers the
// bytes "unauthenticated" to a reader, and a func that closes both ends and
// returns everything written to the returned end.
func unauthenticatedPeer(t *testing.T) (net.Conn, func() []byte) {
	t.Helper()

	raw, peer := net.Pipe()

	// A Read that reaches raw after the peer's bytes are gone must not hang
	// the test.
	if err := raw.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}

	offered := make(chan struct{})
	go func() {
		defer close(offered)
		// Blocks until something reads it or the pipe closes.
		_, _ = peer.Write([]byte("unauthenticated"))
	}()

	recv := make(chan []byte, 1)

	go func() {
		b, _ := io.ReadAll(peer)
		recv <- b
	}()

	closeBoth := func() {
		raw.Close()
		peer.Close()
		<-offered
	}
	t.Cleanup(closeBoth)

	return raw, func() []byte {
		closeBoth()

		return <-recv
	}
}

// panics reports whether f panicked.
func panics(f func()) (panicked bool) {
	defer func() {
		panicked = recover() != nil
	}()

	f()

	return false
}
