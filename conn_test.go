package roast_test

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"testing"
	"time"

	roast "github.com/thomasdesr/roast"
	"github.com/thomasdesr/roast/internal/testutils"
)

// TestConnFailsClosedAfterHandshakeFailure checks that once the handshake of
// an accepted conn fails, every Read and Write returns that failure: Read hands
// back none of the bytes the unauthenticated peer sent, and Write sends nothing
// to it.
//
// The listener side is the one that can be in this state: Accept returns the
// Conn before its handshake runs. DialContext returns no Conn when its
// handshake fails.
func TestConnFailsClosedAfterHandshakeFailure(t *testing.T) {
	listener, dial := testutils.ListenerDialer(t)
	defer listener.Close()

	recording := &recordingListener{Listener: listener}
	rl, _ := validListenerAndDialer(t, recording, dial)

	attacker, err := dial(context.Background(), "", "")
	if err != nil {
		t.Fatal(err)
	}
	defer attacker.Close()

	accepted, err := rl.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer accepted.Close()

	conn, ok := accepted.(*roast.Conn)
	if !ok {
		t.Fatalf("Accept returned a %T, want a *roast.Conn", accepted)
	}

	forged, err := forger().Sign(context.Background(), []byte(`{}`))
	if err != nil {
		t.Fatal(err)
	}

	hello, err := json.Marshal(forged)
	if err != nil {
		t.Fatal(err)
	}

	if _, err := attacker.Write(hello); err != nil {
		t.Fatal(err)
	}

	handshakeErr := conn.HandshakeContext(context.Background())
	if handshakeErr == nil {
		t.Fatal("server accepted a forged client hello")
	}

	// These bytes wait on the conn underneath, so a Read that ignores the
	// failed handshake returns them.
	if _, err := attacker.Write([]byte("plaintext from an unauthenticated peer")); err != nil {
		t.Fatal(err)
	}

	// A Read that reaches the conn underneath must not hang the test. The
	// failed handshake has cleared its own deadline.
	if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}

	buf := make([]byte, 64)

	for call := range 2 {
		if n, err := conn.Read(buf); n != 0 || !errors.Is(err, handshakeErr) {
			t.Errorf("Read %d after a failed handshake = %d bytes %q, %v; want 0 bytes and the handshake error", call+1, n, buf[:n], err)
		}

		if n, err := conn.Write([]byte("reply to an unauthenticated peer")); n != 0 || !errors.Is(err, handshakeErr) {
			t.Errorf("Write %d after a failed handshake = %d, %v; want 0 and the handshake error", call+1, n, err)
		}
	}

	if sent := recording.last.DataSent; len(sent) != 0 {
		t.Errorf("server sent %q to a peer whose hello failed verification", sent)
	}
}

// recordingListener wraps each conn it accepts in a RecordingConn and keeps
// the last one.
type recordingListener struct {
	net.Listener

	last *testutils.RecordingConn
}

func (l *recordingListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}

	l.last = &testutils.RecordingConn{Conn: c}

	return l.last, nil
}
