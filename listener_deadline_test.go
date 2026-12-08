package roast_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/thomasdesr/roast/internal/testutils"
)

// The tests in this file check that the deadlines on an accepted Conn belong
// to its caller while Accept's background handshake runs, and that the
// listener's handshake timeout still ends a stalled handshake.

// TestAcceptedConnKeepsDeadlineSetDuringHandshake checks that a deadline set
// on an accepted conn before its handshake completes is the deadline the conn
// underneath has once the handshake is done.
func TestAcceptedConnKeepsDeadlineSetDuringHandshake(t *testing.T) {
	listener, dialCtx := testutils.ListenerDialer(t)
	deadlines := &deadlineListener{Listener: listener}
	l, d := validListenerAndDialer(t, deadlines, dialCtx)

	accepted, raw := acceptFromRawDial(t, l)

	want := time.Now().Add(time.Hour)
	if err := accepted.SetDeadline(want); err != nil {
		t.Fatal(err)
	}

	upgradeInBackground(d, raw).check(t)

	if err := accepted.HandshakeContext(context.Background()); err != nil {
		t.Fatalf("server handshake: %v", err)
	}

	read, write := deadlines.last.deadlines()
	if !read.Equal(want) || !write.Equal(want) {
		t.Errorf("deadlines after the handshake = read %v, write %v; want both %v", read, write, want)
	}
}

// TestAcceptedConnPassesThroughToConnUnderneath checks that the read and write
// deadline setters and the address methods of an accepted conn reach the
// matching methods of the conn underneath.
func TestAcceptedConnPassesThroughToConnUnderneath(t *testing.T) {
	listener, dialCtx := testutils.ListenerDialer(t)
	deadlines := &deadlineListener{Listener: listener}
	l, _ := validListenerAndDialer(t, deadlines, dialCtx)

	accepted, peer := acceptFromRawDial(t, l)
	defer peer.Close()

	wantRead, wantWrite := time.Now().Add(time.Hour), time.Now().Add(2*time.Hour)
	if err := accepted.SetReadDeadline(wantRead); err != nil {
		t.Fatal(err)
	}

	if read, write := deadlines.last.deadlines(); !read.Equal(wantRead) || !write.IsZero() {
		t.Errorf("deadlines after SetReadDeadline = read %v, write %v; want read %v, no write deadline", read, write, wantRead)
	}

	if err := accepted.SetWriteDeadline(wantWrite); err != nil {
		t.Fatal(err)
	}

	if read, write := deadlines.last.deadlines(); !read.Equal(wantRead) || !write.Equal(wantWrite) {
		t.Errorf("deadlines = read %v, write %v; want read %v, write %v", read, write, wantRead, wantWrite)
	}

	local, remote := accepted.LocalAddr().String(), accepted.RemoteAddr().String()
	if local != peer.RemoteAddr().String() || remote != peer.LocalAddr().String() {
		t.Errorf("addresses = local %s, remote %s; want local %s, remote %s", local, remote, peer.RemoteAddr(), peer.LocalAddr())
	}
}

// TestAcceptedConnDeadlineInterruptsHandshake checks that a deadline set on
// an accepted conn stops a handshake waiting on a peer that never sends its
// hello, well before the handshake timeout.
func TestAcceptedConnDeadlineInterruptsHandshake(t *testing.T) {
	t.Parallel()

	l, _ := localValidListenerAndDialer(t)
	setHandshakeTimeout(t, l, time.Minute)

	accepted, silent := acceptFromRawDial(t, l)
	defer silent.Close()

	if err := accepted.SetDeadline(time.Now().Add(50 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}

	if err := handshakeWithin(t, accepted, 10*time.Second); err == nil {
		t.Error("handshake past its deadline = nil, want an error")
	}
}

// TestAcceptedConnTimesOutStalledTLS checks that the listener's handshake
// timeout ends a handshake whose peer sends a valid hello and then stalls the
// TLS handshake, with the deadline-exceeded error a silent peer gets.
func TestAcceptedConnTimesOutStalledTLS(t *testing.T) {
	l, d := validListenerAndDialer(t, nil, nil)
	setHandshakeTimeout(t, l, time.Second)

	hello := captureClientHello(t, d)

	synctest.Test(t, func(t *testing.T) {
		start := time.Now()

		accepted, peer := acceptPipe(t, l)
		defer peer.Close()

		if _, err := peer.Write(hello); err != nil {
			t.Fatal(err)
		}

		// Read the server's hello so the server moves on to TLS, then send
		// nothing and read until the timeout closes the conn.
		var serverHello json.RawMessage
		if err := json.NewDecoder(peer).Decode(&serverHello); err != nil {
			t.Fatalf("failed to read the server hello: %v", err)
		}

		if _, err := io.Copy(io.Discard, peer); err != nil {
			t.Errorf("peer reading to EOF: %v, want the timeout to have closed the conn", err)
		}

		if elapsed := time.Since(start); elapsed != time.Second {
			t.Errorf("conn closed after %v, want the 1s handshake timeout", elapsed)
		}

		if err := accepted.HandshakeContext(context.Background()); !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Errorf("handshake with a peer that stalls TLS = %v, want the handshake timeout's deadline exceeded", err)
		}
	})
}

// deadlineListener wraps each conn it accepts in a deadlineConn and keeps the
// last one.
type deadlineListener struct {
	net.Listener

	last *deadlineConn
}

func (l *deadlineListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}

	l.last = &deadlineConn{Conn: c}

	return l.last, nil
}

// deadlineConn records the read and write deadlines last set on it.
type deadlineConn struct {
	net.Conn

	mu          sync.Mutex
	read, write time.Time
}

func (c *deadlineConn) SetDeadline(t time.Time) error {
	c.mu.Lock()
	c.read, c.write = t, t
	c.mu.Unlock()

	return c.Conn.SetDeadline(t)
}

func (c *deadlineConn) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	c.read = t
	c.mu.Unlock()

	return c.Conn.SetReadDeadline(t)
}

func (c *deadlineConn) SetWriteDeadline(t time.Time) error {
	c.mu.Lock()
	c.write = t
	c.mu.Unlock()

	return c.Conn.SetWriteDeadline(t)
}

func (c *deadlineConn) deadlines() (read, write time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()

	return c.read, c.write
}
