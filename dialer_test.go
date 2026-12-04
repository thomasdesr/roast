package roast_test

import (
	"context"
	"errors"
	"io"
	"net"
	"testing"

	roast "github.com/thomasdesr/roast"
)

func TestDialContextClosesConnOnHandshakeFailure(t *testing.T) {
	d, err := roast.NewDialer(nil)
	if err != nil {
		t.Fatal(err)
	}

	// The handshake signs the client hello, then fails writing it.
	d.Signer = &fakeGCIS{}

	client, server := net.Pipe()
	server.Close()

	dialed := &closeRecordingConn{Conn: client, closeErr: errClose}
	d.Dialer = func(context.Context, string, string) (net.Conn, error) {
		return dialed, nil
	}

	conn, err := d.DialContext(context.Background(), "pipe", "pipe")
	if err == nil {
		conn.Close()
		t.Fatal("expected DialContext to fail when the handshake fails")
	}

	if !dialed.closed {
		t.Error("DialContext returned an error without closing the conn it dialed")
	}

	if !errors.Is(err, io.ErrClosedPipe) {
		t.Errorf("expected the handshake error, got: %v", err)
	}

	if errors.Is(err, errClose) {
		t.Errorf("close error leaked into the returned error: %v", err)
	}
}

var errClose = errors.New("close failed")

// closeRecordingConn records whether Close was called and returns closeErr
// from it, so a test can see a leaked conn and a failing Close.
type closeRecordingConn struct {
	net.Conn

	closeErr error
	closed   bool
}

func (c *closeRecordingConn) Close() error {
	c.closed = true
	c.Conn.Close()

	return c.closeErr
}
