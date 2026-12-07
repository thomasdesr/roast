package roast_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	roast "github.com/thomasdesr/roast"
	"github.com/thomasdesr/roast/internal/testutils"
)

func TestDialerTimeoutEndsBlockingSigner(t *testing.T) {
	d := pipeDialer(t, time.Second)
	d.Signer = blockingSigner{}

	checkTimeoutEndsHandshake(t, d, nil, "failed to sign client hello")
}

func TestDialerTimeoutEndsBlockingVerifier(t *testing.T) {
	d := pipeDialer(t, time.Second)
	d.Verifier = blockingVerifier{}

	// The blocking verifier never reads the server hello, so any JSON will do.
	checkTimeoutEndsHandshake(t, d, []byte(`{}`), "failed to verify server hello")
}

// checkTimeoutEndsHandshake runs d's client handshake against a peer that
// answers with serverHello, if given, and then only reads. It checks that the
// handshake timeout ends the handshake with an error that matches
// os.ErrDeadlineExceeded and names step, and that the peer then reads EOF.
//
// It runs in a synctest bubble over net.Pipe, where the fake clock reaches the
// timeout only once every goroutine is blocked, so the timeout ends the
// handshake exactly where it stalled.
func checkTimeoutEndsHandshake(t *testing.T, d *roast.Dialer, serverHello []byte, step string) {
	t.Helper()

	synctest.Test(t, func(t *testing.T) {
		client, peer := net.Pipe()
		peerDone := make(chan error, 1)

		go func() {
			if serverHello != nil {
				var clientHello json.RawMessage
				if err := json.NewDecoder(peer).Decode(&clientHello); err != nil {
					peerDone <- err

					return
				}

				if _, err := peer.Write(serverHello); err != nil {
					peerDone <- err

					return
				}
			}

			_, err := io.Copy(io.Discard, peer)
			peerDone <- err
		}()

		_, _, err := d.UpgradeClientConn(context.Background(), client)

		if netErr, ok := errors.AsType[net.Error](err); !ok || !netErr.Timeout() || !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Errorf("handshake error = %v, want a net.Error matching os.ErrDeadlineExceeded with Timeout() true", err)
		}

		if err != nil && !strings.Contains(err.Error(), step) {
			t.Errorf("handshake error = %q, want it to name the step %q", err, step)
		}

		if err := <-peerDone; err != nil {
			t.Errorf("peer after the handshake failed: %v, want it to read to EOF once the client closed the conn", err)
		}
	})
}

// TestDialerReportsCallerCancel checks that a caller cancelling its context
// before the handshake timeout gets the cancellation, not the timeout.
func TestDialerReportsCallerCancel(t *testing.T) {
	d := pipeDialer(t, time.Minute)
	d.Signer = blockingSigner{}

	synctest.Test(t, func(t *testing.T) {
		client, peer := net.Pipe()
		defer peer.Close()

		ctx, cancel := context.WithCancel(context.Background())
		time.AfterFunc(time.Second, cancel)

		_, _, err := d.UpgradeClientConn(ctx, client)
		if !errors.Is(err, context.Canceled) || errors.Is(err, os.ErrDeadlineExceeded) {
			t.Errorf("handshake error = %v, want context.Canceled and not the handshake timeout", err)
		}
	})
}

// TestUpgradeClientConnKeepsCallerDeadline checks that a deadline the caller
// set on the conn before the client handshake is still set once it is done.
func TestUpgradeClientConnKeepsCallerDeadline(t *testing.T) {
	l, d := localValidListenerAndDialer(t)

	raw, serverRaw := testutils.ConnPipe(t)
	defer serverRaw.Close()

	go func() {
		if tlsConn, _, err := l.UpgradeServerConn(context.Background(), serverRaw); err == nil {
			defer tlsConn.Close()

			_, _ = io.Copy(io.Discard, tlsConn) // hold the conn open until the client hangs up
		}
	}()

	client := &deadlineConn{Conn: raw}

	want := time.Now().Add(time.Hour)
	if err := client.SetDeadline(want); err != nil {
		t.Fatal(err)
	}

	tlsConn, _, err := d.UpgradeClientConn(context.Background(), client)
	if err != nil {
		t.Fatalf("client handshake: %v", err)
	}
	defer tlsConn.Close()

	if read, write := client.deadlines(); !read.Equal(want) || !write.Equal(want) {
		t.Errorf("deadlines after the handshake = read %v, write %v; want both %v", read, write, want)
	}
}

// pipeDialer returns a dialer with the given handshake timeout and a fake
// signer and verifier.
func pipeDialer(t *testing.T, timeout time.Duration) *roast.Dialer {
	t.Helper()

	d, err := roast.NewDialer(nil, roast.WithHandshakeTimeout[roast.Dialer](timeout))
	if err != nil {
		t.Fatal(err)
	}

	d.Signer, d.Verifier = &fakeGCIS{}, &fakeGCIS{}

	return d
}
