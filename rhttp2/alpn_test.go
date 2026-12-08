package rhttp2_test

import (
	"context"
	"strings"
	"testing"
	"testing/synctest"

	"github.com/aws/aws-sdk-go-v2/aws/arn"

	"github.com/thomasdesr/roast"
)

// TestOffersH2 checks that rhttp2's server and transport each offer ALPN h2:
// a roast peer offering only some other protocol has nothing in common with
// them, so the TLS handshake fails. A peer offering nothing still connects,
// as TestServeClosesSilentPeer's dialer does.
func TestOffersH2(t *testing.T) {
	t.Parallel()

	const noOverlap = "no application protocol"

	t.Run("server", func(t *testing.T) {
		t.Parallel()

		synctest.Test(t, func(t *testing.T) {
			p := startServer(t, nil)

			d := p.dialer(t, p.key)
			if err := roast.WithNextProtos[roast.Dialer]("acme")(d); err != nil {
				t.Fatal(err)
			}

			conn, err := d.DialContext(context.Background(), "tcp", "roast.test:443")
			if err == nil {
				conn.Close()
			}

			if err == nil || !strings.Contains(err.Error(), noOverlap) {
				t.Errorf("dial offering only acme to the rhttp2 server returned %v, want a TLS %q failure", err, noOverlap)
			}
		})
	})

	t.Run("transport", func(t *testing.T) {
		t.Parallel()

		synctest.Test(t, func(t *testing.T) {
			pipes := newPipeNet()
			key := []byte("shared fake signing key")

			l, err := roast.NewListener(pipes, []arn.ARN{clientRole}, fakeListenerGCIS(key), roast.WithNextProtos[roast.Listener]("acme"))
			if err != nil {
				t.Fatal(err)
			}

			go func() {
				c, err := l.Accept()
				if err != nil {
					return
				}
				defer c.Close()

				if rc, ok := c.(*roast.Conn); ok {
					_ = rc.HandshakeContext(context.Background())
				}
			}()

			p := &testServer{net: pipes, key: key}

			_, err = p.client(t, key).Get("https://roast.test/")
			if err == nil || !strings.Contains(err.Error(), noOverlap) {
				t.Errorf("rhttp2 request to a listener offering only acme returned %v, want a TLS %q failure", err, noOverlap)
			}

			pipes.Close()
		})
	})
}
