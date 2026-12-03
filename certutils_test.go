package roast

import (
	"context"
	"crypto/tls"
	"sync"
	"testing"

	"github.com/thomasdesr/roast/internal/testutils"
)

// A peer that offers or accepts only classical key exchange groups must not
// complete a handshake with roast, in either direction. The classical peer is
// roast's own config with only CurvePreferences changed, so it holds a valid,
// trusted certificate and the group is the only difference from the control.
func TestClassicalKeyExchangeIsRejected(t *testing.T) {
	classical := []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384, tls.CurveP521}

	tests := []struct {
		name           string
		server, client func(*tls.Config)
		wantFail       bool
	}{
		{
			name: "control: roast server, roast client",
		},
		{
			name:     "roast server, classical-only client",
			client:   func(c *tls.Config) { c.CurvePreferences = classical },
			wantFail: true,
		},
		{
			name:     "classical-only server, roast client",
			server:   func(c *tls.Config) { c.CurvePreferences = classical },
			wantFail: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			serverConf, clientConf := roastConfigPair(t)
			if tt.server != nil {
				tt.server(serverConf)
			}

			if tt.client != nil {
				tt.client(clientConf)
			}

			res := handshake(t, serverConf, clientConf)

			switch {
			case !tt.wantFail && (res.client != nil || res.server != nil):
				t.Fatalf("control handshake failed: client=%v server=%v", res.client, res.server)
			case tt.wantFail && (res.client == nil || res.server == nil):
				t.Fatalf("handshake should fail on both sides: client=%v server=%v", res.client, res.server)
			case tt.wantFail:
				t.Logf("rejected as expected: client=%v server=%v", res.client, res.server)
			}
		})
	}
}

// roastConfigPair returns the TLS configs the two ends of a roast handshake
// build once they have exchanged CAs.
func roastConfigPair(t *testing.T) (*tls.Config, *tls.Config) {
	t.Helper()

	const host = "127.0.0.1"

	serverCA, err := makeLocalCA()
	if err != nil {
		t.Fatal(err)
	}

	clientCA, err := makeLocalCA()
	if err != nil {
		t.Fatal(err)
	}

	serverConf, err := makeServerConfig(*serverCA, clientHello{ClientCA: clientCA.certPEM, ServerHostnames: []string{host}})
	if err != nil {
		t.Fatal(err)
	}

	clientConf, err := makeClientConfig(*clientCA, host, serverHello{ServerCA: serverCA.certPEM})
	if err != nil {
		t.Fatal(err)
	}

	return serverConf, clientConf
}

type handshakeResult struct {
	client, server error
}

// handshake runs both ends over loopback TCP rather than net.Pipe. When the
// server rejects a client certificate, the TLS 1.3 client has already finished
// and stopped reading; the kernel buffer lets the server's alert write return.
func handshake(t *testing.T, serverConf, clientConf *tls.Config) handshakeResult {
	t.Helper()

	serverRaw, clientRaw := testutils.ConnPipe(t)
	defer serverRaw.Close()
	defer clientRaw.Close()

	var (
		res handshakeResult
		wg  sync.WaitGroup
	)

	// Whichever side fails first closes the other end, so a peer still
	// waiting on a handshake message returns.
	wg.Go(func() {
		res.server = tls.Server(serverRaw, serverConf).HandshakeContext(context.Background())
		if res.server != nil {
			clientRaw.Close()
		}
	})
	wg.Go(func() {
		res.client = tls.Client(clientRaw, clientConf).HandshakeContext(context.Background())
		if res.client != nil {
			serverRaw.Close()
		}
	})
	wg.Wait()

	return res
}
