package roast_test

import (
	"context"
	"crypto/rand"
	"net"
	"sync"
	"testing"

	roast "github.com/thomasdesr/roast"
	"github.com/thomasdesr/roast/internal/testutils"
)

// TestForgedHelloIsRejected checks that each side refuses a hello its verifier
// rejects. The forger is a complete roast peer whose only fault is a signer
// keyed differently from the verifier on the other side, so it would finish
// the TLS handshake with the CA its hello carries if that hello were trusted.
func TestForgedHelloIsRejected(t *testing.T) {
	for _, tc := range []struct {
		name                     string
		forgeClient, forgeServer bool
		serverFails, clientFails bool
	}{
		{name: "control: both hellos genuine"},
		{name: "forged client hello", forgeClient: true, serverFails: true},
		{name: "forged server hello", forgeServer: true, clientFails: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rl, rd := localValidListenerAndDialer(t)

			if tc.forgeClient {
				rd.Signer = forger()
			}

			if tc.forgeServer {
				rl.Signer = forger()
			}

			serverErr, clientErr := upgradePair(t, rl, rd)

			if !tc.serverFails && !tc.clientFails && (serverErr != nil || clientErr != nil) {
				t.Fatalf("control handshake failed: server=%v client=%v", serverErr, clientErr)
			}

			if tc.serverFails && serverErr == nil {
				t.Error("server accepted a client hello its verifier rejects")
			}

			if tc.clientFails && clientErr == nil {
				t.Error("client accepted a server hello its verifier rejects")
			}
		})
	}
}

// forger signs hellos with a key no verifier in the test shares.
func forger() *fakeGCIS {
	key := make([]byte, 32)
	rand.Read(key)

	return &fakeGCIS{key: key}
}

// upgradePair runs a roast handshake between rl and rd over loopback TCP and
// returns each side's error. A side that fails closes its conn, so the other
// side, possibly waiting on a hello or a TLS message, returns too.
func upgradePair(t *testing.T, rl *roast.Listener, rd *roast.Dialer) (serverErr, clientErr error) {
	t.Helper()

	serverRaw, clientRaw := testutils.ConnPipe(t)

	var wg sync.WaitGroup

	wg.Go(func() {
		serverErr = upgradeAndClose(serverRaw, func(c net.Conn) (net.Conn, error) {
			tlsConn, _, err := rl.UpgradeServerConn(context.Background(), c)

			return tlsConn, err
		})
	})
	wg.Go(func() {
		clientErr = upgradeAndClose(clientRaw, func(c net.Conn) (net.Conn, error) {
			tlsConn, _, err := rd.UpgradeClientConn(context.Background(), c)

			return tlsConn, err
		})
	})
	wg.Wait()

	return serverErr, clientErr
}

func upgradeAndClose(raw net.Conn, upgrade func(net.Conn) (net.Conn, error)) error {
	upgraded, err := upgrade(raw)
	if err != nil {
		raw.Close()

		return err
	}

	// The handshake is done; a failed close says nothing about it.
	_ = upgraded.Close()

	return nil
}
