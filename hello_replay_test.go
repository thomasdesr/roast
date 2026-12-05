package roast_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"math/big"
	"net"
	"testing"
	"time"

	roast "github.com/thomasdesr/roast"
	"github.com/thomasdesr/roast/internal/testutils"
)

// TestReplayedClientHelloIsRejected checks that a client hello captured from
// a genuine client does not let anyone else in. The replay passes the hello's
// verification; what stops it is that the TLS handshake demands a client
// certificate chained to the CA in that hello, whose key only the genuine
// client holds.
func TestReplayedClientHelloIsRejected(t *testing.T) {
	for _, tc := range []struct {
		name       string
		selfSigned bool
	}{
		{name: "no client certificate"},
		{name: "self-signed client certificate", selfSigned: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var certs []tls.Certificate
			if tc.selfSigned {
				certs = selfSignedCert(t, x509.ExtKeyUsageClientAuth)
			}

			rl, rd := localValidListenerAndDialer(t)
			hello := captureClientHello(t, rd)

			serverRaw, attacker := testutils.ConnPipe(t)
			defer attacker.Close()

			serverErr := make(chan error, 1)

			go func() {
				tlsConn, _, err := rl.UpgradeServerConn(context.Background(), serverRaw)
				if err == nil {
					tlsConn.Close()
				}

				serverRaw.Close()

				serverErr <- err
			}()

			if _, err := attacker.Write(hello); err != nil {
				t.Fatal(err)
			}

			// The server answers only a hello it verified, so a reply means
			// the replay got through to the TLS handshake.
			var serverHello json.RawMessage
			if err := json.NewDecoder(attacker).Decode(&serverHello); err != nil {
				t.Fatalf("server did not answer the replayed hello: %v", err)
			}

			attackerTLS := tls.Client(attacker, &tls.Config{
				Certificates:       certs,
				InsecureSkipVerify: true, // the attacker does not care who the server is
				MinVersion:         tls.VersionTLS13,
			})
			// A TLS 1.3 client finishes before the server checks its
			// certificate, so only the server's result counts.
			_ = attackerTLS.HandshakeContext(context.Background())

			select {
			case err := <-serverErr:
				if err == nil {
					t.Fatal("server completed a TLS handshake with a client that does not hold the hello's CA key")
				}

				t.Logf("server rejected the replay: %v", err)
			case <-time.After(10 * time.Second):
				t.Fatal("server did not finish the handshake")
			}
		})
	}
}

// TestReplayedServerHelloIsRejected checks the same for a client: a server
// hello captured from a genuine server passes the client's verification, and
// the TLS handshake then demands a server certificate chained to the CA in
// that hello, whose key only the genuine server holds.
func TestReplayedServerHelloIsRejected(t *testing.T) {
	rl, rd := localValidListenerAndDialer(t)
	serverHello := captureServerHello(t, rl, captureClientHello(t, rd))

	clientRaw, attacker := testutils.ConnPipe(t)
	defer attacker.Close()

	clientErr := make(chan error, 1)

	go func() {
		tlsConn, _, err := rd.UpgradeClientConn(context.Background(), clientRaw)
		if err == nil {
			tlsConn.Close()
		}

		clientRaw.Close()

		clientErr <- err
	}()

	var clientHello json.RawMessage
	if err := json.NewDecoder(attacker).Decode(&clientHello); err != nil {
		t.Fatalf("failed to read the client hello: %v", err)
	}

	if _, err := attacker.Write(serverHello); err != nil {
		t.Fatal(err)
	}

	attackerTLS := tls.Server(attacker, &tls.Config{
		Certificates: selfSignedCert(t, x509.ExtKeyUsageServerAuth),
		MinVersion:   tls.VersionTLS13,
	})
	_ = attackerTLS.HandshakeContext(context.Background())

	attacker.Close()

	select {
	case err := <-clientErr:
		if err == nil {
			t.Fatal("client completed a TLS handshake with a server that does not hold the hello's CA key")
		}

		t.Logf("client rejected the replay: %v", err)
	case <-time.After(10 * time.Second):
		t.Fatal("client did not finish the handshake")
	}
}

// captureServerHello sends clientHello to rl and returns the bytes of the
// server hello it answers with. The capturing peer then hangs up.
func captureServerHello(t *testing.T, rl *roast.Listener, clientHello []byte) []byte {
	t.Helper()

	server, capture := testutils.ConnPipe(t)
	defer capture.Close()

	go func() {
		_, _, _ = rl.UpgradeServerConn(context.Background(), server)
		server.Close()
	}()

	if _, err := capture.Write(clientHello); err != nil {
		t.Fatal(err)
	}

	var hello json.RawMessage
	if err := json.NewDecoder(capture).Decode(&hello); err != nil {
		t.Fatalf("failed to capture the server hello: %v", err)
	}

	return hello
}

// captureClientHello returns the bytes of a client hello rd writes. The
// capturing peer reads the hello and hangs up.
func captureClientHello(t *testing.T, rd *roast.Dialer) []byte {
	t.Helper()

	victim, capture := testutils.ConnPipe(t)
	defer capture.Close()

	go func() {
		_, _, _ = rd.UpgradeClientConn(context.Background(), victim)
		victim.Close()
	}()

	var hello json.RawMessage
	if err := json.NewDecoder(capture).Decode(&hello); err != nil {
		t.Fatalf("failed to capture the client hello: %v", err)
	}

	return hello
}

// selfSignedCert is a certificate the attacker made itself, not chained to
// the CA in the replayed hello. It names 127.0.0.1, the address the test
// conns use, so the chain is the only thing wrong with it.
func selfSignedCert(t *testing.T, usage x509.ExtKeyUsage) []tls.Certificate {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{usage},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}

	return []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}
}
