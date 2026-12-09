package roast

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"net"
	"sync"
	"testing"

	"github.com/thomasdesr/roast/internal/testutils"
)

// A peer that offers or accepts only classical key exchange groups must not
// complete a handshake with roast, in either direction. The classical peer is
// roast's own config with only CurvePreferences changed, so it holds a valid,
// trusted certificate and the group is the only difference from the control.
func TestClassicalKeyExchangeIsRejected(t *testing.T) {
	t.Parallel()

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
			t.Parallel()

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

// A peer that speaks at most TLS 1.2 must not complete a handshake with
// roast, in either direction. Each of these properties of roast's configs rules
// TLS 1.2 out on its own: MinVersion is TLS 1.3; the only key exchange group,
// X25519MLKEM768, exists only in TLS 1.3; and roast's leaf certificates are
// ML-DSA, which TLS 1.2 cannot sign with. A roast client is held by the first
// two, since the peer server asks for no client certificate, and a roast
// server by all three, so lowering MinVersion alone does not fail this test.
//
// The peer is one that could finish a TLS 1.2 handshake on its own: a P-256
// certificate, which roast accepts (see TestPeerCertificateAlgorithm), Go's
// default key exchange groups, and as a server no request for a client
// certificate, which roast's ML-DSA one could not satisfy in TLS 1.2. The
// control is the same peer allowed TLS 1.3, so the version is the only
// difference.
func TestTLS12PeerIsRejected(t *testing.T) {
	t.Parallel()

	const host = "127.0.0.1"

	p256, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	peerConfig := func(t *testing.T, usage x509.ExtKeyUsage, roastCAPEM []byte, maxVersion uint16) ([]byte, *tls.Config) {
		t.Helper()

		peerCAPEM, peerLeaf := testPeerCert(t, p256, p256, usage, host)

		conf := testPeerConfig(t, peerLeaf, roastCAPEM)
		conf.MinVersion, conf.MaxVersion = tls.VersionTLS12, maxVersion
		conf.CurvePreferences = nil

		return peerCAPEM, conf
	}

	for _, peer := range []struct {
		name       string
		maxVersion uint16
		wantFail   bool
	}{
		{name: "control: TLS 1.3 peer", maxVersion: tls.VersionTLS13},
		{name: "TLS 1.2 peer", maxVersion: tls.VersionTLS12, wantFail: true},
	} {
		t.Run(peer.name+", peer is client", func(t *testing.T) {
			t.Parallel()

			roastCA, err := makeLocalCA()
			if err != nil {
				t.Fatal(err)
			}

			peerCAPEM, clientConf := peerConfig(t, x509.ExtKeyUsageClientAuth, roastCA.certPEM, peer.maxVersion)
			clientConf.ServerName = host

			serverConf, err := makeServerConfig(*roastCA, clientHello{ClientCA: peerCAPEM, ServerHostnames: []string{host}})
			if err != nil {
				t.Fatal(err)
			}

			res := handshake(t, serverConf, clientConf)
			checkTLS12Rejected(t, "server", res, peer.wantFail)
		})

		t.Run(peer.name+", peer is server", func(t *testing.T) {
			t.Parallel()

			roastCA, err := makeLocalCA()
			if err != nil {
				t.Fatal(err)
			}

			peerCAPEM, serverConf := peerConfig(t, x509.ExtKeyUsageServerAuth, roastCA.certPEM, peer.maxVersion)

			clientConf, err := makeClientConfig(*roastCA, host, serverHello{ServerCA: peerCAPEM})
			if err != nil {
				t.Fatal(err)
			}

			res := handshake(t, serverConf, clientConf)
			checkTLS12Rejected(t, "client", res, peer.wantFail)
		})
	}
}

// checkTLS12Rejected fails t unless roast's side of res, "server" or "client",
// failed when wantFail is set, and both sides succeeded otherwise.
func checkTLS12Rejected(t *testing.T, side string, res handshakeResult, wantFail bool) {
	t.Helper()

	roastErr := res.client
	if side == "server" {
		roastErr = res.server
	}

	switch {
	case !wantFail && (res.client != nil || res.server != nil):
		t.Fatalf("control handshake with a TLS 1.3 peer failed: client=%v server=%v", res.client, res.server)
	case wantFail && roastErr == nil:
		t.Fatalf("roast %s completed a handshake with a peer that offers at most TLS 1.2", side)
	}
}

// Roast does not yet require ML-DSA-44 from its peers. A peer that negotiates
// X25519MLKEM768 but presents P-256 certificates still connects, in either
// direction; such a peer is an older roast built with Go 1.27 in a module
// whose go line is 1.24 or later. The peer's CA arrives through the hello, so
// it is trusted; the certificate algorithm is the only difference from the
// control.
func TestPeerCertificateAlgorithm(t *testing.T) {
	t.Parallel()

	mldsa44 := func(t *testing.T) crypto.Signer {
		t.Helper()

		k, err := mldsa.GenerateKey(mldsa.MLDSA44())
		if err != nil {
			t.Fatal(err)
		}

		return k
	}
	p256 := func(t *testing.T) crypto.Signer {
		t.Helper()

		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}

		return k
	}

	peers := []struct {
		name           string
		caKey, leafKey func(*testing.T) crypto.Signer
		wantFail       bool
	}{
		{name: "control: ML-DSA-44 CA and leaf", caKey: mldsa44, leafKey: mldsa44},
		{name: "P-256 CA and leaf", caKey: p256, leafKey: p256},
	}

	for _, peer := range peers {
		t.Run(peer.name+", peer is client", func(t *testing.T) {
			t.Parallel()

			const host = "127.0.0.1"

			roastCA, err := makeLocalCA()
			if err != nil {
				t.Fatal(err)
			}

			peerCAPEM, peerLeaf := testPeerCert(t, peer.caKey(t), peer.leafKey(t), x509.ExtKeyUsageClientAuth, host)

			serverConf, err := makeServerConfig(*roastCA, clientHello{ClientCA: peerCAPEM, ServerHostnames: []string{host}})
			if err != nil {
				t.Fatal(err)
			}

			clientConf := testPeerConfig(t, peerLeaf, roastCA.certPEM)
			clientConf.ServerName = host

			res := handshake(t, serverConf, clientConf)
			checkRoastSide(t, "server", res.server, res, peer.wantFail)
		})

		t.Run(peer.name+", peer is server", func(t *testing.T) {
			t.Parallel()

			const host = "127.0.0.1"

			roastCA, err := makeLocalCA()
			if err != nil {
				t.Fatal(err)
			}

			peerCAPEM, peerLeaf := testPeerCert(t, peer.caKey(t), peer.leafKey(t), x509.ExtKeyUsageServerAuth, host)

			clientConf, err := makeClientConfig(*roastCA, host, serverHello{ServerCA: peerCAPEM})
			if err != nil {
				t.Fatal(err)
			}

			serverConf := testPeerConfig(t, peerLeaf, roastCA.certPEM)
			serverConf.ClientAuth = tls.RequireAndVerifyClientCert

			res := handshake(t, serverConf, clientConf)
			checkRoastSide(t, "client", res.client, res, peer.wantFail)
		})
	}
}

// checkRoastSide asserts on roast's end of the handshake only. In TLS 1.3 a
// client finishes its handshake before the server has checked the client
// certificate, so the peer's own result says nothing when roast is the server.
func checkRoastSide(t *testing.T, side string, roastErr error, res handshakeResult, wantFail bool) {
	t.Helper()

	switch {
	case !wantFail && (res.client != nil || res.server != nil):
		t.Fatalf("handshake failed: client=%v server=%v", res.client, res.server)
	case wantFail && roastErr == nil:
		t.Fatalf("roast %s accepted the peer certificate", side)
	case wantFail:
		t.Logf("roast %s rejected the peer: %v", side, roastErr)
	}
}

// testPeerCert makes a peer CA and a leaf it signs, from the given keys, and
// returns the CA as the PEM a hello would carry.
func testPeerCert(t *testing.T, caKey, leafKey crypto.Signer, usage x509.ExtKeyUsage, host string) ([]byte, tls.Certificate) {
	t.Helper()

	caTmpl := baseX509Cert()
	caTmpl.IsCA = true
	caTmpl.KeyUsage = x509.KeyUsageCertSign
	caTmpl.BasicConstraintsValid = true

	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, caKey.Public(), caKey)
	if err != nil {
		t.Fatal(err)
	}

	ca, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}

	leafTmpl := baseX509Cert()
	leafTmpl.KeyUsage = x509.KeyUsageDigitalSignature
	leafTmpl.ExtKeyUsage = []x509.ExtKeyUsage{usage}
	leafTmpl.IPAddresses = []net.IP{net.ParseIP(host)}

	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, ca, leafKey.Public(), caKey)
	if err != nil {
		t.Fatal(err)
	}

	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}),
		tls.Certificate{Certificate: [][]byte{leafDER}, PrivateKey: leafKey}
}

// testPeerConfig is a peer that trusts roast's CA and speaks roast's key
// exchange, so only its certificate can make the handshake fail.
func testPeerConfig(t *testing.T, cert tls.Certificate, roastCAPEM []byte) *tls.Config {
	t.Helper()

	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(roastCAPEM) {
		t.Fatal("append roast CA")
	}

	return &tls.Config{
		Certificates:     []tls.Certificate{cert},
		RootCAs:          pool,
		ClientCAs:        pool,
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
	}
}

// A peer that offers no ALPN protocol, such as a roast without nextProtos,
// still completes a handshake with roast, in either direction. The peer is
// roast's own config with only NextProtos removed.
func TestPeerOfferingNoProtocolConnects(t *testing.T) {
	t.Parallel()

	for _, peer := range []string{"client", "server"} {
		t.Run("peer is the "+peer, func(t *testing.T) {
			t.Parallel()

			serverConf, clientConf := roastConfigPair(t)
			if peer == "client" {
				clientConf.NextProtos = nil
			} else {
				serverConf.NextProtos = nil
			}

			if res := handshake(t, serverConf, clientConf); res.server != nil || res.client != nil {
				t.Errorf("handshake failed: server %v, client %v", res.server, res.client)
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
