package roast_test

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"slices"
	"testing"

	"golang.org/x/sync/errgroup"

	"github.com/thomasdesr/roast/internal/errorutil"
	"github.com/thomasdesr/roast/internal/testutils"
)

func TestEnsureNoClearTextOnTheWire(t *testing.T) {
	rl, rd := localValidListenerAndDialer(t)

	left, right := testutils.ConnPipe(t)

	left = &testutils.RecordingConn{Conn: left}
	right = &testutils.RecordingConn{Conn: right}

	// Testing infra setup, now we can run an upgrade from both sides and send some data through
	var g errgroup.Group
	g.Go(func() error { // Server is gonna be an echo server
		tlsConn, _, err := rl.UpgradeServerConn(context.Background(), right)
		if err != nil {
			return errorutil.Wrap(err, "failed to upgrade server conn")
		}
		defer tlsConn.Close()

		// Be an echo server on the server side
		_, err = io.Copy(tlsConn, tlsConn)

		return err
	})

	const CLEARTEXT = "Hello World! I am some unencrypted data, I shouldn't show up."

	g.Go(func() error {
		tlsConn, _, err := rd.UpgradeClientConn(context.Background(), left)
		if err != nil {
			return errorutil.Wrap(err, "failed to upgrade client conn")
		}
		defer tlsConn.Close()

		if _, err := fmt.Fprintln(tlsConn, CLEARTEXT); err != nil {
			return errorutil.Wrap(err, "failed to write to client conn")
		}

		return nil
	})

	if err := g.Wait(); err != nil {
		t.Fatal(err)
	}

	// With the round trip complete, ensure that neither side's raw connection ever saw our "CLEARTEXT"

	leftTestConn := left.(*testutils.RecordingConn)
	rightTestConn := right.(*testutils.RecordingConn)

	// Note: This will actually duplicate all the data twice since its on both
	// the send and receive sides, but that's fine.
	allDataOnTheWire := slices.Concat(
		leftTestConn.DataRecv,
		leftTestConn.DataSent,
		rightTestConn.DataRecv,
		rightTestConn.DataSent,
	)

	if bytes.Contains(allDataOnTheWire, []byte(CLEARTEXT)) {
		t.Fatal("clear text found on the wire. Turn on NETDEBUG=1 to observe where")
	}

	t.Log("success")
}

func TestHandshakeIsPostQuantum(t *testing.T) {
	// Go 1.27 already prefers X25519MLKEM768, so turn that default off to make
	// this test depend on roast pinning it.
	t.Setenv("GODEBUG", "tlsmlkem=0")

	rl, rd := localValidListenerAndDialer(t)

	left, right := testutils.ConnPipe(t)

	var serverState, clientState tls.ConnectionState

	var g errgroup.Group
	g.Go(func() error {
		tlsConn, _, err := rl.UpgradeServerConn(context.Background(), right)
		if err != nil {
			return errorutil.Wrap(err, "failed to upgrade server conn")
		}
		defer tlsConn.Close()

		serverState = tlsConn.ConnectionState()

		return nil
	})
	g.Go(func() error {
		tlsConn, _, err := rd.UpgradeClientConn(context.Background(), left)
		if err != nil {
			return errorutil.Wrap(err, "failed to upgrade client conn")
		}
		defer tlsConn.Close()

		clientState = tlsConn.ConnectionState()

		return nil
	})

	if err := g.Wait(); err != nil {
		t.Fatal(err)
	}

	// Each side sees only the other's certificates, so both views are needed
	// to cover all four keys: the server's leaf and CA from the client, the
	// client's leaf and CA from the server.
	for side, state := range map[string]tls.ConnectionState{"server": serverState, "client": clientState} {
		if state.Version != tls.VersionTLS13 {
			t.Errorf("%s: negotiated version %v, want TLS 1.3", side, tls.VersionName(state.Version))
		}

		if state.CurveID != tls.X25519MLKEM768 {
			t.Errorf("%s: negotiated key exchange %v, want %v", side, state.CurveID, tls.X25519MLKEM768)
		}

		if len(state.VerifiedChains) != 1 {
			t.Fatalf("%s: got %d verified chains, want 1", side, len(state.VerifiedChains))
		}

		for _, cert := range state.VerifiedChains[0] { // the peer's leaf, then its CA
			assertMLDSA44(t, side, cert)
		}
	}
}

func assertMLDSA44(t *testing.T, side string, cert *x509.Certificate) {
	t.Helper()

	if cert.SignatureAlgorithm != x509.MLDSA44 {
		t.Errorf("%s: peer cert (CA=%v) signed with %v, want %v", side, cert.IsCA, cert.SignatureAlgorithm, x509.MLDSA44)
	}

	pub, ok := cert.PublicKey.(*mldsa.PublicKey)
	if !ok {
		t.Errorf("%s: peer cert (CA=%v) has a %T key, want *mldsa.PublicKey", side, cert.IsCA, cert.PublicKey)

		return
	}

	if pub.Parameters() != mldsa.MLDSA44() {
		t.Errorf("%s: peer cert (CA=%v) key uses %v, want %v", side, cert.IsCA, pub.Parameters(), mldsa.MLDSA44())
	}
}

// TestServerCertificateNamesDialedIP checks that the server certificate the
// client verifies names the dialed address as an IP, for each address family.
func TestServerCertificateNamesDialedIP(t *testing.T) {
	for _, tc := range []struct {
		name string
		ip   string
		// optional families skip rather than fail on a host without them.
		optional bool
	}{
		{name: "IPv4", ip: "127.0.0.1"},
		{name: "IPv6", ip: "::1", optional: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			listener, err := net.Listen("tcp", net.JoinHostPort(tc.ip, "0"))
			if err != nil {
				if tc.optional {
					t.Skipf("no %s loopback on this host: %v", tc.name, err)
				}

				t.Fatalf("failed to listen on %s: %v", tc.ip, err)
			}

			t.Cleanup(func() { listener.Close() })

			leaf := handshakeOver(t, listener).VerifiedChains[0][0]
			if !slices.ContainsFunc(leaf.IPAddresses, net.ParseIP(tc.ip).Equal) {
				t.Errorf("server certificate IP addresses %v do not include %s", leaf.IPAddresses, tc.ip)
			}

			if len(leaf.DNSNames) != 0 {
				t.Errorf("server certificate names DNS names %q, want none", leaf.DNSNames)
			}
		})
	}
}

// handshakeOver runs a roast handshake over a TCP connection to listener and
// returns the client's view of the TLS connection.
func handshakeOver(t *testing.T, listener net.Listener) tls.ConnectionState {
	t.Helper()

	rl, rd := localValidListenerAndDialer(t)

	var clientState tls.ConnectionState

	var g errgroup.Group
	g.Go(func() error {
		conn, err := listener.Accept()
		if err != nil {
			return errorutil.Wrap(err, "failed to accept")
		}

		tlsConn, _, err := rl.UpgradeServerConn(context.Background(), conn)
		if err != nil {
			conn.Close()

			return errorutil.Wrap(err, "failed to upgrade server conn")
		}
		defer tlsConn.Close()

		return nil
	})
	g.Go(func() error {
		conn, err := net.Dial("tcp", listener.Addr().String())
		if err != nil {
			return errorutil.Wrap(err, "failed to dial")
		}

		tlsConn, _, err := rd.UpgradeClientConn(context.Background(), conn)
		if err != nil {
			conn.Close()

			return errorutil.Wrap(err, "failed to upgrade client conn")
		}
		defer tlsConn.Close()

		clientState = tlsConn.ConnectionState()

		return nil
	})

	if err := g.Wait(); err != nil {
		t.Fatal(err)
	}

	return clientState
}
