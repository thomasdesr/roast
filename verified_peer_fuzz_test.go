package roast

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"io"
	"net"
	"slices"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws/arn"

	"github.com/thomasdesr/roast/gcisigner"
	"github.com/thomasdesr/roast/gcisigner/awsapi"
)

// A verified hello proves only that its sender holds AWS credentials: its
// payload and the caller ARN STS returns for it are still the sender's to
// choose. These targets run each side's handshake on a hello the verifier
// passed. Any input ends in an error with no config or peer, or in a config
// built from exactly the peer's CA and hostnames for the peer the ARN names.

// FuzzServerHandshakeVerifiedPeer fuzzes the client hello a server receives.
func FuzzServerHandshakeVerifiedPeer(f *testing.F) {
	peerCA := testCAPEM(f)

	newHello := func(ca []byte, hostnames []string) any {
		return clientHello{ClientCA: ca, ServerHostnames: hostnames}
	}

	for _, payload := range verifiedPayloadSeeds(f, newHello, peerCA) {
		f.Add(payload, testPeerARN)
	}

	addARNSeeds(f, mustJSON(f, newHello(peerCA, []string{helloConnHost})))

	f.Fuzz(func(t *testing.T, payload []byte, callerARN string) {
		conf, peer, err := serverHandshake(t.Context(), &helloConn{}, helloSigner{}, verifiedPeer{payload, callerARN})
		if err != nil {
			if conf != nil || peer != nil {
				t.Fatalf("serverHandshake returned a config or peer alongside the error %v", err)
			}

			return
		}

		var ch clientHello
		if err := json.Unmarshal(payload, &ch); err != nil {
			t.Fatalf("accepted a client hello that does not decode: %v", err)
		}

		checkPeer(t, peer, callerARN)
		checkCAPool(t, conf.ClientCAs, ch.ClientCA)
		checkServerNames(t, conf.Certificates[0].Leaf, ch.ServerHostnames)
	})
}

// FuzzClientHandshakeVerifiedPeer fuzzes the server hello a client receives.
func FuzzClientHandshakeVerifiedPeer(f *testing.F) {
	peerCA := testCAPEM(f)

	newHello := func(ca []byte, _ []string) any {
		return serverHello{ServerCA: ca}
	}

	for _, payload := range verifiedPayloadSeeds(f, newHello, peerCA) {
		f.Add(payload, testPeerARN)
	}

	addARNSeeds(f, mustJSON(f, newHello(peerCA, nil)))

	f.Fuzz(func(t *testing.T, payload []byte, callerARN string) {
		conf, peer, err := clientHandshake(t.Context(), &helloConn{}, helloSigner{}, verifiedPeer{payload, callerARN})
		if err != nil {
			if conf != nil || peer != nil {
				t.Fatalf("clientHandshake returned a config or peer alongside the error %v", err)
			}

			return
		}

		var sh serverHello
		if err := json.Unmarshal(payload, &sh); err != nil {
			t.Fatalf("accepted a server hello that does not decode: %v", err)
		}

		checkPeer(t, peer, callerARN)
		checkCAPool(t, conf.RootCAs, sh.ServerCA)

		if conf.ServerName != helloConnHost {
			t.Errorf("client verifies the server as %q, want the dialed %q", conf.ServerName, helloConnHost)
		}
	})
}

const testPeerARN = "arn:aws:sts::1234567890:assumed-role/PeerRole/session"

// verifiedPayloadSeeds returns hellos from newHello whose CA is valid, PEM
// that holds no certificate, or absent, and payloads that are not a hello at
// all. The hostnames are the ones a client hello carries; a server hello has
// none.
func verifiedPayloadSeeds(tb testing.TB, newHello func(ca []byte, hostnames []string) any, ca []byte) [][]byte {
	tb.Helper()

	hellos := []struct {
		ca        []byte
		hostnames []string
	}{
		{ca, []string{helloConnHost, "::1", "example.com"}},
		{ca, []string{"", "fe80::1%en0", "*.example.com", "é", "a\x00b"}},
		{ca, []string{}},
		{ca, nil},
		{[]byte("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"), nil},
		{bytes.Replace(ca, []byte("CERTIFICATE"), []byte("PRIVATE KEY"), 2), nil},
		{ca[:len(ca)/2], nil},
		{[]byte{}, nil},
		{nil, nil},
	}

	payloads := make([][]byte, 0, len(hellos))
	for _, h := range hellos {
		payloads = append(payloads, mustJSON(tb, newHello(h.ca, h.hostnames)))
	}

	return append(payloads, nil, []byte(`null`), []byte(`[]`), []byte(`{"ClientCA":1,"ServerCA":1}`), []byte(`{`))
}

// addARNSeeds adds caller ARNs that are malformed or unusual, each with a
// payload the handshake accepts, so the ARN is all that varies.
func addARNSeeds(f *testing.F, payload []byte) {
	f.Helper()

	for _, callerARN := range []string{
		"",
		"not an arn",
		"arn:aws:sts",
		"arn::::::",
		"arn:aws:sts::1234567890:assumed-role/PeerRole",
		"arn:aws:sts::1234567890:assumed-role/PeerRole/session:extra",
		"arn:aws:iam::1234567890:role/PeerRole",
		"arn:aws-cn:sts:cn-north-1:1234567890:assumed-role/PeerRole/é",
	} {
		f.Add(payload, callerARN)
	}
}

// checkPeer fails t unless peer names the caller in callerARN.
func checkPeer(t *testing.T, peer *PeerMetadata, callerARN string) {
	t.Helper()

	want, err := arn.Parse(callerARN)
	if err != nil {
		t.Fatalf("accepted a peer whose caller ARN %q does not parse: %v", callerARN, err)
	}

	if peer.Role != want || peer.AccountID != verifiedPeerAccount {
		t.Errorf("peer is %+v, want role %+v in account %s", *peer, want, verifiedPeerAccount)
	}
}

// checkCAPool fails t unless pool trusts exactly the certificates in caPEM,
// and at least one.
func checkCAPool(t *testing.T, pool *x509.CertPool, caPEM []byte) {
	t.Helper()

	want := x509.NewCertPool()
	if !want.AppendCertsFromPEM(caPEM) {
		t.Fatalf("accepted a peer CA PEM that holds no certificate: %q", caPEM)
	}

	if !pool.Equal(want) {
		t.Errorf("trusts a pool that differs from the peer's CA %q", caPEM)
	}
}

// checkServerNames fails t unless the server certificate names exactly the
// hostnames the client asked for, IP addresses as IPs and the rest as DNS
// names.
func checkServerNames(t *testing.T, leaf *x509.Certificate, hostnames []string) {
	t.Helper()

	if got := len(leaf.IPAddresses) + len(leaf.DNSNames); got != len(hostnames) {
		t.Errorf("certificate has %d names, want the %d asked for: IPs %v, DNS %v, asked %q",
			got, len(hostnames), leaf.IPAddresses, leaf.DNSNames, hostnames)
	}

	for _, h := range hostnames {
		if ip := net.ParseIP(h); ip != nil {
			if !slices.ContainsFunc(leaf.IPAddresses, ip.Equal) {
				t.Errorf("certificate lacks the IP %q: %v", h, leaf.IPAddresses)
			}
		} else if !slices.Contains(leaf.DNSNames, h) {
			t.Errorf("certificate lacks the DNS name %q: %v", h, leaf.DNSNames)
		}
	}
}

func testCAPEM(tb testing.TB) []byte {
	tb.Helper()

	ca, err := makeLocalCA()
	if err != nil {
		tb.Fatal(err)
	}

	return ca.certPEM
}

func mustJSON(tb testing.TB, v any) []byte {
	tb.Helper()

	encoded, err := json.Marshal(v)
	if err != nil {
		tb.Fatal(err)
	}

	return encoded
}

// verifiedPeer is a Verifier that passes every hello, as if STS had verified
// it, with the payload and caller ARN a verified peer chose.
type verifiedPeer struct {
	payload   []byte
	callerARN string
}

const verifiedPeerAccount = "1234567890"

func (v verifiedPeer) Verify(_ context.Context, msg *gcisigner.UnverifiedMessage) (*gcisigner.VerifiedMessage, error) {
	return &gcisigner.VerifiedMessage{
		Payload:        v.payload,
		CallerIdentity: awsapi.GetCallerIdentityResult{Arn: v.callerARN, Account: verifiedPeerAccount},
		Raw:            (*gcisigner.SignedMessage)(msg),
	}, nil
}

// helloSigner is a Signer whose messages carry the payload unsigned.
type helloSigner struct{}

func (helloSigner) Sign(_ context.Context, payload []byte) (*gcisigner.SignedMessage, error) {
	return &gcisigner.SignedMessage{Body: payload, Region: awsapi.Region_US_WEST_2}, nil
}

// helloConn is a conn to a peer that sends an empty hello and reads whatever
// it is sent. The handshake functions only read, write and ask for the remote
// address; any other method panics on the nil embedded Conn.
type helloConn struct {
	net.Conn

	hello *bytes.Reader
}

const helloConnHost = "192.0.2.1"

func (c *helloConn) Read(b []byte) (int, error) {
	if c.hello == nil {
		c.hello = bytes.NewReader([]byte(`{}`))
	}

	return c.hello.Read(b)
}

func (c *helloConn) Write(b []byte) (int, error) {
	return io.Discard.Write(b)
}

func (c *helloConn) RemoteAddr() net.Addr {
	return &net.TCPAddr{IP: net.ParseIP(helloConnHost), Port: 443}
}
