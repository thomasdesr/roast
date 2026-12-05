package roast_test

import (
	"context"
	"crypto/rand"
	"net"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws/arn"

	roast "github.com/thomasdesr/roast"
	"github.com/thomasdesr/roast/gcisigner/awsapi"
)

// TestHandshakePeerIsWhatSTSReported checks that after a handshake each side's
// Conn.Peer is the identity STS reported for the other side: the role in the
// caller ARN and the account STS returned. The reverse proxy forwards both to
// its target as headers. Each reported account differs from the other side's
// and from the one in its own ARN, so only the account STS returned matches.
func TestHandshakePeerIsWhatSTSReported(t *testing.T) {
	client := awsapi.GetCallerIdentityResult{
		Arn:     "arn:aws:sts::1234567890:assumed-role/ClientRole/session",
		Account: "111111111111",
	}
	server := awsapi.GetCallerIdentityResult{
		Arn:     "arn:aws:sts::1234567890:assumed-role/ServerRole/session",
		Account: "222222222222",
	}

	rl, rd := localValidListenerAndDialer(t)

	key := make([]byte, 32)
	rand.Read(key)

	rl.Signer, rl.Verifier = &fakeGCIS{key: key}, &fakeGCIS{key: key, callerIdentity: client}
	rd.Signer, rd.Verifier = &fakeGCIS{key: key}, &fakeGCIS{key: key, callerIdentity: server}

	type dialResult struct {
		conn net.Conn
		err  error
	}

	dialed := make(chan dialResult, 1)

	go func() {
		conn, err := rd.DialContext(context.Background(), rl.Addr().Network(), rl.Addr().String())
		dialed <- dialResult{conn, err}
	}()

	accepted, err := rl.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer accepted.Close()

	acceptedConn, ok := accepted.(*roast.Conn)
	if !ok {
		t.Fatalf("Accept returned a %T, want a *roast.Conn", accepted)
	}

	if err := acceptedConn.HandshakeContext(context.Background()); err != nil {
		t.Fatal(err)
	}

	res := <-dialed
	if res.err != nil {
		t.Fatal(res.err)
	}
	defer res.conn.Close()

	dialedConn, ok := res.conn.(*roast.Conn)
	if !ok {
		t.Fatalf("DialContext returned a %T, want a *roast.Conn", res.conn)
	}

	checkPeerIs(t, "server", acceptedConn.Peer, client)
	checkPeerIs(t, "client", dialedConn.Peer, server)
}

// checkPeerIs fails tb unless peer is the identity STS reported.
func checkPeerIs(tb testing.TB, side string, peer *roast.PeerMetadata, reported awsapi.GetCallerIdentityResult) {
	tb.Helper()

	want := roast.PeerMetadata{AccountID: reported.Account, Role: must(arn.Parse(reported.Arn))}
	if peer == nil || *peer != want {
		tb.Errorf("%s's Peer is %+v, want the identity STS reported, role %s in account %s", side, peer, reported.Arn, reported.Account)
	}
}
