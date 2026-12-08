package rhttp2_test

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"

	"github.com/thomasdesr/roast"
	"github.com/thomasdesr/roast/gcisigner"
	"github.com/thomasdesr/roast/gcisigner/awsapi"
)

// fakeListenerGCIS makes a listener sign and verify hellos with key in place
// of GetCallerIdentity, and see every verified client as clientCaller.
func fakeListenerGCIS(key []byte) roast.Option[roast.Listener] {
	g := &fakeGCIS{key: key, peer: clientCaller}

	return func(l *roast.Listener) error {
		l.Signer, l.Verifier = g, g

		return nil
	}
}

// fakeDialerGCIS makes a dialer sign and verify hellos with key in place of
// GetCallerIdentity, and see every verified server as serverCaller.
func fakeDialerGCIS(key []byte) roast.Option[roast.Dialer] {
	g := &fakeGCIS{key: key, peer: serverCaller}

	return func(d *roast.Dialer) error {
		d.Signer, d.Verifier = g, g

		return nil
	}
}

// fakeGCIS signs a hello with an HMAC under key, and verifies a hello by its
// HMAC.
type fakeGCIS struct {
	key  []byte
	peer string
}

func (g *fakeGCIS) Sign(_ context.Context, payload []byte) (*gcisigner.SignedMessage, error) {
	return &gcisigner.SignedMessage{Body: payload, AmzAuthorization: g.mac(payload), Region: awsapi.Region_US_WEST_2}, nil
}

func (g *fakeGCIS) Verify(_ context.Context, msg *gcisigner.UnverifiedMessage) (*gcisigner.VerifiedMessage, error) {
	if !hmac.Equal([]byte(g.mac(msg.Body)), []byte(msg.AmzAuthorization)) {
		return nil, errFakeSignature
	}

	return &gcisigner.VerifiedMessage{
		Payload:        msg.Body,
		CallerIdentity: awsapi.GetCallerIdentityResult{Arn: g.peer, Account: "123456789012"},
		Raw:            (*gcisigner.SignedMessage)(msg),
	}, nil
}

var errFakeSignature = errors.New("hello not signed with the fake key")

func (g *fakeGCIS) mac(payload []byte) string {
	h := hmac.New(sha256.New, g.key)
	h.Write(payload)

	return hex.EncodeToString(h.Sum(nil))
}
