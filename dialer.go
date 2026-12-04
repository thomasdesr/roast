package roast

import (
	"context"
	"crypto/tls"
	"net"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws/arn"
	"github.com/aws/aws-sdk-go-v2/config"

	"github.com/thomasdesr/roast/gcisigner"
	"github.com/thomasdesr/roast/gcisigner/source_verifiers"
	"github.com/thomasdesr/roast/internal/errorutil"
)

type Dialer struct {
	Dialer func(ctx context.Context, network, address string) (net.Conn, error)

	Signer   gcisigner.Signer
	Verifier gcisigner.Verifier

	// Total time to allow clients to complete a handshake before abandoning the
	// connection.
	handshakeTimeout time.Duration
}

func NewDialer(allowedServerRoles []arn.ARN, opts ...Option[Dialer]) (*Dialer, error) {
	d := &Dialer{
		Dialer: (&net.Dialer{}).DialContext,

		handshakeTimeout: 15 * time.Second,
	}

	for _, opt := range opts {
		if err := opt(d); err != nil {
			return nil, errorutil.Wrap(err, "failed to apply dialer option")
		}
	}

	// Fallback to defaults if not set for defaults which could fail
	if d.Signer == nil {
		config, err := config.LoadDefaultConfig(context.Background())
		if err != nil {
			return nil, errorutil.Wrap(err, "failed to load default AWS config")
		}

		if err := WithAWSConfig[Dialer](&config)(d); err != nil {
			return nil, errorutil.Wrap(err, "failed to create signer from default config")
		}
	}

	if d.Verifier == nil {
		serverRoles, err := parseRolesToSources(allowedServerRoles)
		if err != nil {
			return nil, errorutil.Wrap(err, "failed to parse server roles")
		}

		d.Verifier = gcisigner.NewVerifier(source_verifiers.MatchesAny(serverRoles), nil)
	}

	return d, nil
}

func (d *Dialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	conn, err := d.Dialer(ctx, network, address)
	if err != nil {
		return nil, err
	}

	c := &Conn{
		Conn:          conn,
		handshakeFunc: d.UpgradeClientConn,
	}

	// Proactively try to trigger a handshake. This is a Dial so ensure this
	// happens before we give the connection back to the caller.
	if err := c.HandshakeContext(ctx); err != nil {
		// The caller gets no conn to close, so close it here. The handshake
		// error is the one worth reporting; a close failure adds nothing.
		_ = conn.Close()

		return nil, errorutil.Wrap(err, "failed to complete a roast handshake")
	}

	return c, nil
}

func (d *Dialer) UpgradeClientConn(ctx context.Context, c net.Conn) (*tls.Conn, *PeerMetadata, error) {
	// Enforce the handshake timeout
	c.SetDeadline(time.Now().Add(d.handshakeTimeout))
	defer c.SetDeadline(time.Time{})

	stop := closeOnCancel(ctx, c)
	tlsConf, peerMetadata, err := clientHandshake(ctx, c, d.Signer, d.Verifier)

	// An ended ctx wins even if the hello completed: c may already be closed.
	if !stop() {
		return nil, nil, errorutil.Wrap(ctx.Err(), "hello exchange interrupted")
	}

	if err != nil {
		return nil, nil, errorutil.Wrap(err, "failed to complete a roast handshake")
	}

	tlsConn := tls.Client(c, tlsConf)

	if err := tlsConn.HandshakeContext(ctx); err != nil {
		return nil, nil, errorutil.Wrap(err, "failed to complete a tls handshake")
	}

	return tlsConn, peerMetadata, nil
}
