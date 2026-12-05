package roast

import (
	"context"
	"crypto/tls"
	"net"
	"os"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws/arn"
	"github.com/aws/aws-sdk-go-v2/config"

	"github.com/thomasdesr/roast/gcisigner"
	"github.com/thomasdesr/roast/gcisigner/source_verifiers"
	"github.com/thomasdesr/roast/internal/errorutil"
)

type Listener struct {
	net.Listener

	Signer   gcisigner.Signer
	Verifier gcisigner.Verifier

	// Total time to allow clients to complete a handshake before abandoning the
	// connection.
	handshakeTimeout time.Duration
}

func NewListener(l net.Listener, allowedClientRoles []arn.ARN, opts ...Option[Listener]) (*Listener, error) {
	rl := &Listener{
		Listener: l,

		handshakeTimeout: 15 * time.Second,
	}

	for _, opt := range opts {
		if err := opt(rl); err != nil {
			return nil, errorutil.Wrap(err, "failed to apply listener option")
		}
	}

	// Fallback to defaults if not set
	if rl.Signer == nil {
		config, err := config.LoadDefaultConfig(context.Background())
		if err != nil {
			return nil, err
		}

		if err := WithAWSConfig[Listener](&config)(rl); err != nil {
			return nil, errorutil.Wrap(err, "failed to create signer from default config")
		}
	}

	if rl.Verifier == nil {
		allowedClients, err := parseRolesToSources(allowedClientRoles)
		if err != nil {
			return nil, errorutil.Wrap(err, "failed to parse allowed client roles")
		}

		rl.Verifier = gcisigner.NewVerifier(source_verifiers.MatchesAny(allowedClients), nil)
	}

	return rl, nil
}

func (l *Listener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}

	c := &Conn{
		Conn:          conn,
		handshakeFunc: l.UpgradeServerConn,
	}

	// Proactively trigger a handshake, and ignore any errors (they'll be
	// returned on any read/write).
	go c.HandshakeContext(context.Background())

	return c, nil
}

func (l *Listener) UpgradeServerConn(ctx context.Context, c net.Conn) (*tls.Conn, *PeerMetadata, error) {
	// Enforce the handshake timeout by closing c, as crypto/tls does for an
	// ended context. c's deadlines belong to the caller, who can set them on
	// the Conn from Accept while this runs. The timeout reports
	// os.ErrDeadlineExceeded, as the dialer's deadline-based timeout does.
	ctx, cancel := context.WithTimeoutCause(ctx, l.handshakeTimeout, os.ErrDeadlineExceeded)
	defer cancel()

	stop := closeOnCancel(ctx, c)
	tlsConf, peerMetadata, err := serverHandshake(ctx, c, l.Signer, l.Verifier)

	// An ended ctx wins even if the hello completed: c may already be closed.
	if !stop() {
		return nil, nil, errorutil.Wrap(context.Cause(ctx), "hello exchange interrupted")
	}

	if err != nil {
		return nil, nil, errorutil.Wrap(err, "failed to complete a roast handshake")
	}

	tlsConn := tls.Server(c, tlsConf)

	if err := tlsConn.HandshakeContext(ctx); err != nil {
		// tls.Conn reports an ended ctx as ctx.Err(), which drops the cause.
		if ctx.Err() != nil {
			err = context.Cause(ctx)
		}

		return nil, nil, errorutil.Wrap(err, "failed to complete a tls handshake")
	}

	return tlsConn, peerMetadata, nil
}
