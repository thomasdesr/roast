package roast

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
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

	// nextProtos are the ALPN protocols the TLS handshake offers.
	nextProtos []string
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
		raw:           conn,
		handshakeFunc: l.UpgradeServerConn,
	}

	// Proactively trigger a handshake, and ignore any errors (they'll be
	// returned on any read/write).
	go c.HandshakeContext(context.Background())

	return c, nil
}

//nolint:dupl // Kept parallel to UpgradeClientConn by design: each side reads whole on its own.
func (l *Listener) UpgradeServerConn(ctx context.Context, c net.Conn) (*tls.Conn, *PeerMetadata, error) {
	// Enforce the handshake timeout by closing c when it passes, as crypto/tls
	// does for an ended context, so that c's deadlines stay the caller's: the
	// caller can set them on the Conn from Accept while this runs.
	ctx, cancel := context.WithTimeoutCause(ctx, l.handshakeTimeout, errHandshakeTimeout)
	defer cancel()

	stop := closeOnCancel(ctx, c)
	tlsConf, peerMetadata, err := serverHandshake(ctx, c, l.Signer, l.Verifier)

	// An ended ctx wins even if the hello completed. stop's result cannot say
	// whether it ended: a step waiting on ctx, such as the signer or verifier,
	// can return before closeOnCancel runs, so c is closed here too, and a
	// second Close only returns an error.
	stop()

	if ctx.Err() != nil {
		_ = c.Close()

		if errors.Is(context.Cause(ctx), errHandshakeTimeout) {
			return nil, nil, errorutil.Wrap(helloTimeout(err), "failed to complete a roast handshake")
		}

		return nil, nil, errorutil.Wrap(ctx.Err(), "hello exchange interrupted")
	}

	if err != nil {
		return nil, nil, errorutil.Wrap(err, "failed to complete a roast handshake")
	}

	tlsConf.NextProtos = l.nextProtos
	tlsConn := tls.Server(c, tlsConf)

	if err := tlsConn.HandshakeContext(ctx); err != nil {
		// tls.Conn reports an ended ctx as ctx.Err(), which drops the cause.
		if errors.Is(context.Cause(ctx), errHandshakeTimeout) {
			err = errHandshakeTimeout
		}

		return nil, nil, errorutil.Wrap(err, "failed to complete a tls handshake")
	}

	return tlsConn, peerMetadata, nil
}

// errHandshakeTimeout is the cause of a handshake the listener's timeout
// ended. It wraps os.ErrDeadlineExceeded in a value of its own, so the
// listener can tell its timeout apart from a cause the caller's context
// carries.
var errHandshakeTimeout = fmt.Errorf("%w", os.ErrDeadlineExceeded)

// helloTimeout reports a hello the handshake timeout ended, naming the step
// that was waiting when the hello's error says which.
func helloTimeout(err error) error {
	if step, ok := errors.AsType[*helloStepError](err); ok {
		return errorutil.Wrap(errHandshakeTimeout, step.step)
	}

	return errHandshakeTimeout
}
