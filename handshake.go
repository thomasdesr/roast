package roast

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws/arn"

	"github.com/thomasdesr/roast/gcisigner"
	"github.com/thomasdesr/roast/internal/errorutil"
)

// upgradeConn runs one side's hello on c, then a TLS handshake on c with the
// config the hello returns, all within timeout.
//
// It enforces the timeout by closing c when it passes, as crypto/tls does for
// an ended context, so that c's deadlines stay the caller's: the caller can
// set them while this runs.
func upgradeConn(
	ctx context.Context,
	c net.Conn,
	timeout time.Duration,
	signer gcisigner.Signer,
	verifier gcisigner.Verifier,
	hello func(context.Context, net.Conn, gcisigner.Signer, gcisigner.Verifier) (*tls.Config, *PeerMetadata, error),
	newTLS func(net.Conn, *tls.Config) *tls.Conn,
) (*tls.Conn, *PeerMetadata, error) {
	ctx, cancel := context.WithTimeoutCause(ctx, timeout, errHandshakeTimeout)
	defer cancel()

	stop := closeOnCancel(ctx, c)
	tlsConf, peerMetadata, err := hello(ctx, c, signer, verifier)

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

	tlsConn := newTLS(c, tlsConf)

	if err := tlsConn.HandshakeContext(ctx); err != nil {
		// tls.Conn reports an ended ctx as ctx.Err(), which drops the cause.
		if errors.Is(context.Cause(ctx), errHandshakeTimeout) {
			err = errHandshakeTimeout
		}

		return nil, nil, errorutil.Wrap(err, "failed to complete a tls handshake")
	}

	return tlsConn, peerMetadata, nil
}

// errHandshakeTimeout is the cause of a handshake the listener's or dialer's
// own timeout ended. It wraps os.ErrDeadlineExceeded in a value of its own, so
// the handshake can tell its timeout apart from a cause the caller's context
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

func clientHandshake(ctx context.Context, conn net.Conn, signer gcisigner.Signer, verifier gcisigner.Verifier) (*tls.Config, *PeerMetadata, error) {
	remoteHost := peerHost(conn.RemoteAddr().String())

	localCA, err := makeLocalCA()
	if err != nil {
		return nil, nil, errorutil.Wrap(err, "failed to make a local CA")
	}

	// Write our client hello
	{
		ch, err := json.Marshal(clientHello{
			ClientCA:        localCA.certPEM,
			ServerHostnames: []string{remoteHost},
		})
		if err != nil {
			return nil, nil, errorutil.Wrap(err, "failed to marshal client hello")
		}

		signedCH, err := signer.Sign(ctx, ch)
		if err != nil {
			return nil, nil, &helloStepError{step: "failed to sign client hello", err: err}
		}

		if err := writeHello(conn, signedCH); err != nil {
			return nil, nil, &helloStepError{step: "failed to write client handshake", err: err}
		}
	}

	// Read the server hello
	var (
		sh   serverHello
		peer PeerMetadata
	)
	{
		signedResponse, err := readHello(conn)
		if err != nil {
			return nil, nil, &helloStepError{step: "failed to read server handshake", err: err}
		}

		verifiedResponse, err := verifier.Verify(ctx, signedResponse)
		if err != nil {
			return nil, nil, &helloStepError{step: "failed to verify server hello", err: err}
		}

		if err := json.Unmarshal(verifiedResponse.Payload, &sh); err != nil {
			return nil, nil, errorutil.Wrap(err, "failed to unmarshal server hello")
		}

		peerARN, err := arn.Parse(verifiedResponse.CallerIdentity.Arn)
		if err != nil {
			return nil, nil, errorutil.Wrap(err, "failed to parse peer ARN from a getcalleridentity response")
		}

		peer = PeerMetadata{
			AccountID: verifiedResponse.CallerIdentity.Account,
			Role:      peerARN,
		}
	}

	tlsConfig, err := makeClientConfig(*localCA, remoteHost, sh)
	if err != nil {
		return nil, nil, errorutil.Wrap(err, "failed to make client config")
	}

	return tlsConfig, &peer, nil
}

// peerHost returns the host of a remote address: the name the server's
// certificate carries and the client verifies. An address with no port, such
// as a net.Pipe's, comes back whole. An IPv6 zone is dropped: it names an
// interface on this host, and net.ParseIP rejects a zoned address, so the
// certificate would carry it as a DNS name while x509 verifies the name as an
// IP and finds no IP to match.
func peerHost(address string) string {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return address
	}

	host, _, _ = strings.Cut(host, "%")

	return host
}

func serverHandshake(ctx context.Context, conn net.Conn, signer gcisigner.Signer, verifier gcisigner.Verifier) (*tls.Config, *PeerMetadata, error) {
	// Read the client hello
	var (
		ch   clientHello
		peer PeerMetadata
	)
	{
		unverifiedHandshake, err := readHello(conn)
		if err != nil {
			return nil, nil, &helloStepError{step: "failed to read client handshake", err: err}
		}

		verifiedHandshake, err := verifier.Verify(ctx, unverifiedHandshake)
		if err != nil {
			return nil, nil, &helloStepError{step: "failed to verify client hello", err: err}
		}

		if err := json.Unmarshal(verifiedHandshake.Payload, &ch); err != nil {
			return nil, nil, errorutil.Wrap(err, "failed to unmarshal client hello")
		}

		peerARN, err := arn.Parse(verifiedHandshake.CallerIdentity.Arn)
		if err != nil {
			return nil, nil, errorutil.Wrap(err, "failed to parse peer ARN from a getcalleridentity response")
		}

		peer = PeerMetadata{
			AccountID: verifiedHandshake.CallerIdentity.Account,
			Role:      peerARN,
		}
	}

	localCA, err := makeLocalCA()
	if err != nil {
		return nil, nil, errorutil.Wrap(err, "failed to make a local CA")
	}

	// Write our server hello
	{
		sh, err := json.Marshal(serverHello{
			ServerCA: localCA.certPEM,
		})
		if err != nil {
			return nil, nil, errorutil.Wrap(err, "failed to marshal server hello")
		}

		signedSH, err := signer.Sign(ctx, sh)
		if err != nil {
			return nil, nil, &helloStepError{step: "failed to sign server hello", err: err}
		}

		if err := writeHello(conn, signedSH); err != nil {
			return nil, nil, &helloStepError{step: "failed to write server handshake", err: err}
		}
	}

	tlsConfig, err := makeServerConfig(*localCA, ch)
	if err != nil {
		return nil, nil, errorutil.Wrap(err, "failed to make server config")
	}

	return tlsConfig, &peer, nil
}

// helloStepError is the error from a step of either side's hello that waits on
// the peer, the signer or the verifier. When the handshake timeout ends such a
// step, the step's own error is only the closed conn or the ended context, so
// the handshake reports the step with the timeout instead.
type helloStepError struct {
	step string
	err  error
}

func (e *helloStepError) Error() string { return e.step + ": " + e.err.Error() }

func (e *helloStepError) Unwrap() error { return e.err }

// writeHello writes msg to w as one JSON value with nothing after it. The peer
// starts its TLS handshake on the conn straight after decoding the hello, and
// its json.Decoder stops reading at the hello's closing brace when its buffer
// ends there, so any byte written after the brace can reach TLS as the first
// byte of a record.
func writeHello(w io.Writer, msg *gcisigner.SignedMessage) error {
	encoded, err := json.Marshal(msg)
	if err != nil {
		return errorutil.Wrap(err, "failed to encode hello")
	}

	if _, err := w.Write(encoded); err != nil {
		return errorutil.Wrap(err, "failed to send hello")
	}

	return nil
}

// readHello decodes a peer's hello from r, reading at most helloLimit bytes.
func readHello(r io.Reader) (*gcisigner.UnverifiedMessage, error) {
	limited := &io.LimitedReader{R: r, N: helloLimit}

	var msg gcisigner.UnverifiedMessage
	if err := json.NewDecoder(limited).Decode(&msg); err != nil {
		// The limit ends the read with an EOF. With every allowed byte read and
		// the hello still incomplete, the hello is larger than the limit.
		if limited.N == 0 && (errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF)) {
			return nil, errHelloTooLarge
		}

		return nil, errorutil.Wrap(err, "failed to decode hello")
	}

	return &msg, nil
}

// helloLimit caps the bytes read for a peer's hello. The server reads the
// client hello before it authenticates anyone, so without a cap any peer that
// can connect makes roast buffer as much JSON as it sends before the handshake
// timeout. A hello is about 12 KB with today's ML-DSA-44 CA and a 1.5 KB
// X-Amz-Security-Token, and under 23 KB with an ML-DSA-87 CA and a 4 KB one.
const helloLimit = 64 << 10

var errHelloTooLarge = fmt.Errorf("hello exceeds the %d-byte limit", helloLimit)

// closeOnCancel closes c when ctx ends, until the returned stop is called. The
// hello's JSON reads and writes do not watch ctx, so closing the conn is what
// unblocks them. A conn closed here is abandoned: a failed handshake cannot be
// retried on it.
//
// stop returns false when ctx already ended, so c is closed or closing.
func closeOnCancel(ctx context.Context, c io.Closer) (stop func() bool) {
	return context.AfterFunc(ctx, func() {
		// The caller reports ctx's error; a close failure adds nothing.
		_ = c.Close()
	})
}
