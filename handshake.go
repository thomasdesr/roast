package roast

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"net"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws/arn"

	"github.com/thomasdesr/roast/gcisigner"
	"github.com/thomasdesr/roast/internal/errorutil"
)

func clientHandshake(ctx context.Context, conn net.Conn, signer gcisigner.Signer, verifier gcisigner.Verifier) (*tls.Config, *PeerMetadata, error) {
	remoteHost, _, _ := strings.Cut(conn.RemoteAddr().String(), ":") // Trim off any port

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
			return nil, nil, errorutil.Wrap(err, "failed to sign client hello")
		}

		if err := json.NewEncoder(conn).Encode(signedCH); err != nil {
			return nil, nil, errorutil.Wrap(err, "failed to write client handshake")
		}
	}

	// Read the server hello
	var (
		sh   serverHello
		peer PeerMetadata
	)
	{
		var signedResponse gcisigner.UnverifiedMessage
		if err := json.NewDecoder(conn).Decode(&signedResponse); err != nil {
			return nil, nil, errorutil.Wrap(err, "failed to read server handshake")
		}

		verifiedResponse, err := verifier.Verify(ctx, &signedResponse)
		if err != nil {
			return nil, nil, errorutil.Wrap(err, "failed to verify server hello")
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

func serverHandshake(ctx context.Context, conn net.Conn, signer gcisigner.Signer, verifier gcisigner.Verifier) (*tls.Config, *PeerMetadata, error) {
	// Read the client hello
	var (
		ch   clientHello
		peer PeerMetadata
	)
	{
		var unverifiedHandshake gcisigner.UnverifiedMessage
		if err := json.NewDecoder(conn).Decode(&unverifiedHandshake); err != nil {
			return nil, nil, errorutil.Wrap(err, "failed to read client handshake")
		}

		verifiedHandshake, err := verifier.Verify(ctx, &unverifiedHandshake)
		if err != nil {
			return nil, nil, errorutil.Wrap(err, "failed to verify client hello")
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
			return nil, nil, errorutil.Wrap(err, "failed to sign server hello")
		}

		if err := json.NewEncoder(conn).Encode(signedSH); err != nil {
			return nil, nil, errorutil.Wrap(err, "failed to write server handshake")
		}
	}

	tlsConfig, err := makeServerConfig(*localCA, ch)
	if err != nil {
		return nil, nil, errorutil.Wrap(err, "failed to make server config")
	}

	return tlsConfig, &peer, nil
}

// interruptOnDone runs a hello exchange on conn and closes conn if ctx ends
// before the exchange returns. The hello's JSON reads and writes do not watch
// ctx, so closing conn is what unblocks them. A conn closed here is abandoned:
// a failed handshake cannot be retried on it.
//
// When ctx ended first the result is ctx's error, even if the exchange
// completed, because conn may already be closed.
func interruptOnDone(
	ctx context.Context,
	conn net.Conn,
	hello func() (*tls.Config, *PeerMetadata, error),
) (*tls.Config, *PeerMetadata, error) {
	stop := context.AfterFunc(ctx, func() {
		// The caller sees ctx's error; a close failure adds nothing.
		_ = conn.Close()
	})

	tlsConf, peer, err := hello()
	if !stop() {
		return nil, nil, errorutil.Wrap(ctx.Err(), "hello exchange interrupted")
	}

	return tlsConf, peer, err
}
