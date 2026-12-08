package rhttp2

import (
	"context"
	"net"
	"net/http"
	"slices"

	"github.com/aws/aws-sdk-go-v2/aws/arn"

	"github.com/thomasdesr/roast"
	"github.com/thomasdesr/roast/internal/errorutil"
)

// Transport returns an HTTP/2 transport that dials every request through a
// roast.Dialer built with allowedRoles and opts, for http:// and https:// URLs
// alike. Roast's TLS offers ALPN h2, after opts so that it wins. The transport
// still speaks HTTP/2 to a roast conn as it would to a plaintext one, with prior
// knowledge, whatever ALPN negotiated: a server that offers nothing is spoken
// to the same.
func Transport(allowedRoles []arn.ARN, opts ...roast.Option[roast.Dialer]) (*http.Transport, error) {
	d, err := roast.NewDialer(allowedRoles, slices.Concat(opts, []roast.Option[roast.Dialer]{roast.WithNextProtos[roast.Dialer]("h2")})...)
	if err != nil {
		return nil, errorutil.Wrap(err, "failed to create dialer")
	}

	var protocols http.Protocols
	protocols.SetUnencryptedHTTP2(true)

	// net/http dials http:// URLs with DialContext and https:// URLs with
	// DialTLSContext, so both are roast's: no request leaves outside it.
	dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		return d.DialContext(ctx, network, addr)
	}

	return &http.Transport{
		Protocols:      &protocols,
		DialContext:    dial,
		DialTLSContext: dial,
	}, nil
}
