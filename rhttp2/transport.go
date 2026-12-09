package rhttp2

import (
	"context"
	"net"
	"net/http"

	"github.com/aws/aws-sdk-go-v2/aws/arn"

	"github.com/thomasdesr/roast"
	"github.com/thomasdesr/roast/internal/errorutil"
)

// Transport returns an HTTP/2 transport that dials every request through a
// roast.Dialer built with allowedRoles and opts, for http:// and https:// URLs
// alike. It speaks HTTP/2 to a roast conn as it would to a plaintext one, with
// prior knowledge, whatever ALPN protocol roast's TLS negotiated underneath.
func Transport(allowedRoles []arn.ARN, opts ...roast.Option[roast.Dialer]) (*http.Transport, error) {
	d, err := roast.NewDialer(allowedRoles, opts...)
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
