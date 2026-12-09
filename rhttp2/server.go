package rhttp2

import (
	"context"
	"net"
	"net/http"
	"slices"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws/arn"

	"github.com/thomasdesr/roast"
)

// Server serves HTTP/2 to roast peers whose roles are in AllowedRoles.
type Server struct {
	// Server serves the requests; Serve sets a new one with the default
	// handler when it is nil. Serve sets its Protocols to unencrypted HTTP/2
	// only, wraps its ConnContext to attach the roast peer, and sets its
	// ReadHeaderTimeout to 25s when it has neither that nor a ReadTimeout.
	Server *http.Server

	AllowedRoles []arn.ARN

	// ListenerOptions are passed to roast.NewListener. A handshake timeout
	// longer than the limit Serve's doc gives for reaching the preface is cut
	// short by it.
	ListenerOptions []roast.Option[roast.Listener]
}

// Serve accepts roast conns on l and serves HTTP/2 on them with s.Server, so
// s.Server's Shutdown and Close stop it.
//
// Roast's TLS offers ALPN h2, after ListenerOptions so that it wins. net/http
// still speaks HTTP/2 to a roast conn as it would to a plaintext one, with
// prior knowledge, whatever ALPN negotiated: a peer that offers nothing is
// served the same.
//
// Each conn has from its accept until the client's HTTP/2 preface, roast
// handshake included, s.Server's ReadHeaderTimeout, or its ReadTimeout when
// that is unset, or 25s when both are unset.
//
// Serve changes s.Server as its field's doc says, so it must not run on two
// listeners of the same Server at once.
func (s *Server) Serve(l net.Listener) error {
	opts := slices.Concat(s.ListenerOptions, []roast.Option[roast.Listener]{roast.WithNextProtos[roast.Listener]("h2")})

	rl, err := roast.NewListener(l, s.AllowedRoles, opts...)
	if err != nil {
		return err
	}

	if s.Server == nil {
		s.Server = &http.Server{ReadHeaderTimeout: prefaceTimeout}
	} else if s.Server.ReadHeaderTimeout == 0 && s.Server.ReadTimeout == 0 {
		s.Server.ReadHeaderTimeout = prefaceTimeout
	}

	var protocols http.Protocols
	protocols.SetUnencryptedHTTP2(true)
	s.Server.Protocols = &protocols

	connContext := s.Server.ConnContext
	s.Server.ConnContext = func(ctx context.Context, c net.Conn) context.Context {
		if connContext != nil {
			ctx = connContext(ctx, c)
		}

		return roast.AttachPeerMetadataToContext(ctx, c)
	}

	//nolint:wrapcheck // Callers compare Serve's error to http.ErrServerClosed with ==, which a wrapped error fails.
	return s.Server.Serve(rl)
}

// prefaceTimeout bounds the time from accepting a conn to the client's HTTP/2
// preface, roast handshake included, when the http.Server has no
// ReadHeaderTimeout or ReadTimeout of its own. net/http waits without limit
// then, and clears the bound once HTTP/2 starts. It is roast's default 15s
// handshake timeout plus the 10s net/http's HTTP/2 server allows for the
// preface after a TLS handshake.
const prefaceTimeout = 25 * time.Second
