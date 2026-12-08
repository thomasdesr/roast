package rhttp2

import (
	"context"
	"errors"
	"log"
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
	// only, and wraps its ConnContext to attach the roast peer.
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
	return s.Server.Serve(&listener{Listener: rl, errorLog: s.Server.ErrorLog})
}

// prefaceTimeout bounds the time from accepting a conn to the client's HTTP/2
// preface, roast handshake included, when the http.Server has no
// ReadHeaderTimeout or ReadTimeout of its own. It is roast's default 15s
// handshake timeout plus the 10s net/http's HTTP/2 server allows for the
// preface after a TLS handshake. A roast handshake timeout set above 25s is cut
// short by it.
const prefaceTimeout = 25 * time.Second

// listener bounds each accepted conn's wait for the HTTP/2 preface, and logs a
// failed roast handshake.
type listener struct {
	net.Listener

	errorLog *log.Logger
}

// Accept returns the *roast.Conn itself, so that ConnContext can find its peer.
//
// The read deadline is set before net/http sees the conn. net/http replaces it
// when the http.Server sets ReadHeaderTimeout or ReadTimeout, and clears it when
// HTTP/2 starts; until then it ends a peer that never sends the preface, which
// net/http would otherwise wait on forever.
//
// A conn whose deadline cannot be set is already closed, which net/http's first
// read reports, so that error is not checked.
func (l *listener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		//nolint:wrapcheck // http.Server.Serve asserts this to net.Error directly; wrapped, it loses the temporary-error retry.
		return nil, err
	}

	// roast.Listener.Accept returns only *roast.Conn; anything else would be
	// served without a roast peer, so it is refused.
	rc, ok := c.(*roast.Conn)
	if !ok {
		_ = c.Close()

		return nil, errNotRoastConn
	}

	_ = rc.SetReadDeadline(time.Now().Add(prefaceTimeout))

	go l.logHandshakeError(rc)

	return rc, nil
}

var errNotRoastConn = errors.New("roast listener accepted a conn that is not a *roast.Conn")

// logHandshakeError waits for c's handshake, which roast.Listener started and
// its handshake timeout bounds, and logs its error. net/http sees only a
// failed read and logs nothing.
func (l *listener) logHandshakeError(c *roast.Conn) {
	if err := c.HandshakeContext(context.Background()); err != nil {
		l.logf("rhttp2: roast handshake error from %s: %v", c.RemoteAddr(), err)
	}
}

// logf logs to the http.Server's ErrorLog, or to the log package's standard
// logger when it has none, as net/http does.
func (l *listener) logf(format string, args ...any) {
	if l.errorLog != nil {
		l.errorLog.Printf(format, args...)

		return
	}

	log.Printf(format, args...)
}
