package roast

// Exported for the roast_test package's tests.
var ErrHelloTooLarge = errHelloTooLarge

const HelloLimit = helloLimit

// NegotiatedProtocol returns the ALPN protocol c's TLS handshake negotiated.
// c's handshake must have succeeded.
func NegotiatedProtocol(c *Conn) string {
	return c.tlsConn.Load().ConnectionState().NegotiatedProtocol
}
