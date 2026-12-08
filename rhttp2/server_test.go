package rhttp2_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws/arn"

	"github.com/thomasdesr/roast"
	"github.com/thomasdesr/roast/rhttp2"
)

// TestServeRoundTrip checks that a request over either URL scheme reaches the
// server through roast, as HTTP/2, with the client's roast peer in its context.
// The server is reachable only through roast, so a transport that dialed some
// other way would fail.
func TestServeRoundTrip(t *testing.T) {
	t.Parallel()

	for _, scheme := range []string{"http", "https"} {
		t.Run(scheme, func(t *testing.T) {
			t.Parallel()

			synctest.Test(t, func(t *testing.T) {
				p := startServer(t, nil)

				resp, err := p.client(t, p.key).Get(scheme + "://roast.test/")
				if err != nil {
					t.Fatal(err)
				}

				body, err := io.ReadAll(resp.Body)
				resp.Body.Close()

				if err != nil {
					t.Fatal(err)
				}

				if want := "HTTP/2.0 from " + clientCaller; resp.Proto != "HTTP/2.0" || string(body) != want {
					t.Errorf("%s:// request got %s response %q, want HTTP/2.0 response %q", scheme, resp.Proto, body, want)
				}
			})
		})
	}
}

// TestServeLogsFailedHandshake checks that the server logs a failed roast
// handshake, with roast's error, to its http.Server's ErrorLog.
func TestServeLogsFailedHandshake(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		var logs syncBuffer

		p := startServer(t, func(s *rhttp2.Server) { s.Server.ErrorLog = log.New(&logs, "", 0) })

		// A client whose hellos the server's verifier rejects.
		if _, err := p.client(t, []byte("not the server's key")).Get("https://roast.test/"); err == nil {
			t.Fatal("request from a client the server cannot verify succeeded")
		}

		synctest.Wait()

		got := logs.String()
		if !strings.Contains(got, "roast handshake error") || !strings.Contains(got, "failed to verify client hello") {
			t.Errorf("server logged %q, want its roast handshake error, which names the client hello", got)
		}
	})
}

// TestServeClosesSilentPeer checks that a peer that completes the roast
// handshake and then never sends the HTTP/2 preface is closed by the preface
// timeout, on a server that sets no ReadHeaderTimeout of its own.
func TestServeClosesSilentPeer(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		p := startServer(t, nil)
		start := time.Now()

		conn, err := p.dialer(t, p.key).DialContext(context.Background(), "tcp", "roast.test:443")
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()

		n, err := io.Copy(io.Discard, conn)
		if err != nil && !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Errorf("silent peer read %d bytes then %v, want the server to close the conn", n, err)
		}

		if elapsed := time.Since(start); elapsed != 25*time.Second {
			t.Errorf("server closed a silent peer after %v, want the 25s preface timeout", elapsed)
		}
	})
}

// TestServeKeepsIdleConn checks that the preface timeout ends once HTTP/2 has
// started: a conn idle for longer than it still carries the next request.
func TestServeKeepsIdleConn(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		p := startServer(t, nil)
		client := p.client(t, p.key)

		for range 2 {
			resp, err := client.Get("https://roast.test/")
			if err != nil {
				t.Fatal(err)
			}

			_, _ = io.Copy(io.Discard, resp.Body)
			resp.Body.Close()

			time.Sleep(time.Minute)
		}

		if dials := p.net.dials.Load(); dials != 1 {
			t.Errorf("two requests a minute apart dialed %d conns, want both on one", dials)
		}
	})
}

// TestServeKeepsCallerConnContext checks that Serve attaches the roast peer to
// the context the caller's own ConnContext returns, rather than replacing it.
func TestServeKeepsCallerConnContext(t *testing.T) {
	t.Parallel()

	type key struct{}

	synctest.Test(t, func(t *testing.T) {
		p := startServer(t, func(s *rhttp2.Server) {
			s.Server.ConnContext = func(ctx context.Context, _ net.Conn) context.Context {
				return context.WithValue(ctx, key{}, "caller's value")
			}
			s.Server.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				value, _ := r.Context().Value(key{}).(string)
				peer := roast.PeerMetadataFromContext(r.Context())
				_, _ = io.WriteString(w, value+" with peer "+peer.Role.String())
			})
		})

		checkBody(t, p.client(t, p.key), "https://roast.test/", "caller's value with peer "+clientCaller)
	})
}

// TestServeNilServer checks that a Server with no http.Server serves
// http.DefaultServeMux, as an http.Server with no Handler would.
func TestServeNilServer(t *testing.T) {
	t.Parallel()

	registerDefaultMuxRoute()

	synctest.Test(t, func(t *testing.T) {
		p := startServer(t, func(s *rhttp2.Server) { s.Server = nil })

		checkBody(t, p.client(t, p.key), "https://roast.test/rhttp2-nil-server", "default mux")
	})
}

// registerDefaultMuxRoute registers TestServeNilServer's route on
// http.DefaultServeMux, once per test binary, since -count reruns the test.
var registerDefaultMuxRoute = sync.OnceFunc(func() {
	http.HandleFunc("/rhttp2-nil-server", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "default mux")
	})
})

// checkBody fails t unless a GET of url through client answers want.
func checkBody(t *testing.T, client *http.Client, url, want string) {
	t.Helper()

	resp, err := client.Get(url)
	if err != nil {
		t.Fatal(err)
	}

	body, err := io.ReadAll(resp.Body)
	resp.Body.Close()

	if err != nil {
		t.Fatal(err)
	}

	if string(body) != want {
		t.Errorf("GET %s answered %q, want %q", url, body, want)
	}
}

const (
	clientCaller = "arn:aws:sts::123456789012:assumed-role/ClientRole/session"
	serverCaller = "arn:aws:sts::123456789012:assumed-role/ServerRole/session"
)

var (
	clientRole = arn.ARN{Partition: "aws", Service: "iam", AccountID: "123456789012", Resource: "role/ClientRole"}
	serverRole = arn.ARN{Partition: "aws", Service: "iam", AccountID: "123456789012", Resource: "role/ServerRole"}
)

// testServer is an rhttp2.Server reachable only through net, whose handler
// answers with the request's protocol and roast peer.
type testServer struct {
	net *pipeNet
	key []byte
}

// startServer starts an rhttp2.Server on a pipeNet in the calling synctest
// bubble, and stops it when t ends.
func startServer(t *testing.T, configure func(*rhttp2.Server)) *testServer {
	t.Helper()

	p := &testServer{net: newPipeNet(), key: []byte("shared fake signing key")}

	srv := &rhttp2.Server{
		Server: &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			peer := roast.PeerMetadataFromContext(r.Context())
			if peer == nil {
				http.Error(w, "no roast peer", http.StatusInternalServerError)

				return
			}

			_, _ = io.WriteString(w, r.Proto+" from "+peer.Role.String())
		})},
		AllowedRoles:    []arn.ARN{clientRole},
		ListenerOptions: []roast.Option[roast.Listener]{fakeListenerGCIS(p.key)},
	}

	if configure != nil {
		configure(srv)
	}

	served := make(chan error, 1)

	go func() { served <- srv.Serve(p.net) }()

	t.Cleanup(func() {
		if err := srv.Server.Close(); err != nil {
			t.Errorf("closing the server: %v", err)
		}

		if err := <-served; !errors.Is(err, http.ErrServerClosed) {
			t.Errorf("Serve returned %v, want http.ErrServerClosed", err)
		}
	})

	return p
}

// client returns an rhttp2 client that reaches p and signs with key.
func (p *testServer) client(t *testing.T, key []byte) *http.Client {
	t.Helper()

	tr, err := rhttp2.Transport([]arn.ARN{serverRole}, fakeDialerGCIS(key), p.dialThrough)
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(tr.CloseIdleConnections)

	return &http.Client{Transport: tr}
}

// dialer returns a roast.Dialer that reaches p and signs with key.
func (p *testServer) dialer(t *testing.T, key []byte) *roast.Dialer {
	t.Helper()

	d, err := roast.NewDialer([]arn.ARN{serverRole}, fakeDialerGCIS(key), p.dialThrough)
	if err != nil {
		t.Fatal(err)
	}

	return d
}

func (p *testServer) dialThrough(d *roast.Dialer) error {
	d.Dialer = p.net.dial

	return nil
}

// pipeNet is a listener whose conns are net.Pipes from its dial, so a test can
// run in a synctest bubble.
type pipeNet struct {
	conns  chan net.Conn
	closed chan struct{}
	once   sync.Once
	dials  atomic.Int32
}

func newPipeNet() *pipeNet {
	return &pipeNet{conns: make(chan net.Conn), closed: make(chan struct{})}
}

func (n *pipeNet) Accept() (net.Conn, error) {
	select {
	case c := <-n.conns:
		return c, nil
	case <-n.closed:
		return nil, net.ErrClosed
	}
}

func (n *pipeNet) Close() error {
	n.once.Do(func() { close(n.closed) })

	return nil
}

func (n *pipeNet) Addr() net.Addr { return pipeAddr{} }

func (n *pipeNet) dial(ctx context.Context, _, _ string) (net.Conn, error) {
	n.dials.Add(1)

	client, server := net.Pipe()

	select {
	case n.conns <- server:
		return client, nil
	case <-n.closed:
		return nil, net.ErrClosed
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

type pipeAddr struct{}

func (pipeAddr) Network() string { return "pipe" }
func (pipeAddr) String() string  { return "pipe" }

// syncBuffer is a bytes.Buffer safe for a logger and a test to share.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()

	return b.buf.String()
}
