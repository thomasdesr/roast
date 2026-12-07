package roast_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sync/errgroup"

	roast "github.com/thomasdesr/roast"
	"github.com/thomasdesr/roast/gcisigner"
	"github.com/thomasdesr/roast/internal/errorutil"
)

// TestHandshakeAtExactHelloSizes checks that a handshake completes whatever
// the size of a hello's JSON, including the sizes at which the peer's
// json.Decoder buffer ends exactly at the hello's closing brace, and that each
// side writes its TLS records straight after its hello.
func TestHandshakeAtExactHelloSizes(t *testing.T) {
	t.Parallel()

	sizes := []int{
		16_383, 16_384, 16_385,
		32_767, 32_768, 32_769,
		65_535, roast.HelloLimit,
	}

	const clientSide, serverSide = "client", "server"

	for _, padded := range []string{clientSide, serverSide} {
		for _, size := range sizes {
			t.Run(padded+"/"+strconv.Itoa(size), func(t *testing.T) {
				t.Parallel()

				l, d := validListenerAndDialer(t, nil, nil)
				client, server := queuedPipe(t)

				paddedConn := client

				if padded == clientSide {
					d.Signer = &exactSizeSigner{Signer: d.Signer, size: size}
				} else {
					l.Signer = &exactSizeSigner{Signer: l.Signer, size: size}
					paddedConn = server
				}

				ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				defer cancel()

				// The first side to fail cancels the other, which would otherwise
				// wait for the failed side's TLS records until the timeout.
				g, ctx := errgroup.WithContext(ctx)

				g.Go(func() error {
					if _, _, err := l.UpgradeServerConn(ctx, server); err != nil {
						return errorutil.Wrap(err, "server upgrade failed")
					}

					return nil
				})
				g.Go(func() error {
					if _, _, err := d.UpgradeClientConn(ctx, client); err != nil {
						return errorutil.Wrap(err, "client upgrade failed")
					}

					return nil
				})

				if err := g.Wait(); err != nil {
					t.Fatal(err)
				}

				assertTLSFollowsHello(t, clientSide, client.Sent())
				assertTLSFollowsHello(t, serverSide, server.Sent())

				if got := helloLength(t, paddedConn.Sent()); got != size {
					t.Errorf("%s hello is %d bytes of JSON, want %d", padded, got, size)
				}
			})
		}
	}
}

// assertTLSFollowsHello fails t unless sent is a hello's JSON followed
// directly by a TLS handshake record.
func assertTLSFollowsHello(t *testing.T, side string, sent []byte) {
	t.Helper()

	const tlsHandshakeRecord = 0x16

	end := helloLength(t, sent)
	if end >= len(sent) || sent[end] != tlsHandshakeRecord {
		t.Errorf("%s: wrote %q after its hello, want a TLS handshake record", side, sent[end:min(end+8, len(sent))])
	}
}

// helloLength returns the length of the JSON value at the start of sent.
func helloLength(t *testing.T, sent []byte) int {
	t.Helper()

	dec := json.NewDecoder(bytes.NewReader(sent))

	var hello json.RawMessage
	if err := dec.Decode(&hello); err != nil {
		t.Fatalf("failed to decode the hello at the start of the conn: %v", err)
	}

	return int(dec.InputOffset())
}

// exactSizeSigner pads each signed hello's X-Amz-Security-Token so the hello
// encodes to exactly size bytes of JSON. The fake verifier ignores the token.
type exactSizeSigner struct {
	gcisigner.Signer

	size int
}

func (s *exactSizeSigner) Sign(ctx context.Context, payload []byte) (*gcisigner.SignedMessage, error) {
	msg, err := s.Signer.Sign(ctx, payload)
	if err != nil {
		return nil, err
	}

	encoded, err := json.Marshal(msg)
	if err != nil {
		return nil, errorutil.Wrap(err, "failed to encode the hello to measure it")
	}

	if len(encoded) > s.size {
		return nil, errorutil.Wrapf(errHelloOverTarget, "unpadded hello is %d bytes, target is %d", len(encoded), s.size)
	}

	// The token's value is ASCII letters, which JSON writes one byte each.
	msg.XAmzSecurityToken += strings.Repeat("T", s.size-len(encoded))

	return msg, nil
}

var errHelloOverTarget = errors.New("hello is already larger than the target size")

// queuedPipe returns the two ends of an in-memory conn. A Write returns at
// once and its bytes reach the peer in order. A Read copies from one queued
// Write only, as much of it as fits in the Read's buffer. The peer's reads are
// then fixed by its buffer sizes and by where the sender's writes end, so where
// a json.Decoder's buffer ends does not depend on timing.
func queuedPipe(t *testing.T) (client, server *queuedConn) {
	t.Helper()

	a, b := net.Pipe()
	client, server = newQueuedConn(a), newQueuedConn(b)

	t.Cleanup(func() {
		client.Close()
		server.Close()
	})

	return client, server
}

// queuedConn is one end of a queuedPipe. It records every byte written to it.
type queuedConn struct {
	net.Conn

	queue chan []byte
	done  chan struct{}
	close sync.Once

	mu   sync.Mutex
	sent []byte
}

func newQueuedConn(c net.Conn) *queuedConn {
	q := &queuedConn{
		Conn:  c,
		queue: make(chan []byte, 64),
		done:  make(chan struct{}),
	}

	go q.forward()

	return q
}

// forward writes queued bytes to the pipe until the conn closes.
func (c *queuedConn) forward() {
	for {
		select {
		case b := <-c.queue:
			if _, err := c.Conn.Write(b); err != nil {
				return
			}
		case <-c.done:
			return
		}
	}
}

func (c *queuedConn) Write(b []byte) (int, error) {
	c.mu.Lock()
	c.sent = append(c.sent, b...)
	c.mu.Unlock()

	select {
	case c.queue <- bytes.Clone(b):
		return len(b), nil
	case <-c.done:
		return 0, net.ErrClosed
	}
}

func (c *queuedConn) Close() error {
	c.close.Do(func() { close(c.done) })

	return c.Conn.Close()
}

// Sent returns a copy of every byte written to c.
func (c *queuedConn) Sent() []byte {
	c.mu.Lock()
	defer c.mu.Unlock()

	return bytes.Clone(c.sent)
}
