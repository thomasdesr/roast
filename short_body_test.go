package roast_test

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	roast "github.com/thomasdesr/roast"
)

// TestShortBodyHelloFails checks that a hello whose Body is too short to hold
// the masking nonce fails the handshake with an error on either side. The
// verifier unmasks the Body before it asks STS anything, so any peer that can
// connect can send one.
func TestShortBodyHelloFails(t *testing.T) {
	// A valid Region and 32-byte Mask, base64 encoded, and Bodies around the
	// 24-byte nonce. "AAAA" is 3 bytes; the long Body is 23. The Region lets
	// each hello past the Region check to the unmasking.
	const fields = `"Region":"us-west-2","Mask":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="`

	hellos := map[string]string{
		"no Body":      `{` + fields + `}`,
		"3-byte Body":  `{"Body":"AAAA",` + fields + `}`,
		"23-byte Body": `{"Body":"` + strings.Repeat("A", 28) + `AAA=",` + fields + `}`,
		"empty Body":   `{"Body":"",` + fields + `}`,
		"null Body":    `{"Body":null,` + fields + `}`,
	}

	type upgradeFunc func(context.Context, net.Conn) (*tls.Conn, *roast.PeerMetadata, error)

	upgrades := map[string]func(t *testing.T) upgradeFunc{
		"UpgradeServerConn": func(t *testing.T) upgradeFunc {
			t.Helper()

			l, err := roast.NewListener(nil, nil)
			if err != nil {
				t.Fatal(err)
			}

			// The default SigV4 verifier stays: it is the one that unmasks.
			l.Signer = &fakeGCIS{}

			return l.UpgradeServerConn
		},
		"UpgradeClientConn": func(t *testing.T) upgradeFunc {
			t.Helper()

			d, err := roast.NewDialer(nil)
			if err != nil {
				t.Fatal(err)
			}

			d.Signer = &fakeGCIS{}

			return d.UpgradeClientConn
		},
	}

	for upgradeName, newUpgrade := range upgrades {
		for helloName, hello := range hellos {
			t.Run(upgradeName+"/"+helloName, func(t *testing.T) {
				ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
				defer cancel()

				conn := peerSendingHello(t, hello)

				_, _, err := newUpgrade(t)(ctx, conn)
				if err == nil {
					t.Fatalf("handshake accepted the hello %s", hello)
				}

				// The short-Body error is an unexported sentinel in
				// gcisigner/internal/masker, which this package cannot
				// reach, so the test matches its text.
				if !strings.Contains(err.Error(), "masked data too short") {
					t.Fatalf("handshake failed before unmasking the hello %s: %v", hello, err)
				}
			})
		}
	}
}

// peerSendingHello returns one end of a pipe whose far end writes hello and
// discards whatever the near end writes, such as a client's own hello.
func peerSendingHello(t *testing.T, hello string) net.Conn {
	t.Helper()

	near, far := net.Pipe()

	var wg sync.WaitGroup

	wg.Go(func() {
		_, _ = io.Copy(io.Discard, far)
	})

	wg.Go(func() {
		_, _ = far.Write([]byte(hello))
	})

	t.Cleanup(func() {
		near.Close()
		far.Close()
		wg.Wait()
	})

	return near
}
