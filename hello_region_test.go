package roast_test

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/credentials"

	roast "github.com/thomasdesr/roast"
	"github.com/thomasdesr/roast/gcisigner"
	"github.com/thomasdesr/roast/gcisigner/awsapi"
	"github.com/thomasdesr/roast/gcisigner/source_verifiers"
)

// TestHelloWithoutRegionSendsNothing checks that a hello with no Region key
// fails the handshake on either side before the verifier sends anything. The
// Region's JSON decoding, which checks it, never runs for an absent key, and
// any peer that can connect can send such a hello.
func TestHelloWithoutRegionSendsNothing(t *testing.T) {
	hello := helloWithoutRegion(t)

	type upgradeFunc func(context.Context, net.Conn) (*tls.Conn, *roast.PeerMetadata, error)

	upgrades := map[string]func(t *testing.T, v gcisigner.Verifier) upgradeFunc{
		"Listener": func(t *testing.T, v gcisigner.Verifier) upgradeFunc {
			t.Helper()

			l, err := roast.NewListener(nil, nil)
			if err != nil {
				t.Fatal(err)
			}

			l.Signer, l.Verifier = &fakeGCIS{}, v

			return l.UpgradeServerConn
		},
		"Dialer": func(t *testing.T, v gcisigner.Verifier) upgradeFunc {
			t.Helper()

			d, err := roast.NewDialer(nil)
			if err != nil {
				t.Fatal(err)
			}

			d.Signer, d.Verifier = &fakeGCIS{}, v

			return d.UpgradeClientConn
		},
	}

	for name, newUpgrade := range upgrades {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()

			sts := &refusingSTS{}
			v := gcisigner.NewVerifier(source_verifiers.VerifyFunc(func(*awsapi.GetCallerIdentityResult) (bool, error) {
				return true, nil
			}), sts)

			// The Region error is an unexported sentinel in gcisigner, which
			// this package cannot reach, so the test matches its text.
			_, _, err := newUpgrade(t, v)(ctx, peerSendingHello(t, hello))
			if err == nil || !strings.Contains(err.Error(), "invalid region") {
				t.Errorf("handshake error for the hello %s: %v, want an invalid region", hello, err)
			}

			if hosts := sts.Hosts(); len(hosts) != 0 {
				t.Errorf("verifier sent requests to %q for a hello without a Region, want none", hosts)
			}
		})
	}
}

// helloWithoutRegion returns a hello signed with static fake credentials, as
// JSON with its Region key removed.
func helloWithoutRegion(t *testing.T) string {
	t.Helper()

	signer, err := gcisigner.NewSigner("us-west-2", credentials.NewStaticCredentialsProvider("AKIA", "SK", "TK"))
	if err != nil {
		t.Fatal(err)
	}

	signed, err := signer.Sign(context.Background(), []byte("hello"))
	if err != nil {
		t.Fatal(err)
	}

	encoded, err := json.Marshal(map[string]any{
		"Body":              signed.Body,
		"Mask":              signed.Mask,
		"AmzAuthorization":  signed.AmzAuthorization,
		"XAmzSecurityToken": signed.XAmzSecurityToken,
		"XAmzDate":          signed.XAmzDate,
	})
	if err != nil {
		t.Fatal(err)
	}

	return string(encoded)
}

// refusingSTS records the host of each request and fails it.
type refusingSTS struct {
	mu    sync.Mutex
	hosts []string
}

func (s *refusingSTS) RoundTrip(req *http.Request) (*http.Response, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.hosts = append(s.hosts, req.URL.Host)

	return nil, errRefusedBySTS
}

func (s *refusingSTS) Hosts() []string {
	s.mu.Lock()
	defer s.mu.Unlock()

	return s.hosts
}

var errRefusedBySTS = errors.New("test STS refuses every request")
