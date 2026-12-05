package rhttp2

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws/arn"

	"github.com/thomasdesr/roast"
)

func TestReverseProxyHasHeaders(t *testing.T) {
	roleARN, err := arn.Parse("arn:aws:iam::123456789012:role/test-role")
	if err != nil {
		t.Fatalf("failed to parse role ARN: %v", err)
	}
	// Add peer metadata to the request context
	ctx := roast.AttachPeerMetadataToContext(context.Background(), &roast.Conn{
		Peer: &roast.PeerMetadata{
			Role:      roleARN,
			AccountID: roleARN.AccountID,
		},
	})

	// Create a test request
	req := httptest.NewRequestWithContext(ctx, "GET", "/test", nil)

	// Create a test server that will receive a forwarded request
	receivedHeaders := make(chan http.Header, 1)

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		receivedHeaders <- r.Header

		w.WriteHeader(http.StatusOK)
	}))
	defer ts.Close()

	// Parse the test server URL
	targetURL, err := url.Parse(ts.URL)
	if err != nil {
		t.Fatalf("failed to parse test server URL: %v", err)
	}

	// Serve the request through the proxy
	ReverseProxyHandler(targetURL).ServeHTTP(httptest.NewRecorder(), req)

	// Get the headers that were received by the test server
	headers := <-receivedHeaders

	// Verify the headers were correctly forwarded
	if got := headers.Get(roastHTTPPeerRoleARNHeader); got != roleARN.String() {
		t.Errorf("expected role ARN header %q, got %q", roleARN.String(), got)
	}

	if got := headers.Get(roastHTTPPeerAWSAccountIDHeader); got != roleARN.AccountID {
		t.Errorf("expected account ID header %q, got %q", roleARN.AccountID, got)
	}

	// Verify the peer metadata JSON header exists and can be parsed
	peerMetadata, err := ParsePeerMetadataFromRequest(&http.Request{Header: headers})
	if err != nil {
		t.Fatalf("failed to parse peer metadata: %v", err)
	}

	if peerMetadata.Role != roleARN {
		t.Errorf("expected role %v, got %v", roleARN, peerMetadata.Role)
	}

	if peerMetadata.AccountID != roleARN.AccountID {
		t.Errorf("expected account ID %q, got %q", roleARN.AccountID, peerMetadata.AccountID)
	}
}

// TestParsePeerMetadataFromRequestRequiresHeader checks that a target reading
// a request that did not come through the proxy gets an error, not an empty
// peer it might treat as authenticated.
func TestParsePeerMetadataFromRequestRequiresHeader(t *testing.T) {
	for name, header := range map[string]http.Header{
		"no header":        {},
		"malformed header": {roastHTTPPeerMetadataIdentityHeader: {"{"}},
	} {
		t.Run(name, func(t *testing.T) {
			if peer, err := ParsePeerMetadataFromRequest(&http.Request{Header: header}); err == nil {
				t.Errorf("ParsePeerMetadataFromRequest returned peer %+v and no error for a request without a valid %s header",
					peer, roastHTTPPeerMetadataIdentityHeader)
			}
		})
	}
}

// TestReverseProxyReplacesClientPeerHeaders checks that peer headers a client
// sends itself never reach the target: the proxy's values replace them, so the
// target sees one value per header, the authenticated peer's.
func TestReverseProxyReplacesClientPeerHeaders(t *testing.T) {
	roleARN, err := arn.Parse("arn:aws:sts::123456789012:assumed-role/Real/session")
	if err != nil {
		t.Fatal(err)
	}

	ctx := roast.AttachPeerMetadataToContext(context.Background(), &roast.Conn{
		Peer: &roast.PeerMetadata{Role: roleARN, AccountID: roleARN.AccountID},
	})

	req := httptest.NewRequestWithContext(ctx, "GET", "/test", nil)

	for header, forged := range map[string]string{
		roastHTTPPeerMetadataIdentityHeader: `{"AccountID":"999999999999"}`,
		roastHTTPPeerRoleARNHeader:          "arn:aws:sts::999999999999:assumed-role/Admin/x",
		roastHTTPPeerAWSAccountIDHeader:     "999999999999",
	} {
		req.Header.Set(header, forged)
	}

	receivedHeaders := make(chan http.Header, 1)

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		receivedHeaders <- r.Header
	}))
	defer ts.Close()

	targetURL, err := url.Parse(ts.URL)
	if err != nil {
		t.Fatal(err)
	}

	ReverseProxyHandler(targetURL).ServeHTTP(httptest.NewRecorder(), req)

	headers := <-receivedHeaders

	for header, want := range map[string]string{
		roastHTTPPeerRoleARNHeader:      roleARN.String(),
		roastHTTPPeerAWSAccountIDHeader: roleARN.AccountID,
	} {
		if got := headers.Values(header); len(got) != 1 || got[0] != want {
			t.Errorf("target received %s = %q, want only the proxy's %q in place of the client's", header, got, want)
		}
	}

	if got := headers.Values(roastHTTPPeerMetadataIdentityHeader); len(got) != 1 {
		t.Fatalf("target received %d %s values, want only the proxy's in place of the client's: %q",
			len(got), roastHTTPPeerMetadataIdentityHeader, got)
	}

	peer, err := ParsePeerMetadataFromRequest(&http.Request{Header: headers})
	if err != nil {
		t.Fatal(err)
	}

	if peer.Role != roleARN || peer.AccountID != roleARN.AccountID {
		t.Errorf("target parsed peer %+v, want role %v in account %s", peer, roleARN, roleARN.AccountID)
	}
}
