package testutils

import (
	"bytes"
	"encoding/xml"
	"io"
	"net/http"
	"net/url"
	"testing"

	"github.com/thomasdesr/roast/gcisigner"
	"github.com/thomasdesr/roast/gcisigner/awsapi"
	"github.com/thomasdesr/roast/internal/errorutil"
)

// StubSTS is an STS transport that answers every request as a successful
// sts:GetCallerIdentity for CallerIdentity, whatever its signature. With it,
// the verifier's own checks are the only ones a hello meets. It records the
// last request it answered.
type StubSTS struct {
	CallerIdentity awsapi.GetCallerIdentityResult

	Called bool
	URL    *url.URL
	Header http.Header
	Body   []byte
}

var _ http.RoundTripper = (*StubSTS)(nil)

// RoundTrip records req and answers it with s.CallerIdentity.
func (s *StubSTS) RoundTrip(req *http.Request) (*http.Response, error) {
	body, err := io.ReadAll(req.Body)
	if err != nil {
		return nil, errorutil.Wrap(err, "failed to read the request body")
	}

	if err := req.Body.Close(); err != nil {
		return nil, errorutil.Wrap(err, "failed to close the request body")
	}

	s.Called, s.URL, s.Header, s.Body = true, req.URL, req.Header.Clone(), body

	resp, err := xml.Marshal(awsapi.GetCallerIdentityResponse{GetCallerIdentityResult: s.CallerIdentity})
	if err != nil {
		return nil, errorutil.Wrap(err, "failed to encode the GetCallerIdentity response")
	}

	return &http.Response{
		Status:     "200 OK",
		StatusCode: http.StatusOK,
		Header:     http.Header{},
		Body:       io.NopCloser(bytes.NewReader(resp)),
		Request:    req,
	}, nil
}

// CheckVerified fails tb unless verified is what Verify should return for msg
// after s answered for it: the payload is the body STS saw, STS saw the hello's
// signature headers, none of them empty, at the endpoint of the hello's Region,
// which is on the allowlist, and the caller identity is the one STS returned.
func (s *StubSTS) CheckVerified(tb testing.TB, msg *gcisigner.UnverifiedMessage, verified *gcisigner.VerifiedMessage) {
	tb.Helper()

	if !s.Called {
		tb.Fatalf("verified a hello without asking STS: %+v", msg)
	}

	if !bytes.Equal(verified.Payload, s.Body) {
		tb.Errorf("verified payload %q, but STS saw the body %q", verified.Payload, s.Body)
	}

	for header, want := range map[string]string{
		"Authorization":        msg.AmzAuthorization,
		"X-Amz-Date":           msg.XAmzDate,
		"X-Amz-Security-Token": msg.XAmzSecurityToken,
	} {
		if got := s.Header.Get(header); got != want || got == "" {
			tb.Errorf("STS saw %s %q, want the hello's non-empty %q", header, got, want)
		}
	}

	if !msg.Region.IsValid() {
		tb.Errorf("verified a hello whose Region %q is not on the allowlist", msg.Region)
	}

	if want := "sts." + msg.Region.String() + ".amazonaws.com"; s.URL.Host != want {
		tb.Errorf("asked STS at %q, want %q", s.URL.Host, want)
	}

	if verified.CallerIdentity != s.CallerIdentity {
		tb.Errorf("verified caller %+v, but STS answered %+v", verified.CallerIdentity, s.CallerIdentity)
	}

	if raw := verified.Raw; raw == nil || !bytes.Equal(raw.Body, msg.Body) || !bytes.Equal(raw.Mask, msg.Mask) ||
		raw.Region != msg.Region || raw.AmzAuthorization != msg.AmzAuthorization ||
		raw.XAmzSecurityToken != msg.XAmzSecurityToken || raw.XAmzDate != msg.XAmzDate {
		tb.Errorf("verified message's Raw is %+v, want the hello %+v", raw, msg)
	}
}
