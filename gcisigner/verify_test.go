package gcisigner_test

import (
	"bytes"
	"context"
	"encoding/xml"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"

	"github.com/thomasdesr/roast/gcisigner"
	"github.com/thomasdesr/roast/gcisigner/awsapi"
	"github.com/thomasdesr/roast/gcisigner/internal/masker"
	"github.com/thomasdesr/roast/gcisigner/source_verifiers"
)

// The caller identity the fake STS servers in this package's tests return.
const (
	testCallerARN    = "arn:aws:sts::1234567890:assumed-role/RoleName/roleSession"
	testCallerUserID = "AROAEXAMPLE"
)

func TestVerifyAWSRequestBad(t *testing.T) {
	v := &gcisigner.SigV4Verifier{}

	for i, tc := range []gcisigner.UnverifiedMessage{
		{},
		{AmzAuthorization: ""},
	} {
		t.Run(strconv.Itoa(i), func(t *testing.T) {
			resp, err := v.Verify(context.Background(), &tc)
			if err == nil {
				t.Fatal("Expected error")
			}

			if resp != nil {
				t.Fatalf("Expected nil verify response, got %v", resp)
			}
		})
	}
}

func TestVerify(t *testing.T) {
	srv := httptest.NewTLSServer(&gciServer{tb: t, responses: []awsapi.GetCallerIdentityResponse{
		{
			GetCallerIdentityResult: awsapi.GetCallerIdentityResult{
				Arn:     testCallerARN,
				UserId:  testCallerUserID,
				Account: "1234567890",
			},
		},
	}})
	defer srv.Close()

	v := gcisigner.NewVerifier(
		source_verifiers.VerifyFunc(func(*awsapi.GetCallerIdentityResult) (bool, error) {
			// Any source is good for this call
			return true, nil
		}),
		httptestServerTransport(srv),
	)

	payload := []byte("hello world")
	mask := bytes.Repeat([]byte("mask"), 8)

	resp, err := v.Verify(context.Background(), &gcisigner.UnverifiedMessage{
		Region:            "us-east-1",
		Body:              masker.Mask(mask, payload),
		Mask:              mask,
		AmzAuthorization:  "AWS4-HMAC-SHA256 Credential=AKIAI44QH8DHBEXAMPLE/20160126/us-east-1/sts/aws4_request,SignedHeaders=host;user-agent;x-amz-date,Signature=sig",
		XAmzSecurityToken: "token",
		XAmzDate:          "date",
	})
	if err != nil {
		t.Fatal(err)
	}

	if resp == nil {
		t.Fatal("Expected response")
	}

	if !bytes.Equal(payload, resp.Payload) {
		t.Fatalf("Expected payload %s, got %s", payload, resp.Payload)
	}
}

func TestVerifyBadSource(t *testing.T) {
	srv := httptest.NewTLSServer(&gciServer{tb: t, responses: []awsapi.GetCallerIdentityResponse{
		{
			GetCallerIdentityResult: awsapi.GetCallerIdentityResult{
				Arn:     testCallerARN,
				UserId:  testCallerUserID,
				Account: "1234567890",
			},
		},
	}})
	defer srv.Close()

	v := gcisigner.NewVerifier(
		source_verifiers.VerifyFunc(func(*awsapi.GetCallerIdentityResult) (bool, error) {
			// Any source is bad
			return false, nil
		}),
		httptestServerTransport(srv),
	)

	payload := []byte("hello world")
	mask := bytes.Repeat([]byte("mask"), 8)

	resp, err := v.Verify(context.Background(), &gcisigner.UnverifiedMessage{
		Region:            "us-east-1",
		Body:              masker.Mask(mask, payload),
		Mask:              mask,
		AmzAuthorization:  "AWS4-HMAC-SHA256 Credential=AKIAI44QH8DHBEXAMPLE/20160126/us-east-1/sts/aws4_request,SignedHeaders=host;user-agent;x-amz-date,Signature=sig",
		XAmzSecurityToken: "token",
		XAmzDate:          "date",
	})
	if err == nil {
		t.Fatal("Verification should've failed", err)
	}

	if resp != nil {
		t.Fatalf("Expected nil response, got %v", resp)
	}
}

// TestVerifyRejectsUnknownRegion checks that Verify refuses a message whose
// Region is not an AWS region before sending anything. The request goes to
// sts.<Region>.amazonaws.com, so "attacker.example#" would send it to
// attacker.example, whose answer Verify would trust as STS's. A message built
// as a struct, not decoded from JSON, has had no other check on its Region.
func TestVerifyRejectsUnknownRegion(t *testing.T) {
	for _, tc := range []struct {
		region  awsapi.Region
		wantErr bool
	}{
		{region: "us-east-1"},
		{region: "attacker.example#", wantErr: true},
		{region: "us-north-9", wantErr: true},
		{region: "", wantErr: true},
	} {
		t.Run(string(tc.region), func(t *testing.T) {
			sts := &countingSTS{}
			v := gcisigner.NewVerifier(source_verifiers.VerifyFunc(func(*awsapi.GetCallerIdentityResult) (bool, error) {
				return true, nil
			}), sts)

			mask := bytes.Repeat([]byte("mask"), 8)

			_, err := v.Verify(context.Background(), &gcisigner.UnverifiedMessage{
				Region:            tc.region,
				Body:              masker.Mask(mask, []byte("hello world")),
				Mask:              mask,
				AmzAuthorization:  "signature",
				XAmzSecurityToken: "token",
				XAmzDate:          "date",
			})

			if !tc.wantErr {
				want := "sts." + string(tc.region) + ".amazonaws.com"
				if err != nil || len(sts.hosts) != 1 || sts.hosts[0] != want {
					t.Fatalf("Verify with Region %q: err %v, STS requests to %q; want no error and one request to %q", tc.region, err, sts.hosts, want)
				}

				return
			}

			if err == nil {
				t.Errorf("Verify accepted Region %q", tc.region)
			}

			if len(sts.hosts) != 0 {
				t.Errorf("Verify with Region %q sent requests to %q, want none", tc.region, sts.hosts)
			}
		})
	}
}

// countingSTS records the host of each request and answers as STS would for
// a valid signature.
type countingSTS struct {
	hosts []string
}

func (s *countingSTS) RoundTrip(req *http.Request) (*http.Response, error) {
	s.hosts = append(s.hosts, req.URL.Host)

	var body bytes.Buffer
	if err := xml.NewEncoder(&body).Encode(awsapi.GetCallerIdentityResponse{
		GetCallerIdentityResult: awsapi.GetCallerIdentityResult{Arn: testCallerARN, UserId: testCallerUserID, Account: "1234567890"},
	}); err != nil {
		return nil, err
	}

	return &http.Response{
		StatusCode: http.StatusOK,
		Status:     "200 OK",
		Header:     http.Header{},
		Body:       io.NopCloser(&body),
		Request:    req,
	}, nil
}
