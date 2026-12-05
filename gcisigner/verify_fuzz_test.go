package gcisigner_test

import (
	"bytes"
	"crypto/sha256"
	"testing"

	"github.com/thomasdesr/roast/gcisigner"
	"github.com/thomasdesr/roast/gcisigner/awsapi"
	"github.com/thomasdesr/roast/gcisigner/internal/masker"
	"github.com/thomasdesr/roast/gcisigner/source_verifiers"
	"github.com/thomasdesr/roast/internal/testutils"
)

// FuzzVerifySealedBody checks Verify on messages whose Body is sealed under
// the message's own Mask, as any peer can make one, so every input unmasks and
// reaches the code that builds the STS request from the message's fields. The
// Mask is the SHA-256 of the fuzzed seed, so every input has a valid mask.
//
// Verify rejects a message whose Region is not on the allowlist or whose
// signature fields are not all set, without asking STS. The stub STS accepts
// every request, so Verify accepts a message with a listed Region and
// well-formed signature fields; wellFormed replaces the fuzzed fields with
// those. Fuzzed fields may hold bytes no HTTP header carries, so Verify may
// reject them, and whatever it accepts passes CheckVerified.
//
// The Region is any string, since a caller may build the message itself and a
// hello with no Region key decodes to an empty one. An even regionChoice
// replaces it with a listed Region instead, so half the inputs get past the
// Region check.
func FuzzVerifySealedBody(f *testing.F) {
	f.Add([]byte("seed"), []byte("hello world"), uint8(0), "", true, "", "", "")
	f.Add([]byte(nil), []byte(nil), uint8(2), "", true, "", "", "")
	f.Add([]byte("seed"), []byte("hello world"), uint8(1), "us-west-2", false, wellFormedAuth, wellFormedToken, wellFormedDate)
	f.Add([]byte("seed"), []byte("hello world"), uint8(1), "", true, "", "", "") // a hello with no Region key
	f.Add([]byte("seed"), []byte("hello world"), uint8(1), "mars-1", true, "", "", "")
	f.Add([]byte("seed"), []byte("hello world"), uint8(1), "attacker.example#", true, "", "", "")
	f.Add([]byte("seed"), []byte("hello world"), uint8(0), "", false, "", wellFormedToken, wellFormedDate)
	f.Add([]byte("seed"), []byte("hello world"), uint8(0), "", false, wellFormedAuth, "", wellFormedDate)
	f.Add([]byte("seed"), []byte("hello world"), uint8(0), "", false, wellFormedAuth, wellFormedToken, "")
	f.Add([]byte("seed"), []byte(`{"ClientCA":null}`), uint8(4), "", false, "a\r\nX-Injected: 1", " ", "\x00")

	f.Fuzz(func(t *testing.T, seed, payload []byte, regionChoice uint8, region string, wellFormed bool, auth, token, date string) {
		mask := sha256.Sum256(seed)

		if regionChoice%2 == 0 {
			region = string(listedRegions[int(regionChoice/2)%len(listedRegions)])
		}

		if wellFormed {
			auth, token, date = wellFormedAuth, wellFormedToken, wellFormedDate
		}

		msg := &gcisigner.UnverifiedMessage{
			Body:              masker.Mask(mask[:], payload),
			Mask:              mask[:],
			Region:            awsapi.Region(region),
			AmzAuthorization:  auth,
			XAmzSecurityToken: token,
			XAmzDate:          date,
		}

		sts := &testutils.StubSTS{CallerIdentity: awsapi.GetCallerIdentityResult{
			Arn:     testCallerARN,
			UserId:  testCallerUserID,
			Account: "1234567890",
		}}
		v := gcisigner.NewVerifier(source_verifiers.VerifyFunc(func(*awsapi.GetCallerIdentityResult) (bool, error) {
			return true, nil
		}), sts)

		verified, err := v.Verify(t.Context(), msg)

		if !msg.Region.IsValid() || auth == "" || token == "" || date == "" {
			if err == nil || verified != nil || sts.Called {
				t.Fatalf("Verify on Region %q with a signature field empty or the Region unlisted: asked STS %t, returned %+v, %v",
					region, sts.Called, verified, err)
			}

			return
		}

		if err != nil {
			if wellFormed {
				t.Fatalf("Verify rejected a sealed message with a listed Region and well-formed fields: %v", err)
			}

			return
		}

		sts.CheckVerified(t, msg, verified)

		if !bytes.Equal(verified.Payload, payload) {
			t.Errorf("verified payload %q, sealed %q", verified.Payload, payload)
		}
	})
}

// The signature fields of a SigV4-signed GetCallerIdentity request.
const (
	wellFormedAuth = "AWS4-HMAC-SHA256 Credential=ASIAEXAMPLE/20261204/us-west-2/sts/aws4_request, " +
		"SignedHeaders=host;x-amz-date, Signature=0123"
	wellFormedToken = "IQoJb3JpZ2luX2VjE+/token=="
	wellFormedDate  = "20261204T000000Z"
)

var listedRegions = []awsapi.Region{
	awsapi.Region_US_WEST_2,
	awsapi.Region_US_EAST_1,
	awsapi.Region_EU_CENTRAL_1,
	awsapi.Region_AP_NORTHEAST_3,
}
