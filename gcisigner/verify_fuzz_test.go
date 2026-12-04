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

// FuzzVerifySealedBody checks Verify on hellos whose Body is sealed under the
// hello's own Mask, as any peer can make one, so every input unmasks and
// reaches the code that builds the STS request from the peer's fields. The
// stub STS accepts every request, so Verify accepts exactly the hellos whose
// three signature fields are all set, and asks STS for nothing else. The Mask
// is the SHA-256 of the fuzzed seed, so every input has a valid mask.
//
// The Region is absent or from the allowlist: a hello only gets another value
// past its JSON decoding when the key is missing.
func FuzzVerifySealedBody(f *testing.F) {
	const (
		auth  = "AWS4-HMAC-SHA256 Credential=ASIAEXAMPLE/20261204/us-west-2/sts/aws4_request, SignedHeaders=host;x-amz-date, Signature=0123"
		token = "IQoJb3JpZ2luX2VjE+/token=="
		date  = "20261204T000000Z"
	)

	f.Add([]byte("seed"), []byte("hello world"), uint8(absentRegion), auth, token, date)
	f.Add([]byte(nil), []byte(nil), uint8(1), auth, token, date)
	f.Add([]byte("seed"), []byte("hello world"), uint8(2), "", token, date)
	f.Add([]byte("seed"), []byte("hello world"), uint8(2), auth, "", date)
	f.Add([]byte("seed"), []byte("hello world"), uint8(2), auth, token, "")
	f.Add([]byte("seed"), []byte(`{"ClientCA":null}`), uint8(3), "a\r\nX-Injected: 1", " ", "\x00")

	f.Fuzz(func(t *testing.T, seed, payload []byte, regionIndex uint8, auth, token, date string) {
		mask := sha256.Sum256(seed)

		msg := &gcisigner.UnverifiedMessage{
			Body:              masker.Mask(mask[:], payload),
			Mask:              mask[:],
			Region:            sealedBodyRegions[int(regionIndex)%len(sealedBodyRegions)],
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

		// A hello with no Region key decodes to an empty Region, which the
		// allowlist never sees. Verify asks STS for it at a host that resolves
		// nowhere.
		if msg.Region == "" && sts.Called && sts.URL.Host != "sts..amazonaws.com" {
			t.Fatalf("Verify asked STS at %q for a hello with no Region", sts.URL.Host)
		}

		fieldsSet := auth != "" && token != "" && date != ""
		if !fieldsSet {
			if err == nil || verified != nil || sts.Called {
				t.Fatalf("Verify with an empty signature field: asked STS %t, returned %+v, %v", sts.Called, verified, err)
			}

			return
		}

		if err != nil {
			t.Fatalf("Verify rejected a sealed hello with every field set: %v", err)
		}

		sts.CheckVerified(t, msg, verified)

		if !bytes.Equal(verified.Payload, payload) {
			t.Errorf("verified payload %q, sealed %q", verified.Payload, payload)
		}
	})
}

// sealedBodyRegions are the Regions a decoded hello can carry: absent, or one
// from the allowlist.
const absentRegion = 0

var sealedBodyRegions = []awsapi.Region{
	absentRegion: "",
	awsapi.Region_US_EAST_1,
	awsapi.Region_US_WEST_2,
	awsapi.Region_EU_CENTRAL_1,
	awsapi.Region_AP_NORTHEAST_3,
}
