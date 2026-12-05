package gcisigner_test

import (
	"context"
	"encoding/json"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/credentials"

	"github.com/thomasdesr/roast/gcisigner"
	"github.com/thomasdesr/roast/gcisigner/awsapi"
	"github.com/thomasdesr/roast/gcisigner/source_verifiers"
)

// TestAllowedRegionsWork checks that each AWS region with a regional STS
// endpoint can be signed for, survives a JSON round trip, and sends Verify's
// request to its own regional STS host.
func TestAllowedRegionsWork(t *testing.T) {
	for _, value := range stsRegions {
		region := awsapi.Region(value)

		t.Run(value, func(t *testing.T) {
			if !region.IsValid() {
				t.Fatalf("IsValid(%q) = false", region)
			}

			encoded, err := json.Marshal(region)
			if err != nil {
				t.Fatalf("MarshalJSON(%q): %v", region, err)
			}

			var decoded awsapi.Region
			if err := json.Unmarshal(encoded, &decoded); err != nil || decoded != region {
				t.Fatalf("UnmarshalJSON(%s) = %q, %v; want %q", encoded, decoded, err, region)
			}

			if _, err := gcisigner.NewSigner(value, staticCredentials()); err != nil {
				t.Fatalf("NewSigner(%q): %v", value, err)
			}

			hosts, err := verifyRegion(t, region)
			if want := "sts." + value + ".amazonaws.com"; err != nil || !slices.Equal(hosts, []string{want}) {
				t.Fatalf("Verify with Region %q: err %v, STS requests to %q; want one request to %q", region, err, hosts, want)
			}
		})
	}
}

// stsRegions are the commercial AWS regions with a regional STS endpoint, as
// listed in the AWS General Reference's STS endpoints table
// (https://docs.aws.amazon.com/general/latest/gr/sts.html) on 2026-12-04.
// GovCloud and China regions are not allowed.
var stsRegions = strings.Fields(`
	af-south-1
	ap-east-1
	ap-east-2
	ap-northeast-1
	ap-northeast-2
	ap-northeast-3
	ap-south-1
	ap-south-2
	ap-southeast-1
	ap-southeast-2
	ap-southeast-3
	ap-southeast-4
	ap-southeast-5
	ap-southeast-6
	ap-southeast-7
	ca-central-1
	ca-west-1
	eu-central-1
	eu-central-2
	eu-north-1
	eu-south-1
	eu-south-2
	eu-west-1
	eu-west-2
	eu-west-3
	il-central-1
	me-central-1
	me-south-1
	mx-central-1
	sa-east-1
	us-east-1
	us-east-2
	us-west-1
	us-west-2
`)

// TestUnlistedRegionsAreRefused checks that a region off the list is refused
// at every step that takes one.
func TestUnlistedRegionsAreRefused(t *testing.T) {
	for _, value := range []string{
		"eu-northeast-1", // not an AWS region
		"us-north-9",     // not an AWS region
		// Their STS hostnames resolve, but AWS documents neither as a region
		// nor lists an STS endpoint for it.
		"me-west-1",
		"sa-west-1",
		"us-gov-west-1", // GovCloud is not allowed
		"cn-north-1",    // China is not allowed
	} {
		region := awsapi.Region(value)

		t.Run(value, func(t *testing.T) {
			if region.IsValid() {
				t.Errorf("IsValid(%q) = true", region)
			}

			if _, err := json.Marshal(region); err == nil {
				t.Errorf("MarshalJSON(%q) succeeded", region)
			}

			var decoded awsapi.Region
			if err := json.Unmarshal([]byte(strconv.Quote(value)), &decoded); err == nil {
				t.Errorf("UnmarshalJSON(%q) succeeded", value)
			}

			if _, err := gcisigner.NewSigner(value, staticCredentials()); err == nil {
				t.Errorf("NewSigner(%q) succeeded", value)
			}

			if hosts, err := verifyRegion(t, region); err == nil || len(hosts) != 0 {
				t.Errorf("Verify with Region %q: err %v, STS requests to %q; want an error and none", region, err, hosts)
			}
		})
	}
}

func staticCredentials() credentials.StaticCredentialsProvider {
	return credentials.NewStaticCredentialsProvider("AKIA", "SK", "TK")
}

// verifyRegion signs a message with static fake credentials, sets its Region
// to region, and runs Verify on it against an STS that accepts everything. It
// returns the hosts Verify asked.
func verifyRegion(t *testing.T, region awsapi.Region) ([]string, error) {
	t.Helper()

	signer, err := gcisigner.NewSigner(awsapi.Region_US_WEST_2.String(), staticCredentials())
	if err != nil {
		t.Fatal(err)
	}

	signed, err := signer.Sign(context.Background(), []byte("hello"))
	if err != nil {
		t.Fatal(err)
	}

	signed.Region = region

	sts := &countingSTS{}
	v := gcisigner.NewVerifier(source_verifiers.VerifyFunc(func(*awsapi.GetCallerIdentityResult) (bool, error) {
		return true, nil
	}), sts)

	_, err = v.Verify(context.Background(), (*gcisigner.UnverifiedMessage)(signed))

	return sts.hosts, err
}
