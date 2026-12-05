package source_verifiers_test

import (
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws/arn"

	"github.com/thomasdesr/roast/gcisigner/awsapi"
	"github.com/thomasdesr/roast/gcisigner/source_verifiers"
	"github.com/thomasdesr/roast/gcisigner/source_verifiers/sources"
)

// FuzzMatchesAny checks MatchesAny on the caller ARN STS returns for a
// verified peer, whose role and session names the peer chooses. It accepts a
// caller only when the ARN is an STS assumed-role session of the allowed role,
// in the role's partition and account, with no region.
func FuzzMatchesAny(f *testing.F) {
	for _, callerARN := range []string{
		"arn:aws:sts::1234567890:assumed-role/AllowedRole/session",
		"arn:aws:sts::1234567890:assumed-role/AllowedRole/session/extra",
		"arn:aws:sts::1234567890:federated-user/AllowedRole/session",
		"arn:aws:sts::1234567890:/AllowedRole/0",
		"arn:aws:sts::1234567890:assumed-role/AllowedRole/",
		"arn:aws:sts::1234567890:assumed-role/AllowedRole",
		"arn:aws:sts::1234567890:assumed-role//session",
		"arn:aws:sts::1234567890:assumed-role/OtherRole/session",
		"arn:aws:sts::0987654321:assumed-role/AllowedRole/session",
		"arn:aws-cn:sts::1234567890:assumed-role/AllowedRole/session",
		"arn:aws:sts:us-east-1:1234567890:assumed-role/AllowedRole/session",
		"arn:aws:iam::1234567890:assumed-role/AllowedRole/session",
		"arn:aws:iam::1234567890:role/AllowedRole",
		"arn:aws:sts::1234567890:assumed-role/AllowedRole/sess:ion",
		"arn:aws:sts::1234567890:assumed-role/AllowedéRole/session",
		"arn::::::",
		"arn:aws:sts",
		"",
	} {
		f.Add(callerARN)
	}

	allowedARN := arn.ARN{Partition: "aws", Service: "iam", AccountID: "1234567890", Resource: "role/AllowedRole"}

	allowed, err := sources.FromARN[sources.Role](allowedARN)
	if err != nil {
		f.Fatal(err)
	}

	verifier := source_verifiers.MatchesAny([]sources.Role{allowed})

	f.Fuzz(func(t *testing.T, callerARN string) {
		ok, err := verifier.Verify(&awsapi.GetCallerIdentityResult{Arn: callerARN})
		if err != nil && ok {
			t.Fatalf("accepted %q alongside the error %v", callerARN, err)
		}

		if !ok {
			return
		}

		caller, err := arn.Parse(callerARN)
		if err != nil {
			t.Fatalf("accepted %q, which does not parse: %v", callerARN, err)
		}

		if caller.Service != "sts" || caller.Partition != allowedARN.Partition ||
			caller.AccountID != allowedARN.AccountID || caller.Region != allowedARN.Region ||
			!strings.HasPrefix(caller.Resource, "assumed-role/AllowedRole/") {
			t.Errorf("accepted %q as a session of %s", callerARN, allowedARN)
		}
	})
}
