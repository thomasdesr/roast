package roast_test

import (
	"context"
	"net/http"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/aws/arn"
	"github.com/aws/aws-sdk-go-v2/credentials"

	roast "github.com/thomasdesr/roast"
	"github.com/thomasdesr/roast/gcisigner"
	"github.com/thomasdesr/roast/gcisigner/awsapi"
	"github.com/thomasdesr/roast/internal/testutils"
)

// TestDefaultVerifierEnforcesAllowedRoles checks that the verifier NewDialer
// and NewListener build when none is given accepts a hello only from a session
// of an allowed role.
//
// That verifier sends each hello to STS over http.DefaultTransport, so each
// case swaps in a StubSTS for it. The stub answers in-process and never dials,
// so while it is swapped in no request reaches AWS. The signer is built from
// static fake credentials, so nothing reads the environment's.
func TestDefaultVerifierEnforcesAllowedRoles(t *testing.T) {
	allowed := []arn.ARN{must(arn.Parse("arn:aws:iam::111122223333:role/Allowed"))}
	awsConfig := &aws.Config{Region: "us-west-2", Credentials: fakeCredentials}

	verifiers := map[string]func(t *testing.T) gcisigner.Verifier{
		"NewDialer": func(t *testing.T) gcisigner.Verifier {
			t.Helper()

			d, err := roast.NewDialer(allowed, roast.WithAWSConfig[roast.Dialer](awsConfig))
			if err != nil {
				t.Fatal(err)
			}

			return d.Verifier
		},
		"NewListener": func(t *testing.T) gcisigner.Verifier {
			t.Helper()

			l, err := roast.NewListener(nil, allowed, roast.WithAWSConfig[roast.Listener](awsConfig))
			if err != nil {
				t.Fatal(err)
			}

			return l.Verifier
		},
	}

	for name, newVerifier := range verifiers {
		for _, tc := range []struct {
			caller string
			want   bool
		}{
			{caller: "arn:aws:sts::111122223333:assumed-role/Allowed/session", want: true},
			{caller: "arn:aws:sts::111122223333:assumed-role/Other/session"},
			{caller: "arn:aws:sts::444455556666:assumed-role/Allowed/session"},
		} {
			t.Run(name+"/"+tc.caller, func(t *testing.T) {
				sts := &testutils.StubSTS{CallerIdentity: awsapi.GetCallerIdentityResult{Arn: tc.caller}}
				useDefaultTransport(t, sts)

				hello := fakeSignedHello(t)

				verified, err := newVerifier(t).Verify(context.Background(), hello)
				if !sts.Called {
					t.Fatalf("%s's default verifier did not send the hello to the stub STS installed as http.DefaultTransport: %v", name, err)
				}

				if !tc.want {
					if err == nil {
						t.Errorf("%s's default verifier accepted a hello from %s, which is not a session of an allowed role %v",
							name, tc.caller, allowed)
					}

					return
				}

				if err != nil {
					t.Fatalf("%s's default verifier rejected a hello from %s, a session of an allowed role: %v", name, tc.caller, err)
				}

				sts.CheckVerified(t, hello, verified)
			})
		}
	}
}

var fakeCredentials = credentials.NewStaticCredentialsProvider("AKIA", "SK", "TK")

// useDefaultTransport makes tr http.DefaultTransport until tb ends. The swap is
// process-global, so no test in this package that uses it may run in parallel.
func useDefaultTransport(tb testing.TB, tr http.RoundTripper) {
	tb.Helper()

	original := http.DefaultTransport
	http.DefaultTransport = tr

	tb.Cleanup(func() { http.DefaultTransport = original })
}

// fakeSignedHello returns a hello for us-west-2 signed with fake credentials.
func fakeSignedHello(t *testing.T) *gcisigner.UnverifiedMessage {
	t.Helper()

	signer, err := gcisigner.NewSigner("us-west-2", fakeCredentials)
	if err != nil {
		t.Fatal(err)
	}

	signed, err := signer.Sign(context.Background(), []byte("hello"))
	if err != nil {
		t.Fatal(err)
	}

	return (*gcisigner.UnverifiedMessage)(signed)
}
