package roast

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/aws/aws-sdk-go-v2/aws/arn"
	"github.com/aws/aws-sdk-go-v2/credentials"

	"github.com/thomasdesr/roast/gcisigner"
	"github.com/thomasdesr/roast/gcisigner/awsapi"
	"github.com/thomasdesr/roast/gcisigner/source_verifiers"
	"github.com/thomasdesr/roast/gcisigner/source_verifiers/sources"
	"github.com/thomasdesr/roast/internal/testutils"
)

// FuzzVerifyHello feeds a peer's bytes through readHello and the SigV4
// verifier: what a server runs on a connection before it knows who is on the
// other end. Any input ends in an error with no message, or in a verified
// message that carries exactly what STS was asked to verify. The stub STS
// accepts every request, so only roast's own checks stand in the way.
func FuzzVerifyHello(f *testing.F) {
	// A valid 32-byte Mask and Region, and Bodies around the 24-byte nonce.
	// "AAAA" is 3 bytes; the long Body is 23.
	const maskRegion = `"Mask":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","Region":"us-west-2"`

	verifierRole := testRole(f, "ClientRole")

	// The signed hello is the seed that reaches STS: it must verify.
	signed := string(signedHello(f))
	if _, _, err := verifyHello(f, verifierRole, []byte(signed)); err != nil {
		f.Fatalf("the signed hello seed does not verify: %v", err)
	}

	for _, hello := range []string{
		`{` + maskRegion + `}`,
		`{"Body":"AAAA",` + maskRegion + `}`,
		`{"Body":"` + strings.Repeat("A", 28) + `AAA=",` + maskRegion + `}`,
		`{"Body":"",` + maskRegion + `}`,
		`{"Body":null,` + maskRegion + `}`,
		`{"Body":"AAAA","Mask":"AAAA","Region":"us-west-2"}`,
		mustReplace(f, signed, `"Region":"us-west-2",`, ``),
		`{"Region":"mars-1"}`,
		`{}`,
		`null`,
		`[]`,
		``,
		signed,
		signed + `garbage`,
		mustReplace(f, signed, `"XAmzSecurityToken":"TK"`, `"XAmzSecurityToken":""`),
		string(paddedHello(helloLimit)),
		string(paddedHello(helloLimit + 1)),
	} {
		f.Add([]byte(hello))
	}

	f.Fuzz(func(t *testing.T, data []byte) {
		r := bytes.NewReader(data)

		msg, err := readHello(r)
		if read := len(data) - r.Len(); read > helloLimit {
			t.Fatalf("readHello read %d bytes, more than the %d-byte limit", read, helloLimit)
		}

		if err != nil {
			if msg != nil {
				t.Fatalf("readHello returned a message alongside the error %v", err)
			}

			return
		}

		sts, verified, err := verifyMessage(t, verifierRole, msg)

		// A hello with no Region key decodes to an empty Region, and no other
		// Region outside the allowlist decodes.
		if !msg.Region.IsValid() && (err == nil || sts.Called) {
			t.Fatalf("Verify on a hello with the Region %q asked STS %t and returned %v", msg.Region, sts.Called, err)
		}

		if err != nil {
			if verified != nil {
				t.Fatalf("Verify returned a message alongside the error %v", err)
			}

			return
		}

		sts.CheckVerified(t, msg, verified)
	})
}

// verifyHello reads hello and verifies it against a stub STS that accepts
// every request.
func verifyHello(tb testing.TB, role sources.Role, hello []byte) (*testutils.StubSTS, *gcisigner.VerifiedMessage, error) {
	tb.Helper()

	msg, err := readHello(bytes.NewReader(hello))
	if err != nil {
		return nil, nil, err
	}

	return verifyMessage(tb, role, msg)
}

// verifyMessage verifies msg, accepting callers of role, against a stub STS
// that accepts every request, and returns the stub.
func verifyMessage(
	tb testing.TB, role sources.Role, msg *gcisigner.UnverifiedMessage,
) (*testutils.StubSTS, *gcisigner.VerifiedMessage, error) {
	tb.Helper()

	sts := &testutils.StubSTS{CallerIdentity: awsapi.GetCallerIdentityResult{
		Arn:     "arn:aws:sts::1234567890:assumed-role/ClientRole/session",
		Account: "1234567890",
	}}
	v := gcisigner.NewVerifier(source_verifiers.MatchesAny([]sources.Role{role}), sts)

	verified, err := v.Verify(tb.Context(), msg)

	return sts, verified, err
}

// mustReplace returns s with old replaced by replacement once, and fails tb
// if s does not contain old.
func mustReplace(tb testing.TB, s, old, replacement string) string {
	tb.Helper()

	if !strings.Contains(s, old) {
		tb.Fatalf("seed %q does not contain %q", s, old)
	}

	return strings.Replace(s, old, replacement, 1)
}

// signedHello returns a hello as the SigV4 signer writes it, so its Body
// unmasks and the seed reaches STS.
func signedHello(tb testing.TB) []byte {
	tb.Helper()

	signer, err := gcisigner.NewSigner("us-west-2", credentials.NewStaticCredentialsProvider("AKIA", "SK", "TK"))
	if err != nil {
		tb.Fatal(err)
	}

	msg, err := signer.Sign(tb.Context(), []byte(`{"ClientCA":null,"ServerHostnames":["127.0.0.1"]}`))
	if err != nil {
		tb.Fatal(err)
	}

	var hello bytes.Buffer
	if err := writeHello(&hello, msg); err != nil {
		tb.Fatal(err)
	}

	return hello.Bytes()
}

// testRole returns the IAM role name in the account the tests' callers use.
func testRole(tb testing.TB, name string) sources.Role {
	tb.Helper()

	role, err := sources.FromARN[sources.Role](arn.ARN{
		Partition: "aws",
		Service:   "iam",
		AccountID: "1234567890",
		Resource:  "role/" + name,
	})
	if err != nil {
		tb.Fatal(err)
	}

	return role
}

// FuzzHelloRoundTrip checks that readHello returns any message writeHello
// wrote, and that writeHello writes the hello as one JSON value with nothing
// after it: the peer's TLS handshake reads the conn from the byte after the
// hello's closing brace. A hello with a Region outside the allowlist is never
// written.
//
// A string that is not valid UTF-8 is skipped: encoding/json writes it with
// U+FFFD in place of the invalid bytes, and the hello's strings are SigV4
// header values, which are ASCII.
func FuzzHelloRoundTrip(f *testing.F) {
	f.Add([]byte{0x00, 0x01, 0xfe, 0xff, 'h', 'i'}, bytes.Repeat([]byte{0xa5}, 32), "us-west-2",
		"AWS4-HMAC-SHA256 Credential=ASIAEXAMPLE/20261204/us-west-2/sts/aws4_request, SignedHeaders=host;x-amz-date, Signature=0123",
		"IQoJb3JpZ2luX2VjE+/token==", "20261204T000000Z")
	f.Add([]byte(nil), []byte(nil), "us-east-1", "", "", "")
	f.Add([]byte{}, []byte{}, "eu-west-1", "<&> é", `"\`, "\x00\n")
	f.Add([]byte("hi"), []byte(nil), "", "sig", "", "")
	f.Add([]byte("hi"), []byte(nil), "mars-1", "sig", "", "")
	f.Add([]byte("hi"), []byte(nil), "us-west-2", "sig", strings.Repeat("T", helloLimit), "")

	f.Fuzz(func(t *testing.T, body, mask []byte, region, auth, token, date string) {
		if !utf8.ValidString(auth) || !utf8.ValidString(token) || !utf8.ValidString(date) {
			t.Skip()
		}

		msg := &gcisigner.SignedMessage{
			Body: body, Mask: mask, Region: awsapi.Region(region),
			AmzAuthorization: auth, XAmzSecurityToken: token, XAmzDate: date,
		}

		var conn bytes.Buffer

		err := writeHello(&conn, msg)
		if !msg.Region.IsValid() {
			if err == nil {
				t.Fatalf("wrote a hello with the Region %q, which is not in the allowlist", region)
			}

			return
		}

		if err != nil {
			t.Fatal(err)
		}

		sent := bytes.Clone(conn.Bytes())

		got, err := readHello(&conn)
		if len(sent) > helloLimit {
			if !errors.Is(err, errHelloTooLarge) {
				t.Fatalf("read a %d-byte hello, over the limit, with error %v", len(sent), err)
			}

			return
		}

		if err != nil {
			t.Fatalf("failed to read the hello writeHello wrote: %v\n%s", err, sent)
		}

		if !sameHello(gcisigner.SignedMessage(*got), *msg) {
			t.Errorf("read %+v, wrote %+v", *got, *msg)
		}

		if end := jsonValueLength(t, sent); end != len(sent) {
			t.Errorf("wrote %q after the hello", sent[end:])
		}
	})
}

// sameHello reports whether two hellos carry the same values. JSON writes a
// nil byte slice as null and an empty one as "", and decodes them back as nil
// and empty: the same value.
func sameHello(a, b gcisigner.SignedMessage) bool {
	return bytes.Equal(a.Body, b.Body) && bytes.Equal(a.Mask, b.Mask) &&
		a.Region == b.Region && a.AmzAuthorization == b.AmzAuthorization &&
		a.XAmzSecurityToken == b.XAmzSecurityToken && a.XAmzDate == b.XAmzDate
}

// jsonValueLength returns the length of the JSON value at the start of b.
func jsonValueLength(t *testing.T, b []byte) int {
	t.Helper()

	dec := json.NewDecoder(bytes.NewReader(b))

	var v json.RawMessage
	if err := dec.Decode(&v); err != nil {
		t.Fatalf("failed to decode the JSON value at the start of %q: %v", b, err)
	}

	return int(dec.InputOffset())
}
