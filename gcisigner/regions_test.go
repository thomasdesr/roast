package gcisigner_test

import (
	"context"
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"slices"
	"strconv"
	"testing"

	"github.com/aws/aws-sdk-go-v2/credentials"

	"github.com/thomasdesr/roast/gcisigner"
	"github.com/thomasdesr/roast/gcisigner/awsapi"
	"github.com/thomasdesr/roast/gcisigner/source_verifiers"
)

// TestEveryRegionConstantIsAllowed checks that the Region constants and the
// cases Region.IsValid accepts name the same regions, so a region added to
// one and not the other fails here.
func TestEveryRegionConstantIsAllowed(t *testing.T) {
	constants, cases := regionsSource(t)

	constantNames := make([]string, 0, len(constants))
	for name := range constants {
		constantNames = append(constantNames, name)
	}

	slices.Sort(constantNames)
	slices.Sort(cases)

	if !slices.Equal(constantNames, cases) {
		t.Errorf("Region constants %v, IsValid cases %v; want the same names", constantNames, cases)
	}
}

// TestAllowedRegionsWork checks that each allowed region can be signed for,
// survives a JSON round trip, and sends Verify's request to its own regional
// STS host.
func TestAllowedRegionsWork(t *testing.T) {
	constants, _ := regionsSource(t)

	for _, value := range constants {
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

// TestUnlistedRegionsAreRefused checks that a region off the list is refused
// at every step that takes one. eu-northeast-1 is not an AWS region.
func TestUnlistedRegionsAreRefused(t *testing.T) {
	for _, value := range []string{"eu-northeast-1", "us-north-9"} {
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

// regionsSource reads awsapi/regions.go and returns its Region constants,
// name to value, and the constant names IsValid's switch accepts.
func regionsSource(t *testing.T) (map[string]string, []string) {
	t.Helper()

	file, err := parser.ParseFile(token.NewFileSet(), "awsapi/regions.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}

	constants := map[string]string{}

	var cases []string

	ast.Inspect(file, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.ValueSpec:
			addRegionConstants(t, constants, n)
		case *ast.FuncDecl:
			if n.Name.Name == "IsValid" {
				cases = caseNames(t, n.Body)
			}

			return false
		}

		return true
	})

	if len(constants) == 0 || len(cases) == 0 {
		t.Fatalf("found %d Region constants and %d IsValid cases in awsapi/regions.go", len(constants), len(cases))
	}

	return constants, cases
}

// addRegionConstants adds spec's names and values to constants when spec
// declares Region constants.
func addRegionConstants(t *testing.T, constants map[string]string, spec *ast.ValueSpec) {
	t.Helper()

	if ident, ok := spec.Type.(*ast.Ident); !ok || ident.Name != "Region" {
		return
	}

	for i, name := range spec.Names {
		lit, ok := spec.Values[i].(*ast.BasicLit)
		if !ok {
			t.Fatalf("Region constant %s is not a literal", name.Name)
		}

		value, err := strconv.Unquote(lit.Value)
		if err != nil {
			t.Fatalf("Region constant %s: %v", name.Name, err)
		}

		constants[name.Name] = value
	}
}

// caseNames returns the names listed in the case clauses within body.
func caseNames(t *testing.T, body *ast.BlockStmt) []string {
	t.Helper()

	var names []string

	ast.Inspect(body, func(n ast.Node) bool {
		clause, ok := n.(*ast.CaseClause)
		if !ok {
			return true
		}

		for _, expr := range clause.List {
			ident, ok := expr.(*ast.Ident)
			if !ok {
				t.Fatalf("IsValid case %T is not a constant name", expr)
			}

			names = append(names, ident.Name)
		}

		return false
	})

	return names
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
