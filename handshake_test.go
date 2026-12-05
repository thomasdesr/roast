package roast

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
)

func TestPeerHost(t *testing.T) {
	for _, tc := range []struct {
		address string
		want    string
	}{
		{address: "127.0.0.1:443", want: "127.0.0.1"},
		{address: "[::1]:443", want: "::1"},
		{address: "example.com:443", want: "example.com"},
		{address: "pipe", want: "pipe"}, // net.Pipe's address has no port
		{address: "[fe80::1%en0]:443", want: "fe80::1"},
	} {
		if got := peerHost(tc.address); got != tc.want {
			t.Errorf("peerHost(%q) = %q, want %q", tc.address, got, tc.want)
		}
	}
}

// FuzzPeerHost checks that peerHost returns an address with a port as its
// host without any IPv6 zone, and any other address whole.
func FuzzPeerHost(f *testing.F) {
	for _, address := range []string{
		"127.0.0.1:443",
		"[::1]:443",
		"example.com:443",
		"/run/roast.sock",
		"[fe80::1%en0]:443",
		"[fe80::1%en0%en1]:443",
		"[%]:0",
		"%:1",
		":443",
		"fe80::1%en0",
		"",
	} {
		f.Add(address)
	}

	f.Fuzz(func(t *testing.T, address string) {
		got := peerHost(address)

		host, _, err := net.SplitHostPort(address)
		if err != nil {
			if got != address {
				t.Fatalf("peerHost(%q) = %q, want the address with no port whole", address, got)
			}

			return
		}

		if strings.Contains(got, "%") {
			t.Errorf("peerHost(%q) = %q, which has a zone", address, got)
		}

		if zoned := strings.Contains(host, "%"); (zoned && !strings.HasPrefix(host, got+"%")) || (!zoned && got != host) {
			t.Errorf("peerHost(%q) = %q, want the host %q up to any zone", address, got, host)
		}
	})
}

func TestReadHelloLimit(t *testing.T) {
	for _, tc := range []struct {
		name  string
		hello []byte

		// wantErr reports whether err is the expected outcome.
		wantErr func(err error) bool
	}{
		{name: "one byte under the limit", hello: paddedHello(helloLimit - 1), wantErr: isNil},
		{name: "exactly the limit", hello: paddedHello(helloLimit), wantErr: isNil},
		{name: "one byte over the limit", hello: paddedHello(helloLimit + 1), wantErr: isTooLarge},
		{name: "whitespace past the limit", hello: bytes.Repeat([]byte(" "), helloLimit+1), wantErr: isTooLarge},
		{name: "short hello cut off", hello: paddedHello(100)[:50], wantErr: isUnexpectedEOF},
		{name: "syntax error at the limit", hello: append(paddedHello(helloLimit)[:helloLimit-1], ']'), wantErr: isSyntaxError},
	} {
		t.Run(tc.name, func(t *testing.T) {
			msg, err := readHello(bytes.NewReader(tc.hello))
			if !tc.wantErr(err) {
				t.Fatalf("unexpected error: %v", err)
			}

			if err == nil && msg.AmzAuthorization == "" {
				t.Error("decoded hello lost its AmzAuthorization")
			}
		})
	}
}

// paddedHello returns a JSON-encoded hello exactly size bytes long.
func paddedHello(size int) []byte {
	const prefix, suffix = `{"AmzAuthorization":"`, `"}`

	return []byte(prefix + strings.Repeat("a", size-len(prefix)-len(suffix)) + suffix)
}

func isNil(err error) bool { return err == nil }

func isTooLarge(err error) bool { return errors.Is(err, errHelloTooLarge) }

func isUnexpectedEOF(err error) bool { return errors.Is(err, io.ErrUnexpectedEOF) }

func isSyntaxError(err error) bool {
	_, ok := errors.AsType[*json.SyntaxError](err)

	return ok
}
