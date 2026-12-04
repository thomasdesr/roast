package roast

import "testing"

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
