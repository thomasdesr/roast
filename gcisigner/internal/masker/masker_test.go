package masker

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"testing"

	"golang.org/x/crypto/nacl/secretbox"
)

func TestNaclMaskBadInput(t *testing.T) {
	for _, tc := range [][]byte{
		nil,
		{1, 2, 3},
		make([]byte, 33),
		make([]byte, 42),
	} {
		t.Run(string(tc), func(t *testing.T) {
			res := Mask(tc, []byte{})
			if res != nil {
				t.Fatalf("expected nil, got %v", res)
			}
		},
		)
	}
}

func TestMaskRoundTrip(t *testing.T) {
	mask := make([]byte, 32)
	if _, err := rand.Read(mask); err != nil {
		panic("failed to read random bytes")
	}

	payload := []byte("hello world")
	out := Mask(mask, payload)

	{ // Debug
		t.Logf("Payload: %q", payload)
		t.Logf("Mask: %q", hex.EncodeToString(mask))
		t.Logf("Masked: %q", hex.EncodeToString(out))
	}

	rt, err := Unmask(mask, out)
	if err != nil {
		t.Fatal("failed to unmask")
	}

	{ // Debug
		t.Logf("Unmasked: %q", rt)
	}

	if !bytes.Equal(rt, payload) {
		t.Fatalf("expected empty slice, got %v", rt)
	}
}

// FuzzUnmask checks that Unmask returns an error rather than panicking on any
// mask and data, since both come from an unauthenticated peer's hello.
func FuzzUnmask(f *testing.F) {
	mask := make([]byte, 32)

	f.Add(mask, []byte(nil))
	f.Add(mask, make([]byte, 23))
	f.Add(mask, make([]byte, 24))
	f.Add(mask, make([]byte, 39))
	f.Add(mask, Mask(mask, []byte("hello world")))
	f.Add([]byte{1, 2, 3}, make([]byte, 40))

	f.Fuzz(func(t *testing.T, mask, data []byte) {
		out, err := Unmask(mask, data)
		if err == nil && len(data) < 24+secretbox.Overhead {
			t.Fatalf("Unmask accepted %d bytes of data, shorter than a nonce and tag: %q", len(data), out)
		}
	})
}

// FuzzMaskRoundTrip checks that Unmask reverses Mask for any valid mask and
// payload. The 32-byte mask is the SHA-256 of the fuzzed seed, so every input
// is a valid mask.
func FuzzMaskRoundTrip(f *testing.F) {
	f.Add([]byte(nil), []byte(nil))
	f.Add([]byte("seed"), []byte("hello world"))

	f.Fuzz(func(t *testing.T, seed, payload []byte) {
		mask := sha256.Sum256(seed)

		got, err := Unmask(mask[:], Mask(mask[:], payload))
		if err != nil {
			t.Fatal(err)
		}

		if !bytes.Equal(got, payload) {
			t.Fatalf("Unmask(Mask(%q)) = %q", payload, got)
		}
	})
}

func TestUnmask(t *testing.T) {
	mask := make([]byte, 32)
	if _, err := rand.Read(mask); err != nil {
		panic("failed to read random bytes")
	}

	bad := make([]byte, 40)
	if _, err := rand.Read(bad); err != nil {
		panic("failed to read random bytes")
	}

	rt, err := Unmask(mask, bad)
	if err == nil {
		t.Fatal("unmask should not succeed on bad data")
	}

	if rt != nil {
		t.Fatalf("expected empty slice, got %v", rt)
	}
}
