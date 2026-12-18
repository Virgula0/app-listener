package integrity

import (
	"bytes"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"strings"
	"testing"
)

func fakeMaster() []byte { return bytes.Repeat([]byte{0xA5}, 32) }

func TestHMAC_KeyIsHKDFDerivedNotRaw(t *testing.T) {
	master := fakeMaster()
	k, err := Load(bytes.NewReader(master))
	if err != nil {
		t.Fatal(err)
	}
	msg := []byte("segment 1")

	derived, err := hkdf.Key(sha256.New, master, nil, "app-listener forensics v1", 32)
	if err != nil {
		t.Fatal(err)
	}
	want := hmac.New(sha256.New, derived)
	want.Write(msg)
	raw := hmac.New(sha256.New, master)
	raw.Write(msg)

	got := k.MAC(msg)
	if !hmac.Equal(got, want.Sum(nil)) {
		t.Fatalf("MAC is not HMAC-SHA256 under the HKDF-derived key")
	}
	if hmac.Equal(got, raw.Sum(nil)) {
		t.Fatalf("MAC is keyed by the raw master key")
	}
	if !k.Verify(msg, got) || k.Verify([]byte("segment 2"), got) {
		t.Fatalf("Verify does not check the message")
	}
}

func TestLoad_RefusesShortKey(t *testing.T) {
	if _, err := Load(bytes.NewReader(make([]byte, 16))); err == nil {
		t.Fatal("a 16-byte master key was accepted")
	}
	if _, err := Load(strings.NewReader(strings.Repeat("x", maxMasterSize+1))); err == nil {
		t.Fatal("an oversized master key was accepted")
	}
}

func TestEncoder_FramingIsUnambiguous(t *testing.T) {
	enc := func(fields ...string) []byte {
		var b bytes.Buffer
		e := NewEncoder(&b)
		for _, f := range fields {
			e.String(f)
		}
		return b.Bytes()
	}
	if bytes.Equal(enc("ab", "c"), enc("a", "bc")) {
		t.Fatal("field boundaries are not encoded")
	}
}
