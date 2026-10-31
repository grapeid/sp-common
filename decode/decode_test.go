package decode

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"strings"
	"testing"

	keri "github.com/grapeid/keri-go"
)

const b64url = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"

// flip returns s with the given bits of its i'th character flipped. On bits
// that carry nothing, that is the same value in a second spelling to a lenient
// decoder.
func flip(s string, i int, bits int) string {
	return s[:i] + string(b64url[strings.IndexByte(b64url, s[i])^bits]) + s[i+1:]
}

func key(t *testing.T) ed25519.PublicKey {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub
}

func TestAKeyIsReadInEachOfItsSpellings(t *testing.T) {
	pub := key(t)
	qb64, err := keri.MatterQB64(keri.CodeEd25519, pub)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{
		qb64,
		base64.RawURLEncoding.EncodeToString(pub), base64.URLEncoding.EncodeToString(pub),
		base64.RawStdEncoding.EncodeToString(pub), base64.StdEncoding.EncodeToString(pub),
	} {
		got, err := Ed25519Key(s)
		if err != nil {
			t.Fatalf("%q: %v", s, err)
		}
		if !got.Equal(pub) {
			t.Fatalf("%q read as a different key", s)
		}
	}
}

// Base64 of 32 bytes leaves 2 bits spare in its last character. Read
// leniently, as every service's decoder did, the key had four strings per
// alphabet.
func TestAKeyHasOneStringPerAlphabet(t *testing.T) {
	pub := key(t)
	canonical := base64.RawURLEncoding.EncodeToString(pub)
	second := flip(canonical, len(canonical)-1, 1)
	if lenient, err := base64.RawURLEncoding.DecodeString(second); err != nil || !bytes.Equal(lenient, pub) {
		t.Fatalf("the test's premise is wrong: %q should read leniently as the same key", second)
	}
	if _, err := Ed25519Key(second); err == nil {
		t.Fatalf("a second spelling of the key, %q, was accepted", second)
	}
}

// qb64 of a key is a code standing in for one zero byte. The code covers 6 of
// its 8 bits; the other 2 are in the next character.
func TestAKeyInQB64HasZeroLeadBits(t *testing.T) {
	pub := key(t)
	qb64, _ := keri.MatterQB64(keri.CodeEd25519, pub)
	second := flip(qb64, 1, 0x10)
	if _, err := Ed25519Key(second); err == nil {
		// Read the way sp-witness-watcher did: restore the lead byte as "A"
		// and drop it, without looking at it.
		t.Fatalf("a qb64 key with non-zero lead bits, %q, was accepted", second)
	}
	if raw, err := base64.RawURLEncoding.DecodeString("A" + second[1:]); err != nil || raw[0] == 0 {
		t.Fatalf("the test's premise is wrong: %q should differ only in its lead bits", second)
	}
}

func TestADigestIsNotAKey(t *testing.T) {
	pub := key(t)
	digest, _ := keri.MatterQB64("E", pub)
	if _, err := Ed25519Key(digest); err == nil {
		t.Fatalf("a Blake3 digest, %q, was read as an Ed25519 key", digest)
	}
	if _, _, err := Ed25519KeyQB64(digest); err == nil {
		t.Fatalf("a Blake3 digest, %q, was read as an Ed25519 key in qb64", digest)
	}
}

func TestAKeyEventReadsOnlyQB64(t *testing.T) {
	pub := key(t)
	if _, _, err := Ed25519KeyQB64(base64.RawURLEncoding.EncodeToString(pub)); err == nil {
		t.Fatal("raw base64 was read as a qb64 key")
	}
	n, _ := keri.MatterQB64(keri.CodeEd25519N, pub)
	got, code, err := Ed25519KeyQB64(n)
	if err != nil || code != CodeEd25519N || !got.Equal(pub) {
		t.Fatalf("a non-transferable key read as %v %q %v", got, code, err)
	}
}

// A value of qb64's shape that fails as qb64 is refused, not retried as raw
// base64: 44 characters of base64url are 33 bytes in every alphabet.
func TestAFailedQB64IsNotRetriedAsBase64(t *testing.T) {
	pub := key(t)
	qb64, _ := keri.MatterQB64(keri.CodeEd25519, pub)
	if _, err := Ed25519Key("X" + qb64[1:]); err == nil {
		t.Fatal("a qb64 value with an unknown code was accepted")
	}
}

func sig(t *testing.T) []byte {
	t.Helper()
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	return ed25519.Sign(priv, []byte("a request"))
}

// Base64 of 64 bytes leaves 4 bits spare: sixteen strings per alphabet.
func TestASignatureHasOneStringPerAlphabet(t *testing.T) {
	s := sig(t)
	for _, enc := range []*base64.Encoding{base64.RawURLEncoding, base64.RawStdEncoding} {
		canonical := enc.EncodeToString(s)
		if got, err := Ed25519Signature(canonical); err != nil || !bytes.Equal(got, s) {
			t.Fatalf("%q: %v", canonical, err)
		}
		second := flip(canonical, len(canonical)-1, 1)
		if lenient, err := enc.DecodeString(second); err != nil || !bytes.Equal(lenient, s) {
			t.Fatalf("the test's premise is wrong: %q should read leniently as the same signature", second)
		}
		if _, err := Ed25519Signature(second); err == nil {
			t.Fatalf("a second spelling of the signature, %q, was accepted", second)
		}
	}
}

// qb64 of a signature is a code standing in for two zero bytes. The code
// covers 12 of their 16 bits; the other 4 are in the third character.
func TestASignatureInQB64HasZeroLeadBits(t *testing.T) {
	s := sig(t)
	qb64, _ := keri.MatterQB64(keri.CodeEd25519Sig, s)
	if got, err := Ed25519Signature(qb64); err != nil || !bytes.Equal(got, s) {
		t.Fatalf("%q: %v", qb64, err)
	}
	second := flip(qb64, 2, 0x20)
	if _, err := Ed25519SignatureQB64(second); err == nil {
		t.Fatalf("a qb64 signature with non-zero lead bits, %q, was accepted", second)
	}
	if _, err := Ed25519Signature("0C" + qb64[2:]); err == nil {
		t.Fatal("a qb64 value with another code was read as an Ed25519 signature")
	}
}

// Go's decoder skips CR and LF even in strict mode.
func TestALineBreakIsAnotherSpelling(t *testing.T) {
	pub := key(t)
	s := base64.StdEncoding.EncodeToString(pub)
	broken := s[:20] + "\n" + s[20:]
	if lenient, err := base64.StdEncoding.Strict().DecodeString(broken); err != nil || !bytes.Equal(lenient, pub) {
		t.Fatal("the test's premise is wrong: strict base64 should skip a line break")
	}
	if _, err := Ed25519Key(broken); err == nil {
		t.Fatal("a key with a line break in it was accepted")
	}
	if _, err := Base64(broken); err == nil {
		t.Fatal("base64 with a line break in it was accepted")
	}
}
