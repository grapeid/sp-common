package sign

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"strings"
	"testing"
)

const b64urlAlphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"

func flipLast(s string, bits int) string {
	i := len(s) - 1
	return s[:i] + string(b64urlAlphabet[strings.IndexByte(b64urlAlphabet, s[i])^bits]) + s[i+1:]
}

// A signature is 64 bytes, and base64url of it leaves 4 bits in its last
// character that carry nothing. Read leniently, one signature had sixteen
// strings that all verified, and a key four.
func TestASignatureOrKeyInASecondSpellingIsRefused(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	body := []byte(`{"aid":"E1","nonce":"n"}`)
	key := base64.RawURLEncoding.EncodeToString(pub)
	sig := base64.RawURLEncoding.EncodeToString(ed25519.Sign(priv, body))
	if err := VerifyEd25519(key, sig, body); err != nil {
		t.Fatal(err)
	}
	for bits := 1; bits < 16; bits++ {
		if err := VerifyEd25519(key, flipLast(sig, bits), body); err == nil {
			t.Fatalf("a second spelling of the signature verified (spare bits %x)", bits)
		}
	}
	for bits := 1; bits < 4; bits++ {
		if err := VerifyEd25519(flipLast(key, bits), sig, body); err == nil {
			t.Fatalf("a second spelling of the key verified (spare bits %x)", bits)
		}
	}
}
