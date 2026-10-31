package verify

import (
	"strings"
	"testing"
)

const b64Alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"

// The key an identity enrols with has one string per base64 alphabet. Its last
// character before the padding carries 2 bits that mean nothing, and a
// lenient decoder read all four values of them as the same key.
func TestAKeyInASecondSpellingIsRefused(t *testing.T) {
	id := newIdentity(t)
	canonical := keyB64(t, id.current) // padded standard base64, 44 characters
	i := len(canonical) - 2
	second := canonical[:i] + string(b64Alphabet[strings.IndexByte(b64Alphabet, canonical[i])^1]) + canonical[i+1:]
	if r := (KeyLog{}).Verify(id.aid, id.kelB64(), second); r.Verified {
		t.Fatalf("accepted %q, a second spelling of %q", second, canonical)
	}
	if r := (KeyLog{}).Verify(id.aid, id.kelB64(), canonical); !r.Verified {
		t.Fatalf("refused the key itself: %s", r.Reason)
	}
}

// Whitespace around or inside a key event log is another spelling of it.
func TestALogWithWhitespaceIsRefused(t *testing.T) {
	id := newIdentity(t)
	for _, kel := range []string{id.kelB64() + "\n", " " + id.kelB64(), id.kelB64()[:40] + "\r\n" + id.kelB64()[40:]} {
		if r := (KeyLog{}).Verify(id.aid, kel, keyB64(t, id.current)); r.Verified {
			t.Fatalf("accepted a log spelled with whitespace: %q", kel[:50])
		}
	}
}
