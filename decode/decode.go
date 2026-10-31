package decode

import (
	"crypto/ed25519"
	"encoding/base64"
	"fmt"
	"strings"
)

// Reading a key, a signature or a key event log, one strict way.
//
// Keys and signatures reach a service provider spelled several ways: qb64 from
// a KERI engine, raw bytes in base64 in whichever of the four alphabets a
// client's library produced. Each service used to decide the spelling itself,
// and every copy was lenient in a way that let one value be written many ways:
//
//   - base64 decoded without Go's strict mode ignores the bits left over in the
//     last character, so a 32-byte key had 4 strings per alphabet and a 64-byte
//     signature 16;
//   - qb64 decoded without checking its lead bits had the same hole, and one
//     that checked no derivation code read a Blake3 digest (E) as an Ed25519
//     key;
//   - a value that looked like qb64 and failed was retried as raw base64.
//
// A value with many spellings is a value whose string cannot be compared,
// stored or remembered as "seen" without first decoding it, and a check that
// compares strings anywhere downstream is then a check with a way round it.
// So it is decided here, once, and every service uses this.
//
// The rules:
//
//   - qb64 is exactly its length, base64url, never padded, with the right
//     derivation code and zero lead bits. A value of qb64's length in
//     base64url is never raw base64 of the same thing, so it is read as qb64
//     or refused, never retried as something else.
//   - Raw base64 is decoded with Go's Strict mode, so each alphabet has one
//     string per value. The four alphabets stay accepted because clients
//     already send all four and services already store some; no string is
//     valid in two of them with different meanings.
//   - Line breaks are refused. Go's decoder skips CR and LF even in strict
//     mode, which is another spelling.

// Sizes and qb64 lengths of the values read here.
const (
	ed25519KeyQB64Len = 44
	ed25519SigQB64Len = 88
)

// Derivation codes read here.
const (
	// CodeEd25519 is a transferable Ed25519 verification key.
	CodeEd25519 = "D"
	// CodeEd25519N is a non-transferable Ed25519 key: an identifier that is
	// its key.
	CodeEd25519N = "B"
	// CodeEd25519Sig is an Ed25519 signature.
	CodeEd25519Sig = "0B"
)

var base64Alphabets = []*base64.Encoding{
	base64.RawURLEncoding.Strict(), base64.URLEncoding.Strict(),
	base64.RawStdEncoding.Strict(), base64.StdEncoding.Strict(),
}

// Base64 decodes s written strictly in any of the four base64 alphabets.
func Base64(s string) ([]byte, error) {
	if strings.ContainsAny(s, "\r\n") {
		return nil, fmt.Errorf("base64 with a line break in it is not read here")
	}
	for _, enc := range base64Alphabets {
		if raw, err := enc.DecodeString(s); err == nil {
			return raw, nil
		}
	}
	return nil, fmt.Errorf("not base64 in any standard alphabet, written strictly")
}

// sized is Base64 for a value of exactly size bytes.
func sized(s string, size int) ([]byte, error) {
	raw, err := Base64(s)
	if err != nil {
		return nil, err
	}
	if len(raw) != size {
		return nil, fmt.Errorf("decodes to %d bytes, not %d", len(raw), size)
	}
	return raw, nil
}

// Ed25519Key reads an Ed25519 public key in qb64 (code D or B) or as its 32
// raw bytes in base64.
func Ed25519Key(s string) (ed25519.PublicKey, error) {
	if looksQB64(s, ed25519KeyQB64Len) {
		pub, _, err := Ed25519KeyQB64(s)
		return pub, err
	}
	raw, err := sized(s, ed25519.PublicKeySize)
	if err != nil {
		return nil, fmt.Errorf("not an Ed25519 public key in qb64 or base64: %w", err)
	}
	return ed25519.PublicKey(raw), nil
}

// Ed25519KeyQB64 reads an Ed25519 public key in qb64 only, as a key event
// writes it, and returns its code: CodeEd25519 or CodeEd25519N.
func Ed25519KeyQB64(s string) (ed25519.PublicKey, string, error) {
	if !looksQB64(s, ed25519KeyQB64Len) {
		return nil, "", fmt.Errorf("an Ed25519 key in qb64 is %d characters of base64url", ed25519KeyQB64Len)
	}
	code := s[:1]
	if code != CodeEd25519 && code != CodeEd25519N {
		return nil, "", fmt.Errorf("qb64 code %q is not an Ed25519 key", code)
	}
	raw, err := unlead(s, 1)
	if err != nil {
		return nil, "", fmt.Errorf("not an Ed25519 key in canonical qb64: %w", err)
	}
	return ed25519.PublicKey(raw), code, nil
}

// Ed25519Signature reads an Ed25519 signature in qb64 (code 0B) or as its 64
// raw bytes in base64.
func Ed25519Signature(s string) ([]byte, error) {
	if looksQB64(s, ed25519SigQB64Len) {
		return Ed25519SignatureQB64(s)
	}
	raw, err := sized(s, ed25519.SignatureSize)
	if err != nil {
		return nil, fmt.Errorf("not an Ed25519 signature in qb64 or base64: %w", err)
	}
	return raw, nil
}

// Ed25519SignatureQB64 reads an unindexed Ed25519 signature in qb64 only.
func Ed25519SignatureQB64(s string) ([]byte, error) {
	if !looksQB64(s, ed25519SigQB64Len) {
		return nil, fmt.Errorf("an Ed25519 signature in qb64 is %d characters of base64url", ed25519SigQB64Len)
	}
	if s[:2] != CodeEd25519Sig {
		return nil, fmt.Errorf("qb64 code %q is not an Ed25519 signature", s[:2])
	}
	raw, err := unlead(s, 2)
	if err != nil {
		return nil, fmt.Errorf("not an Ed25519 signature in canonical qb64: %w", err)
	}
	return raw, nil
}

// unlead recovers the raw bytes behind a code of codeLen characters.
//
// A code of n characters stands in for n zero lead bytes, which align the raw
// value to base64. Each zero byte is 8 bits and each code character covers
// 6, so the code does not cover them all: the bits it leaves over sit in the
// next character, and they must be zero too. Not checking them gave every key
// 4 spellings and every signature 16, all of which verified.
func unlead(s string, codeLen int) ([]byte, error) {
	raw, err := base64.RawURLEncoding.Strict().DecodeString(strings.Repeat("A", codeLen) + s[codeLen:])
	if err != nil {
		return nil, err
	}
	for _, b := range raw[:codeLen] {
		if b != 0 {
			return nil, fmt.Errorf("its lead bits are not zero")
		}
	}
	return raw[codeLen:], nil
}

// looksQB64 reports whether s is n characters of base64url. qb64 is never
// padded, and raw base64 of a value that size never has that length unpadded,
// so a value of this shape is qb64 or nothing.
func looksQB64(s string, n int) bool {
	if len(s) != n {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return false
		}
	}
	return true
}
