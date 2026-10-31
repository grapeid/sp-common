package sign

import (
	"crypto/ed25519"
	"encoding/json"
	"fmt"

	"github.com/LF-Decentralized-Trust-labs/identity-bot/identity-agent-core/relayproto"
	"github.com/grapeid/sp-common/decode"
)

// Proving a request came from the identifier it claims.
//
// Every service-provider request is signed over one form, set by the Identity
// Agent's ADR-049 and implemented once, in relayproto.CanonicalBody: the
// request's fields as a JSON object, every field a string of printable ASCII,
// keys sorted, no whitespace, no HTML escaping, the signature field left out.
// This package does not keep its own copy of that form. A second copy is how
// three implementations came to disagree about an ampersand.

// CanonicalBody returns the bytes a request is signed over. v is a struct or a
// map whose fields are all strings; a number, a list or a nested object is
// refused rather than signed in a spelling another implementation would not
// reproduce, so a request carries counts and lists as strings.
func CanonicalBody(v interface{}) ([]byte, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	var fields map[string]interface{}
	if err := json.Unmarshal(raw, &fields); err != nil {
		return nil, fmt.Errorf("a signed request is a JSON object: %w", err)
	}
	return relayproto.CanonicalBody(fields)
}

// VerifyEd25519 checks a signature over the canonical body.
//
// The key is qb64 or raw base64, the signature likewise, each read by the one
// strict decoder in package decode: a key or a signature has one string per
// spelling, so a service comparing them as strings is not comparing one value
// written several ways.
func VerifyEd25519(publicKeyB64, signatureB64 string, body []byte) error {
	pub, err := decode.Ed25519Key(publicKeyB64)
	if err != nil {
		return fmt.Errorf("public key: %w", err)
	}
	sig, err := decode.Ed25519Signature(signatureB64)
	if err != nil {
		return fmt.Errorf("signature: %w", err)
	}
	if !ed25519.Verify(pub, body, sig) {
		return fmt.Errorf("signature does not verify")
	}
	return nil
}
