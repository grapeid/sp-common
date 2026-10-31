package sign

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/grapeid/sp-common/decode"
)

// The identifier is the verifying key as a non-transferable identifier, so a
// verifier needs nothing else to check what the service signed.
func TestAServiceIsNamedByItsVerifyingKey(t *testing.T) {
	id, err := LoadOrCreateIdentity(filepath.Join(t.TempDir(), "id", "service_identity.json"))
	if err != nil {
		t.Fatal(err)
	}
	pub, code, err := decode.Ed25519KeyQB64(id.AID)
	if err != nil || code != decode.CodeEd25519N {
		t.Fatalf("identifier %q is not a non-transferable Ed25519 identifier: %v", id.AID, err)
	}
	if !pub.Equal(id.PublicKey) {
		t.Fatal("the identifier names a different key from the one that signs")
	}
}

// Loading again gives the same key: a service that changes its key
// invalidates everything it signed.
func TestAServiceKeepsItsKeyAcrossRestarts(t *testing.T) {
	path := filepath.Join(t.TempDir(), "service_identity.json")
	first, err := LoadOrCreateIdentity(path)
	if err != nil {
		t.Fatal(err)
	}
	again, err := LoadOrCreateIdentity(path)
	if err != nil {
		t.Fatal(err)
	}
	if !again.PublicKey.Equal(first.PublicKey) || again.AID != first.AID {
		t.Fatal("the identity changed on a second load")
	}
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("the identity file is not private to its owner: %v %v", info.Mode(), err)
	}
}

// A file from before the identifier was fixed keeps its key and reports the
// identifier that key really has. The file is never trusted to name the key.
func TestAnOldIdentityFileKeepsItsKeyAndReportsItsRealIdentifier(t *testing.T) {
	path := filepath.Join(t.TempDir(), "brr_identity.json")
	pub, priv, _ := ed25519.GenerateKey(nil)
	old, _ := json.Marshal(map[string]string{
		"aid":              "E" + base64.RawURLEncoding.EncodeToString(pub)[:43],
		"public_key_b64":   base64.StdEncoding.EncodeToString(pub),
		"private_seed_b64": base64.StdEncoding.EncodeToString(priv.Seed()),
	})
	if err := os.WriteFile(path, old, 0o600); err != nil {
		t.Fatal(err)
	}
	id, err := LoadOrCreateIdentity(path)
	if err != nil {
		t.Fatal(err)
	}
	if !id.PublicKey.Equal(pub) {
		t.Fatal("the stored key was not kept")
	}
	if got, code, err := decode.Ed25519KeyQB64(id.AID); err != nil || code != decode.CodeEd25519N || !got.Equal(pub) {
		t.Fatalf("reported %q, not the key's identifier", id.AID)
	}
}

// An identity file that exists and cannot be read is an error, and is left
// exactly as it was. Both copies this replaces generated a new key and wrote
// it over the file, which silently invalidated everything the service had
// ever signed.
func TestAnUnreadableIdentityIsRefusedAndNotReplaced(t *testing.T) {
	for name, content := range map[string]string{
		"not JSON":          `{"private_seed_b64": `,
		"no seed":           `{"aid":"Bx","public_key_b64":"` + base64.StdEncoding.EncodeToString(make([]byte, 32)) + `"}`,
		"short seed":        `{"private_seed_b64":"` + base64.StdEncoding.EncodeToString(make([]byte, 16)) + `"}`,
		"seed not b64":      `{"private_seed_b64":"not base64 at all!"}`,
		"seed a byte short": `{"private_seed_b64":"` + base64.StdEncoding.EncodeToString(make([]byte, 31)) + `"}`,
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "service_identity.json")
			if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := LoadOrCreateIdentity(path); err == nil {
				t.Fatal("an unreadable identity file was accepted")
			}
			after, _ := os.ReadFile(path)
			if !bytes.Equal(after, []byte(content)) {
				t.Fatal("the identity file was written over")
			}
		})
	}
}

// What the service signs verifies against its identifier alone, in both
// spellings it signs in.
func TestWhatAServiceSignsVerifiesAgainstItsIdentifier(t *testing.T) {
	id, err := LoadOrCreateIdentity(filepath.Join(t.TempDir(), "service_identity.json"))
	if err != nil {
		t.Fatal(err)
	}
	payload := []byte("EEventSAID0123456789ABCDEFGHIJKLMNOPQRSTUVW")
	for name, sig := range map[string]string{"raw": id.Sign(payload), "qb64": id.CESRSignature(payload)} {
		if err := VerifyEd25519(id.AID, sig, payload); err != nil {
			t.Errorf("%s signature does not verify against the identifier: %v", name, err)
		}
		if err := VerifyEd25519(id.AID, sig, []byte("something else")); err == nil {
			t.Errorf("%s signature verifies for a payload it was not made over", name)
		}
	}
	if q := id.CESRSignature(payload); len(q) != 88 || q[:2] != decode.CodeEd25519Sig {
		t.Fatalf("qb64 signature is %q, want 88 characters under 0B", q)
	}
}

// A new identity file is written whole and leaves nothing beside it, and an
// existing one is never written over even when it appears between the check
// and the write.
func TestANewIdentityIsWrittenWholeAndNeverOverAnother(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "service_identity.json")
	if _, err := LoadOrCreateIdentity(path); err != nil {
		t.Fatal(err)
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 1 {
		t.Fatalf("creating the identity left %d files, want 1", len(entries))
	}
	before, _ := os.ReadFile(path)
	if err := writeNewFile(path, []byte("another key")); err == nil {
		t.Fatal("a new identity was written over an existing one")
	}
	after, _ := os.ReadFile(path)
	if !bytes.Equal(before, after) {
		t.Fatal("the existing identity file changed")
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 1 {
		t.Fatalf("a refused write left %d files, want 1", len(entries))
	}
}
