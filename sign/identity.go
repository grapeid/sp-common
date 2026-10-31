package sign

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	keri "github.com/grapeid/keri-go"
	"github.com/grapeid/sp-common/decode"
)

// A service's own signing identity.
//
// A service provider signs what it says, a proof or a receipt, with one
// Ed25519 key, and names itself by the non-transferable identifier that IS
// that key (code B). A verifier holding something it signed then needs
// nothing else to check it: the identifier written beside the signature is
// already the key.
//
// The identifier is derived from the key every time the identity is loaded,
// never read from the file, so a file cannot name a key it does not hold. A
// file written by an earlier version, naming a made-up identifier ("E" and the
// key's base64url, which claims to be a Blake3 digest and is not one), keeps
// its key and reports the identifier that key really has.
//
// Each service used to keep its own copy of this, and the copies drifted: one
// regenerated its key when the file named no public key, the other when its
// seed was unreadable, and both then wrote a new key over the old file. A
// service that changes its key invalidates everything it ever signed, so an
// identity file that exists and cannot be read is now an error, and nothing
// here ever writes over one.

// Identity is a service's signing key and the identifier that names it.
type Identity struct {
	// AID is the non-transferable identifier (code B) that is PublicKey.
	AID        string
	PublicKey  ed25519.PublicKey
	PrivateKey ed25519.PrivateKey
}

// identityFile is the identity as stored. Only the seed is read back; the
// public key and identifier are written for a person reading the file.
type identityFile struct {
	AID            string `json:"aid"`
	PublicKeyB64   string `json:"public_key_b64"`
	PrivateSeedB64 string `json:"private_seed_b64"`
}

// LoadOrCreateIdentity loads the identity kept at path, or creates one there
// if no file exists. A file that exists and does not hold a 32-byte seed is
// refused, never replaced.
func LoadOrCreateIdentity(path string) (*Identity, error) {
	b, err := os.ReadFile(path)
	switch {
	case err == nil:
		return readIdentity(path, b)
	case !errors.Is(err, fs.ErrNotExist):
		return nil, fmt.Errorf("reading the service identity at %s: %w", path, err)
	}

	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, err
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	id, err := identityFromKey(priv)
	if err != nil {
		return nil, err
	}
	out, err := json.MarshalIndent(identityFile{
		AID:            id.AID,
		PublicKeyB64:   base64.StdEncoding.EncodeToString(id.PublicKey),
		PrivateSeedB64: base64.StdEncoding.EncodeToString(priv.Seed()),
	}, "", "  ")
	if err != nil {
		return nil, err
	}
	// O_EXCL: if another process created the file since it was found
	// missing, this fails rather than writing a second key over the first.
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, fmt.Errorf("creating the service identity at %s: %w", path, err)
	}
	if _, err := f.Write(out); err != nil {
		f.Close()
		return nil, err
	}
	if err := f.Close(); err != nil {
		return nil, err
	}
	return id, nil
}

func readIdentity(path string, b []byte) (*Identity, error) {
	var stored identityFile
	if err := json.Unmarshal(b, &stored); err != nil {
		return nil, fmt.Errorf("the service identity at %s is not readable, and is left as it is: %w", path, err)
	}
	seed, err := decode.Base64(stored.PrivateSeedB64)
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, fmt.Errorf("the service identity at %s holds no %d-byte seed, and is left as it is "+
			"rather than replaced: a new key would invalidate everything this service has signed",
			path, ed25519.SeedSize)
	}
	return identityFromKey(ed25519.NewKeyFromSeed(seed))
}

func identityFromKey(priv ed25519.PrivateKey) (*Identity, error) {
	pub := priv.Public().(ed25519.PublicKey)
	aid, err := keri.MatterQB64(keri.CodeEd25519N, pub)
	if err != nil {
		return nil, err
	}
	return &Identity{AID: aid, PublicKey: pub, PrivateKey: priv}, nil
}

// Sign signs payload and returns the signature as raw base64url.
func (id *Identity) Sign(payload []byte) string {
	return base64.RawURLEncoding.EncodeToString(ed25519.Sign(id.PrivateKey, payload))
}

// CESRSignature signs payload and returns the signature in qb64 (code 0B), as
// a KERI receipt carries it.
func (id *Identity) CESRSignature(payload []byte) string {
	// MatterQB64 fails only for an empty code or a value too short for its
	// code, and a 64-byte signature under 0B is neither.
	qb64, err := keri.MatterQB64(keri.CodeEd25519Sig, ed25519.Sign(id.PrivateKey, payload))
	if err != nil {
		panic("sign: encoding an Ed25519 signature: " + err.Error())
	}
	return qb64
}
