// Package checkpoint implements C2SP transparency log checkpoints with Ed25519
// log signatures (signed-note) and Ed25519 witness signatures (tlog-cosignature v1).
// Other signature types are opaque; parse does not authenticate anything.
package checkpoint

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	// LogSignature and WitnessSignature are the C2SP signature type bytes.
	LogSignature     byte = 0x01
	WitnessSignature byte = 0x04
	// MaxNoteSize admits at least 16 signatures even with ~5 KiB PQ signatures.
	MaxNoteSize = 128 << 10
)

var (
	ErrMissingSignature = errors.New("checkpoint: missing pinned signature")
	ErrInvalidSignature = errors.New("checkpoint: invalid pinned signature")
)

type signerID struct {
	name string
	id   uint32
}

// Checkpoint is a parsed tree head with the original note text and signatures.
// Use it only after verifying the signatures and origin required by the caller.
type Checkpoint struct {
	origin string
	size   uint64
	root   [32]byte
	text   string
	sigs   map[signerID][]byte
}

func (c Checkpoint) Origin() string { return c.origin }
func (c Checkpoint) Size() uint64   { return c.size }
func (c Checkpoint) Root() [32]byte { return c.root }

// Text is the signed note text, including its final LF, excluding the blank
// separator and signatures. It includes any opaque extension lines verbatim.
func (c Checkpoint) Text() string { return c.text }

// Signature returns a copy of the signature payload without the 4-byte key ID.
func (c Checkpoint) Signature(name string, id uint32) ([]byte, bool) {
	sig, ok := c.sigs[signerID{name, id}]
	return bytes.Clone(sig), ok
}

// Parse reads a canonical C2SP checkpoint signed note, without verifying it.
func Parse(note []byte) (Checkpoint, error) {
	if len(note) > MaxNoteSize || !utf8.Valid(note) || !bytes.HasSuffix(note, []byte("\n")) {
		return Checkpoint{}, errors.New("checkpoint: invalid note encoding or length")
	}
	for _, b := range note {
		if b < ' ' && b != '\n' {
			return Checkpoint{}, errors.New("checkpoint: control character in note")
		}
	}
	text, signatures, ok := strings.Cut(string(note[:len(note)-1]), "\n\n")
	if !ok {
		return Checkpoint{}, errors.New("checkpoint: missing signature separator")
	}
	lines := strings.SplitN(text, "\n", 4)
	if len(lines) < 3 || len(lines[0]) > 255 || !validName(lines[0]) {
		return Checkpoint{}, errors.New("checkpoint: invalid note text")
	}
	size, err := strconv.ParseUint(lines[1], 10, 64)
	if err != nil || strconv.FormatUint(size, 10) != lines[1] {
		return Checkpoint{}, errors.New("checkpoint: invalid tree size")
	}
	root, err := base64.StdEncoding.Strict().DecodeString(lines[2])
	if err != nil || len(root) != sha256.Size {
		return Checkpoint{}, errors.New("checkpoint: invalid tree root")
	}
	c := Checkpoint{origin: lines[0], size: size, root: [32]byte(root), text: text + "\n", sigs: make(map[signerID][]byte)}
	for line := range strings.SplitSeq(signatures, "\n") {
		body, prefixed := strings.CutPrefix(line, "— ")
		name, encoded, separated := strings.Cut(body, " ")
		if !prefixed || !separated || !validName(name) {
			return Checkpoint{}, errors.New("checkpoint: invalid signature line")
		}
		sig, err := base64.StdEncoding.Strict().DecodeString(encoded)
		if err != nil || len(sig) <= 4 {
			return Checkpoint{}, errors.New("checkpoint: invalid signature encoding")
		}
		id := signerID{name, binary.BigEndian.Uint32(sig[:4])}
		if _, exists := c.sigs[id]; exists {
			return Checkpoint{}, errors.New("checkpoint: duplicate signer name and key ID")
		}
		c.sigs[id] = sig[4:]
	}
	return c, nil
}

func validName(name string) bool {
	return len(name) > 0 && utf8.ValidString(name) &&
		strings.IndexFunc(name, func(r rune) bool { return r < ' ' || r == '+' || unicode.IsSpace(r) }) == -1
}

// KeyID is the C2SP key ID for a name, signature type, and encoded public key.
// It is a routing hint, never a substitute for pinning the full public key.
func KeyID(name string, signatureType byte, publicKey []byte) uint32 {
	b := append([]byte(name), '\n', signatureType)
	sum := sha256.Sum256(append(b, publicKey...))
	return binary.BigEndian.Uint32(sum[:4])
}

// Verifier is a pinned Ed25519 log or witness key.
type Verifier struct {
	signerID
	typ byte
	key [ed25519.PublicKeySize]byte
}

func (v Verifier) Name() string                           { return v.name }
func (v Verifier) ID() uint32                             { return v.id }
func (v Verifier) Type() byte                             { return v.typ }
func (v Verifier) PublicKey() [ed25519.PublicKeySize]byte { return v.key }

// NewVerifier pins a public key for the specified signature type.
func NewVerifier(name string, signatureType byte, publicKey ed25519.PublicKey) (Verifier, error) {
	if !validName(name) || (signatureType == WitnessSignature && len(name) > 255) || len(publicKey) != ed25519.PublicKeySize {
		return Verifier{}, errors.New("checkpoint: invalid verifier key")
	}
	if signatureType != LogSignature && signatureType != WitnessSignature {
		return Verifier{}, errors.New("checkpoint: invalid verifier key")
	}
	return Verifier{signerID{name, KeyID(name, signatureType, publicKey)}, signatureType, [ed25519.PublicKeySize]byte(publicKey)}, nil
}

// ParseVerifier parses a C2SP vkey of type 0x01 or 0x04 and checks its key ID.
func ParseVerifier(vkey string) (Verifier, error) {
	parts := strings.SplitN(vkey, "+", 3)
	if len(parts) != 3 || len(parts[1]) != 8 || len(parts[2]) != base64.StdEncoding.EncodedLen(1+ed25519.PublicKeySize) {
		return Verifier{}, errors.New("checkpoint: invalid vkey encoding")
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(parts[2])
	if err != nil || len(raw) != 1+ed25519.PublicKeySize {
		return Verifier{}, errors.New("checkpoint: invalid vkey encoding")
	}
	v, err := NewVerifier(parts[0], raw[0], raw[1:])
	if err != nil {
		return Verifier{}, err
	}
	if v.String() != vkey {
		return Verifier{}, errors.New("checkpoint: wrong key ID or noncanonical vkey")
	}
	return v, nil
}

func (v Verifier) String() string {
	var id [4]byte
	binary.BigEndian.PutUint32(id[:], v.id)
	return v.name + "+" + hex.EncodeToString(id[:]) + "+" + base64.StdEncoding.EncodeToString(append([]byte{v.typ}, v.key[:]...))
}

// VerifyLog verifies a pinned Ed25519 log signature. The caller must also check
// Origin against its pinned log origin; C2SP key names need not equal origins.
func (c Checkpoint) VerifyLog(v Verifier) error {
	sig, ok := c.sigs[v.signerID]
	if v.typ != LogSignature {
		return ErrInvalidSignature
	}
	if !ok {
		return ErrMissingSignature
	}
	if !ed25519.Verify(v.key[:], []byte(c.text), sig) {
		return ErrInvalidSignature
	}
	return nil
}

// VerifyCosignature verifies a pinned Ed25519 cosignature and returns the exact
// POSIX seconds on the wire. The caller is responsible for freshness and for
// checking the unsigned timestamp's range before conversion to a signed time.
func (c Checkpoint) VerifyCosignature(v Verifier) (uint64, error) {
	sig, ok := c.sigs[v.signerID]
	if v.typ != WitnessSignature {
		return 0, ErrInvalidSignature
	}
	if !ok {
		return 0, ErrMissingSignature
	}
	if len(sig) != 8+ed25519.SignatureSize {
		return 0, ErrInvalidSignature
	}
	ts := binary.BigEndian.Uint64(sig[:8])
	if !ed25519.Verify(v.key[:], c.cosignatureText(ts), sig[8:]) {
		return 0, ErrInvalidSignature
	}
	return ts, nil
}

func (c Checkpoint) cosignatureText(timestamp uint64) []byte {
	return []byte("cosignature/v1\ntime " + strconv.FormatUint(timestamp, 10) + "\n" + c.text)
}
