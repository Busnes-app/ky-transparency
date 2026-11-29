package checkpoint

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
)

// New constructs an unsigned checkpoint with no extension lines.
func New(origin string, size uint64, root [32]byte) (Checkpoint, error) {
	if len(origin) > 255 || !validName(origin) {
		return Checkpoint{}, errors.New("checkpoint: invalid origin")
	}
	return Checkpoint{origin: origin, size: size, root: root,
		text: fmt.Sprintf("%s\n%d\n%s\n", origin, size, base64.StdEncoding.EncodeToString(root[:]))}, nil
}

// SignLog returns a C2SP Ed25519 log signature line, including its trailing LF.
func (c Checkpoint) SignLog(name string, key ed25519.PrivateKey) (string, error) {
	return c.signLine(name, LogSignature, key, []byte(c.text), nil)
}

// Cosign returns a C2SP Ed25519 cosignature line, including its trailing LF.
// Callers must enforce audit and consistency before using this wire primitive.
func (c Checkpoint) Cosign(name string, key ed25519.PrivateKey, timestamp uint64) (string, error) {
	return c.signLine(name, WitnessSignature, key, c.cosignatureText(timestamp), binary.BigEndian.AppendUint64(nil, timestamp))
}

func (c Checkpoint) signLine(name string, typ byte, key ed25519.PrivateKey, msg, prefix []byte) (string, error) {
	if c.text == "" || len(key) != ed25519.PrivateKeySize {
		return "", errors.New("checkpoint: missing checkpoint text or invalid signing key")
	}
	v, err := NewVerifier(name, typ, key.Public().(ed25519.PublicKey))
	if err != nil {
		return "", err
	}
	sig := binary.BigEndian.AppendUint32(nil, v.ID())
	sig = append(sig, prefix...)
	sig = append(sig, ed25519.Sign(key, msg)...)
	return "— " + name + " " + base64.StdEncoding.EncodeToString(sig) + "\n", nil
}
