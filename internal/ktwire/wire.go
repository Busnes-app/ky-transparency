// Package ktwire defines the auditing extension to the C2SP witness protocol.
package ktwire

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/Busnes-app/ky-transparency/checkpoint"
	"github.com/Busnes-app/ky-transparency/smt"
)

const MaxAdd = checkpoint.MaxNoteSize + 4096
const Batch = 256
const Catchup = 32

// Change includes both map proofs. An auditor also replays the full set of
// changed leaves; valid individual proofs alone cannot show completeness.
type Change struct {
	Leaf smt.Leaf  `json:"leaf"`
	Old  smt.Proof `json:"old"`
	New  smt.Proof `json:"new"`
}

type Epoch struct {
	Index   uint64   `json:"index"`
	Time    int64    `json:"time"`
	OldRoot smt.Hash `json:"old_root"`
	Root    smt.Hash `json:"root"`
	Changes []Change `json:"changes"`
}

func Uint(s string) (uint64, error) {
	n, err := strconv.ParseUint(s, 10, 63)
	if err != nil || strconv.FormatUint(n, 10) != s {
		return 0, errors.New("invalid decimal")
	}
	return n, nil
}

func AddRequest(old uint64, proof []smt.Hash, note string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "old %d\n", old)
	for _, h := range proof {
		b.WriteString(base64.StdEncoding.EncodeToString(h[:]))
		b.WriteByte('\n')
	}
	b.WriteByte('\n')
	b.WriteString(note)
	return b.String()
}

func ParseAddRequest(raw string) (uint64, []smt.Hash, string, error) {
	header, note, ok := strings.Cut(raw, "\n\n")
	lines := strings.Split(header, "\n")
	old, err := Uint(strings.TrimPrefix(lines[0], "old "))
	if !ok || err != nil || !strings.HasPrefix(lines[0], "old ") || len(lines) > 64 {
		return 0, nil, "", errors.New("invalid add-checkpoint header")
	}
	proof := make([]smt.Hash, 0, len(lines)-1)
	for _, line := range lines[1:] {
		h, err := base64.StdEncoding.Strict().DecodeString(line)
		if err != nil || len(h) != 32 || base64.StdEncoding.EncodeToString(h) != line {
			return 0, nil, "", errors.New("invalid consistency hash")
		}
		proof = append(proof, smt.Hash(h))
	}
	return old, proof, note, nil
}

func SignatureLine(name string, id uint32, sig []byte) string {
	return "— " + name + " " + base64.StdEncoding.EncodeToString(append([]byte{byte(id >> 24), byte(id >> 16), byte(id >> 8), byte(id)}, sig...)) + "\n"
}

func changeMessage(origin string, index, seconds uint64) []byte {
	return fmt.Appendf(nil, "ky-kt/changes-auth/v1\n%s\n%d\n%d\n", origin, index, seconds)
}

func SignChanges(r *http.Request, origin string, index uint64, name string, key ed25519.PrivateKey, now time.Time) {
	sec := uint64(now.Unix())
	sig := ed25519.Sign(key, changeMessage(origin, index, sec))
	r.Header.Set("Authorization", fmt.Sprintf("KTWitness %s %d %s", name, sec, base64.StdEncoding.EncodeToString(sig)))
}

func VerifyChanges(r *http.Request, origin string, index uint64, keys map[string]checkpoint.Verifier, now time.Time) bool {
	parts := strings.Split(r.Header.Get("Authorization"), " ")
	if len(parts) != 4 || parts[0] != "KTWitness" {
		return false
	}
	key, ok := keys[parts[1]]
	sec, err := Uint(parts[2])
	if !ok || err != nil || int64(sec) < now.Unix()-60 || int64(sec) > now.Unix()+60 {
		return false
	}
	pub := key.PublicKey()
	sig, err := base64.StdEncoding.Strict().DecodeString(parts[3])
	return err == nil && ed25519.Verify(pub[:], changeMessage(origin, index, sec), sig)
}

func HTTPS(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return nil, errors.New("expected a configured HTTPS URL")
	}
	return u, nil
}

func Client() *http.Client {
	return &http.Client{Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
}
