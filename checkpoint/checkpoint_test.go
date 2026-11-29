package checkpoint_test

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"strings"
	"testing"

	"github.com/Busnes-app/ky-transparency/checkpoint"
)

// Independently generated using openssl pkeyutl -sign -rawin on the C2SP
// messages, with seed bytes 0..31 for the log and 32..63 for the witness.
const (
	body        = "example.com/log\n7\nAAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=\nextension: valid UTF-8 ☃\n"
	logVKey     = "example.com/log+d455c521+AQOhB7/zzhC+HXDdGOdLwJln5NYwm6UNXx3chmQSVTG4"
	logLine     = "— example.com/log 1FXFIZFCW9QQVfY9r4ybatjRHb2HbAjXfcQ760E0oSAkxcYcWSbdEKVXgTCYXiHiNNfTOG0NWJ4AlyQsFn+XpuZd3w0=\n"
	witnessVKey = "witness.example.org+0ea12664+BCmsuuFBvMrwsi4alNNNC8c2HlJtC/4SyJeUvJMilm3X"
	witnessLine = "— witness.example.org DqEmZAAAAABkGFDLQTgtP8T2na1h1OGBZZ8KGjhMhfU9AYjfLCqXeiW+i7WrI/E3C1AgmStWsWcuEy/WJY6Ejy90NxRso7Fc6SLDCg==\n"
	note        = body + "\n" + logLine + witnessLine
	timestamp   = 1679315147
)

func parse(t *testing.T, note string) checkpoint.Checkpoint {
	t.Helper()
	c, err := checkpoint.Parse([]byte(note))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func verifier(t *testing.T, s string) checkpoint.Verifier {
	t.Helper()
	v, err := checkpoint.ParseVerifier(s)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func TestC2SP(t *testing.T) {
	c := parse(t, note)
	var root [32]byte
	for i := range root {
		root[i] = byte(i)
	}
	if c.Text() != body || c.Origin() != "example.com/log" || c.Size() != 7 || c.Root() != root {
		t.Fatal("wrong checkpoint header or signing bytes")
	}
	log, witness := verifier(t, logVKey), verifier(t, witnessVKey)
	if log.ID() != 0xd455c521 || witness.ID() != 0x0ea12664 || log.String() != logVKey || witness.String() != witnessVKey {
		t.Fatal("wrong verifier key ID or wire encoding")
	}
	if err := c.VerifyLog(log); err != nil {
		t.Fatal(err)
	}
	if ts, err := c.VerifyCosignature(witness); ts != timestamp || err != nil {
		t.Fatalf("wrong cosignature: %d, %v", ts, err)
	}
	var seeds [64]byte
	for i := range seeds {
		seeds[i] = byte(i)
	}
	if line, err := c.SignLog(log.Name(), ed25519.NewKeyFromSeed(seeds[:32])); line != logLine || err != nil {
		t.Fatalf("wrong OpenSSL log signature: %q, %v", line, err)
	}
	if line, err := c.Cosign(witness.Name(), ed25519.NewKeyFromSeed(seeds[32:]), timestamp); line != witnessLine || err != nil {
		t.Fatalf("wrong OpenSSL cosignature: %q, %v", line, err)
	}
	if err := c.VerifyLog(witness); !errors.Is(err, checkpoint.ErrInvalidSignature) {
		t.Fatalf("witness signature accepted as log signature: %v", err)
	}
	if _, err := c.VerifyCosignature(log); !errors.Is(err, checkpoint.ErrInvalidSignature) {
		t.Fatalf("log signature accepted as witness cosignature: %v", err)
	}
}

func TestSignedBytesAndPinnedSelectors(t *testing.T) {
	log, witness := verifier(t, logVKey), verifier(t, witnessVKey)
	for _, mod := range []string{
		strings.Replace(note, "log\n", "other\n", 1),
		strings.Replace(note, "\n7\n", "\n8\n", 1),
		strings.Replace(note, "AAECAw", "BAECAw", 1),
		strings.Replace(note, "UTF-8", "utf8", 1),
	} {
		c := parse(t, mod)
		if err := c.VerifyLog(log); !errors.Is(err, checkpoint.ErrInvalidSignature) {
			t.Fatalf("changed log text: %v", err)
		}
		if _, err := c.VerifyCosignature(witness); !errors.Is(err, checkpoint.ErrInvalidSignature) {
			t.Fatalf("changed cosigned text: %v", err)
		}
	}
	c := parse(t, strings.Replace(note, "GFDL", "GFDM", 1)) // timestamp only
	if _, err := c.VerifyCosignature(witness); !errors.Is(err, checkpoint.ErrInvalidSignature) {
		t.Fatalf("changed timestamp: %v", err)
	}
	c = parse(t, strings.Replace(note, "— example.com/log ", "— other.example/log ", 1))
	if err := c.VerifyLog(log); !errors.Is(err, checkpoint.ErrMissingSignature) {
		t.Fatalf("wrong name: %v", err)
	}
	c = parse(t, strings.Replace(note, "1FXF", "2FXF", 1))
	if err := c.VerifyLog(log); !errors.Is(err, checkpoint.ErrMissingSignature) {
		t.Fatalf("wrong key ID: %v", err)
	}

	// A different algorithm may use the same name; preserve its opaque payload
	// for the client's separate hybrid verification. Callers can't mutate it.
	const otherID = uint32(0x01020304)
	extra := "— example.com/log " + base64.StdEncoding.EncodeToString([]byte{1, 2, 3, 4, 42}) + "\n"
	c = parse(t, note+extra)
	for range 2 {
		sig, ok := c.Signature(log.Name(), otherID)
		if !ok || len(sig) != 1 || sig[0] != 42 {
			t.Fatalf("wrong opaque signature: %v, %v", sig, ok)
		}
		sig[0]++
	}
	if err := c.VerifyLog(log); err != nil {
		t.Fatal(err)
	}
}

func TestRejectNoncanonicalEncoding(t *testing.T) {
	for _, bad := range []string{
		"", strings.TrimSuffix(note, "\n"), body + "\n", note + logLine,
		strings.Replace(note, "\n7\n", "\n07\n", 1),
		strings.Replace(note, "\n7\n", "\n18446744073709551616\n", 1),
		strings.Replace(note, "example.com/log", "example.com/log x", 1),
		strings.Replace(note, "example.com/log", "example.com/log+x", 1),
		strings.Replace(note, "\n", "\r\n", 1),
		strings.Replace(note, "\n\n", "\n\n\n", 1),
		strings.Replace(note, "h8=", "h9=", 1), // nonzero base64 padding bits
		strings.Replace(note, "SLDCg==", "SLDCh==", 1),
		strings.Replace(note, "—", "-", 1),
		strings.Replace(note, "☃", "\xff", 1),
		strings.Repeat("x", checkpoint.MaxNoteSize+1) + note,
	} {
		if _, err := checkpoint.Parse([]byte(bad)); err == nil {
			t.Fatalf("accepted malformed checkpoint (length %d, prefix %.70q)", len(bad), bad)
		}
	}
	for _, bad := range []string{
		strings.Replace(logVKey, "d455", "e455", 1),
		strings.Replace(logVKey, "d455", "D455", 1),
		strings.Replace(logVKey, "AQOh", "AgOh", 1),
		logVKey + "\n",
	} {
		if _, err := checkpoint.ParseVerifier(bad); err == nil {
			t.Fatalf("accepted malformed vkey %q", bad)
		}
	}
}
