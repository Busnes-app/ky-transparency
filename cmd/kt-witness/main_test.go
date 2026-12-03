//go:build linux

package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/ky-transparency/checkpoint"
	"github.com/Busnes-app/ky-transparency/epochlog"
	"github.com/Busnes-app/ky-transparency/policy"
	"github.com/Busnes-app/ky-transparency/smt"
)

func TestWitnessBinary(t *testing.T) {
	dir := t.TempDir()
	binary := filepath.Join(dir, "kt-witness")
	if b, err := exec.Command("go", "build", "-o", binary, ".").CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, b)
	}
	const cell, origin = "test-cell", "log.example.org/test-cell"
	pub, logKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	log, err := checkpoint.NewVerifier("log.example.org", checkpoint.LogSignature, pub)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	p := policy.Policy{Name: "initial", Released: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		Groups: []policy.Group{{Witnesses: []string{"witness.example.org"}, Threshold: 1}}}
	cfg := config{Cell: cell, Origin: origin, LogVKey: log.String(), WitnessName: "witness.example.org",
		PolicyHistory: []policy.Policy{p}}
	cfgPath, statePath := filepath.Join(dir, "config.json"), filepath.Join(dir, "state")
	writeConfig := func(c config) {
		t.Helper()
		b, err := json.Marshal(c)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(cfgPath, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	call := func(op string, r request, refuse string) string {
		t.Helper()
		cmd := exec.Command(binary, op, "-config", cfgPath, "-state", statePath)
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		if op == "cosign" {
			b, err := json.Marshal(r)
			if err != nil {
				t.Fatal(err)
			}
			cmd.Stdin = bytes.NewReader(b)
		}
		b, err := cmd.Output()
		if refuse != "" {
			if err == nil || len(b) != 0 || !strings.Contains(stderr.String(), refuse) {
				t.Fatalf("wanted refusal %q: stdout=%q stderr=%q err=%v", refuse, b, &stderr, err)
			}
		} else if err != nil || len(b) == 0 {
			t.Fatalf("wanted signature: stdout=%q stderr=%q err=%v", b, &stderr, err)
		}
		return string(b)
	}
	writeConfig(cfg)
	vkey := call("keygen", request{}, "")
	witness, err := checkpoint.ParseVerifier(strings.TrimSpace(vkey))
	if err != nil {
		t.Fatal(err)
	}
	call("keygen", request{}, "new state directory")

	sign := func(o string, size uint64, root smt.Hash, key ed25519.PrivateKey) string {
		t.Helper()
		c, err := checkpoint.New(o, size, root)
		if err != nil {
			t.Fatal(err)
		}
		line, err := c.SignLog(log.Name(), key)
		if err != nil {
			t.Fatal(err)
		}
		return c.Text() + "\n" + line
	}
	empty := sign(origin, 0, epochlog.EmptyRoot, logKey)
	makeEpoch := func(i uint64, leaves ...smt.Leaf) epoch {
		return epoch{Index: &i, Time: new(int64), Changes: leaves}
	}
	leaf := smt.Leaf{Label: smt.Label{1}, Version: 1, Statement: smt.Hash{1}}
	second := smt.Leaf{Label: leaf.Label, Version: 2, Statement: smt.Hash{2}}
	e1, e2 := makeEpoch(0, leaf), makeEpoch(1, second)

	// The log fixture builds epochs independently of the command's audit path.
	var tree epochlog.Tree
	for i, l := range []smt.Leaf{leaf, second} {
		e, err := epochlog.EpochLeaf(cell, uint64(i), l.Hash(), time.Unix(0, 0))
		if err != nil {
			t.Fatal(err)
		}
		tree.Append(epochlog.LeafHash(e[:]))
	}
	r1, _ := tree.Root(1)
	r2, _ := tree.Root(2)
	n1, n2 := sign(origin, 1, r1, logKey), sign(origin, 2, r2, logKey)
	accept := func(r request) {
		t.Helper()
		line := call("cosign", r, "")
		c, err := checkpoint.Parse([]byte(r.Checkpoint + line))
		if err != nil {
			t.Fatal(err)
		}
		ts, err := c.VerifyCosignature(witness)
		if err != nil || ts < uint64(now.Unix()) || ts > uint64(time.Now().Unix()) {
			t.Fatalf("invalid cosignature timestamp %d: %v", ts, err)
		}
	}

	t.Run("startup policy transition", func(t *testing.T) {
		unsafe := cfg
		next := p
		next.Name = "next"
		next.Groups = []policy.Group{{Witnesses: []string{"other.example.org"}, Threshold: 1}}
		unsafe.PolicyHistory = []policy.Policy{p, next}
		writeConfig(unsafe)
		call("cosign", request{Checkpoint: empty}, "unsafe policy history")
		writeConfig(cfg)
	})
	t.Run("signed origin and audit required", func(t *testing.T) {
		wrongKey := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
		call("cosign", request{Checkpoint: sign(origin, 1, r1, wrongKey), Epochs: []epoch{e1}}, "signature")
		call("cosign", request{Checkpoint: sign("other.example.org", 1, r1, logKey), Epochs: []epoch{e1}}, "origin")
		call("cosign", request{Checkpoint: n1}, "audit coverage")
		call("cosign", request{Checkpoint: n1, Epochs: []epoch{makeEpoch(1, leaf)}}, "expected epoch index")
		call("cosign", request{Checkpoint: n1, Epochs: []epoch{makeEpoch(0)}}, "consistency mismatch")
		call("cosign", request{Checkpoint: n1, Epochs: []epoch{makeEpoch(0, second)}}, "version")
		accept(request{n1, []epoch{e1}})
	})
	t.Run("fork and rollback after restart", func(t *testing.T) {
		call("cosign", request{Checkpoint: empty}, "ROLLBACK")
		call("cosign", request{Checkpoint: sign(origin, 1, smt.Hash{9}, logKey)}, "FORK")
		call("cosign", request{sign(origin, 2, smt.Hash{9}, logKey), []epoch{e2}}, "consistency mismatch")
		call("cosign", request{n2, []epoch{makeEpoch(1, leaf)}}, "version")
		call("cosign", request{n2, []epoch{makeEpoch(1, second, smt.Leaf{Label: leaf.Label, Version: 3})}}, "repeats label")
		accept(request{n2, []epoch{e2}})
		accept(request{Checkpoint: n2})
	})
	t.Run("private and exclusive state", func(t *testing.T) {
		s, err := lockStore(statePath)
		if err != nil {
			t.Fatal(err)
		}
		call("cosign", request{Checkpoint: n2}, "lock witness state")
		s.close()
		path := filepath.Join(statePath, keyFile)
		if err := os.Chmod(path, 0o644); err != nil {
			t.Fatal(err)
		}
		call("cosign", request{Checkpoint: n2}, "mode 0600")
		if err := os.Chmod(path, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(filepath.Join(statePath, stateFile)); err != nil {
			t.Fatal(err)
		}
		call("cosign", request{Checkpoint: n2}, "do not re-initialize this key")
		call("keygen", request{}, "new state directory")
	})
}
