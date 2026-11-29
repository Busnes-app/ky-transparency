package transparency_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/Busnes-app/ky-transparency/epochlog"
	"github.com/Busnes-app/ky-transparency/smt"
)

// testdata/vectors.json is the contract every other implementation (the ky-primitives kt
// package, the browser build) must match. Regenerate only for a new format version.
var update = flag.Bool("update", false, "rewrite testdata/vectors.json")

type mapCase struct {
	Label smt.Label `json:"label"`
	Proof smt.Proof `json:"proof"`
	// Found is the leaf the proof shows for Label, or null for absence.
	Found *smt.Leaf `json:"found"`
}

type logCase struct {
	Index uint64     `json:"index,omitempty"`
	Old   uint64     `json:"old,omitempty"`
	Size  uint64     `json:"size"`
	Proof []smt.Hash `json:"proof"`
}

type vectors struct {
	Leaves      []smt.Leaf `json:"map_leaves"`
	MapRoot     smt.Hash   `json:"map_root"`
	MapProofs   []mapCase  `json:"map_proofs"`
	Cell        string     `json:"cell"`
	EpochLeaves []smt.Hash `json:"epoch_leaves"`
	LogRoots    []smt.Hash `json:"log_roots"`
	Inclusion   []logCase  `json:"inclusion"`
	Consistency []logCase  `json:"consistency"`
}

func h(s string) smt.Hash { return sha256.Sum256([]byte(s)) }

func generate(t *testing.T) vectors {
	var v vectors
	var m smt.Map
	var err error
	// Labels 0 and 1 share their first 255 bits, so their leaves sit at depth 256.
	l0 := h("label-0")
	l1 := l0
	l1[31] ^= 1
	labels := []smt.Label{l0, l1}
	for i := 2; i < 12; i++ {
		labels = append(labels, h(fmt.Sprint("label-", i)))
	}
	for i, l := range labels {
		for ver := uint64(1); ver <= uint64(1+i%3); ver++ {
			leaf := smt.Leaf{Label: l, Version: ver, Statement: h(fmt.Sprint("statement-", i, "-", ver))}
			if m, err = m.Set(leaf); err != nil {
				t.Fatal(err)
			}
			if ver == uint64(1+i%3) {
				v.Leaves = append(v.Leaves, leaf)
			}
		}
	}
	v.MapRoot = m.Root()
	queries := append([]smt.Label{}, labels[:4]...)
	l2 := l0
	l2[31] ^= 2 // shares 254 bits with l0 and l1: absence at an empty subtree, deep down
	queries = append(queries, l2, h("absent-0"), h("absent-1"), h("absent-2"))
	for _, q := range queries {
		p := m.Prove(q)
		found, err := p.Verify(v.MapRoot, q)
		if err != nil {
			t.Fatal(err)
		}
		v.MapProofs = append(v.MapProofs, mapCase{Label: q, Proof: p, Found: found})
	}

	v.Cell = "us-east-2"
	var tr epochlog.Tree
	start := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	for n := range uint64(9) {
		e, err := epochlog.EpochLeaf(v.Cell, n, h(fmt.Sprint("map-root-", n)), start.Add(time.Duration(n)*time.Minute))
		if err != nil {
			t.Fatal(err)
		}
		v.EpochLeaves = append(v.EpochLeaves, e)
		tr.Append(epochlog.LeafHash(e[:]))
		r, _ := tr.Root(n + 1)
		v.LogRoots = append(v.LogRoots, r)
	}
	for _, c := range [][2]uint64{{0, 1}, {0, 9}, {4, 9}, {8, 9}, {5, 7}} {
		p, _ := tr.InclusionProof(c[0], c[1])
		v.Inclusion = append(v.Inclusion, logCase{Index: c[0], Size: c[1], Proof: p})
	}
	for _, c := range [][2]uint64{{1, 9}, {3, 9}, {4, 9}, {4, 7}, {6, 8}} {
		p, _ := tr.ConsistencyProof(c[0], c[1])
		v.Consistency = append(v.Consistency, logCase{Old: c[0], Size: c[1], Proof: p})
	}
	return v
}

func TestVectors(t *testing.T) {
	got, err := json.MarshalIndent(generate(t), "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	got = append(got, '\n')
	const path = "testdata/vectors.json"
	if *update {
		if err := os.WriteFile(path, got, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatal("output differs from testdata/vectors.json: the format changed")
	}

	// Check the file itself, as another implementation would read it.
	var v vectors
	if err := json.Unmarshal(want, &v); err != nil {
		t.Fatal(err)
	}
	for _, c := range v.MapProofs {
		found, err := c.Proof.Verify(v.MapRoot, c.Label)
		if err != nil || (found == nil) != (c.Found == nil) || (found != nil && *found != *c.Found) {
			t.Fatalf("map proof for %s: %v %v", c.Label, found, err)
		}
	}
	for _, c := range v.Inclusion {
		leaf := epochlog.LeafHash(v.EpochLeaves[c.Index][:])
		if err := epochlog.VerifyInclusion(c.Index, c.Size, leaf, v.LogRoots[c.Size-1], c.Proof); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range v.Consistency {
		if err := epochlog.VerifyConsistency(c.Old, c.Size, v.LogRoots[c.Old-1], v.LogRoots[c.Size-1], c.Proof); err != nil {
			t.Fatal(err)
		}
	}
}
