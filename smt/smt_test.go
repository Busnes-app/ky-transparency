package smt

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"math/rand/v2"
	"slices"
	"testing"
)

func label(i int) Label { return sha256.Sum256(binary.BigEndian.AppendUint64(nil, uint64(i))) }

func leafFor(l Label, v uint64) Leaf {
	return Leaf{Label: l, Version: v, Statement: sha256.Sum256(append(l[:], byte(v)))}
}

// refRoot is the map root from its definition, over a set of leaves, independent of the
// incremental insert.
func refRoot(leaves []Leaf, d int) Hash {
	switch len(leaves) {
	case 0:
		return Empty
	case 1:
		return leaves[0].Hash()
	}
	var l, r []Leaf
	for _, x := range leaves {
		if bit(&x.Label, d) == 0 {
			l = append(l, x)
		} else {
			r = append(r, x)
		}
	}
	return NodeHash(refRoot(l, d+1), refRoot(r, d+1))
}

func build(t testing.TB, leaves []Leaf) Map {
	t.Helper()
	var m Map
	for _, l := range leaves {
		for v := uint64(1); v <= l.Version; v++ {
			var err error
			if m, err = m.Set(Leaf{Label: l.Label, Version: v, Statement: l.Statement}); err != nil {
				t.Fatal(err)
			}
		}
	}
	return m
}

func randomLeaves(rng *rand.Rand, n int) []Leaf {
	ls := make([]Leaf, n)
	for i := range ls {
		ls[i] = leafFor(label(rng.Int()), 1+rng.Uint64N(3))
	}
	return ls
}

func TestEmptyMap(t *testing.T) {
	var m Map
	if m.Root() != Empty || m.Len() != 0 {
		t.Fatal("empty map")
	}
	got, err := m.Prove(label(1)).Verify(Empty, label(1))
	if err != nil || got != nil {
		t.Fatalf("absence in empty map: %v %v", got, err)
	}
}

func TestRootMatchesDefinitionInAnyOrder(t *testing.T) {
	rng := rand.New(rand.NewPCG(1, 2))
	for _, n := range []int{1, 2, 3, 5, 17, 100, 1000} {
		leaves := randomLeaves(rng, n)
		want := refRoot(leaves, 0)
		for range 3 {
			rng.Shuffle(len(leaves), func(i, j int) { leaves[i], leaves[j] = leaves[j], leaves[i] })
			m := build(t, leaves)
			if m.Root() != want || m.Len() != n {
				t.Fatalf("n=%d: root %s, want %s", n, m.Root(), want)
			}
		}
	}
}

func TestSetIsPersistent(t *testing.T) {
	m1 := build(t, []Leaf{leafFor(label(1), 1)})
	r1 := m1.Root()
	m2, err := m1.Set(leafFor(label(2), 1))
	if err != nil {
		t.Fatal(err)
	}
	if m1.Root() != r1 || m1.Len() != 1 || m2.Len() != 2 {
		t.Fatal("Set changed the old map")
	}
	if _, ok := m1.Get(label(2)); ok {
		t.Fatal("old map sees the new label")
	}
}

func TestVersionsGoUpByOne(t *testing.T) {
	m := build(t, []Leaf{leafFor(label(1), 2)})
	for _, v := range []uint64{0, 1, 2, 4} {
		if _, err := m.Set(leafFor(label(1), v)); !errors.Is(err, ErrVersion) {
			t.Errorf("version %d over 2: %v", v, err)
		}
	}
	if _, err := m.Set(leafFor(label(9), 2)); !errors.Is(err, ErrVersion) {
		t.Errorf("new label at version 2: %v", err)
	}
	if _, err := m.Set(leafFor(label(1), 3)); err != nil {
		t.Error(err)
	}
}

func TestProofsVerify(t *testing.T) {
	rng := rand.New(rand.NewPCG(3, 4))
	for _, n := range []int{1, 2, 3, 64, 500} {
		leaves := randomLeaves(rng, n)
		m := build(t, leaves)
		root := m.Root()
		for _, l := range leaves {
			got, err := m.Prove(l.Label).Verify(root, l.Label)
			if err != nil || got == nil || *got != l {
				t.Fatalf("n=%d inclusion: %v %v", n, got, err)
			}
		}
		for range 200 {
			absent := label(rng.Int())
			got, err := m.Prove(absent).Verify(root, absent)
			if err != nil || got != nil {
				t.Fatalf("n=%d absence: %v %v", n, got, err)
			}
		}
	}
}

// Labels that differ only in their last bit put both leaves at depth 256.
func TestDeepestLeaves(t *testing.T) {
	a, b, c := label(1), label(1), label(1)
	b[31] ^= 1
	c[31] ^= 2
	m := build(t, []Leaf{leafFor(a, 1), leafFor(b, 1)})
	p := m.Prove(a)
	if p.Depth != 256 || len(p.Siblings) != 1 {
		t.Fatalf("depth %d, %d siblings", p.Depth, len(p.Siblings))
	}
	if got, err := p.Verify(m.Root(), a); err != nil || got == nil {
		t.Fatal(got, err)
	}
	// c shares 254 bits with a and b and stops at an empty subtree.
	if got, err := m.Prove(c).Verify(m.Root(), c); err != nil || got != nil {
		t.Fatal(got, err)
	}
	if m.Root() != refRoot([]Leaf{leafFor(a, 1), leafFor(b, 1)}, 0) {
		t.Fatal("root differs from definition")
	}
}

// mutations returns every single-field change to p that must not verify.
func mutations(p Proof) map[string]Proof {
	out := map[string]Proof{}
	clone := func() Proof {
		q := p
		q.Siblings = slices.Clone(p.Siblings)
		if p.Leaf != nil {
			l := *p.Leaf
			q.Leaf = &l
		}
		return q
	}
	for i := range p.Siblings {
		q := clone()
		q.Siblings[i][i%32] ^= 1
		out[fmt.Sprint("sibling flip ", i)] = q
		q = clone()
		q.Siblings = slices.Delete(q.Siblings, i, i+1)
		out[fmt.Sprint("sibling dropped ", i)] = q
	}
	for d := range min(p.Depth+8, 256) {
		q := clone()
		q.Bitmap[d/8] ^= 0x80 >> (d % 8)
		out[fmt.Sprint("bitmap flip ", d)] = q
	}
	for _, dd := range []int{-1, 1} {
		q := clone()
		q.Depth += dd
		out[fmt.Sprint("depth ", dd)] = q
	}
	q := clone()
	q.Siblings = append(q.Siblings, Empty)
	out["extra sibling"] = q
	// An unused sibling slipped in front, with a bitmap bit past the depth to count it.
	if p.Depth < 256 {
		q = clone()
		q.Siblings = append([]Hash{label(99)}, q.Siblings...)
		q.Bitmap[p.Depth/8] |= 0x80 >> (p.Depth % 8)
		out["bit past depth"] = q
	}
	if p.Leaf != nil {
		q = clone()
		q.Leaf.Version++
		out["version"] = q
		q = clone()
		q.Leaf.Statement[0] ^= 1
		out["statement"] = q
		q = clone()
		q.Leaf.Label[31] ^= 1
		out["leaf label"] = q
		q = clone()
		q.Leaf = nil
		out["leaf dropped"] = q
	} else {
		q = clone()
		q.Leaf = &Leaf{Label: label(98), Version: 1}
		out["leaf added"] = q
	}
	return out
}

func TestForgedProofsFail(t *testing.T) {
	rng := rand.New(rand.NewPCG(5, 6))
	leaves := randomLeaves(rng, 300)
	m := build(t, leaves)
	root := m.Root()
	check := func(l Label) {
		for name, q := range mutations(m.Prove(l)) {
			if got, err := q.Verify(root, l); err == nil {
				t.Errorf("%s: forged proof for %s verified as %v", name, l, got)
			}
		}
		other := root
		other[0] ^= 1
		if _, err := m.Prove(l).Verify(other, l); err == nil {
			t.Error("verified against another root")
		}
	}
	for _, l := range leaves[:50] {
		check(l.Label)
	}
	for i := range 50 {
		check(label(-1 - i)) // absent
	}
}

func TestProofIsForItsLabel(t *testing.T) {
	m := build(t, randomLeaves(rand.New(rand.NewPCG(7, 8)), 100))
	a := m.Prove(label(5))
	// An inclusion proof for one label never shows another label's leaf as its own.
	for i := range 100 {
		l := label(1000 + i)
		if got, _ := a.Verify(m.Root(), l); got != nil {
			t.Fatalf("proof for one label returned a leaf for %s", l)
		}
	}
	// Inclusion of x can't be turned into absence of x in the same root.
	x := m.Prove(leafLabel(m))
	x.Leaf = nil
	if _, err := x.Verify(m.Root(), leafLabel(m)); err == nil {
		t.Fatal("absence of an included label verified")
	}
}

func leafLabel(m Map) Label {
	n := m.root
	for n.leaf == nil {
		if n.left != nil {
			n = n.left
		} else {
			n = n.right
		}
	}
	return n.leaf.Label
}

// A log that builds a tree by hand must not get a leaf accepted off its own path, or a
// terminal beside an empty sibling. Both checks only matter for trees Set never builds.
func TestNonCanonicalTreesRefused(t *testing.T) {
	var a, b, x Label // a and b start with bit 0; x starts with bit 1
	a[0], b[0], x[0] = 0x00, 0x01, 0x80
	la, lb := leafFor(a, 1), leafFor(b, 1)

	// Leaf a placed on the right, where only labels starting with 1 belong, to show x absent.
	root := NodeHash(lb.Hash(), la.Hash())
	p := Proof{Depth: 1, Siblings: []Hash{lb.Hash()}, Leaf: &la}
	p.Bitmap[0] = 0x80
	if _, err := p.Verify(root, x); err == nil {
		t.Error("leaf off its path accepted as absence")
	}

	// a alone, one level down beside an empty subtree: the canonical root is a's leaf.
	root = NodeHash(la.Hash(), Empty)
	p = Proof{Depth: 1, Leaf: &la}
	if _, err := p.Verify(root, a); err == nil {
		t.Error("leaf beside an empty sibling accepted")
	}
	p = Proof{Depth: 1}
	if _, err := p.Verify(NodeHash(Empty, Empty), x); err == nil {
		t.Error("empty beside an empty sibling accepted")
	}
}

func FuzzVerifyNeverPanics(f *testing.F) {
	m := build(f, randomLeaves(rand.New(rand.NewPCG(9, 10)), 20))
	p := m.Prove(label(3))
	f.Add(p.Depth, p.Bitmap[:], 3, true)
	f.Fuzz(func(t *testing.T, depth int, bitmap []byte, nsib int, withLeaf bool) {
		var q Proof
		q.Depth = depth
		copy(q.Bitmap[:], bitmap)
		q.Siblings = make([]Hash, uint(nsib)%300)
		if withLeaf {
			q.Leaf = &Leaf{Label: label(3)}
		}
		_, _ = q.Verify(m.Root(), label(3))
	})
}

func TestDepthOutOfRangeRefused(t *testing.T) {
	l := leafFor(label(1), 1)
	root := l.Hash() // a map holding only l
	for _, d := range []int{-1, -8, 257, 1 << 20} {
		p := Proof{Depth: d, Leaf: &l}
		if got, err := p.Verify(root, l.Label); err == nil {
			t.Errorf("depth %d verified as %v", d, got)
		}
	}
}
