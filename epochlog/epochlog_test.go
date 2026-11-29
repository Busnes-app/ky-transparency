package epochlog

import (
	"encoding/hex"
	"fmt"
	"slices"
	"testing"
	"time"
)

// The leaves and roots of the RFC 6962 reference tree used by Certificate Transparency's
// test suites. Proof generation was also checked against golang.org/x/mod/sumdb/tlog for
// every size up to 130 when this was written (outside this module, to keep it
// dependency-free).
var ctLeaves = []string{"", "00", "10", "2021", "3031", "40414243", "5051525354555657",
	"606162636465666768696a6b6c6d6e6f"}

var ctRoots = []string{
	"6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d",
	"fac54203e7cc696cf0dfcb42c92a1d9dbaf70ad9e621f4bd8d98662f00e3c125",
	"aeb6bcfe274b70a14fb067a5e5578264db0fa9b51af5e0ba159158f329e06e77",
	"d37ee418976dd95753c1c73862b9398fa2a2cf9b4ff0fdfe8b30cd95209614b7",
	"4e3bbb1f7b478dcfe71fb631631519a3bca12c9aefca1612bfce4c13a86264d4",
	"76e67dadbcdf1e10e1b74ddc608abd2f98dfb16fbce75277b5232a127f2087ef",
	"ddb89be403809e325750d3d263cd78929c2942b7942a34b77e122c9594a74c8c",
	"5dc9da79a70659a9ad559cb701ded9a2ab9d823aad2f4960cfe370eff4604328",
}

func tree(t testing.TB, n int) *Tree {
	t.Helper()
	var tr Tree
	for i := range n {
		tr.Append(LeafHash([]byte{byte(i), byte(i >> 8), 0xee}))
	}
	return &tr
}

func TestRFC6962Roots(t *testing.T) {
	var tr Tree
	for i, l := range ctLeaves {
		d, _ := hex.DecodeString(l)
		tr.Append(LeafHash(d))
		r, err := tr.Root(uint64(i + 1))
		if err != nil || r.String() != ctRoots[i] {
			t.Fatalf("size %d: root %s, want %s", i+1, r, ctRoots[i])
		}
	}
	if r, _ := tr.Root(0); r.String() != "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" {
		t.Fatal("empty root")
	}
	if _, err := tr.Root(9); err == nil {
		t.Fatal("root past the size")
	}
}

func TestInclusion(t *testing.T) {
	const N = 70
	tr := tree(t, N)
	for n := uint64(1); n <= N; n++ {
		root, _ := tr.Root(n)
		for i := range n {
			p, err := tr.InclusionProof(i, n)
			if err != nil {
				t.Fatal(err)
			}
			leaf := tr.leaves[i]
			if err := VerifyInclusion(i, n, leaf, root, p); err != nil {
				t.Fatalf("i=%d n=%d: %v", i, n, err)
			}
			for name, bad := range forgeries(p) {
				if VerifyInclusion(i, n, leaf, root, bad) == nil {
					t.Fatalf("i=%d n=%d: %s verified", i, n, name)
				}
			}
			if VerifyInclusion(i, n, tr.leaves[(i+1)%n], root, p) == nil && n > 1 {
				t.Fatalf("i=%d n=%d: another leaf verified", i, n)
			}
			if n > 1 && VerifyInclusion((i+1)%n, n, leaf, root, p) == nil {
				t.Fatalf("i=%d n=%d: another index verified", i, n)
			}
			// A different size can share the same proof shape, so only the root is checked
			// here: a signed checkpoint binds a size to its root.
			if VerifyInclusion(i, n, leaf, flip(root), p) == nil {
				t.Fatalf("i=%d n=%d: another root verified", i, n)
			}
		}
	}
	if VerifyInclusion(3, 3, Hash{}, Hash{}, nil) == nil {
		t.Fatal("index past size verified")
	}
}

func TestConsistency(t *testing.T) {
	const N = 70
	tr := tree(t, N)
	for n := uint64(1); n <= N; n++ {
		rn, _ := tr.Root(n)
		for m := uint64(0); m <= n; m++ {
			rm, _ := tr.Root(m)
			p, err := tr.ConsistencyProof(m, n)
			if err != nil {
				t.Fatal(err)
			}
			if err := VerifyConsistency(m, n, rm, rn, p); err != nil {
				t.Fatalf("m=%d n=%d: %v", m, n, err)
			}
			if m == 0 {
				continue
			}
			for name, bad := range forgeries(p) {
				if VerifyConsistency(m, n, rm, rn, bad) == nil {
					t.Fatalf("m=%d n=%d: %s verified", m, n, name)
				}
			}
			if VerifyConsistency(m, n, flip(rm), rn, p) == nil || VerifyConsistency(m, n, rm, flip(rn), p) == nil {
				t.Fatalf("m=%d n=%d: another root verified", m, n)
			}
		}
	}
	if VerifyConsistency(5, 4, Hash{}, Hash{}, nil) == nil {
		t.Fatal("shrinking tree verified")
	}
}

// A log that rewrote any old leaf can't prove its new tree extends the old one.
func TestForkIsInconsistent(t *testing.T) {
	const N = 40
	good := tree(t, N)
	for m := uint64(1); m < N; m++ {
		for changed := range m {
			var fork Tree
			fork.leaves = slices.Clone(good.leaves)
			fork.leaves[changed] = flip(fork.leaves[changed])
			rm, _ := good.Root(m)
			rn, _ := fork.Root(N)
			p, _ := fork.ConsistencyProof(m, N)
			if VerifyConsistency(m, N, rm, rn, p) == nil {
				t.Fatalf("m=%d: fork at leaf %d verified", m, changed)
			}
		}
	}
}

func flip(h Hash) Hash { h[7] ^= 0x40; return h }

func forgeries(p []Hash) map[string][]Hash {
	out := map[string][]Hash{"extended": append(slices.Clone(p), Hash{1})}
	if len(p) > 0 {
		out["truncated"] = p[:len(p)-1]
		out["first dropped"] = p[1:]
	}
	for i := range p {
		q := slices.Clone(p)
		q[i] = flip(q[i])
		out[fmt.Sprint("flip ", i)] = q
	}
	if len(p) > 1 {
		q := slices.Clone(p)
		q[0], q[1] = q[1], q[0]
		out["swapped"] = q
	}
	return out
}

func TestEpochLeaf(t *testing.T) {
	ts := time.Unix(1795958400, 0)
	a, err := EpochLeaf("us-east-2", 7, Hash{1}, ts)
	if err != nil {
		t.Fatal(err)
	}
	for _, other := range []func() (Hash, error){
		func() (Hash, error) { return EpochLeaf("us-east-1", 7, Hash{1}, ts) },
		func() (Hash, error) { return EpochLeaf("us-east-2", 8, Hash{1}, ts) },
		func() (Hash, error) { return EpochLeaf("us-east-2", 7, Hash{2}, ts) },
		func() (Hash, error) { return EpochLeaf("us-east-2", 7, Hash{1}, ts.Add(time.Second)) },
	} {
		if b, _ := other(); b == a {
			t.Fatal("different epoch, same leaf")
		}
	}
	for _, bad := range []string{"", "US-east", "us east", "us\x00east", string(make([]byte, 65))} {
		if _, err := EpochLeaf(bad, 1, Hash{}, ts); err == nil {
			t.Errorf("cell %q accepted", bad)
		}
	}
}

func FuzzVerifyNeverPanics(f *testing.F) {
	f.Add(uint64(3), uint64(7), 3)
	f.Fuzz(func(t *testing.T, a, b uint64, n int) {
		p := make([]Hash, uint(n)%80)
		_ = VerifyInclusion(a, b, Hash{}, Hash{}, p)
		_ = VerifyConsistency(a, b, Hash{}, Hash{}, p)
	})
}

// Hand-built proofs that pass an inner node off as a leaf or a tree of another size.
func TestMalformedProofsRefused(t *testing.T) {
	a, b := LeafHash([]byte("a")), LeafHash([]byte("b"))
	ab := NodeHash(a, b)
	cases := map[string]error{
		"index at size":        VerifyInclusion(1, 1, a, a, nil),
		"proof past the root":  VerifyInclusion(0, 1, b, ab, []Hash{a}),
		"inner node as leaf":   VerifyInclusion(0, 2, ab, ab, nil),
		"size 2 claimed as 3":  VerifyConsistency(1, 3, a, ab, []Hash{b}),
		"shrinking":            VerifyConsistency(3, 2, a, ab, []Hash{a, b}),
		"empty proof, odd old": VerifyConsistency(3, 5, a, b, nil),
		"empty proof":          VerifyConsistency(1, 2, a, ab, nil),
		"nonempty for m == n":  VerifyConsistency(2, 2, ab, ab, []Hash{a}),
		"nonempty for m == 0":  VerifyConsistency(0, 2, Hash{}, ab, []Hash{a}),
	}
	for name, err := range cases {
		if err == nil {
			t.Errorf("%s: verified", name)
		}
	}
}
