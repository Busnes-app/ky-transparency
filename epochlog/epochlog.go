// Package epochlog is the append-only log of map roots: an RFC 6962 Merkle tree whose leaf
// n records epoch n, with inclusion and consistency proofs (RFC 9162 §2.1).
package epochlog

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"math/bits"
	"time"

	"github.com/Busnes-app/ky-transparency/smt"
)

// Hash is a SHA-256 value.
type Hash = smt.Hash

const epochDomain = "ky-kt/epoch/v1"

// EpochLeaf is the log entry for epoch n of cell:
// SHA-256("ky-kt/epoch/v1" ‖ 0x00 ‖ cell ‖ 0x00 ‖ n ‖ map root ‖ time), with n and the
// time (Unix seconds) as 8 bytes big-endian. The tree hashes it again as a leaf.
func EpochLeaf(cell string, n uint64, mapRoot Hash, t time.Time) (Hash, error) {
	if cell == "" || len(cell) > 64 {
		return Hash{}, errors.New("epochlog: cell must be 1 to 64 bytes")
	}
	for i := range len(cell) {
		if c := cell[i]; (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
			return Hash{}, fmt.Errorf("epochlog: cell %q is not a lowercase slug", cell)
		}
	}
	b := make([]byte, 0, len(epochDomain)+2+len(cell)+8+32+8)
	b = append(b, epochDomain...)
	b = append(b, 0)
	b = append(b, cell...)
	b = append(b, 0)
	b = binary.BigEndian.AppendUint64(b, n)
	b = append(b, mapRoot[:]...)
	b = binary.BigEndian.AppendUint64(b, uint64(t.Unix()))
	return sha256.Sum256(b), nil
}

// LeafHash is the RFC 6962 leaf hash, SHA-256(0x00 ‖ data).
func LeafHash(data []byte) Hash {
	return sha256.Sum256(append([]byte{0}, data...))
}

// NodeHash is the RFC 6962 inner node hash, SHA-256(0x01 ‖ left ‖ right).
func NodeHash(left, right Hash) Hash {
	b := make([]byte, 0, 65)
	b = append(b, 1)
	b = append(b, left[:]...)
	b = append(b, right[:]...)
	return sha256.Sum256(b)
}

// EmptyRoot is the root of the tree with no leaves, SHA-256 of nothing.
var EmptyRoot = Hash(sha256.Sum256(nil))

// Tree holds a log's leaf hashes. It is not safe for concurrent writes.
type Tree struct{ leaves []Hash }

// Append adds a leaf hash and returns its index.
func (t *Tree) Append(leaf Hash) uint64 {
	t.leaves = append(t.leaves, leaf)
	return uint64(len(t.leaves) - 1)
}

// Size is the number of leaves.
func (t *Tree) Size() uint64 { return uint64(len(t.leaves)) }

var errSize = errors.New("epochlog: size out of range")

// Root is the root of the tree's first size leaves.
func (t *Tree) Root(size uint64) (Hash, error) {
	if size > t.Size() {
		return Hash{}, errSize
	}
	if size == 0 {
		return EmptyRoot, nil
	}
	return mth(t.leaves[:size]), nil
}

// split is the largest power of two below n, for n > 1 (RFC 6962 §2.1).
func split(n int) int { return 1 << (bits.Len(uint(n-1)) - 1) }

func mth(l []Hash) Hash {
	if len(l) == 1 {
		return l[0]
	}
	k := split(len(l))
	return NodeHash(mth(l[:k]), mth(l[k:]))
}

// InclusionProof proves leaf index in the tree of the first size leaves.
func (t *Tree) InclusionProof(index, size uint64) ([]Hash, error) {
	if size > t.Size() || index >= size {
		return nil, errSize
	}
	return path(int(index), t.leaves[:size]), nil
}

func path(m int, l []Hash) []Hash {
	if len(l) <= 1 {
		return nil
	}
	k := split(len(l))
	if m < k {
		return append(path(m, l[:k]), mth(l[k:]))
	}
	return append(path(m-k, l[k:]), mth(l[:k]))
}

// ConsistencyProof proves the tree of the first m leaves is a prefix of the first n.
func (t *Tree) ConsistencyProof(m, n uint64) ([]Hash, error) {
	if m > math.MaxInt32 || n > math.MaxInt32 || n > t.Size() || m > n {
		return nil, errSize
	}
	if m == 0 || m == n {
		return nil, nil
	}
	return subproof(int(m), t.leaves[:n], true), nil
}

func subproof(m int, l []Hash, complete bool) []Hash {
	if m == len(l) {
		if complete {
			return nil
		}
		return []Hash{mth(l)}
	}
	k := split(len(l))
	if m <= k {
		return append(subproof(m, l[:k], complete), mth(l[k:]))
	}
	return append(subproof(m-k, l[k:], false), mth(l[:k]))
}

var errProof = errors.New("epochlog: invalid proof")

// VerifyInclusion checks that leaf is at index in the tree of size with root
// (RFC 9162 §2.1.3.2).
func VerifyInclusion(index, size uint64, leaf, root Hash, proof []Hash) error {
	if index >= size {
		return fmt.Errorf("%w: index %d not below size %d", errProof, index, size)
	}
	fn, sn, r := index, size-1, leaf
	for _, p := range proof {
		if sn == 0 {
			return fmt.Errorf("%w: proof too long", errProof)
		}
		if fn&1 == 1 || fn == sn {
			r = NodeHash(p, r)
			for fn&1 == 0 && fn != 0 {
				fn >>= 1
				sn >>= 1
			}
		} else {
			r = NodeHash(r, p)
		}
		fn >>= 1
		sn >>= 1
	}
	if sn != 0 {
		return fmt.Errorf("%w: proof too short", errProof)
	}
	if r != root {
		return fmt.Errorf("%w: root mismatch", errProof)
	}
	return nil
}

// VerifyConsistency checks that the tree of size m with root1 is a prefix of the tree of
// size n with root2 (RFC 9162 §2.1.4.2). Size 0 is a prefix of everything.
func VerifyConsistency(m, n uint64, root1, root2 Hash, proof []Hash) error {
	switch {
	case m > n:
		return fmt.Errorf("%w: size %d after %d", errProof, m, n)
	case m == 0 || m == n:
		if len(proof) != 0 {
			return fmt.Errorf("%w: proof must be empty", errProof)
		}
		if m == n && root1 != root2 {
			return fmt.Errorf("%w: same size, different roots", errProof)
		}
		return nil
	case len(proof) == 0:
		return fmt.Errorf("%w: empty proof", errProof)
	}
	if m&(m-1) == 0 {
		proof = append([]Hash{root1}, proof...)
	}
	fn, sn := m-1, n-1
	for fn&1 == 1 {
		fn >>= 1
		sn >>= 1
	}
	fr, sr := proof[0], proof[0]
	for _, c := range proof[1:] {
		if sn == 0 {
			return fmt.Errorf("%w: proof too long", errProof)
		}
		if fn&1 == 1 || fn == sn {
			fr = NodeHash(c, fr)
			sr = NodeHash(c, sr)
			for fn&1 == 0 && fn != 0 {
				fn >>= 1
				sn >>= 1
			}
		} else {
			sr = NodeHash(sr, c)
		}
		fn >>= 1
		sn >>= 1
	}
	if sn != 0 {
		return fmt.Errorf("%w: proof too short", errProof)
	}
	if fr != root1 || sr != root2 {
		return fmt.Errorf("%w: root mismatch", errProof)
	}
	return nil
}
