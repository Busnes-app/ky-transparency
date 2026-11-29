// Package smt is the key-transparency map: a sparse Merkle tree of depth 256 over opaque
// 32-byte labels, SHA-256, with versioned leaves.
//
// A subtree holding one leaf is that leaf, placed at the shortest prefix of its label that
// no other label shares, so the leaf hash binds its label. A subtree holding none is Empty.
// A subtree holding two or more is an inner node. The tree has no deletion: a label, once
// set, stays.
//
// Map values are immutable: Set returns a new Map that shares unchanged subtrees, so the
// map of every epoch can be kept cheaply.
package smt

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
)

// Hash is a SHA-256 value.
type Hash [32]byte

// Label is a map key. The caller derives it (spec §5); the map treats it as opaque.
type Label = Hash

// MarshalText encodes h as lowercase hex.
func (h Hash) MarshalText() ([]byte, error) { return []byte(hex.EncodeToString(h[:])), nil }

// UnmarshalText decodes 64 hex digits.
func (h *Hash) UnmarshalText(b []byte) error {
	if len(b) != 64 {
		return errors.New("smt: hash must be 64 hex digits")
	}
	_, err := hex.Decode(h[:], b)
	return err
}

func (h Hash) String() string { return hex.EncodeToString(h[:]) }

// Leaf is a label's current value: its version and the hash of its newest statement.
type Leaf struct {
	Label     Label  `json:"label"`
	Version   uint64 `json:"version"`
	Statement Hash   `json:"statement"`
}

const (
	leafDomain  = "ky-kt/leaf/v1"
	nodeDomain  = "ky-kt/node/v1"
	emptyDomain = "ky-kt/empty/v1"
)

// Empty is the hash of a subtree that holds no leaf, at every depth.
var Empty = Hash(sha256.Sum256([]byte(emptyDomain)))

// Hash is SHA-256("ky-kt/leaf/v1" ‖ 0x00 ‖ label ‖ version as 8 bytes big-endian ‖ statement).
func (l Leaf) Hash() Hash {
	b := make([]byte, 0, len(leafDomain)+1+32+8+32)
	b = append(b, leafDomain...)
	b = append(b, 0)
	b = append(b, l.Label[:]...)
	b = binary.BigEndian.AppendUint64(b, l.Version)
	b = append(b, l.Statement[:]...)
	return sha256.Sum256(b)
}

// NodeHash is SHA-256("ky-kt/node/v1" ‖ 0x00 ‖ left ‖ right).
func NodeHash(left, right Hash) Hash {
	b := make([]byte, 0, len(nodeDomain)+1+64)
	b = append(b, nodeDomain...)
	b = append(b, 0)
	b = append(b, left[:]...)
	b = append(b, right[:]...)
	return sha256.Sum256(b)
}

// bit is bit i of l, most significant first: 0 goes left, 1 goes right.
func bit(l *Label, i int) int { return int(l[i/8]>>(7-i%8)) & 1 }

type node struct {
	hash        Hash
	leaf        *Leaf // set for a leaf node
	left, right *node // set (at least one each side, see join) for an inner node
}

func hashOf(n *node) Hash {
	if n == nil {
		return Empty
	}
	return n.hash
}

func newLeaf(l Leaf) *node { return &node{hash: l.Hash(), leaf: &l} }

func newInner(left, right *node) *node {
	return &node{hash: NodeHash(hashOf(left), hashOf(right)), left: left, right: right}
}

// Map is an immutable map from labels to leaves. The zero value is the empty map.
type Map struct {
	root *node
	size int
}

// Root is the map's root hash.
func (m Map) Root() Hash { return hashOf(m.root) }

// Len is the number of labels in the map.
func (m Map) Len() int { return m.size }

// Get returns the label's leaf, if it has one.
func (m Map) Get(label Label) (Leaf, bool) {
	n := m.root
	for d := 0; n != nil; d++ {
		if n.leaf != nil {
			if n.leaf.Label == label {
				return *n.leaf, true
			}
			return Leaf{}, false
		}
		if bit(&label, d) == 0 {
			n = n.left
		} else {
			n = n.right
		}
	}
	return Leaf{}, false
}

// ErrVersion means a Set did not raise the label's version by exactly one.
var ErrVersion = errors.New("smt: version must be one more than the current one")

// Set returns m with leaf stored under leaf.Label. The leaf's version must be one more
// than the label's current version, or 1 for a new label.
func (m Map) Set(leaf Leaf) (Map, error) {
	old, ok := m.Get(leaf.Label)
	if (!ok && leaf.Version != 1) || (ok && leaf.Version != old.Version+1) {
		return m, fmt.Errorf("%w: label %s at %d, got %d", ErrVersion, leaf.Label, old.Version, leaf.Version)
	}
	size := m.size
	if !ok {
		size++
	}
	return Map{root: insert(m.root, leaf, 0), size: size}, nil
}

func insert(n *node, l Leaf, d int) *node {
	switch {
	case n == nil:
		return newLeaf(l)
	case n.leaf != nil && n.leaf.Label == l.Label:
		return newLeaf(l)
	case n.leaf != nil:
		return split(n, newLeaf(l), d)
	case bit(&l.Label, d) == 0:
		return newInner(insert(n.left, l, d+1), n.right)
	default:
		return newInner(n.left, insert(n.right, l, d+1))
	}
}

// split joins two leaves with different labels under inner nodes from depth d down to
// the first bit where their labels differ.
func split(a, b *node, d int) *node {
	ba, bb := bit(&a.leaf.Label, d), bit(&b.leaf.Label, d)
	switch {
	case ba == bb && ba == 0:
		return newInner(split(a, b, d+1), nil)
	case ba == bb:
		return newInner(nil, split(a, b, d+1))
	case ba == 0:
		return newInner(a, b)
	default:
		return newInner(b, a)
	}
}
