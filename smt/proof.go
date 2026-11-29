package smt

import (
	"errors"
	"fmt"
	"math/bits"
)

// Proof shows a label's leaf in a map root, or that the label has none.
//
// The path from the root to the terminal has Depth steps. Bit i of Bitmap (most
// significant first) is set when the sibling at step i is not Empty; Siblings holds the
// set ones in root-to-terminal order. The terminal is Leaf, or Empty when Leaf is nil.
// A terminal leaf for another label proves absence: that label holds the subtree.
type Proof struct {
	Depth    int    `json:"depth"`
	Bitmap   Bitmap `json:"bitmap"`
	Siblings []Hash `json:"siblings"`
	Leaf     *Leaf  `json:"leaf"`
}

// Bitmap marks a proof's non-empty siblings.
type Bitmap [32]byte

// MarshalText encodes b as lowercase hex.
func (b Bitmap) MarshalText() ([]byte, error) { return Hash(b).MarshalText() }

// UnmarshalText decodes 64 hex digits.
func (b *Bitmap) UnmarshalText(t []byte) error { return (*Hash)(b).UnmarshalText(t) }

// Prove returns the proof for label in m.
func (m Map) Prove(label Label) Proof {
	var p Proof
	n := m.root
	for n != nil && n.leaf == nil {
		next, sib := n.left, n.right
		if bit(&label, p.Depth) == 1 {
			next, sib = n.right, n.left
		}
		if sib != nil {
			p.Bitmap[p.Depth/8] |= 0x80 >> (p.Depth % 8)
			p.Siblings = append(p.Siblings, sib.hash)
		}
		p.Depth++
		n = next
	}
	if n != nil {
		l := *n.leaf
		p.Leaf = &l
	}
	return p
}

var errProof = errors.New("smt: invalid proof")

// Verify checks p for label against root. It returns the label's leaf, or nil if p
// proves the label has none.
func (p Proof) Verify(root Hash, label Label) (*Leaf, error) {
	if p.Depth < 0 || p.Depth > 256 {
		return nil, fmt.Errorf("%w: depth %d", errProof, p.Depth)
	}
	// Bits past Depth must be clear, so each proof has one encoding.
	ones := 0
	for i, b := range p.Bitmap {
		if i*8 >= p.Depth {
			if b != 0 {
				return nil, fmt.Errorf("%w: bitmap bits past depth", errProof)
			}
			continue
		}
		if rest := p.Depth - i*8; rest < 8 && b&(0xff>>rest) != 0 {
			return nil, fmt.Errorf("%w: bitmap bits past depth", errProof)
		}
		ones += bits.OnesCount8(b)
	}
	if ones != len(p.Siblings) {
		return nil, fmt.Errorf("%w: %d siblings for %d bitmap bits", errProof, len(p.Siblings), ones)
	}

	h := Empty
	if p.Leaf != nil {
		// The leaf sits where every label sharing its first Depth bits would sit, so a
		// leaf for another label proves absence only if the two share that prefix.
		for i := range p.Depth {
			if bit(&p.Leaf.Label, i) != bit(&label, i) {
				return nil, fmt.Errorf("%w: leaf is off the label's path", errProof)
			}
		}
		h = p.Leaf.Hash()
	}
	// A canonical tree never has a leaf or an empty subtree beside an empty sibling: the
	// parent would be the leaf, or empty, itself.
	if p.Depth > 0 && p.Bitmap[(p.Depth-1)/8]&(0x80>>((p.Depth-1)%8)) == 0 {
		return nil, fmt.Errorf("%w: terminal beside an empty sibling", errProof)
	}
	s := len(p.Siblings)
	for d := p.Depth - 1; d >= 0; d-- {
		sib := Empty
		if p.Bitmap[d/8]&(0x80>>(d%8)) != 0 {
			s--
			sib = p.Siblings[s]
		}
		if bit(&label, d) == 0 {
			h = NodeHash(h, sib)
		} else {
			h = NodeHash(sib, h)
		}
	}
	if h != root {
		return nil, fmt.Errorf("%w: root mismatch", errProof)
	}
	if p.Leaf == nil || p.Leaf.Label != label {
		return nil, nil
	}
	l := *p.Leaf
	return &l, nil
}
