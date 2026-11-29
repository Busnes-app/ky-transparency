// Package policy is the client's witness threshold (spec §6): which non-staff witness
// cosignatures a checkpoint needs, until when, and whether two policies that clients
// accept at the same time can be satisfied by disjoint witnesses.
//
// Zentri's own witness is required separately by the client and never counts here: it
// adds nothing to the intersection of two quorums.
package policy

import (
	"errors"
	"fmt"
	"time"
)

// Group is satisfied by cosignatures from at least Threshold of its Witnesses.
type Group struct {
	Witnesses []string `json:"witnesses"`
	Threshold int      `json:"threshold"`
}

// Policy is satisfied when every group is. "W1 and 2 of W1, W2, W3" is two groups.
type Policy struct {
	Name     string    `json:"name"`
	Groups   []Group   `json:"groups"`
	Released time.Time `json:"released"`
	NotAfter time.Time `json:"not_after"`
}

// maxMonths bounds NotAfter: a policy expires at most 13 months after its release.
const maxMonths = 13

// maxWitnesses bounds the brute-force intersection check (2^n subsets).
const maxWitnesses = 16

// Validate checks p's shape and that any two of its own quorums share a witness.
func (p Policy) Validate() error {
	if p.Name == "" || len(p.Groups) == 0 {
		return errors.New("policy: needs a name and at least one group")
	}
	if !p.Released.Before(p.NotAfter) || p.NotAfter.After(p.Released.AddDate(0, maxMonths, 0)) {
		return fmt.Errorf("policy %s: not_after must be after release and within %d months", p.Name, maxMonths)
	}
	for _, g := range p.Groups {
		seen := map[string]bool{}
		for _, w := range g.Witnesses {
			if w == "" || seen[w] {
				return fmt.Errorf("policy %s: empty or repeated witness %q", p.Name, w)
			}
			seen[w] = true
		}
		if g.Threshold < 1 || g.Threshold > len(g.Witnesses) {
			return fmt.Errorf("policy %s: threshold %d of %d", p.Name, g.Threshold, len(g.Witnesses))
		}
	}
	if len(universe(p)) > maxWitnesses {
		return fmt.Errorf("policy %s: more than %d witnesses", p.Name, maxWitnesses)
	}
	return Intersect(p, p)
}

// Expired reports whether p no longer counts at now.
func (p Policy) Expired(now time.Time) bool { return now.After(p.NotAfter) }

// Accepts reports whether cosignatures, named witness to cosignature timestamp, satisfy p
// at now. A cosignature timestamped after NotAfter never counts, so a client whose clock
// is behind still drops an expired policy once its witnesses' clocks have passed it.
func (p Policy) Accepts(cosigned map[string]time.Time, now time.Time) bool {
	if p.Expired(now) {
		return false
	}
	return p.satisfied(func(w string) bool {
		t, ok := cosigned[w]
		return ok && !t.After(p.NotAfter)
	})
}

func (p Policy) satisfied(signed func(string) bool) bool {
	for _, g := range p.Groups {
		n := 0
		for _, w := range g.Witnesses {
			if signed(w) {
				n++
			}
		}
		if n < g.Threshold {
			return false
		}
	}
	return true
}

func universe(ps ...Policy) []string {
	var u []string
	seen := map[string]bool{}
	for _, p := range ps {
		for _, g := range p.Groups {
			for _, w := range g.Witnesses {
				if !seen[w] {
					seen[w] = true
					u = append(u, w)
				}
			}
		}
	}
	return u
}

// Intersect returns an error if a and b can be satisfied by disjoint sets of witnesses.
// Policies are monotone, so that happens exactly when, for some set S, a accepts S and b
// accepts everything outside S.
func Intersect(a, b Policy) error {
	u := universe(a, b)
	if len(u) > maxWitnesses {
		return fmt.Errorf("policy: more than %d witnesses", maxWitnesses)
	}
	for s := range 1 << len(u) {
		in := func(w string) bool {
			for i, x := range u {
				if x == w {
					return s&(1<<i) != 0
				}
			}
			return false
		}
		if a.satisfied(in) && b.satisfied(func(w string) bool { return !in(w) }) {
			var sa, sb []string
			for i, w := range u {
				if s&(1<<i) != 0 {
					sa = append(sa, w)
				} else {
					sb = append(sb, w)
				}
			}
			return fmt.Errorf("policy: %s accepts %v and %s accepts %v, which share no witness", a.Name, sa, b.Name, sb)
		}
	}
	return nil
}

// CheckTransition checks a cell's policy history at now: each policy is valid, and every
// pair that has not expired, a policy with itself included, shares a witness in every pair
// of quorums. Old and new client releases run side by side, so this must hold across
// releases, not only within one.
func CheckTransition(history []Policy, now time.Time) error {
	names := map[string]bool{}
	for _, p := range history {
		if err := p.Validate(); err != nil {
			return err
		}
		if names[p.Name] {
			return fmt.Errorf("policy: %s appears twice", p.Name)
		}
		names[p.Name] = true
	}
	for i, a := range history {
		if a.Expired(now) {
			continue
		}
		for _, b := range history[i+1:] {
			if b.Expired(now) {
				continue
			}
			if err := Intersect(a, b); err != nil {
				return err
			}
		}
	}
	return nil
}
