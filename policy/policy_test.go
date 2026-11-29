package policy

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

var t0 = time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)

func pol(name string, groups ...Group) Policy {
	return Policy{Name: name, Groups: groups, Released: t0, NotAfter: t0.AddDate(1, 0, 0)}
}

func of(k int, ws ...string) Group { return Group{Witnesses: ws, Threshold: k} }

// Within one policy, a threshold over n witnesses is safe exactly when it is a strict
// majority: below that, two quorums can be disjoint.
func TestOnlyStrictMajoritiesIntersect(t *testing.T) {
	for n := 1; n <= 7; n++ {
		ws := make([]string, n)
		for i := range ws {
			ws[i] = fmt.Sprint("w", i)
		}
		for k := 1; k <= n; k++ {
			err := pol("p", of(k, ws...)).Validate()
			if majority := 2*k > n; (err == nil) != majority {
				t.Errorf("%d of %d: err=%v, want ok=%v", k, n, err, majority)
			}
		}
	}
}

func TestAnyOneOfTwoRefused(t *testing.T) {
	err := pol("p", of(1, "w1", "w2")).Validate()
	if err == nil || !strings.Contains(err.Error(), "share no witness") {
		t.Fatalf("Zentri plus any one of two: %v", err)
	}
}

// Growing from one witness to three: a release requiring 2 of W1, W2, W3 next to
// releases still requiring W1 lets {W1} and {W2, W3} each pass for a different fork.
func TestTransitionMustIntersectUnexpiredPolicies(t *testing.T) {
	old := pol("w1-only", of(1, "w1"))
	next := pol("two-of-three", of(2, "w1", "w2", "w3"))
	next.Released = t0.AddDate(0, 6, 0)
	next.NotAfter = next.Released.AddDate(1, 0, 0)
	now := next.Released

	err := CheckTransition([]Policy{old, next}, now)
	if err == nil || !strings.Contains(err.Error(), "share no witness") {
		t.Fatalf("disjoint transition accepted: %v", err)
	}

	bridge := pol("w1-and-two-of-three", of(1, "w1"), of(2, "w1", "w2", "w3"))
	bridge.Released, bridge.NotAfter = next.Released, next.NotAfter
	if err := CheckTransition([]Policy{old, bridge}, now); err != nil {
		t.Fatalf("bridging transition refused: %v", err)
	}

	// Once every W1-only release has expired, W1 is no longer required.
	if err := CheckTransition([]Policy{old, bridge, next}, old.NotAfter.Add(time.Second)); err != nil {
		t.Fatalf("after expiry: %v", err)
	}
	if err := CheckTransition([]Policy{old, bridge, next}, old.NotAfter); err == nil {
		t.Fatal("dropped W1 while the W1-only policy was still live")
	}
}

func TestReplacingAWitnessKeepsAnOverlap(t *testing.T) {
	a := pol("a", of(2, "w1", "w2", "w3"))
	b := pol("b", of(2, "w2", "w3", "w4"))
	// {w1, w2} and {w3, w4} pass a and b with nothing shared.
	if Intersect(a, b) == nil {
		t.Fatal("swap of one witness among three intersected")
	}
	c := pol("c", of(2, "w1", "w2", "w3"), of(2, "w2", "w3", "w4"))
	if err := Intersect(a, c); err != nil {
		t.Fatal(err)
	}
}

func TestValidateShape(t *testing.T) {
	bad := map[string]Policy{
		"no groups":       pol("p"),
		"no name":         pol("", of(1, "w1")),
		"zero threshold":  pol("p", of(0, "w1")),
		"threshold high":  pol("p", of(2, "w1")),
		"repeat witness":  pol("p", of(2, "w1", "w1", "w2")),
		"empty witness":   pol("p", of(1, "")),
		"too many":        pol("p", of(9, "a", "b", "c", "d", "e", "f", "g", "h", "i", "j", "k", "l", "m", "n", "o", "p", "q")),
		"expiry too late": {Name: "p", Groups: []Group{of(1, "w1")}, Released: t0, NotAfter: t0.AddDate(0, 13, 1)},
		"expiry first":    {Name: "p", Groups: []Group{of(1, "w1")}, Released: t0, NotAfter: t0},
	}
	for name, p := range bad {
		if p.Validate() == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if err := CheckTransition([]Policy{pol("p", of(1, "w1")), pol("p", of(1, "w1"))}, t0); err == nil {
		t.Error("duplicate name accepted")
	}
	ok := Policy{Name: "p", Groups: []Group{of(1, "w1")}, Released: t0, NotAfter: t0.AddDate(0, 13, 0)}
	if err := ok.Validate(); err != nil {
		t.Error(err)
	}
}

func TestAccepts(t *testing.T) {
	p := pol("p", of(2, "w1", "w2", "w3"))
	at := t0.AddDate(0, 1, 0)
	if !p.Accepts(map[string]time.Time{"w1": at, "w3": at}, at) {
		t.Fatal("2 of 3 refused")
	}
	if p.Accepts(map[string]time.Time{"w1": at, "zentri": at, "public": at}, at) {
		t.Fatal("unpinned witnesses counted")
	}
	// The client's clock is behind, but the witnesses say the policy is over.
	late := p.NotAfter.Add(time.Minute)
	if p.Accepts(map[string]time.Time{"w1": late, "w2": late}, at) {
		t.Fatal("cosignatures after not_after counted")
	}
	if p.Accepts(map[string]time.Time{"w1": late, "w2": at}, at) {
		t.Fatal("one late cosignature counted")
	}
	if p.Accepts(map[string]time.Time{"w1": at, "w2": at}, late) {
		t.Fatal("expired policy accepted")
	}
}
