// SPDX-License-Identifier: Apache-2.0

package sketch

import (
	"math"
	"net/netip"
	"testing"
)

func TestDistinctExactWhenSmall(t *testing.T) {
	var d Distinct
	for i := 0; i < 30; i++ {
		d.Add(Mix64(uint64(i)))
		d.Add(Mix64(uint64(i))) // les doublons ne comptent pas
	}
	if d.Count() != 30 {
		t.Fatalf("Count = %v, want 30", d.Count())
	}
}

func TestDistinctEstimate(t *testing.T) {
	for _, n := range []int{100, 1000, 20000, 500000} {
		var d Distinct
		for i := 0; i < n; i++ {
			d.Add(Mix64(uint64(i) + 12345))
		}
		if err := math.Abs(d.Count()-float64(n)) / float64(n); err > 0.12 {
			t.Errorf("n=%d: estimate %v (error %.1f%%)", n, d.Count(), 100*err)
		}
		d.Reset()
		if d.Count() != 0 {
			t.Errorf("Reset left %v", d.Count())
		}
		d.Add(7)
		if d.Count() != 1 {
			t.Errorf("after Reset: %v", d.Count())
		}
	}
}

func TestHashSeparatesFamiliesAndSeeds(t *testing.T) {
	v4 := netip.MustParseAddr("192.0.2.1")
	v6 := netip.MustParseAddr("2001:db8::1")
	if HashAddr(v4, 1) == HashAddr(v6, 1) || HashAddr(v4, 1) == HashAddr(v4, 2) {
		t.Fatal("hash collisions where none are expected")
	}
	if HashEndpoint(v4, 80, 6, 1) == HashEndpoint(v4, 80, 17, 1) || HashEndpoint(v4, 80, 6, 1) == HashEndpoint(v4, 81, 6, 1) {
		t.Fatal("endpoint hash ignores port or protocol")
	}
}

func TestHeavyFindsDominantKey(t *testing.T) {
	var h Heavy
	big := netip.MustParseAddr("203.0.113.9")
	for i := 0; i < 5000; i++ {
		h.Add(netip.AddrFrom4([4]byte{10, 0, byte(i >> 8), byte(i)}), 1)
		if i%4 == 0 {
			h.Add(big, 2) // un tiers du poids total, noyé parmi cinq mille clés
		}
	}
	k, w := h.Top()
	if k != big || w <= 0 || w > 2500 {
		t.Fatalf("Top = %v (%v)", k, w)
	}
	h.Reset()
	if k, _ := h.Top(); k.IsValid() {
		t.Fatal("Reset left a key")
	}
}
