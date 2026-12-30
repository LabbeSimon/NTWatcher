// SPDX-License-Identifier: Apache-2.0

// Package sketch compte des éléments distincts en mémoire bornée.
package sketch

import (
	"encoding/binary"
	"math"
	"math/bits"
	"net/netip"
)

// Mix64 est le finaliseur de SplitMix64 : une bijection de 64 bits qui disperse bien les bits.
func Mix64(x uint64) uint64 {
	x ^= x >> 30
	x *= 0xbf58476d1ce4e5b9
	x ^= x >> 27
	x *= 0x94d049bb133111eb
	x ^= x >> 31
	return x
}

// HashAddr hache une adresse IP. La graine vient de la configuration : avec une valeur que lui seul connaît,
// l'exploitant empêche quelqu'un qui connaît la fonction de choisir des adresses qui se confondent pour faire mentir
// les compteurs. La valeur d'origine est fixe, pour qu'un rejeu donne deux fois les mêmes alertes.
func HashAddr(a netip.Addr, seed uint64) uint64 {
	b := a.As16()
	hi := binary.BigEndian.Uint64(b[:8])
	lo := binary.BigEndian.Uint64(b[8:])
	return Mix64(Mix64(hi^seed) ^ lo)
}

// HashEndpoint hache une adresse avec un port et un protocole.
func HashEndpoint(a netip.Addr, port uint16, proto uint8, seed uint64) uint64 {
	return Mix64(HashAddr(a, seed) + 0x9e3779b97f4a7c15*(uint64(port)<<8|uint64(proto)|1<<32))
}

const (
	hllP     = 10 // 2^10 registres : erreur type 1,04/√1024 ≈ 3,3 %
	hllM     = 1 << hllP
	smallMax = 48 // en dessous, le compte est exact
)

// Distinct compte les éléments distincts d'un flot de hachés.
//
// Tant qu'il y en a peu, il les garde tous et le compte est exact. Au-delà il bascule sur HyperLogLog (Flajolet,
// Fusy, Gandouet et Meunier, 2007) : un kilo-octet, quelle que soit la suite. C'est ce qui permet de suivre une
// machine qui balaie soudain cent mille adresses sans que la mémoire suive la même pente.
type Distinct struct {
	small []uint64
	reg   []uint8
	dense bool
}

// Add ajoute un élément, donné par son haché.
func (d *Distinct) Add(h uint64) {
	if !d.dense {
		for _, v := range d.small {
			if v == h {
				return
			}
		}
		if len(d.small) < smallMax {
			d.small = append(d.small, h)
			return
		}
		if d.reg == nil {
			d.reg = make([]uint8, hllM)
		}
		d.dense = true
		for _, v := range d.small {
			d.addReg(v)
		}
		d.small = d.small[:0]
	}
	d.addReg(h)
}

func (d *Distinct) addReg(h uint64) {
	idx := h >> (64 - hllP)
	// Le bit de garde borne le rang à 64-p+1 quand le reste du haché est nul.
	rank := uint8(bits.LeadingZeros64(h<<hllP|1<<(hllP-1))) + 1
	if rank > d.reg[idx] {
		d.reg[idx] = rank
	}
}

// Count estime le nombre d'éléments distincts ajoutés depuis le dernier Reset.
func (d *Distinct) Count() float64 {
	if !d.dense {
		return float64(len(d.small))
	}
	sum, zeros := 0.0, 0
	for _, r := range d.reg {
		sum += math.Ldexp(1, -int(r))
		if r == 0 {
			zeros++
		}
	}
	const alpha = 0.7213 / (1 + 1.079/hllM)
	e := alpha * hllM * hllM / sum
	if e <= 2.5*hllM && zeros > 0 {
		// Peu d'éléments : le nombre de registres vides renseigne mieux (comptage linéaire).
		e = hllM * math.Log(float64(hllM)/float64(zeros))
	}
	return e
}

// Reset vide le compteur en gardant sa mémoire.
func (d *Distinct) Reset() {
	d.small = d.small[:0]
	if d.dense {
		clear(d.reg)
		d.dense = false
	}
}

const heavyK = 8

// Heavy retient les clés les plus lourdes d'un flot pondéré, en mémoire fixe (Misra et Gries, 1982). Toute clé qui
// pèse plus d'un neuvième du total y figure à coup sûr ; le poids rendu est une borne inférieure du vrai.
type Heavy struct {
	keys [heavyK]netip.Addr
	w    [heavyK]float64
	n    int
}

// Add ajoute le poids w à la clé k.
func (h *Heavy) Add(k netip.Addr, w float64) {
	for i := 0; i < h.n; i++ {
		if h.keys[i] == k {
			h.w[i] += w
			return
		}
	}
	if h.n < heavyK {
		h.keys[h.n], h.w[h.n] = k, w
		h.n++
		return
	}
	lo := 0
	for i := 1; i < heavyK; i++ {
		if h.w[i] < h.w[lo] {
			lo = i
		}
	}
	// Table pleine : on retire le même poids à tout le monde, nouvelle clé comprise, et le plus léger cède sa place.
	m := min(w, h.w[lo])
	for i := range h.w {
		h.w[i] -= m
	}
	if w > m {
		h.keys[lo], h.w[lo] = k, w-m
	}
}

// Top renvoie la clé la plus lourde et son poids ; la clé est invalide si rien n'a été ajouté.
func (h *Heavy) Top() (netip.Addr, float64) {
	best := -1
	for i := 0; i < h.n; i++ {
		if best < 0 || h.w[i] > h.w[best] {
			best = i
		}
	}
	if best < 0 {
		return netip.Addr{}, 0
	}
	return h.keys[best], h.w[best]
}

// Reset vide la table.
func (h *Heavy) Reset() { h.n = 0 }
