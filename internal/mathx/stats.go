// SPDX-License-Identifier: Apache-2.0

package mathx

import (
	"math"
	"sort"
)

// EntropyAcc accumule les effectifs d'une distribution empirique pour en tirer l'entropie de Shannon.
type EntropyAcc struct {
	n   float64
	clc float64 // Σ c·ln c
	k   int
	max float64
}

// Add ajoute une catégorie d'effectif c.
func (e *EntropyAcc) Add(c uint64) {
	if c == 0 {
		return
	}
	f := float64(c)
	e.n += f
	e.clc += f * math.Log(f)
	e.k++
	if f > e.max {
		e.max = f
	}
}

// N renvoie l'effectif total, K le nombre de catégories, TopShare la part de la plus grosse.
func (e *EntropyAcc) N() float64 { return e.n }
func (e *EntropyAcc) K() int     { return e.k }
func (e *EntropyAcc) TopShare() float64 {
	if e.n == 0 {
		return 0
	}
	return e.max / e.n
}

// Bits renvoie l'entropie en bits. L'estimateur naïf H = −Σ p ln p sous-estime l'entropie d'un petit échantillon ;
// la correction de Miller et Madow (1955) lui ajoute (K − 1)/(2N).
func (e *EntropyAcc) Bits() float64 {
	if e.n <= 0 {
		return 0
	}
	h := math.Log(e.n) - e.clc/e.n
	h += float64(e.k-1) / (2 * e.n)
	if h < 0 { // arrondi : une seule catégorie donne −1e-16
		return 0
	}
	return h / math.Ln2
}

// Normalized rapporte l'entropie à son maximum log2(K) : 1 quand tout est équiréparti, 0 quand une seule catégorie
// porte tout. Cette forme dépend peu du volume, ce qui la rend comparable entre une nuit calme et une heure de
// pointe.
func (e *EntropyAcc) Normalized() float64 {
	if e.k < 2 {
		return 0
	}
	v := e.Bits() / math.Log2(float64(e.k))
	if v > 1 {
		v = 1
	}
	return v
}

// Walk est une somme cumulée de Bernoulli : la marche aléatoire à seuil de Jung, Paxson, Berger et Balakrishnan
// (2004), avec la barrière réfléchissante de Schechter, Jung et Berger (2004).
//
// Chaque premier contact d'une machine avec un service est une épreuve. Une machine saine réussit avec la
// probabilité theta0, un balayeur avec theta1 < theta0. On cumule le logarithme du rapport de vraisemblance : un
// échec ajoute ln((1−θ1)/(1−θ0)), un succès retire ln(θ0/θ1), et la somme ne descend pas sous zéro. C'est le CUSUM
// de Page (1954), optimal pour détecter au plus tôt un changement de régime (Lorden 1971, Moustakides 1986). Sous
// le régime normal, le nombre moyen d'épreuves avant une fausse alarme vaut au moins e^H : le seuil se déduit donc
// directement du taux de fausses alarmes que l'on accepte.
type Walk struct {
	Fail, Succ float64 // pas en cas d'échec (> 0) et de succès (< 0)
	H          float64 // seuil d'alarme
}

// NewWalk construit la marche pour les probabilités de succès theta0 (normal) et theta1 (balayeur).
func NewWalk(theta0, theta1, h float64) Walk {
	return Walk{Fail: math.Log((1 - theta1) / (1 - theta0)), Succ: math.Log(theta1 / theta0), H: h}
}

// Step avance la somme s d'une épreuve et renvoie la nouvelle somme.
func (w Walk) Step(s float64, failed bool) float64 {
	if failed {
		s += w.Fail
	} else {
		s += w.Succ
	}
	if s < 0 {
		s = 0
	}
	return s
}

// LnBinomTail renvoie ln P(X ≥ k) pour X de loi binomiale (n, p), calculé en logarithmes pour rester exact quand
// la probabilité devient infime.
func LnBinomTail(n, k int, p float64) float64 {
	switch {
	case k <= 0:
		return 0
	case k > n || p <= 0:
		return math.Inf(-1)
	case p >= 1:
		return 0
	}
	lp, lq := math.Log(p), math.Log1p(-p)
	lgn, _ := math.Lgamma(float64(n + 1))
	acc := math.Inf(-1)
	for i := k; i <= n; i++ {
		a, _ := math.Lgamma(float64(i + 1))
		b, _ := math.Lgamma(float64(n - i + 1))
		acc = logAdd(acc, lgn-a-b+float64(i)*lp+float64(n-i)*lq)
	}
	if acc > 0 {
		acc = 0
	}
	return acc
}

// logAdd renvoie ln(e^a + e^b).
func logAdd(a, b float64) float64 {
	if a < b {
		a, b = b, a
	}
	if math.IsInf(b, -1) {
		return a
	}
	return a + math.Log1p(math.Exp(b-a))
}

// Median renvoie la médiane de v, sans le modifier.
func Median(v []float64) float64 {
	if len(v) == 0 {
		return math.NaN()
	}
	s := append([]float64(nil), v...)
	sort.Float64s(s)
	n := len(s)
	if n%2 == 1 {
		return s[n/2]
	}
	return (s[n/2-1] + s[n/2]) / 2
}
