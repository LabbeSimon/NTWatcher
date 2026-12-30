// SPDX-License-Identifier: Apache-2.0

package mathx

import "math"

// Deux tests de périodicité, parce qu'il existe deux façons d'être régulier.
//
// Une minuterie qui dort T secondes après chaque appel (le « sleep » d'un implant) produit des écarts presque
// égaux, mais sa phase dérive : chaque gigue s'ajoute aux précédentes, et au bout de quelques dizaines de cycles
// le spectre ne montre plus de raie nette. Le test de concentration regarde les écarts eux-mêmes et la voit.
//
// Une tâche planifiée sur l'horloge (« toutes les cinq minutes ») garde sa phase indéfiniment, même si des appels
// manquent ou si d'autres connexions s'intercalent. Les écarts sont alors brouillés, mais le spectre garde une
// raie : c'est le test de Fisher qui la voit.

// FFT calcule en place la transformée de Fourier discrète de (re, im). La longueur doit être une puissance de deux.
func FFT(re, im []float64) {
	n := len(re)
	if n != len(im) || n&(n-1) != 0 {
		panic("mathx.FFT: length must be a power of two")
	}
	for i, j := 1, 0; i < n; i++ { // permutation par inversion des bits
		bit := n >> 1
		for ; j&bit != 0; bit >>= 1 {
			j ^= bit
		}
		j ^= bit
		if i < j {
			re[i], re[j] = re[j], re[i]
			im[i], im[j] = im[j], im[i]
		}
	}
	for size := 2; size <= n; size <<= 1 {
		half := size >> 1
		ang := -2 * math.Pi / float64(size)
		cr, ci := math.Cos(ang), math.Sin(ang)
		for start := 0; start < n; start += size {
			wr, wi := 1.0, 0.0
			for k := 0; k < half; k++ {
				a, b := start+k, start+k+half
				tr := re[b]*wr - im[b]*wi
				ti := re[b]*wi + im[b]*wr
				re[b], im[b] = re[a]-tr, im[a]-ti
				re[a], im[a] = re[a]+tr, im[a]+ti
				wr, wi = wr*cr-wi*ci, wr*ci+wi*cr
			}
		}
	}
}

// FisherG applique le test exact de Fisher (1929) à la série x, de longueur puissance de deux.
//
// La statistique g est la part de la plus forte ordonnée du périodogramme dans la puissance totale de la bande
// examinée (fréquences kmin à N/2 − 1, en cycles sur la durée de la série). Sous l'hypothèse d'un bruit blanc, les
// m ordonnées sont échangeables et P(g > x) = Σ_j (−1)^(j−1) C(m, j) (1 − j·x)^(m−1). On n'en garde que le premier
// terme, m(1 − x)^(m−1), qui majore la somme : la probabilité renvoyée est donc prudente. Renvoie g, l'indice k de
// la raie et ln p.
func FisherG(x []float64, kmin int) (g float64, k int, lnP float64) {
	n := len(x)
	if n < 8 {
		return 0, 0, 0
	}
	mean := 0.0
	for _, v := range x {
		mean += v
	}
	mean /= float64(n)
	re := make([]float64, n)
	im := make([]float64, n)
	for i, v := range x {
		re[i] = v - mean
	}
	FFT(re, im)
	if kmin < 1 {
		kmin = 1
	}
	sum, best, m := 0.0, 0.0, 0
	for i := kmin; i < n/2; i++ {
		pw := re[i]*re[i] + im[i]*im[i]
		sum += pw
		m++
		if pw > best {
			best, k = pw, i
		}
	}
	if m < 2 || sum <= 0 {
		return 0, 0, 0
	}
	g = best / sum
	if g >= 1 {
		return 1, k, math.Inf(-1)
	}
	lnP = math.Log(float64(m)) + float64(m-1)*math.Log1p(-g)
	if lnP > 0 {
		lnP = 0
	}
	return g, k, lnP
}

// Regularity est le verdict du test de concentration.
type Regularity struct {
	Period float64 // médiane des écarts
	Jitter float64 // écart absolu médian rapporté à la médiane
	In, Of int     // écarts tombés dans la bande, écarts testés
	LnP    float64 // ln de la probabilité d'en voir autant par hasard
}

// bandMax renvoie le maximum, sur toutes les positions c du centre, de la probabilité qu'un écart exponentiel
// tombe dans [c(1−w), c(1+w)]. La bande étant relative, ce maximum ne dépend pas du rythme des arrivées. Il est
// atteint en c* = ln((1+w)/(1−w))/(2w), pour un rythme unité.
func bandMax(w float64) float64 {
	c := math.Log((1+w)/(1-w)) / (2 * w)
	return math.Exp(-c*(1-w)) - math.Exp(-c*(1+w))
}

// ConcentrationTest dit si les écarts entre événements se serrent autour d'une période.
//
// Sous l'hypothèse nulle, les arrivées sont sans mémoire (processus de Poisson) et les écarts sont exponentiels :
// très dispersés, jamais groupés autour de leur médiane. On partage les écarts en deux moitiés entrelacées. La
// première ne sert qu'à fixer un centre, sa médiane. Dans la seconde, indépendante de la première, on compte les
// écarts à moins de w (en relatif) du centre. Quel que soit ce centre, chacun y tombe avec une probabilité au plus
// bandMax(w), environ 0,19 pour w = 0,25 : le compte est dominé par une loi binomiale, dont la queue donne une
// probabilité exacte et sans asymptotique. Une balise place là presque tous ses écarts, et jusqu'à un quart
// d'appels manqués ou parasites ne change pas le verdict.
//
// minDelta est le plus petit écart que l'appelant a pu observer (il a fusionné les événements plus proches) : la
// loi nulle est alors une exponentielle tronquée, et la borne est corrigée en conséquence.
func ConcentrationTest(deltas []float64, w, minDelta float64) Regularity {
	var a, b []float64
	for i, d := range deltas {
		if i%2 == 0 {
			a = append(a, d)
		} else {
			b = append(b, d)
		}
	}
	if len(a) < 3 || len(b) < 3 {
		return Regularity{}
	}
	center := Median(a)
	if !(center > 0) {
		return Regularity{}
	}
	lo, hi := center*(1-w), center*(1+w)
	in := 0
	for _, d := range b {
		if d >= lo && d <= hi {
			in++
		}
	}
	p0 := bandMax(w) * math.Exp(math.Ln2*minDelta/center)
	med := Median(deltas)
	dev := make([]float64, len(deltas))
	for i, d := range deltas {
		dev[i] = math.Abs(d - med)
	}
	return Regularity{Period: med, Jitter: Median(dev) / med, In: in, Of: len(b), LnP: LnBinomTail(len(b), in, p0)}
}
