// SPDX-License-Identifier: Apache-2.0

// Package mathx rassemble les outils statistiques de NTWatcher. Chacun répond à la même question, « à quel point
// ceci est-il inattendu ? », et y répond par une probabilité sous un modèle du trafic normal. C'est ce qui rend
// comparables un balayage de ports, un envoi massif et une balise : tous se mesurent en bits de surprise.
package mathx

import (
	"math"
	"sort"
)

// SurpriseBits convertit une probabilité en surprise de Shannon : 20 bits pour un événement sur un million.
func SurpriseBits(p float64) float64 {
	if p >= 1 {
		return 0
	}
	if p < 1e-300 {
		p = 1e-300
	}
	return -math.Log2(p)
}

// Tail apprend la queue haute d'une série et dit, pour toute valeur, la probabilité qu'une valeur normale la
// dépasse.
//
// Il ne garde que les K plus grandes des dernières observations. La k-ième, X(k), sert de seuil, et les k − 1
// valeurs au-dessus donnent la forme de la queue. Deux résultats classiques font le reste.
//
// Le premier ne suppose rien : si les observations sont échangeables, la suivante dépasse X(k) avec la probabilité
// k/(N + 1), exactement, quelle que soit leur loi.
//
// Le second est le théorème de Pickands, Balkema et de Haan : au-dessus d'un seuil élevé, les excès de presque
// toute loi suivent une loi de Pareto généralisée. Pour les lois du domaine de Gumbel (normale, log-normale,
// exponentielle, gamma, et Pareto une fois passée au logarithme), c'est une exponentielle. Appliqué au logarithme
// d'un volume, le modèle revient à une queue de Pareto dont l'indice est donné par l'estimateur de Hill (1975).
// Son échelle n'est connue qu'à travers k − 1 excès de somme S : plutôt que de la remplacer par son estimation, on
// intègre sur ce qu'on en ignore. Avec l'a priori de Jeffreys, la loi prédictive d'un nouvel excès est
// P(Y > y) = (1 + y/S)^(−(k−1)), et cette formule est exacte en fréquence : sur une queue exponentielle, une
// valeur annoncée « une sur mille » arrive une fois sur mille, même quand k vaut cinq.
//
// Le produit des deux donne P(X > x) = k/(N + 1) · (1 + (x − X(k))/S)^(−(k−1)). Sur une queue plus légère que
// l'exponentielle le modèle pèche par prudence, jamais par excès. Et comme k croît avec N (règle k = √N), le seuil
// monte à mesure que l'histoire s'allonge : le modèle s'affine sans réglage.
type Tail struct {
	K      int     // plus grandes valeurs retenues, au plus
	Window int     // observations dont le compteur se souvient (entre Window/2 et Window, par époques)
	MinObs int     // observations avant le premier jugement
	Level  float64 // s'il est fixé, le seuil est ce quantile ; sinon il suit la règle k = √N
	Floor  float64 // plancher de l'excès moyen : une série presque constante ne rend pas chaque écart infini

	// Pool, s'il est fourni, donne l'échelle des excès d'un groupe de compteurs de même nature : c'est l'a priori
	// de celui-ci, pour un poids de Kappa excès au plus (voir Pool).
	Pool  *Pool
	Kappa float64

	cur, old   []float64 // plus grandes valeurs de l'époque en cours et de la précédente, décroissantes
	nCur, nOld int
	count      uint64

	// paramètres déduits, recalculés à la demande
	stale       bool
	ready       bool
	t, sum, nEx float64
	rate        float64
	merged      []float64

	// part versée au groupe lors de son dernier recensement
	poolGen          uint64
	poolSum, poolNEx float64
}

// NewTail crée un compteur qui retient les k plus grandes des window dernières observations et se tait pendant
// les minObs premières.
func NewTail(k, window, minObs int, floor float64) *Tail {
	if k < 4 {
		k = 4
	}
	if window < 4*k {
		window = 4 * k
	}
	if minObs < 8 {
		minObs = 8
	}
	return &Tail{K: k, Window: window, MinObs: minObs, Floor: floor, stale: true}
}

// insertDesc range x dans la liste décroissante s, limitée à k éléments.
func insertDesc(s []float64, x float64, k int) []float64 {
	if len(s) == k && x <= s[k-1] {
		return s
	}
	i := sort.Search(len(s), func(i int) bool { return s[i] < x })
	if len(s) < k {
		s = append(s, 0)
	}
	copy(s[i+1:], s[i:])
	s[i] = x
	return s
}

// advance compte une observation de plus. Deux époques d'une demi-fenêtre se relaient : quand la courante est
// pleine, elle devient l'ancienne et l'ancienne est oubliée. Les K plus grandes valeurs de leur réunion se trouvent
// forcément parmi les K plus grandes de chacune.
func (m *Tail) advance() {
	m.count++
	if m.nCur >= m.Window/2 {
		m.old, m.cur = m.cur, m.old[:0]
		m.nOld, m.nCur = m.nCur, 0
	}
	m.nCur++
	m.stale = true
}

// Observe intègre une valeur au modèle.
func (m *Tail) Observe(x float64) {
	if math.IsNaN(x) || math.IsInf(x, 0) {
		return
	}
	m.advance()
	m.cur = insertDesc(m.cur, x, m.K)
}

// Rotate clôt l'époque en cours sans attendre qu'elle soit pleine. Un appelant qui connaît l'heure s'en sert pour
// que la mémoire du compteur couvre une durée, et non un nombre d'observations : un jour entier, par exemple, pour
// une série qui suit le rythme du jour et de la nuit.
func (m *Tail) Rotate() {
	m.old, m.cur = m.cur, m.old[:0]
	m.nOld, m.nCur = m.nCur, 0
	m.stale = true
}

// Below compte une observation dont on sait seulement qu'elle n'atteint pas la queue. Elle pèse dans les fréquences
// sans prendre place parmi les plus grandes valeurs : c'est ce qu'il faut à une série dont la plupart des termes
// sont nuls, et qui sans cela verrait son seuil buter sur zéro.
func (m *Tail) Below() { m.advance() }

// Temper renvoie x tel quel s'il reste sous le quantile q, et sinon la valeur typique d'un dépassement de ce
// quantile : le quantile q/e, soit le seuil d'alerte plus un excès moyen.
//
// C'est l'accoutumance. Un fait jugé anormal doit entrer dans le modèle, sans quoi une sauvegarde nocturne
// alerterait chaque nuit ; mais pas avec sa vraie taille, sans quoi une seule attaque rendrait le compteur aveugle.
// Lui donner la taille d'un dépassement ordinaire règle les deux. Son influence est bornée, et s'il était en
// réalité normal (une fausse alerte), la somme des excès garde la bonne espérance : un simple écrêtage au seuil la
// tirerait vers le bas, et le seuil avec elle.
func (m *Tail) Temper(x, q float64) float64 {
	if x > m.Quantile(q) {
		return m.Quantile(q / math.E)
	}
	return x
}

// ObserveTempered intègre une valeur après l'avoir tempérée au seuil q (voir Temper).
func (m *Tail) ObserveTempered(x, q float64) { m.Observe(m.Temper(x, q)) }

func (m *Tail) refresh() {
	if !m.stale {
		return
	}
	m.stale = false
	n := m.nCur + m.nOld
	// Fusion des deux listes décroissantes, arrêtée à K éléments.
	mg := m.merged[:0]
	for i, j := 0, 0; len(mg) < m.K && (i < len(m.cur) || j < len(m.old)); {
		if j >= len(m.old) || (i < len(m.cur) && m.cur[i] >= m.old[j]) {
			mg = append(mg, m.cur[i])
			i++
		} else {
			mg = append(mg, m.old[j])
			j++
		}
	}
	m.merged = mg
	m.ready = n >= m.MinObs && len(mg) >= 2
	if !m.ready {
		return
	}
	k := int(math.Sqrt(float64(n)))
	if m.Level > 0 {
		k = int(math.Ceil((1 - m.Level) * float64(n)))
	}
	k = min(max(k, 2), len(mg))
	m.t, m.sum = mg[k-1], 0
	for _, v := range mg[:k-1] {
		m.sum += v - m.t
	}
	m.nEx = float64(k - 1)
	m.rate = float64(k) / float64(n+1)
}

// Ready dit si le compteur a vu assez d'observations pour juger.
func (m *Tail) Ready() bool { m.refresh(); return m.ready }

// Count renvoie le nombre d'observations reçues depuis la création.
func (m *Tail) Count() uint64 { return m.count }

// Threshold renvoie le seuil courant : la k-ième plus grande des observations retenues.
func (m *Tail) Threshold() float64 { m.refresh(); return m.t }

// params renvoie le dénominateur S et l'exposant n de la loi prédictive : les excès du compteur, l'a priori du
// groupe s'il y en a un, et le plancher.
func (m *Tail) params() (mass, n float64) {
	mass, n = m.sum, m.nEx
	if p := m.Pool; p != nil {
		ps, pn := p.sum, p.n
		if m.poolGen == p.gen { // le groupe sans ce compteur-ci : on ne se cite pas soi-même comme témoin
			ps, pn = ps-m.poolSum, pn-m.poolNEx
		}
		if pn >= 1 && ps > 0 {
			k := math.Min(m.Kappa, pn)
			mass += k * ps / pn
			n += k
		}
	}
	if f := n * m.Floor; mass < f {
		mass = f
	}
	return mass, n
}

// P renvoie la probabilité qu'une valeur normale dépasse x. Elle vaut 1 tant que le modèle n'est pas prêt ou que
// x n'atteint pas la queue : seul le haut de la distribution est modélisé.
func (m *Tail) P(x float64) float64 {
	m.refresh()
	if !m.ready || !(x > m.t) {
		return 1
	}
	mass, n := m.params()
	return m.rate * math.Exp(-n*math.Log1p((x-m.t)/mass))
}

// Quantile renvoie la valeur qu'une observation normale ne dépasse qu'avec la probabilité q.
func (m *Tail) Quantile(q float64) float64 {
	m.refresh()
	if !m.ready {
		return math.Inf(1)
	}
	if q >= m.rate {
		return m.t
	}
	mass, n := m.params()
	return m.t + mass*math.Expm1(math.Log(m.rate/q)/n)
}

// Pool est ce que plusieurs compteurs savent ensemble de l'échelle des excès.
//
// Une machine seule ne montre que quelques pics, trop peu pour estimer une queue. Mais cent machines en montrent
// des centaines, et leurs queues se ressemblent : chacune a son propre seuil, toutes partagent à peu près la même
// façon de le dépasser. Le modèle est hiérarchique (Bayes empirique). L'échelle moyenne σ̄ du groupe sert d'a priori
// Gamma(κ, κ·σ̄) à l'inverse de l'échelle de chaque compteur ; après n excès de somme S, sa loi prédictive devient
// P(Y > y) = (1 + y/(S + κ·σ̄))^(−(n + κ)). Un compteur jeune parle donc avec la voix du groupe, un compteur
// ancien avec la sienne.
//
// Le groupe est recensé périodiquement : Reset, puis Add pour chaque compteur.
type Pool struct {
	sum, n float64
	gen    uint64
}

// Reset vide le groupe avant un nouveau recensement.
func (p *Pool) Reset() {
	p.sum, p.n = 0, 0
	p.gen++
}

// Add verse au groupe les excès d'un compteur prêt.
func (p *Pool) Add(m *Tail) {
	if m.Ready() {
		p.sum += m.sum
		p.n += m.nEx
		m.poolGen, m.poolSum, m.poolNEx = p.gen, m.sum, m.nEx
	}
}

// Mean renvoie l'excès moyen du groupe au dernier recensement, 0 s'il est vide.
func (p *Pool) Mean() float64 {
	if p.n == 0 {
		return 0
	}
	return p.sum / p.n
}
