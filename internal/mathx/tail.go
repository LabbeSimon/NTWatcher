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
// Le principe est celui des valeurs extrêmes par dépassement de seuil (Pickands 1975 ; Siffer et al. 2017 pour la
// version en flot). On suit un seuil élevé t, le quantile Level de la série, et l'on ne modélise que les excès
// y = x − t des valeurs qui le dépassent. Pour les lois du domaine de Gumbel (normale, log-normale, exponentielle,
// gamma, et Pareto une fois passée au logarithme), ces excès tendent vers une loi exponentielle. Appliqué au
// logarithme d'un volume, le modèle revient à une queue de Pareto dont l'indice est donné par l'estimateur de Hill.
//
// Le paramètre d'échelle n'est jamais connu qu'à travers quelques dizaines de pics. Plutôt que de le remplacer par
// son estimation, on intègre sur ce qu'on en ignore : avec n excès de somme S et l'a priori de Jeffreys, la loi
// prédictive d'un nouvel excès est P(Y > y) = (1 + y/S)^(−n). Elle est plus lourde que l'exponentielle tant que n
// est petit et la rejoint ensuite : un modèle jeune doute de lui-même, et alerte donc peu.
type Tail struct {
	Level  float64 // quantile visé par le seuil
	Floor  float64 // plancher de l'excès moyen : une série presque constante ne rend pas chaque écart infini
	Memory float64 // nombre de pics dont on se souvient (oubli exponentiel)

	nInit int
	warm  []float64
	ready bool

	t      float64 // seuil courant
	sum, n float64 // somme et nombre (pondérés par l'oubli) des excès
	rate   float64 // fréquence observée des dépassements
	count  uint64
}

// rateMemory : nombre d'observations sur lequel la fréquence des dépassements est lissée.
const rateMemory = 400

// stepGain règle la vitesse à laquelle le seuil suit son quantile, en fraction de l'excès moyen.
const stepGain = 0.1

// NewTail crée un compteur. Il reste muet pendant ses nInit premières observations.
func NewTail(level float64, nInit int, memory, floor float64) *Tail {
	if nInit < 20 {
		nInit = 20
	}
	return &Tail{Level: level, Floor: floor, Memory: memory, nInit: nInit}
}

// Ready dit si l'étalonnage est terminé.
func (m *Tail) Ready() bool { return m.ready }

// Count renvoie le nombre d'observations reçues.
func (m *Tail) Count() uint64 { return m.count }

// Threshold renvoie le seuil courant (le quantile Level estimé).
func (m *Tail) Threshold() float64 { return m.t }

// mass renvoie le dénominateur S de la loi prédictive, plancher compris.
func (m *Tail) mass() float64 {
	if f := m.n * m.Floor; m.sum < f {
		return f
	}
	return m.sum
}

// P renvoie la probabilité qu'une valeur normale dépasse x. Elle vaut 1 tant que le modèle n'est pas prêt ou que
// x n'atteint pas la queue : seul le haut de la distribution est modélisé.
func (m *Tail) P(x float64) float64 {
	if !m.ready || !(x > m.t) {
		return 1
	}
	return m.rate * math.Exp(-m.n*math.Log1p((x-m.t)/m.mass()))
}

// Quantile renvoie la valeur qu'une observation normale ne dépasse qu'avec la probabilité q.
func (m *Tail) Quantile(q float64) float64 {
	if !m.ready {
		return math.Inf(1)
	}
	if q >= m.rate {
		return m.t
	}
	return m.t + m.mass()*math.Expm1(math.Log(m.rate/q)/m.n)
}

// Observe intègre une valeur normale au modèle.
func (m *Tail) Observe(x float64) {
	if math.IsNaN(x) || math.IsInf(x, 0) {
		return
	}
	m.count++
	if !m.ready {
		m.warm = append(m.warm, x)
		if len(m.warm) >= m.nInit {
			m.calibrate()
		}
		return
	}
	step := stepGain * m.mass() / m.n
	if x > m.t {
		rho := 1 - 1/m.Memory
		m.sum = rho*m.sum + (x - m.t)
		m.n = rho*m.n + 1
		m.rate += (1 - m.rate) / rateMemory
		// Approximation stochastique du quantile (Robbins et Monro, 1951) : à l'équilibre, la poussée vers le
		// haut des dépassements compense exactement celle vers le bas des autres valeurs.
		m.t += step * m.Level
	} else {
		m.rate -= m.rate / rateMemory
		m.t -= step * (1 - m.Level)
	}
}

// Outlier signale une valeur que l'appelant vient de juger anormale. Elle n'entre pas dans le modèle de la queue :
// une attaque ne doit pas réécrire ce qu'on tient pour normal. Elle pousse seulement le seuil d'un cran, comme
// n'importe quel dépassement. L'influence d'une anomalie est ainsi bornée quelle que soit sa taille, et un
// changement durable finit quand même par être admis, après quelques centaines de fenêtres.
func (m *Tail) Outlier() {
	if m.ready {
		m.t += stepGain * m.mass() / m.n * m.Level
	}
}

func (m *Tail) calibrate() {
	w := m.warm
	sort.Float64s(w)
	k := int(math.Ceil(m.Level * float64(len(w))))
	if k < 1 {
		k = 1
	}
	if k > len(w) {
		k = len(w)
	}
	m.t = w[k-1]
	// Un pseudo-pic de la taille du plancher tient lieu d'a priori : sans aucun vrai pic, la queue prédictive
	// décroît en 1/y, ce qui interdit toute conclusion hâtive.
	m.sum, m.n = m.Floor, 1
	peaks := 0
	for _, v := range w[k-1:] {
		if v > m.t {
			m.sum += v - m.t
			m.n++
			peaks++
		}
	}
	// Règle de succession de Laplace : la fréquence n'est jamais estimée à zéro.
	m.rate = float64(peaks+1) / float64(len(w)+2)
	m.warm = nil
	m.ready = true
}
