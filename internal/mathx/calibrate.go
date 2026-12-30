// SPDX-License-Identifier: Apache-2.0

package mathx

import "math"

// Calibrator confronte les probabilités qu'annonce un modèle aux fréquences réellement observées.
//
// Un modèle de queue prudent annonce « une fois sur mille » ce qui n'arrive qu'une fois sur cent mille, un modèle
// trop confiant fait l'inverse, et dans les deux cas le seuil d'alerte qu'on en tire est faux. Le remède est celui
// de la prédiction conforme (Vovk, Gammerman et Shafer 2005) : la probabilité annoncée ne sert plus que de score,
// s = −ln p, et l'on regarde où ce score se range parmi ceux des jugements passés. Tant que les jugements sont
// échangeables, ce rang est une probabilité exacte, quelle que soit la qualité du modèle : le modèle ne sert plus
// qu'à rendre comparables des machines qui ne se ressemblent pas.
//
// Au-delà du plus grand score connu, la queue des scores se prolonge comme toute autre (Tail). C'est l'échelle où
// ce prolongement est le plus naturel : si le modèle était exact, s suivrait une loi exponentielle de moyenne 1.
//
// La plupart des jugements portent sur des valeurs ordinaires, que le modèle ne note pas (p = 1) : ils comptent
// dans les fréquences sans encombrer la queue.
type Calibrator struct{ scores *Tail }

// NewCalibrator crée un étalonnage qui retient les k plus grands des window derniers scores et laisse parler le
// modèle seul pendant les minObs premiers jugements. Le plancher floor s'exprime en nats de score.
func NewCalibrator(k, window, minObs int, floor float64) *Calibrator {
	return &Calibrator{scores: NewTail(k, window, minObs, floor)}
}

// Ready dit si l'étalonnage a vu assez de jugements pour corriger le modèle.
func (c *Calibrator) Ready() bool { return c.scores.Ready() }

// P renvoie la fréquence à laquelle un fait normal reçoit du modèle une probabilité aussi petite que p. Tant que
// l'étalonnage n'est pas prêt, le modèle est cru sur parole.
func (c *Calibrator) P(p float64) float64 {
	if !c.scores.Ready() {
		return p
	}
	if !(p < 1) {
		return 1
	}
	return c.scores.P(-math.Log(p))
}

// Limit renvoie la probabilité que le modèle doit annoncer pour qu'un fait soit réellement de fréquence q.
func (c *Calibrator) Limit(q float64) float64 {
	if !c.scores.Ready() {
		return q
	}
	return math.Exp(-c.scores.Quantile(q))
}

// Observe range le jugement d'un fait : p est ce que le modèle en disait avant de l'apprendre.
func (c *Calibrator) Observe(p float64) {
	switch {
	case math.IsNaN(p):
	case p >= 1:
		c.scores.Below()
	default:
		c.scores.Observe(-math.Log(math.Max(p, 1e-300)))
	}
}

// ObserveTempered range un jugement, en donnant à celui d'un fait jugé anormal au seuil q le score d'un
// dépassement ordinaire : une attaque ne doit pas déplacer l'étalon qui l'a jugée (voir Tail.Temper).
func (c *Calibrator) ObserveTempered(p, q float64) {
	if p < c.Limit(q) {
		p = c.Limit(q / math.E)
	}
	c.Observe(p)
}
