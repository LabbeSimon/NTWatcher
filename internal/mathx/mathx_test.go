// SPDX-License-Identifier: Apache-2.0

package mathx

import (
	"math"
	"math/rand/v2"
	"testing"
)

func near(a, b, tol float64) bool { return math.Abs(a-b) <= tol }

func TestEntropy(t *testing.T) {
	var e EntropyAcc
	for i := 0; i < 8; i++ {
		e.Add(100)
	}
	// 3 bits pour huit catégories égales, plus la correction (K−1)/(2N) convertie en bits.
	want := 3 + 7.0/(2*800)/math.Ln2
	if !near(e.Bits(), want, 1e-9) {
		t.Fatalf("Bits = %v, want %v", e.Bits(), want)
	}
	if e.Normalized() != 1 {
		t.Fatalf("Normalized = %v, want 1", e.Normalized())
	}
	var one EntropyAcc
	one.Add(42)
	if one.Bits() != 0 || one.Normalized() != 0 {
		t.Fatalf("single category: %v %v", one.Bits(), one.Normalized())
	}
	var skew EntropyAcc
	skew.Add(990)
	for i := 0; i < 10; i++ {
		skew.Add(1)
	}
	if n := skew.Normalized(); n > 0.1 {
		t.Fatalf("dominated distribution should be near 0, got %v", n)
	}
	if !near(skew.TopShare(), 0.99, 1e-9) {
		t.Fatalf("TopShare = %v", skew.TopShare())
	}
}

// falseAlarms fait défiler une série et renvoie la fréquence à laquelle le compteur la juge plus rare que q.
func falseAlarms(m *Tail, draw func() float64, n int, q float64) float64 {
	hits, tested := 0, 0
	for i := 0; i < n; i++ {
		x := draw()
		if m.Ready() {
			tested++
			if m.P(x) < q {
				hits++
			}
		}
		m.Observe(x)
	}
	return float64(hits) / float64(tested)
}

// Sur une queue exponentielle la probabilité annoncée est exacte : une valeur dite « une sur mille » arrive une
// fois sur mille, que le compteur retienne trente-deux valeurs sur deux mille ou huit sur soixante.
func TestTailExactOnExponential(t *testing.T) {
	for _, c := range []struct{ k, window, minObs int }{{32, 2000, 50}, {8, 60, 20}} {
		for _, q := range []float64{1e-2, 1e-3} {
			rng := rand.New(rand.NewPCG(1, 2))
			m := NewTail(c.k, c.window, c.minObs, 1e-6)
			got := falseAlarms(m, rng.ExpFloat64, 1000000, q)
			if got < 0.85*q || got > 1.15*q {
				t.Errorf("k=%d window=%d q=%g: observed frequency %g", c.k, c.window, q, got)
			}
		}
	}
}

// Une queue gaussienne est plus légère que l'exponentielle : le modèle doit pécher par prudence, jamais par excès.
func TestTailConservativeOnGaussian(t *testing.T) {
	for _, q := range []float64{1e-2, 1e-3} {
		rng := rand.New(rand.NewPCG(3, 4))
		m := NewTail(32, 2000, 50, 1e-6)
		got := falseAlarms(m, rng.NormFloat64, 1000000, q)
		if got > 1.05*q {
			t.Errorf("q=%g: observed frequency %g exceeds the budget", q, got)
		}
	}
}

// Le logarithme d'une loi de Pareto est exponentiel : c'est le cas où le modèle est exact sur des volumes.
func TestTailExactOnLogPareto(t *testing.T) {
	rng := rand.New(rand.NewPCG(31, 32))
	m := NewTail(32, 2000, 50, 1e-6)
	const q = 1e-3
	pareto := func() float64 { return math.Log(1e4 * math.Pow(1-rng.Float64(), -1/1.3)) } // indice 1,3 : queue très lourde
	if got := falseAlarms(m, pareto, 1000000, q); got < 0.85*q || got > 1.15*q {
		t.Errorf("observed frequency %g for q=%g", got, q)
	}
}

func TestTailQuantileInvertsP(t *testing.T) {
	rng := rand.New(rand.NewPCG(5, 6))
	m := NewTail(32, 2000, 50, 0.05)
	for i := 0; i < 20000; i++ {
		m.Observe(rng.ExpFloat64())
	}
	for _, q := range []float64{1e-2, 1e-4, 1e-8} {
		z := m.Quantile(q)
		if p := m.P(z); !near(p/q, 1, 1e-6) {
			t.Errorf("P(Quantile(%g)) = %g", q, p)
		}
	}
	if m.P(m.Threshold()-1) != 1 {
		t.Errorf("below the threshold P must be 1")
	}
}

// Le compteur oublie : après un changement de régime vers le bas, les anciens pics finissent par sortir de sa
// mémoire et le seuil redescend.
func TestTailForgets(t *testing.T) {
	rng := rand.New(rand.NewPCG(33, 34))
	m := NewTail(16, 400, 50, 0.05)
	for i := 0; i < 1000; i++ {
		m.Observe(50 + rng.ExpFloat64())
	}
	high := m.Threshold()
	for i := 0; i < 1000; i++ {
		m.Observe(rng.ExpFloat64())
	}
	if low := m.Threshold(); high < 50 || low > 10 {
		t.Errorf("threshold went from %v to %v", high, low)
	}
}

// Une série constante ne doit ni alerter sur elle-même, ni rester aveugle à un vrai saut.
func TestTailConstantSeries(t *testing.T) {
	m := NewTail(32, 2000, 50, 0.1)
	for i := 0; i < 5000; i++ {
		if m.Ready() && m.P(5) < 1e-3 {
			t.Fatalf("constant value flagged at step %d (p=%g)", i, m.P(5))
		}
		m.Observe(5)
	}
	if p := m.P(8); p > 1e-6 {
		t.Errorf("a jump of e^3 should be very surprising, p=%g", p)
	}
	if p := m.P(5.2); p < 1e-3 {
		t.Errorf("a 20%% wobble should not be, p=%g", p)
	}
}

// Accoutumance : un fait hors norme qui se répète est signalé les premières fois, puis admis. Chaque occurrence
// entre dans le modèle ramenée à la plus grande valeur encore plausible.
func TestTailHabituation(t *testing.T) {
	rng := rand.New(rand.NewPCG(7, 8))
	m := NewTail(32, 2000, 50, 0.05)
	const q = 1e-4
	feed := func(shift float64, n int) (alarms int) {
		for i := 0; i < n; i++ {
			x := shift + rng.ExpFloat64()
			if m.Ready() && m.P(x) < q {
				alarms++
				m.ObserveTempered(x, q)
				continue
			}
			m.Observe(x)
		}
		return alarms
	}
	feed(0, 5000)
	early := feed(30, 5)
	feed(30, 500)
	late := feed(30, 5000)
	if early != 5 {
		t.Errorf("the new regime should be flagged at first, got %d/5", early)
	}
	if late > 15 {
		t.Errorf("the new regime should be learned eventually, still %d/5000 alarms", late)
	}
}

// Un compteur qui n'a vu que peu de pics s'appuie sur ce que les autres savent de l'échelle des excès : il reste
// prudent, mais retrouve presque toute sa puissance.
func TestTailBorrowsStrengthFromPool(t *testing.T) {
	rng := rand.New(rand.NewPCG(21, 22))
	pool := &Pool{}
	pool.Reset()
	for i := 0; i < 40; i++ { // quarante compteurs bien établis, de seuils différents mais de même échelle
		m := NewTail(32, 2000, 40, 0.05)
		for j := 0; j < 3000; j++ {
			m.Observe(float64(i) + 0.5*rng.ExpFloat64())
		}
		pool.Add(m)
	}
	if !near(pool.Mean(), 0.5, 0.05) {
		t.Fatalf("pooled scale %v, want about 0.5", pool.Mean())
	}
	young := func(p *Pool) *Tail {
		m := NewTail(32, 2000, 40, 0.05)
		m.Pool, m.Kappa = p, 20
		for j := 0; j < 40; j++ {
			m.Observe(100 + 0.5*rng.ExpFloat64())
		}
		return m
	}
	// Une valeur à douze échelles du bas de la distribution : sa vraie probabilité est e^(−12), six sur un million.
	const x, truth = 100 + 0.5*12, 6.1e-6
	var alone, helped []float64
	inBand := 0
	for i := 0; i < 300; i++ {
		alone = append(alone, young(nil).P(x))
		p := young(pool).P(x)
		helped = append(helped, p)
		if p > truth/30 && p < truth*30 {
			inBand++
		}
	}
	if inBand < 270 {
		t.Errorf("with the pool, only %d/300 young counters land within a factor 30 of the truth", inBand)
	}
	if ma, mh := Median(alone), Median(helped); ma < 5*mh {
		t.Errorf("a young counter on its own should be far more cautious: median p %g alone, %g with the pool", ma, mh)
	}
	// Tenue du budget : la fréquence des fausses alarmes d'un compteur jeune et épaulé reste sous le seuil annoncé.
	const q = 1e-3
	hits, n := 0, 0
	for i := 0; i < 400; i++ {
		m := young(pool)
		for j := 0; j < 1000; j++ {
			v := 100 + 0.5*rng.ExpFloat64()
			n++
			if m.P(v) < q {
				hits++
			}
			m.Observe(v)
		}
	}
	if f := float64(hits) / float64(n); f > 1.5*q {
		t.Errorf("false alarm frequency %g for q=%g", f, q)
	}
}

func TestWalk(t *testing.T) {
	w := NewWalk(0.8, 0.2, 10)
	if !near(w.Fail, math.Log(4), 1e-12) || !near(w.Succ, -math.Log(4), 1e-12) {
		t.Fatalf("steps: %+v", w)
	}
	s := 0.0
	s = w.Step(s, false)
	if s != 0 {
		t.Fatalf("the walk must not go below zero")
	}
	for i := 0; i < 8; i++ {
		s = w.Step(s, true)
	}
	if s < w.H {
		t.Fatalf("eight failures in a row should cross h=10, s=%v", s)
	}
}

// Sous le régime normal, la marche ne doit franchir le seuil qu'après e^h épreuves au moins, en moyenne.
func TestWalkFalseAlarmBound(t *testing.T) {
	rng := rand.New(rand.NewPCG(9, 10))
	const h = 5.0
	w := NewWalk(0.8, 0.2, h)
	const trials = 4000000
	s, alarms := 0.0, 0
	for i := 0; i < trials; i++ {
		s = w.Step(s, rng.Float64() > 0.8)
		if s >= w.H {
			alarms++
			s = 0
		}
	}
	if arl := float64(trials) / float64(alarms+1); arl < math.Exp(h) {
		t.Errorf("average run length %.0f is below the bound e^h = %.0f", arl, math.Exp(h))
	}
}

func TestLnBinomTail(t *testing.T) {
	if got := math.Exp(LnBinomTail(10, 3, 0.2)); !near(got, 0.3222004736, 1e-9) {
		t.Errorf("P(Bin(10,0.2) >= 3) = %v", got)
	}
	if LnBinomTail(10, 0, 0.2) != 0 {
		t.Errorf("k=0 must give probability 1")
	}
	if !math.IsInf(LnBinomTail(10, 11, 0.2), -1) {
		t.Errorf("k>n must give probability 0")
	}
	// Queue lointaine : p^n exactement.
	if got, want := LnBinomTail(40, 40, 0.19), 40*math.Log(0.19); !near(got, want, 1e-9) {
		t.Errorf("far tail: %v want %v", got, want)
	}
}

func TestFFTMatchesNaiveDFT(t *testing.T) {
	rng := rand.New(rand.NewPCG(11, 12))
	const n = 64
	re, im := make([]float64, n), make([]float64, n)
	x := make([]float64, n)
	for i := range x {
		x[i] = rng.NormFloat64()
		re[i] = x[i]
	}
	FFT(re, im)
	for k := 0; k < n; k++ {
		var wr, wi float64
		for j, v := range x {
			a := -2 * math.Pi * float64(j*k) / n
			wr += v * math.Cos(a)
			wi += v * math.Sin(a)
		}
		if !near(re[k], wr, 1e-9) || !near(im[k], wi, 1e-9) {
			t.Fatalf("bin %d: got (%v,%v) want (%v,%v)", k, re[k], im[k], wr, wi)
		}
	}
}

func TestFisherG(t *testing.T) {
	rng := rand.New(rand.NewPCG(13, 14))
	const n = 1024
	// Bruit blanc : la probabilité annoncée ne doit pas descendre sous 5 % plus d'une fois sur vingt.
	low := 0
	const trials = 400
	for i := 0; i < trials; i++ {
		x := make([]float64, n)
		for j := range x {
			x[j] = rng.NormFloat64()
		}
		if _, _, lnP := FisherG(x, 4); lnP < math.Log(0.05) {
			low++
		}
	}
	if float64(low)/trials > 0.08 {
		t.Errorf("white noise rejected %d/%d times at 5%%", low, trials)
	}
	// Une sinusoïde noyée dans un bruit trois fois plus fort qu'elle ressort quand même.
	x := make([]float64, n)
	for j := range x {
		x[j] = math.Sin(2*math.Pi*37*float64(j)/n) + 3*rng.NormFloat64()
	}
	_, k, lnP := FisherG(x, 4)
	if k != 37 || lnP > math.Log(1e-6) {
		t.Errorf("hidden sinusoid: k=%d lnP=%v", k, lnP)
	}
}

func TestConcentrationTest(t *testing.T) {
	rng := rand.New(rand.NewPCG(15, 16))
	// Hypothèse nulle : arrivées de Poisson. Le test est exact, donc au plus 1 % de rejets au seuil de 1 %.
	rejected := 0
	const trials = 5000
	for i := 0; i < trials; i++ {
		d := make([]float64, 40)
		for j := range d {
			d[j] = 60 * rng.ExpFloat64()
		}
		if r := ConcentrationTest(d, 0.25, 0); r.LnP < math.Log(0.01) {
			rejected++
		}
	}
	if float64(rejected)/trials > 0.012 {
		t.Errorf("Poisson arrivals rejected %d/%d times at 1%%", rejected, trials)
	}
	// Balise de 60 s avec 20 % de gigue et un appel manqué sur cinq.
	d := make([]float64, 40)
	for j := range d {
		d[j] = 60 * (1 - 0.2*rng.Float64())
		if j%5 == 4 {
			d[j] *= 2
		}
	}
	r := ConcentrationTest(d, 0.25, 0)
	if r.LnP > math.Log(1e-6) {
		t.Errorf("jittered beacon: lnP=%v (%d/%d in band)", r.LnP, r.In, r.Of)
	}
	if r.Period < 48 || r.Period > 60 {
		t.Errorf("period estimate %v", r.Period)
	}
	if got := bandMax(0.25); !near(got, 0.1859, 5e-4) {
		t.Errorf("bandMax(0.25) = %v", got)
	}
}

// Cent machines à l'histoire courte, chacune avec son compteur de queue, toutes jugées au même seuil : l'étalonnage
// doit ramener la fréquence des alertes au niveau demandé, que le modèle pèche par prudence (queue gaussienne, plus
// légère que l'exponentielle) ou par confiance (une valeur sur cent vient d'une loi trente fois plus large, que les
// compteurs n'ont presque jamais en mémoire). Dans ce second cas les scores n'ont plus rien d'une queue
// exponentielle et la correction n'est qu'approchée : elle ramène un excès de 3,6 fois à 1,4 fois.
func TestCalibratorRestoresFrequency(t *testing.T) {
	const units, rounds, q = 100, 20000, 1e-3
	cases := []struct {
		name string
		draw func(r *rand.Rand) float64
		raw  func(freq float64) bool // ce que donne le modèle seul
		tol  float64                 // écart admis après étalonnage, en facteur
	}{
		{"gaussian", func(r *rand.Rand) float64 { return r.NormFloat64() }, func(f float64) bool { return f < q/1.5 }, 1.2},
		{"contaminated", func(r *rand.Rand) float64 {
			if r.Float64() < 0.01 {
				return 30 * r.NormFloat64()
			}
			return r.NormFloat64()
		}, func(f float64) bool { return f > 3*q }, 1.6},
	}
	for _, tc := range cases {
		r := rand.New(rand.NewPCG(7, 7))
		tails := make([]*Tail, units)
		for i := range tails {
			tails[i] = NewTail(8, 200, 30, 0)
		}
		cal := NewCalibrator(192, 32768, 200, 0.25)
		var judged, raw, hits float64
		for n := 0; n < rounds; n++ {
			for _, m := range tails {
				x, lim := tc.draw(r), q
				if m.Ready() {
					p := m.P(x)
					if n >= rounds/4 { // le premier quart sert à apprendre
						judged++
						if p < q {
							raw++
						}
						if cal.P(p) < q {
							hits++
						}
					}
					lim = cal.Limit(q)
					cal.ObserveTempered(p, q)
				}
				m.ObserveTempered(x, lim)
			}
		}
		rawFreq, freq := raw/judged, hits/judged
		t.Logf("%s: model alone %.2e, calibrated %.2e, wanted %.0e (model p at the limit: %.1e)", tc.name, rawFreq, freq, q, cal.Limit(q))
		if !tc.raw(rawFreq) {
			t.Errorf("%s: the uncalibrated model was expected to miss the target, got %.2e", tc.name, rawFreq)
		}
		if freq < q/tc.tol || freq > q*tc.tol {
			t.Errorf("%s: calibrated frequency %.2e, want %.0e within a factor %.1f", tc.name, freq, q, tc.tol)
		}
	}
}

func TestCalibratorTrustsModelAtFirst(t *testing.T) {
	c := NewCalibrator(64, 8000, 100, 0.25)
	for i := 0; i < 50; i++ {
		c.Observe(1)
	}
	if c.Ready() || c.P(1e-4) != 1e-4 || c.Limit(1e-6) != 1e-6 {
		t.Errorf("an unready calibrator must pass the model through: P=%g Limit=%g", c.P(1e-4), c.Limit(1e-6))
	}
	// Une série presque toujours muette : les rares scores positifs fixent la queue, les autres la fréquence.
	r := rand.New(rand.NewPCG(3, 3))
	for i := 0; i < 5000; i++ {
		if u := r.Float64(); u < 0.02 {
			c.Observe(u / 0.02 * 0.05) // des probabilités uniformes sur (0, 0.05)
		} else {
			c.Observe(1)
		}
	}
	if !c.Ready() {
		t.Fatal("calibrator not ready after 5000 judgments")
	}
	// 2 % des jugements sont notés, uniformément sous 0,05 : une note sous 0,005 arrive deux fois sur mille.
	if p := c.P(0.005); p < 1e-3 || p > 4e-3 {
		t.Errorf("P(0.005) = %.2e, want about 2e-3", p)
	}
	if c.P(1) != 1 || c.P(0.9) != 1 {
		t.Errorf("ordinary judgments must stay unsurprising")
	}
}
