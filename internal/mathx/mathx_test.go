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

// Sur une série à queue exponentielle, la probabilité annoncée doit être tenue : une valeur dite « une sur mille »
// arrive une fois sur mille.
func TestTailCalibratedOnExponential(t *testing.T) {
	for _, q := range []float64{1e-2, 1e-3} {
		rng := rand.New(rand.NewPCG(1, 2))
		m := NewTail(0.95, 200, 200, 0.05)
		got := falseAlarms(m, rng.ExpFloat64, 600000, q)
		if got < 0.5*q || got > 1.6*q {
			t.Errorf("q=%g: observed frequency %g", q, got)
		}
	}
}

// Une queue gaussienne est plus légère que l'exponentielle : le modèle doit pécher par prudence, jamais par excès.
func TestTailConservativeOnGaussian(t *testing.T) {
	for _, q := range []float64{1e-2, 1e-3} {
		rng := rand.New(rand.NewPCG(3, 4))
		m := NewTail(0.95, 200, 200, 0.05)
		got := falseAlarms(m, rng.NormFloat64, 600000, q)
		if got > 1.3*q {
			t.Errorf("q=%g: observed frequency %g exceeds the budget", q, got)
		}
	}
}

func TestTailQuantileInvertsP(t *testing.T) {
	rng := rand.New(rand.NewPCG(5, 6))
	m := NewTail(0.95, 200, 200, 0.05)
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

// Une série constante ne doit ni alerter sur elle-même, ni rester aveugle à un vrai saut.
func TestTailConstantSeries(t *testing.T) {
	m := NewTail(0.95, 100, 200, 0.1)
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

// Un changement durable est signalé longtemps, puis appris : les anomalies ne font que pousser le seuil.
func TestTailAdaptsToLevelShift(t *testing.T) {
	rng := rand.New(rand.NewPCG(7, 8))
	m := NewTail(0.95, 200, 200, 0.05)
	const q = 1e-4
	feed := func(shift float64, n int) (alarms int) {
		for i := 0; i < n; i++ {
			x := shift + rng.ExpFloat64()
			if m.Ready() && m.P(x) < q {
				alarms++
				m.Outlier()
				continue
			}
			m.Observe(x)
		}
		return alarms
	}
	feed(0, 5000)
	early := feed(30, 150)
	feed(30, 20000)
	late := feed(30, 5000)
	if early != 150 {
		t.Errorf("the shift should be flagged at first, got %d/150", early)
	}
	if late > 25 {
		t.Errorf("the shift should be learned eventually, still %d/5000 alarms", late)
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
