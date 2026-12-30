// SPDX-License-Identifier: Apache-2.0

// Package detect contient le moteur d'analyse et ses détecteurs.
//
// Le moteur découpe le temps en fenêtres d'après l'heure de réception des flux. Chaque détecteur voit passer chaque
// flux, puis est prévenu à la fermeture de chaque fenêtre. Aucun n'a de seuil réglé à la main : chacun calcule la
// probabilité de ce qu'il observe sous un modèle du trafic normal, et le seuil découle du nombre de fausses alertes
// par jour que l'on accepte (Options.Budget).
package detect

import (
	"fmt"
	"math"
	"sort"

	"github.com/LabbeSimon/NTWatcher/internal/alert"
	"github.com/LabbeSimon/NTWatcher/internal/flow"
)

// Options règle le moteur. Les valeurs nulles sont remplacées par celles de DefaultOptions.
type Options struct {
	Local  flow.Nets // ce qui est « chez nous »
	BinMs  int64     // largeur d'une fenêtre d'analyse
	Budget float64   // fausses alertes tolérées par jour, tous détecteurs confondus
	Seed   uint64    // graine des hachages et des tirages ; fixe, elle rend l'analyse reproductible

	Disabled []string // détecteurs coupés : scan, behavior, beacon, entropy, silence

	ScanExternal bool // suivre aussi les balayages venus de l'extérieur

	BeaconIgnorePorts []uint16 // ports dont la régularité est attendue (NTP)
	BeaconMinEvents   int
	BeaconMinSpanMs   int64
	BeaconRepeatMs    int64 // délai avant de rappeler une balise déjà signalée et toujours là

	SilenceMinMs int64 // en dessous, un silence n'est jamais signalé

	EntropyMinFlows int // une fenêtre plus creuse n'est pas jugée

	MaxHosts int // machines locales suivies au plus
}

// DefaultOptions renvoie les réglages d'origine.
func DefaultOptions() Options {
	local, _ := flow.ParseNets(flow.DefaultLocal)
	return Options{
		Local: local, BinMs: 60_000, Budget: 1, Seed: 1,
		BeaconIgnorePorts: []uint16{123}, BeaconMinEvents: 12, BeaconMinSpanMs: 30 * 60_000, BeaconRepeatMs: 7 * 86_400_000,
		SilenceMinMs: 3 * 60_000, EntropyMinFlows: 50, MaxHosts: 20000,
	}
}

func (o *Options) fill() {
	d := DefaultOptions()
	if o.Local == nil {
		o.Local = d.Local
	}
	if o.BinMs <= 0 {
		o.BinMs = d.BinMs
	}
	if o.Budget <= 0 {
		o.Budget = d.Budget
	}
	if o.BeaconIgnorePorts == nil {
		o.BeaconIgnorePorts = d.BeaconIgnorePorts
	}
	if o.BeaconMinEvents < 8 {
		o.BeaconMinEvents = d.BeaconMinEvents
	}
	if o.BeaconMinSpanMs <= 0 {
		o.BeaconMinSpanMs = d.BeaconMinSpanMs
	}
	if o.BeaconRepeatMs <= 0 {
		o.BeaconRepeatMs = d.BeaconRepeatMs
	}
	if o.SilenceMinMs <= 0 {
		o.SilenceMinMs = d.SilenceMinMs
	}
	if o.EntropyMinFlows <= 0 {
		o.EntropyMinFlows = d.EntropyMinFlows
	}
	if o.MaxHosts <= 0 {
		o.MaxHosts = d.MaxHosts
	}
}

// Detector est un détecteur branché sur le moteur.
type Detector interface {
	Name() string
	Flow(r *flow.Record)
	// Bin est appelé à la fermeture de la fenêtre qui se termine à end (ms).
	Bin(end int64)
	// Stats décrit l'état du détecteur pour l'interface d'état.
	Stats() map[string]any
}

// env est ce que les détecteurs partagent.
type env struct {
	Options
	binsPerDay float64
	shares     map[string]float64 // part du budget qui revient à chaque détecteur actif
	now        int64              // horloge du moteur
	mgr        *alert.Manager
}

// budget renvoie le nombre de fausses alertes par jour qu'un détecteur peut dépenser.
func (e *env) budget(name string) float64 { return e.Budget * e.shares[name] }

// weights dit comment le budget de fausses alertes se partage. Quatre détecteurs fixent leur seuil par une borne
// (celle de Lorden pour la marche cumulée, celle de Bonferroni pour les autres) : ils dépensent en pratique bien
// moins que leur part, et la réduire ne leur coûte presque rien, un bit de surprise ou une tentative de plus. Le
// détecteur de comportement est au contraire étalonné pour dépenser la sienne, et c'est sur lui que repose la
// détection la plus difficile, celle d'un envoi inhabituel parmi des envois ordinaires : il reçoit l'essentiel.
var weights = map[string]float64{"scan": 1, "behavior": 6, "beacon": 1, "entropy": 1, "silence": 1}

func (e *env) raise(a *alert.Alert) {
	if a.TimeMs == 0 {
		a.TimeMs = e.now
	}
	e.mgr.Raise(a)
}

// pace convertit un budget de fausses alertes par jour en probabilité par test.
//
// Un détecteur qui juge mille machines chaque minute fait un million et demi de tests par jour : pour n'en laisser
// passer qu'une fraction à tort, chaque test doit être jugé à un seuil d'autant plus bas (correction de Bonferroni
// sur le rythme observé). Le seuil suit donc la taille du réseau sans que personne ait à le régler.
type pace struct {
	perBin float64
	bins   float64
	cur    int
}

func (p *pace) add(n int) { p.cur += n }

func (p *pace) close(binsPerDay float64) {
	p.bins++
	w := math.Max(1/p.bins, 1/binsPerDay)
	p.perBin += (float64(p.cur) - p.perBin) * w
	p.cur = 0
}

// perDay estime le nombre de tests par jour, avec un plancher qui vaut tant que rien n'a été observé.
func (p *pace) perDay(binsPerDay, floor float64) float64 {
	return math.Max(p.perBin*binsPerDay, floor)
}

func (p *pace) q(budget, binsPerDay float64) float64 {
	q := budget / p.perDay(binsPerDay, binsPerDay)
	return math.Min(math.Max(q, 1e-12), 1e-3)
}

// Engine fait avancer le temps et distribue les flux aux détecteurs.
type Engine struct {
	env   *env
	dets  []Detector
	cur   int64 // indice de la fenêtre ouverte
	open  bool
	Flows uint64
	Bins  uint64
}

// maxCatchUp borne le nombre de fenêtres vides fermées d'un coup après un long trou dans les données.
const maxCatchUp = 2880

// NewEngine assemble le moteur et ses détecteurs.
func NewEngine(o Options, mgr *alert.Manager) *Engine {
	o.fill()
	e := &env{Options: o, binsPerDay: 86_400_000 / float64(o.BinMs), mgr: mgr}
	off := map[string]bool{}
	for _, n := range o.Disabled {
		off[n] = true
	}
	makers := []struct {
		name string
		make func(*env) Detector
	}{
		{"scan", func(e *env) Detector { return newScan(e) }},
		{"behavior", func(e *env) Detector { return newBehavior(e) }},
		{"beacon", func(e *env) Detector { return newBeacon(e) }},
		{"entropy", func(e *env) Detector { return newEntropy(e) }},
		{"silence", func(e *env) Detector { return newSilence(e) }},
	}
	// Le budget de fausses alertes se partage entre les détecteurs actifs, au prorata de leur poids.
	total := 0.0
	for _, m := range makers {
		if !off[m.name] {
			total += weights[m.name]
		}
	}
	e.shares = map[string]float64{}
	for _, m := range makers {
		if !off[m.name] {
			e.shares[m.name] = weights[m.name] / total
		}
	}
	eng := &Engine{env: e}
	for _, m := range makers {
		if !off[m.name] {
			eng.dets = append(eng.dets, m.make(e))
		}
	}
	return eng
}

// Process remet un flux aux détecteurs, après avoir fermé les fenêtres que son heure de réception dépasse.
func (e *Engine) Process(r *flow.Record) {
	e.Tick(r.Seen)
	e.Flows++
	for _, d := range e.dets {
		d.Flow(r)
	}
}

// Tick avance l'horloge sans flux : c'est ce qui permet de remarquer un silence.
func (e *Engine) Tick(now int64) {
	if now <= e.env.now {
		return
	}
	bin := now / e.env.BinMs
	if !e.open {
		e.cur, e.open = bin, true
	}
	for steps := 0; e.cur < bin; steps++ {
		if steps >= maxCatchUp {
			e.cur = bin
			break
		}
		end := (e.cur + 1) * e.env.BinMs
		e.env.now = end
		for _, d := range e.dets {
			d.Bin(end)
		}
		e.cur++
		e.Bins++
	}
	e.env.now = now
}

// Resume recale l'horloge sur now sans fermer les fenêtres intermédiaires. C'est ce qu'il faut après avoir rejoué
// des flux anciens : entre le dernier flux enregistré et maintenant, personne n'écoutait, et ce trou n'est pas un
// silence du réseau.
func (e *Engine) Resume(now int64) {
	if now <= e.env.now {
		return
	}
	e.env.now = now
	e.cur, e.open = now/e.env.BinMs, true
	for _, d := range e.dets {
		if r, ok := d.(interface{ Resume(now int64) }); ok {
			r.Resume(now)
		}
	}
}

// Now renvoie l'horloge du moteur, en ms.
func (e *Engine) Now() int64 { return e.env.now }

// Stats rassemble l'état des détecteurs.
func (e *Engine) Stats() map[string]any {
	out := map[string]any{"flows": e.Flows, "windows": e.Bins}
	for _, d := range e.dets {
		out[d.Name()] = d.Stats()
	}
	return out
}

// Detectors renvoie le nom des détecteurs actifs.
func (e *Engine) Detectors() []string {
	var out []string
	for _, d := range e.dets {
		out = append(out, d.Name())
	}
	sort.Strings(out)
	return out
}

func humanBytes(v float64) string {
	units := []string{"B", "kB", "MB", "GB", "TB"}
	i := 0
	for v >= 1000 && i < len(units)-1 {
		v /= 1000
		i++
	}
	if i == 0 {
		return fmt.Sprintf("%.0f B", v)
	}
	return fmt.Sprintf("%.1f %s", v, units[i])
}

func humanDuration(sec float64) string {
	switch {
	case sec < 90:
		return fmt.Sprintf("%.0f s", sec)
	case sec < 5400:
		return fmt.Sprintf("%.0f min", sec/60)
	default:
		return fmt.Sprintf("%.1f h", sec/3600)
	}
}

// round1 arrondit à une décimale, pour des détails d'alerte lisibles.
func round1(v float64) float64 { return math.Round(v*10) / 10 }

// severityFor classe une anomalie statistique d'après le nombre de bits dont elle dépasse le seuil d'alerte.
func severityFor(surprise, q float64) alert.Severity {
	switch over := surprise + math.Log2(q); {
	case over < 4:
		return alert.Low
	case over < 12:
		return alert.Medium
	default:
		return alert.High
	}
}
