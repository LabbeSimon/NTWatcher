// SPDX-License-Identifier: Apache-2.0

package detect

import (
	"fmt"
	"math"
	"math/rand/v2"
	"net/netip"

	"github.com/LabbeSimon/NTWatcher/internal/alert"
	"github.com/LabbeSimon/NTWatcher/internal/flow"
	"github.com/LabbeSimon/NTWatcher/internal/mathx"
	"github.com/LabbeSimon/NTWatcher/internal/sketch"
)

// Behavior compare chaque machine locale à sa propre histoire.
//
// À chaque fenêtre, quatre grandeurs sont relevées par machine : les octets envoyés hors du réseau local, le
// nombre de flux émis, le nombre de correspondants distincts et le nombre de flux reçus. Les volumes sont pris en
// logarithme : le trafic est à queue lourde, et c'est le rapport entre deux volumes qui a un sens, pas leur écart.
// Chacun est ensuite rapporté au niveau courant de la machine, sa médiane glissante : ce qui compte est de combien
// une fenêtre dépasse ce que la machine fait en ce moment, pas sa valeur absolue.
//
// Juger chaque fenêtre isolément serait une erreur, pour deux raisons. Les fenêtres voisines se ressemblent, ce qui
// ruine l'indépendance que suppose la théorie des valeurs extrêmes. Et un envoi qui dure dix minutes n'est pas dix
// fois un envoi d'une minute : c'est un seul fait, dont la durée est justement ce qui le distingue. Le détecteur
// découpe donc chaque série en excursions, les suites de fenêtres où cet écart dépasse son quantile 95
// (c'est le dégroupement par séries de dépassements, Smith et Weissman 1994). Une excursion porte deux marques :
// son volume total et sa durée. Chacune a son compteur de surprise (mathx.Tail), et c'est l'excursion entière qui
// est jugée, à mesure qu'elle grossit. Son total ne faisant que croître, la juger à chaque fenêtre revient à la
// juger une fois sur sa valeur finale : le nombre de tests est le nombre d'excursions, pas le nombre de fenêtres.
//
// Une excursion se mesure au seuil en vigueur quand elle a commencé. C'est ce qui rend visible l'envoi lent : son
// débit n'a rien de remarquable, mais il reste au-dessus du seuil pendant des heures quand les pointes habituelles
// de la machine durent quelques minutes.
//
// Une machine seule montre peu d'excursions. L'échelle de leurs excès est donc mise en commun entre toutes les
// machines (mathx.Pool), chacune gardant ses propres seuils. Et tant qu'une machine n'a pas d'histoire, elle est
// jugée d'après celle des autres, avec un seuil cent fois plus exigeant : différer de ses voisines est moins
// probant que différer de soi-même.
//
// Ce modèle de queue est prudent : sur des volumes dont le logarithme a une queue plus légère que l'exponentielle,
// il annonce des probabilités bien trop grandes, et un seuil qu'on en tirerait directement laisserait passer de
// vrais écarts. Chaque marque a donc son étalonnage (mathx.Calibrator), commun à toutes les machines : la
// probabilité annoncée pour une excursion y est rangée parmi celles des excursions passées du réseau entier, et
// c'est ce rang qui est comparé au seuil. Le nombre de fausses alertes suit alors le budget demandé, que le modèle
// soit trop prudent ou pas assez.
//
// Enfin, un fait rare qui se répète cesse d'en être un. Chaque excursion jugée anormale entre dans le modèle avec
// la taille d'un dépassement ordinaire, et une seule fois quelle que soit sa durée : la sauvegarde nocturne alerte
// les premières nuits, puis devient une habitude.
type Behavior struct {
	env    *env
	hosts  map[netip.Addr]*behHost
	order  []netip.Addr // machines dans l'ordre de leur découverte : le parcours doit être reproductible
	active []netip.Addr
	groups [featN]group
	pace   pace
	rng    *rand.Rand
	bins   int

	dropped    uint64
	alerts     uint64
	excursions uint64
}

type feat int

const (
	featUpload feat = iota
	featFlowsOut
	featFanout
	featFlowsIn
	featN
)

var featNames = [featN]string{"upload", "flows_out", "fanout", "flows_in"}

// group est ce que toutes les machines partagent pour une grandeur.
type group struct {
	bins, vol, dur   *mathx.Tail
	volPool, durPool mathx.Pool
	volCal, durCal   *mathx.Calibrator // ce que valent, en fréquence, les probabilités annoncées pour chaque marque
	level            level             // niveau courant de la grandeur, toutes machines confondues
}

// level suit la médiane courante d'une série par approximation stochastique (Robbins et Monro 1951) : il monte
// d'un pas quand la valeur est au-dessus, descend d'un pas quand elle est en dessous, et se stabilise là où les
// deux arrivent aussi souvent. Le pas, large au début pour trouver vite le niveau, se resserre ensuite jusqu'à
// baseStep : une rampe lente (le matin qui s'anime) est suivie, un saut brusque ne l'est qu'en plusieurs heures.
type level struct {
	at float64
	n  int
}

func (l *level) track(x float64) {
	l.n++
	step := math.Max(baseStep, 1/float64(l.n))
	l.at += math.Max(-step, math.Min(step, x-l.at))
}

// series suit une grandeur d'une machine.
type series struct {
	bins *mathx.Tail // valeurs des fenêtres actives : son seuil délimite les excursions
	vol  *mathx.Tail // marques : logarithme du volume total d'une excursion
	dur  *mathx.Tail // marques : logarithme de sa durée, en fenêtres

	base        level // niveau courant : les fenêtres sont mesurées par leur écart à ce niveau
	open        bool
	u           float64 // seuil en vigueur à l'ouverture de l'excursion en cours
	total       float64
	first, last int // numéros de la première et de la dernière fenêtre au-dessus du seuil
	miss        int
	bits        float64 // surprise au dernier signalement de l'excursion en cours
	seen        bool
	top         sketch.Heavy
	fed, rolled int // fenêtres apprises par le seuil depuis sa dernière rotation, et numéro de fenêtre de celle-ci
	born        int // numéro de la fenêtre où la série est apparue
}

type behHost struct {
	upload, flowsOut, flowsIn float64
	peers                     sketch.Distinct
	topDst, topSrc            sketch.Heavy
	active                    bool
	series                    [featN]*series
	last                      int64
}

const (
	binLevel = 0.95 // une fenêtre au-dessus de ce quantile ouvre ou prolonge une excursion
	// Ce quantile est pris sur deux époques, dont chacune couvre au moins une demi-journée et au moins binEpoch
	// fenêtres actives. Une machine toujours active est ainsi comparée à un ou deux jours entiers, et non aux
	// dernières heures : ses écarts n'ont pas la même ampleur le jour et la nuit.
	binEpoch   = 200
	binInit    = 120 // fenêtres actives avant qu'une machine ait son propre seuil
	groupBins  = 16384
	markTop    = 32
	markWindow = 2000 // excursions dont une machine se souvient
	markInit   = 30
	markFloor  = 0.15 // en logarithme : des écarts de moins de 15 % ne fondent aucun modèle de queue
	markKappa  = 20   // poids de l'a priori du groupe, en excès
	runGap     = 2    // fenêtres sous le seuil qui ferment une excursion
	popPenalty = 0.01
	bigRatio   = 100 // dépassement de l'habitude qui vaut au moins la gravité moyenne
	// baseStep : pas du niveau courant, en logarithme par fenêtre active. À 0,02, il suit une variation d'un
	// facteur trois par heure et met cinq heures à rejoindre un palier cent fois plus haut.
	baseStep   = 0.02
	levelInit  = 100 // observations avant que le niveau du groupe serve de point de départ aux nouvelles machines
	settleDays = 2
	calTop     = 192
	calWindow  = 32768 // excursions jugées dont l'étalonnage se souvient
	calInit    = 200
	calFloor   = 0.25 // en nats de score : le quart de ce que donnerait un modèle exact
	behIdleMs  = 7 * 86_400_000
	// flaggedEvery : pendant une excursion jugée anormale, une fenêtre sur dix seulement instruit le seuil. Un
	// changement de régime est ainsi admis en quelques heures plutôt qu'en vingt minutes.
	flaggedEvery = 10
)

// newBins suit un quantile fixe des fenêtres actives. obs est le plus grand nombre d'observations que ses deux
// époques peuvent contenir : il lui faut garder (1 − niveau) × obs valeurs. Avec rotate, c'est l'appelant qui
// décide des changements d'époque (voir series.learn).
func newBins(obs int, rotate bool) *mathx.Tail {
	window := obs
	if rotate {
		window = 4 * obs // jamais atteint : la rotation vient de l'appelant
	}
	m := mathx.NewTail(int(math.Ceil((1-binLevel)*float64(obs)))+1, window, binInit, markFloor)
	m.Level = binLevel
	return m
}

func newBehavior(e *env) *Behavior {
	d := &Behavior{env: e, hosts: map[netip.Addr]*behHost{}, rng: rand.New(rand.NewPCG(e.Seed, 0x6e7477))}
	for i := range d.groups {
		g := &d.groups[i]
		g.bins = newBins(groupBins, false)
		g.vol = mathx.NewTail(markTop, 2*markWindow, 2*markInit, markFloor)
		g.dur = mathx.NewTail(markTop, 2*markWindow, 2*markInit, markFloor)
		g.volCal = mathx.NewCalibrator(calTop, calWindow, calInit, calFloor)
		g.durCal = mathx.NewCalibrator(calTop, calWindow, calInit, calFloor)
	}
	return d
}

func (d *Behavior) newSeries(g *group) *series {
	s := &series{
		// Une époque dure une demi-journée au moins : deux époques contiennent au plus un jour de fenêtres, ou
		// deux fois binEpoch pour un réseau dont les fenêtres seraient très larges.
		bins:   newBins(max(int(d.env.binsPerDay), 2*binEpoch)+2*binEpoch, true),
		rolled: d.bins,
		born:   d.bins,
		vol:    mathx.NewTail(markTop, markWindow, markInit, markFloor),
		dur:    mathx.NewTail(markTop, markWindow, markInit, markFloor),
	}
	s.vol.Pool, s.vol.Kappa = &g.volPool, markKappa
	s.dur.Pool, s.dur.Kappa = &g.durPool, markKappa
	return s
}

func (d *Behavior) Name() string { return "behavior" }

func (d *Behavior) host(a netip.Addr, seen int64) *behHost {
	h := d.hosts[a]
	if h == nil {
		if len(d.hosts) >= d.env.MaxHosts {
			d.dropped++
			return nil
		}
		h = &behHost{}
		d.hosts[a] = h
		d.order = append(d.order, a)
	}
	if !h.active {
		h.active = true
		d.active = append(d.active, a)
	}
	h.last = seen
	return h
}

func (d *Behavior) Flow(r *flow.Record) {
	srcLocal, dstLocal := d.env.Local.Contains(r.Src), d.env.Local.Contains(r.Dst)
	if srcLocal {
		if h := d.host(r.Src, r.Seen); h != nil {
			h.flowsOut++
			if flow.Unicast(r.Dst) {
				h.peers.Add(sketch.HashAddr(r.Dst, d.env.Seed))
				if !dstLocal {
					h.upload += float64(r.Bytes)
					h.topDst.Add(r.Dst, float64(r.Bytes))
				}
			}
		}
	}
	if dstLocal {
		if h := d.host(r.Dst, r.Seen); h != nil {
			h.flowsIn++
			h.topSrc.Add(r.Src, 1)
		}
	}
}

// judge confronte une marque au compteur de la machine, ou à celui du groupe tant que le sien n'est pas prêt. Il
// renvoie la probabilité que le modèle annonce, la base du jugement (vide si personne ne peut juger) et le quantile
// de référence. Face au groupe, la probabilité est multipliée par cent : c'est le seuil cent fois plus exigeant.
func judge(own, pop *mathx.Tail, settled bool, x float64) (p float64, basis string, usual float64) {
	switch {
	case settled && own.Ready():
		return own.P(x), "own history", own.Threshold()
	case pop.Ready():
		return math.Min(1, pop.P(x)/popPenalty), "peer group", pop.Threshold()
	}
	return 1, "", 0
}

// learn range une marque dans le compteur de la machine et dans celui du groupe. lim est la probabilité que le
// modèle doit annoncer pour alerter : au-delà, la marque est tempérée (voir mathx.Tail.Temper). Une machine qui
// n'est pas encore jugée sur sa propre histoire s'en remet au groupe pour savoir ce qui est plausible.
func learn(own, pop *mathx.Tail, settled bool, x, lim float64) {
	xo := x
	if settled && own.Ready() {
		xo = own.Temper(x, lim)
	} else if pop.Ready() {
		xo = pop.Temper(x, lim*popPenalty)
	}
	own.Observe(xo)
	pop.ObserveTempered(x, lim)
}

func (d *Behavior) Bin(end int64) {
	d.bins++
	// Deux marques sont jugées par excursion : chacune reçoit la moitié du seuil (Bonferroni).
	q := d.pace.q(d.env.budget("behavior"), d.env.binsPerDay) / 2
	for _, addr := range d.active {
		h := d.hosts[addr]
		vals := [featN]float64{h.upload, h.flowsOut, h.peers.Count(), h.flowsIn}
		for f, v := range vals {
			if v > 0 {
				d.step(addr, h, feat(f), v, q)
			}
		}
	}
	d.active = d.active[:0]

	// Recensement : chaque groupe refait le compte de ce que ses machines savent de l'échelle des excès.
	for f := range d.groups {
		d.groups[f].volPool.Reset()
		d.groups[f].durPool.Reset()
	}
	kept := d.order[:0]
	for _, addr := range d.order {
		h := d.hosts[addr]
		if !h.active && end-h.last > behIdleMs {
			delete(d.hosts, addr)
			continue
		}
		kept = append(kept, addr)
		for f, s := range h.series {
			if s == nil {
				continue
			}
			d.groups[f].volPool.Add(s.vol)
			d.groups[f].durPool.Add(s.dur)
			// Une machine qui se tait est sous son seuil : son excursion finit par se fermer.
			if s.open && !s.seen {
				if s.miss++; s.miss >= runGap {
					d.closeExcursion(s, &d.groups[f], q)
				}
			}
			s.seen = false
		}
		if h.active {
			h.upload, h.flowsOut, h.flowsIn, h.active = 0, 0, 0, false
			h.peers.Reset()
			h.topDst.Reset()
			h.topSrc.Reset()
		}
	}
	d.order = kept
	d.pace.close(d.env.binsPerDay)
}

// step fait avancer une grandeur d'une fenêtre où elle vaut v > 0.
func (d *Behavior) step(addr netip.Addr, h *behHost, f feat, v, q float64) {
	g := &d.groups[f]
	s := h.series[f]
	if s == nil {
		s = d.newSeries(g)
		h.series[f] = s
	}
	s.seen = true
	lv := math.Log(v)
	if f != featUpload {
		// Les comptes sont entiers : un tirage uniforme les étale sur [v, v+1) pour que le seuil ne bute pas sur
		// une marche d'escalier.
		lv = math.Log(v + d.rng.Float64())
	}
	// Chaque fenêtre est mesurée par son écart au niveau courant de la machine. Une machine dont l'activité suit
	// le rythme du jour n'est ainsi pas en excursion chaque après-midi, et des machines de tailles très différentes
	// deviennent comparables. Une machine nouvelle part du niveau du groupe : si elle démarre cent fois plus fort
	// que les autres, cela se voit.
	if s.base.n == 0 {
		s.base.at = lv
		if g.level.n >= levelInit {
			s.base.at = g.level.at
		}
	}
	g.level.track(lv)
	x := lv - s.base.at
	// Une excursion se mesure au seuil en vigueur quand elle a commencé. Le seuil, lui, continue d'apprendre : sans
	// cette séparation, vingt minutes d'un envoi soutenu suffiraient à le hisser jusqu'à elles, et l'envoi cesserait
	// d'être une excursion avant d'avoir pu surprendre par sa durée. Elle ne vaut que pour une machine suivie depuis
	// un jour : avant, le seuil ne connaît qu'une partie du cycle quotidien et doit pouvoir se corriger vite.
	u := math.Inf(1)
	switch {
	case s.open && d.age(s) >= 1:
		u = s.u
	case s.bins.Ready():
		u = s.bins.Threshold()
	case g.bins.Ready():
		u = g.bins.Threshold()
	}
	if !(x > u) {
		s.base.track(lv)
		d.learn(s, g, x)
		if s.open {
			if s.miss++; s.miss >= runGap {
				d.closeExcursion(s, g, q)
			}
		}
		return
	}
	if s.open && float64(d.bins-s.first) >= d.env.binsPerDay {
		// Une excursion ne dure pas plus d'un jour : au-delà, c'est un nouveau régime, qu'il faut laisser apprendre.
		d.closeExcursion(s, g, q)
	}
	if !s.open {
		s.open, s.u, s.total, s.first, s.bits = true, u, 0, d.bins, 0
		s.top.Reset()
		d.pace.add(1)
		d.excursions++
	}
	s.miss, s.last = 0, d.bins
	s.total += v
	switch f {
	case featUpload:
		if k, w := h.topDst.Top(); k.IsValid() {
			s.top.Add(k, w)
		}
	case featFlowsIn:
		if k, w := h.topSrc.Top(); k.IsValid() {
			s.top.Add(k, w)
		}
	}
	length := float64(s.last - s.first + 1)
	settled := d.settled(s)
	mv, basisV, usualV := judge(s.vol, g.vol, settled, math.Log(s.total))
	md, basisD, usualD := judge(s.dur, g.dur, settled, math.Log(length))
	// Des deux marques, on retient la plus surprenante une fois étalonnée.
	p, basis, usual, byDuration := g.volCal.P(mv), basisV, usualV, false
	if pd := g.durCal.P(md); pd < p {
		p, basis, usual, byDuration = pd, basisD, usualD, true
	}
	flagged := s.bits > 0
	if p < q {
		if bits := mathx.SurpriseBits(p); !flagged || bits >= 1.5*s.bits {
			s.bits = bits
			d.report(addr, s, f, byDuration, p, q, basis, math.Exp(usual), length)
		}
		flagged = true
	}
	// Une excursion jugée anormale n'instruit le niveau et le seuil qu'une fenêtre sur dix.
	if !flagged || (d.bins-s.first)%flaggedEvery == flaggedEvery-1 {
		s.base.track(lv)
		d.learn(s, g, x)
	}
}

// age renvoie depuis combien de jours une série est suivie.
func (d *Behavior) age(s *series) float64 { return float64(d.bins-s.born) / d.env.binsPerDay }

// settled dit si une série peut être jugée sur sa propre histoire. Il lui faut deux jours : le premier pour que
// son niveau et son seuil aient vu un cycle quotidien entier, le second pour que ses excursions aient été mesurées
// à ce seuil. D'ici là, elle est jugée d'après le groupe.
func (d *Behavior) settled(s *series) bool { return d.age(s) >= settleDays }

// learn instruit le seuil d'une machine, et celui du groupe, de la valeur d'une fenêtre.
func (d *Behavior) learn(s *series, g *group, x float64) {
	if s.fed >= binEpoch && float64(d.bins-s.rolled) >= d.env.binsPerDay/2 {
		s.bins.Rotate()
		s.fed, s.rolled = 0, d.bins
	}
	s.fed++
	s.bins.Observe(x)
	g.bins.Observe(x)
}

// closeExcursion range une excursion terminée dans les modèles de marques.
func (d *Behavior) closeExcursion(s *series, g *group, q float64) {
	s.open = false
	length := float64(s.last - s.first + 1)
	m := math.Log(s.total)
	limV, limD := g.volCal.Limit(q), g.durCal.Limit(q)
	// L'étalonnage retient ce que le modèle disait de l'excursion à son terme, avant qu'elle ne l'instruise.
	settled := d.settled(s)
	if p, basis, _ := judge(s.vol, g.vol, settled, m); basis != "" {
		g.volCal.ObserveTempered(p, q)
	}
	if p, basis, _ := judge(s.dur, g.dur, settled, math.Log(length)); basis != "" {
		g.durCal.ObserveTempered(p, q)
	}
	// La durée est un nombre entier de fenêtres : un tirage uniforme l'étale, comme les comptes.
	learn(s.vol, g.vol, settled, m, limV)
	learn(s.dur, g.dur, settled, math.Log(length+d.rng.Float64()), limD)
}

func (d *Behavior) report(addr netip.Addr, s *series, f feat, byDuration bool, p, limit float64, basis string, usual, length float64) {
	d.alerts++
	binSec := float64(d.env.BinMs) / 1000
	took := humanDuration(length * binSec)
	bits := mathx.SurpriseBits(p)
	a := &alert.Alert{
		Detector: "behavior", Subject: addr.String(), SubjectAddr: addr, Surprise: bits, Severity: severityFor(bits, limit),
		Key: "behavior|" + featNames[f] + "|" + addr.String(),
		Details: map[string]any{
			"feature": featNames[f], "total": math.Round(s.total), "duration_s": length * binSec, "compared_to": basis,
		},
	}
	amount := func(v float64) string {
		if f == featUpload {
			return humanBytes(v)
		}
		return fmt.Sprintf("%.0f", v)
	}
	var did, doing string
	switch f {
	case featUpload:
		did, doing = "uploaded %s to the outside in %s", "has been uploading to the outside above its usual rate for %s (%s so far)"
	case featFlowsOut:
		did, doing = "opened %s flows in %s", "has been opening flows above its usual rate for %s (%s so far)"
	case featFanout:
		did, doing = "reached %s host contacts in %s", "has been contacting hosts above its usual rate for %s (%s so far)"
	case featFlowsIn:
		did, doing = "received %s flows in %s", "has been receiving flows above its usual rate for %s (%s so far)"
	}
	ratio := s.total / usual
	if byDuration {
		ratio = length / usual
		a.Summary = fmt.Sprintf(doing+"; such bursts rarely last more than %s", took, amount(s.total), humanDuration(usual*binSec))
		a.Details["trigger"], a.Details["usual_high_s"] = "duration", round1(usual*binSec)
	} else {
		a.Summary = fmt.Sprintf(did+"; its bursts rarely exceed %s", amount(s.total), took, amount(usual))
		a.Details["trigger"], a.Details["usual_high"] = "volume", math.Round(usual)
	}
	// Une alerte dit deux choses : à quel point le fait est improbable, et de combien il dépasse l'habitude. La
	// statistique est prudente sur les queues lourdes, et classe à peine au-delà du seuil un envoi pourtant cent
	// fois plus gros que les pointes ordinaires de la machine : l'ampleur lui vaut alors au moins la gravité moyenne.
	// La gravité est une présentation, elle ne décide jamais de l'existence d'une alerte.
	a.Details["times_usual_high"] = round1(ratio)
	if ratio >= bigRatio && a.Severity < alert.Medium {
		a.Severity = alert.Medium
	}
	if k, w := s.top.Top(); k.IsValid() && w >= s.total/4 {
		a.Peer, a.PeerAddr = k.String(), k
		// Le compte du correspondant principal est une borne basse (voir sketch.Heavy) : d'où « au moins ».
		share := fmt.Sprintf("at least %.0f%%", 100*w/s.total)
		if w >= 0.995*s.total {
			share = "all"
		}
		if f == featUpload {
			a.Summary += fmt.Sprintf(", %s of it went to %s", share, k)
		} else {
			a.Summary += fmt.Sprintf(", %s of them came from %s", share, k)
		}
		a.Details["top_peer_share"] = math.Round(math.Min(w/s.total, 1)*100) / 100
	}
	a.Summary += " (judged against its " + basis + ")"
	d.env.raise(a)
}

func (d *Behavior) Stats() map[string]any {
	ready := 0
	for _, h := range d.hosts {
		if s := h.series[featFlowsOut]; s != nil && s.vol.Ready() && d.settled(s) {
			ready++
		}
	}
	q := d.pace.q(d.env.budget("behavior"), d.env.binsPerDay) / 2
	out := map[string]any{
		"hosts": len(d.hosts), "hosts_with_own_baseline": ready, "peer_group_ready": d.groups[featFlowsOut].vol.Ready(),
		"excursions": d.excursions, "alerts": d.alerts, "hosts_dropped": d.dropped, "p_threshold": q,
	}
	for f := range d.groups {
		g := &d.groups[f]
		// Échelle commune des excès, en logarithme : plus elle est grande, plus la queue de la grandeur est lourde,
		// et plus il faut s'écarter de l'habitude pour surprendre.
		out[featNames[f]+"_volume_scale"] = math.Round(g.volPool.Mean()*100) / 100
		out[featNames[f]+"_duration_scale"] = math.Round(g.durPool.Mean()*100) / 100
		// Probabilité que le modèle doit annoncer pour alerter : p_threshold si le modèle est exact, davantage s'il
		// est prudent.
		out[featNames[f]+"_volume_model_p"] = g.volCal.Limit(q)
		out[featNames[f]+"_duration_model_p"] = g.durCal.Limit(q)
	}
	return out
}
