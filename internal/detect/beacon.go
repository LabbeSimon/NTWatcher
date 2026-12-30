// SPDX-License-Identifier: Apache-2.0

package detect

import (
	"fmt"
	"math"
	"net/netip"
	"sort"

	"github.com/LabbeSimon/NTWatcher/internal/alert"
	"github.com/LabbeSimon/NTWatcher/internal/flow"
	"github.com/LabbeSimon/NTWatcher/internal/mathx"
)

// Beacon cherche les rendez-vous réguliers d'une machine locale avec un serveur extérieur.
//
// Un implant qui attend des ordres rappelle son serveur à intervalle fixe, à une gigue près ; un humain, non. Pour
// chaque canal (machine, serveur, port, protocole), le détecteur garde l'heure des dernières prises de contact et
// leur applique les deux tests de mathx : la concentration des écarts, qui voit une minuterie même si sa phase
// dérive, et la raie de Fisher, qui voit une tâche calée sur l'horloge même parmi d'autres connexions.
//
// Tout ce qui est régulier n'est pas hostile : une synchronisation d'horloge, une sonde de supervision, un objet
// connecté qui interroge son nuage le sont aussi. Le détecteur dit ce qui est périodique et vers qui ; les règles
// d'exclusion servent à ranger ce qu'on reconnaît.
//
// Une balise est un état plus qu'un événement : c'est son apparition qui est une nouvelle. Elle est donc signalée
// quand elle est découverte, puis rappelée de loin en loin tant qu'elle dure (Options.BeaconRepeatMs), et non chaque
// jour : un réseau qui compte trente objets connectés n'a pas à recevoir trente alertes quotidiennes.
type Beacon struct {
	env     *env
	chans   map[chanKey]*channel
	ignore  map[uint16]bool
	bins    int
	dropped uint64
	alerts  uint64
	tested  uint64
}

type chanKey struct {
	src, dst netip.Addr
	port     uint16
	proto    uint8
}

type span struct{ start, end int64 }

type channel struct {
	ev       [beaconRing]span
	n        int // prises de contact reçues ; la prochaine s'écrit en n % beaconRing
	lastEval int
	last     int64
	reported int64 // dernier signalement : une balise connue ne se répète pas avant Options.BeaconRepeatMs
}

const (
	beaconRing      = 96
	beaconMaxChans  = 20000
	beaconEvery     = 5 // fenêtres entre deux passes d'évaluation
	beaconHorizonMs = 36 * 3600_000
	beaconMergeMs   = 2000 // deux connexions à moins de 2 s l'une de l'autre forment une seule prise de contact
	beaconBand      = 0.25
	beaconFFT       = 512
	beaconMinPeriod = 5.0 // secondes
)

func newBeacon(e *env) *Beacon {
	d := &Beacon{env: e, chans: map[chanKey]*channel{}, ignore: map[uint16]bool{}}
	for _, p := range e.BeaconIgnorePorts {
		d.ignore[p] = true
	}
	return d
}

func (d *Beacon) Name() string { return "beacon" }

func (d *Beacon) Flow(r *flow.Record) {
	switch r.Proto {
	case flow.ProtoTCP:
		// Seul le début d'une connexion compte. Une longue connexion que l'exportateur découpe à chaque minute
		// produirait sinon une balise parfaite, sans rien dire du comportement de la machine.
		if r.TCPFlags != 0 && r.TCPFlags&flow.SYN == 0 {
			return
		}
	case flow.ProtoUDP:
	default:
		return
	}
	if d.ignore[r.DstPort] || !r.ClientSide() || !flow.Unicast(r.Dst) {
		return
	}
	if !d.env.Local.Contains(r.Src) || d.env.Local.Contains(r.Dst) {
		return
	}
	k := chanKey{r.Src, r.Dst, r.DstPort, r.Proto}
	c := d.chans[k]
	if c == nil {
		if len(d.chans) >= beaconMaxChans {
			d.dropped++
			return
		}
		c = &channel{}
		d.chans[k] = c
	}
	end := r.End
	if end < r.Start {
		end = r.Start
	}
	c.ev[c.n%beaconRing] = span{r.Start, end}
	c.n++
	c.last = r.Seen
}

func (d *Beacon) Bin(end int64) {
	if d.bins++; d.bins%beaconEvery != 0 {
		return
	}
	var due []chanKey
	for k, c := range d.chans {
		if end-c.last > beaconHorizonMs {
			delete(d.chans, k)
			continue
		}
		// Un canal est réexaminé quand il a grossi d'un quart depuis la dernière fois. Une balise déjà signalée l'est
		// aussi dès que son rappel est dû, pourvu qu'elle ait donné signe de vie : sans cela, le rappel d'un canal
		// ancien attendrait des semaines qu'il ait encore grossi d'un quart.
		grown := c.n >= d.env.BeaconMinEvents && c.n-c.lastEval >= max(4, c.lastEval/4)
		remind := c.reported != 0 && end-c.reported >= d.env.BeaconRepeatMs && c.n > c.lastEval
		if grown || remind {
			due = append(due, k)
		}
	}
	if len(due) == 0 {
		return
	}
	sort.Slice(due, func(i, j int) bool { return lessKey(due[i], due[j]) })
	// Chaque canal est examiné plusieurs fois au cours de sa vie : le facteur 10 couvre ces reprises.
	q := d.env.budget("beacon") / (10 * float64(len(d.chans)))
	q = math.Min(math.Max(q, 1e-15), 1e-4)
	for _, k := range due {
		c := d.chans[k]
		c.lastEval = c.n
		d.tested++
		if c.reported != 0 && end-c.reported < d.env.BeaconRepeatMs {
			continue
		}
		if v, ok := d.evaluate(c); ok && v.p < q {
			c.reported = end
			d.report(k, v)
		} else {
			// Plus de régularité : le canal n'est plus une balise connue. S'il le redevient, ce sera une découverte.
			c.reported = 0
		}
	}
}

func lessKey(a, b chanKey) bool {
	if a.src != b.src {
		return a.src.Less(b.src)
	}
	if a.dst != b.dst {
		return a.dst.Less(b.dst)
	}
	if a.port != b.port {
		return a.port < b.port
	}
	return a.proto < b.proto
}

type verdict struct {
	p       float64
	period  float64 // secondes
	jitter  float64
	events  int
	spanSec float64
	test    string
	in, of  int
}

// evaluate applique les deux tests aux prises de contact d'un canal.
func (d *Beacon) evaluate(c *channel) (verdict, bool) {
	n := min(c.n, beaconRing)
	ev := make([]span, n)
	copy(ev, c.ev[:n])
	sort.Slice(ev, func(i, j int) bool { return ev[i].start < ev[j].start })
	// Fusion des connexions qui se chevauchent ou se suivent de près : un chargement de page ouvre dix connexions
	// dans la même seconde, c'est une prise de contact et non dix.
	starts := []float64{float64(ev[0].start) / 1000}
	busy, curEnd := int64(0), ev[0].end
	segStart := ev[0].start
	for _, e := range ev[1:] {
		if e.start <= curEnd+beaconMergeMs {
			if e.end > curEnd {
				curEnd = e.end
			}
			continue
		}
		busy += curEnd - segStart
		segStart, curEnd = e.start, e.end
		starts = append(starts, float64(e.start)/1000)
	}
	busy += curEnd - segStart
	if len(starts) < d.env.BeaconMinEvents {
		return verdict{}, false
	}
	total := starts[len(starts)-1] - starts[0]
	if total*1000 < float64(d.env.BeaconMinSpanMs) {
		return verdict{}, false
	}
	// Un canal occupé plus de la moitié du temps est une conversation continue, pas une suite de rendez-vous.
	if float64(busy) > 500*total {
		return verdict{}, false
	}
	deltas := make([]float64, len(starts)-1)
	for i := range deltas {
		deltas[i] = starts[i+1] - starts[i]
	}
	reg := mathx.ConcentrationTest(deltas, beaconBand, beaconMergeMs/1000.0)
	if !(reg.Period >= beaconMinPeriod) {
		return verdict{}, false
	}
	v := verdict{period: reg.Period, jitter: reg.Jitter, events: len(starts), spanSec: total, test: "interval concentration", in: reg.In, of: reg.Of}
	lnP := reg.LnP

	counts := make([]float64, beaconFFT)
	for _, s := range starts {
		i := int((s - starts[0]) / total * beaconFFT)
		if i >= beaconFFT {
			i = beaconFFT - 1
		}
		counts[i]++
	}
	// Une raie n'est retenue que si elle correspond au rythme des contacts : trois par cycle au plus. Une machine
	// qu'on utilise le jour et pas la nuit montre une raie à vingt-quatre heures, faite de dizaines de contacts par
	// cycle ; c'est le rythme de son propriétaire, pas celui d'une minuterie.
	if _, k, ln := mathx.FisherG(counts, 4); k > 0 && ln < lnP && len(starts) <= 3*k {
		lnP, v.test, v.period = ln, "spectral line", total/float64(k)
	}
	// Deux tests ont été tentés : la plus petite des deux probabilités est doublée (Bonferroni).
	v.p = math.Min(1, 2*math.Exp(lnP))
	return v, true
}

func (d *Beacon) report(k chanKey, v verdict) {
	d.alerts++
	// Prévalence : combien de machines locales parlent à ce même service ? Un serveur que tout le monde
	// fréquente est plus probablement un service légitime qu'un poste de commande.
	sources := 0
	locals := map[netip.Addr]bool{}
	for o := range d.chans {
		locals[o.src] = true
		if o.dst == k.dst && o.port == k.port && o.proto == k.proto {
			sources++
		}
	}
	bits := mathx.SurpriseBits(v.p)
	sev := alert.Medium
	if sources >= 3 && float64(sources) >= 0.3*float64(len(locals)) {
		sev = alert.Low
	}
	peer := fmt.Sprintf("%s:%d/%s", k.dst, k.port, flow.ProtoName(k.proto))
	d.env.raise(&alert.Alert{
		Detector: "beacon", Severity: sev, Subject: k.src.String(), SubjectAddr: k.src, Peer: peer, PeerAddr: k.dst,
		HoldMs: d.env.BeaconRepeatMs, Surprise: bits,
		Summary: fmt.Sprintf("contacts this server every %s (jitter %.0f%%), %d times over %s; %d local host(s) use this service",
			humanDuration(v.period), 100*v.jitter, v.events, humanDuration(v.spanSec), sources),
		Details: map[string]any{
			"period_s": round1(v.period), "jitter": math.Round(v.jitter*100) / 100, "contacts": v.events, "span_s": math.Round(v.spanSec),
			"test": v.test, "intervals_in_band": v.in, "intervals_tested": v.of, "local_hosts_using_service": sources,
		},
	})
}

func (d *Beacon) Stats() map[string]any {
	return map[string]any{"channels": len(d.chans), "evaluations": d.tested, "alerts": d.alerts, "channels_dropped": d.dropped}
}
