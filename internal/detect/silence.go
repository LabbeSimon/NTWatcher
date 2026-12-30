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

// Silence surveille le surveillant : un exportateur qui se tait rend NTWatcher aveugle, et un œil qui ne voit
// plus rien doit le dire.
//
// Le rythme d'un exportateur lui est propre : softflowd expédie ses flux par salves toutes les minutes, un routeur
// chargé en continu. Le détecteur apprend donc la loi des silences de chacun (en logarithme, avec mathx.Tail) et
// juge le silence en cours à cette aune : trois minutes sans rien sont banales pour l'un, impensables pour l'autre.
type Silence struct {
	env    *env
	exp    map[netip.Addr]*exporter
	q      float64
	alerts uint64
}

type exporter struct {
	last   int64
	gaps   *mathx.Tail
	silent bool
	since  int64
	flows  uint64
}

const (
	silenceTop    = 32
	silenceWindow = 2000
	silenceInit   = 40
	silenceFloor  = 0.25 // en logarithme : les silences d'un exportateur régulier varient bien de 25 %
	silenceMinGap = 1000 // ms : en dessous, deux datagrammes font partie de la même salve
	silenceMaxExp = 1024
)

func newSilence(e *env) *Silence { return &Silence{env: e, exp: map[netip.Addr]*exporter{}, q: 1e-6} }

func (d *Silence) Name() string { return "silence" }

func (d *Silence) Flow(r *flow.Record) {
	x := d.exp[r.Exporter]
	if x == nil {
		if len(d.exp) >= silenceMaxExp {
			return
		}
		x = &exporter{last: r.Seen, gaps: mathx.NewTail(silenceTop, silenceWindow, silenceInit, silenceFloor)}
		d.exp[r.Exporter] = x
	}
	x.flows++
	gap := r.Seen - x.last
	if gap < silenceMinGap {
		return // même salve : l'écart se mesure depuis son premier datagramme
	}
	if x.silent {
		x.silent = false
		d.env.raise(&alert.Alert{
			TimeMs: r.Seen, Detector: "silence", Severity: alert.Info, Subject: r.Exporter.String(), SubjectAddr: r.Exporter,
			Key:     "silence-end|" + r.Exporter.String(),
			Summary: fmt.Sprintf("exporter is sending flows again after %s of silence", humanDuration(float64(r.Seen-x.since)/1000)),
			Details: map[string]any{"silence_s": math.Round(float64(r.Seen-x.since) / 1000)},
		})
		// Accoutumance : une coupure qui revient (une sauvegarde nocturne du pare-feu) finit par être attendue.
		x.gaps.ObserveTempered(math.Log(float64(r.Seen-x.since)/1000), d.q)
	} else {
		x.gaps.Observe(math.Log(float64(gap) / 1000))
	}
	x.last = r.Seen
}

func (d *Silence) Bin(end int64) {
	q := d.env.budget("silence") / d.env.binsPerDay / float64(max(len(d.exp), 1))
	q = math.Min(math.Max(q, 1e-12), 1e-3)
	d.q = q
	addrs := make([]netip.Addr, 0, len(d.exp))
	for a := range d.exp {
		addrs = append(addrs, a)
	}
	sort.Slice(addrs, func(i, j int) bool { return addrs[i].Less(addrs[j]) })
	for _, a := range addrs {
		x := d.exp[a]
		gap := end - x.last
		if x.silent || gap < d.env.SilenceMinMs || !x.gaps.Ready() {
			continue
		}
		p := x.gaps.P(math.Log(float64(gap) / 1000))
		if p >= q {
			continue
		}
		x.silent, x.since = true, x.last
		d.alerts++
		d.env.raise(&alert.Alert{
			TimeMs: end, Detector: "silence", Severity: alert.High, Subject: a.String(), SubjectAddr: a,
			Summary: fmt.Sprintf("no flow received from this exporter for %s (its silences rarely exceed %s): NTWatcher is blind on that side",
				humanDuration(float64(gap)/1000), humanDuration(math.Exp(x.gaps.Threshold()))),
			Surprise: mathx.SurpriseBits(p),
			Details:  map[string]any{"silence_s": math.Round(float64(gap) / 1000), "usual_high_s": round1(math.Exp(x.gaps.Threshold()))},
		})
	}
}

// Resume repart de now : le temps pendant lequel NTWatcher n'écoutait pas n'est le silence de personne.
func (d *Silence) Resume(now int64) {
	for _, x := range d.exp {
		x.last, x.silent = now, false
	}
}

func (d *Silence) Stats() map[string]any {
	silent := 0
	for _, x := range d.exp {
		if x.silent {
			silent++
		}
	}
	return map[string]any{"exporters": len(d.exp), "silent": silent, "alerts": d.alerts}
}
