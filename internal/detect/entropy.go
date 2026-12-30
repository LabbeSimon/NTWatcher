// SPDX-License-Identifier: Apache-2.0

package detect

import (
	"fmt"
	"math"
	"net/netip"
	"strings"

	"github.com/LabbeSimon/NTWatcher/internal/alert"
	"github.com/LabbeSimon/NTWatcher/internal/flow"
	"github.com/LabbeSimon/NTWatcher/internal/mathx"
)

// Entropy regarde le réseau entier plutôt que ses machines.
//
// À chaque fenêtre, il mesure à quel point les flux sont dispersés selon quatre axes : adresse source, adresse de
// destination, port source, port de destination (Lakhina, Crovella et Diot, 2005). Les attaques déplacent ces
// mesures d'une façon qui les signe : un balayage disperse les destinations et concentre les sources, une
// inondation concentre les destinations et disperse les sources. L'intérêt est de voir ce qu'aucune machine prise
// seule ne montre, par exemple mille sources qui envoient chacune trois paquets.
//
// Chaque entropie normalisée est suivie par deux compteurs de surprise, un pour les hausses et un pour les
// baisses. Les huit tests d'une fenêtre sont corrigés ensemble (Bonferroni).
type Entropy struct {
	env    *env
	flows  int
	addrs  [2]map[netip.Addr]uint32
	ports  [2]map[uint16]uint32
	meters [4][2]*mathx.Tail // [axe][0 = hausse, 1 = baisse]
	streak [4][2]int         // fenêtres anormales consécutives
	pace   pace
	alerts uint64
}

var entropyAxes = [4]string{"source addresses", "destination addresses", "source ports", "destination ports"}

const (
	entropyMaxKeys = 200000
	entropyTop     = 32
	entropyWindow  = 2880 // fenêtres jugées dont on se souvient : deux jours à une fenêtre par minute
	entropyInit    = 120
	entropyFloor   = 0.01 // l'entropie normalisée vit entre 0 et 1
	// entropyRelearn : pendant une anomalie qui dure, une fenêtre sur trente seulement instruit le modèle. Un
	// changement durable est admis en quelques heures, un balayage d'un quart d'heure ne déplace rien.
	entropyRelearn = 30
)

func newEntropy(e *env) *Entropy {
	d := &Entropy{env: e}
	for i := range d.addrs {
		d.addrs[i] = map[netip.Addr]uint32{}
		d.ports[i] = map[uint16]uint32{}
	}
	for i := range d.meters {
		for j := range d.meters[i] {
			d.meters[i][j] = mathx.NewTail(entropyTop, entropyWindow, entropyInit, entropyFloor)
		}
	}
	return d
}

func (d *Entropy) Name() string { return "entropy" }

func (d *Entropy) Flow(r *flow.Record) {
	d.flows++
	for i, a := range [2]netip.Addr{r.Src, r.Dst} {
		if _, ok := d.addrs[i][a]; ok || len(d.addrs[i]) < entropyMaxKeys {
			d.addrs[i][a]++
		}
	}
	if r.Proto == flow.ProtoTCP || r.Proto == flow.ProtoUDP {
		d.ports[0][r.SrcPort]++
		d.ports[1][r.DstPort]++
	}
}

func (d *Entropy) Bin(end int64) {
	defer func() {
		d.flows = 0
		for i := range d.addrs {
			clear(d.addrs[i])
			clear(d.ports[i])
		}
		d.pace.close(d.env.binsPerDay)
	}()
	if d.flows < d.env.EntropyMinFlows {
		return
	}
	var acc [4]mathx.EntropyAcc
	var top [4]string
	for i := range d.addrs {
		var best uint32
		for a, c := range d.addrs[i] {
			acc[i].Add(uint64(c))
			if c > best || (c == best && a.String() < top[i]) {
				best, top[i] = c, a.String()
			}
		}
		best = 0
		var bestPort uint16
		for p, c := range d.ports[i] {
			acc[2+i].Add(uint64(c))
			if c > best || (c == best && p < bestPort) {
				best, bestPort = c, p
			}
		}
		top[2+i] = fmt.Sprint(bestPort)
	}
	q := d.pace.q(d.env.budget("entropy"), d.env.binsPerDay)
	d.pace.add(1)
	limit := q / 8
	best := 1.0
	var moved []string
	details := map[string]any{"flows": d.flows}
	for i := range acc {
		if acc[i].K() < 2 {
			continue
		}
		v := acc[i].Normalized()
		// Une entropie qui baisse est la même série, changée de signe, qui monte.
		for j, x := range [2]float64{v, -v} {
			m := d.meters[i][j]
			p := m.P(x)
			if p < limit {
				dir, usual := "rose", m.Threshold()
				if j == 1 {
					dir, usual = "fell", -m.Threshold()
				}
				moved = append(moved, fmt.Sprintf("entropy of %s %s to %.2f (usual bound %.2f, top value %s with %.0f%% of flows)",
					entropyAxes[i], dir, v, usual, top[i], 100*acc[i].TopShare()))
				details[strings.ReplaceAll(entropyAxes[i], " ", "_")] = map[string]any{
					"entropy": math.Round(v*1000) / 1000, "direction": dir, "top": top[i], "top_share": math.Round(acc[i].TopShare()*1000) / 1000,
				}
				best = math.Min(best, p)
				if d.streak[i][j]%entropyRelearn == 0 {
					m.ObserveTempered(x, limit)
				}
				d.streak[i][j]++
			} else {
				m.Observe(x)
				d.streak[i][j] = 0
			}
		}
	}
	if len(moved) == 0 {
		return
	}
	d.alerts++
	bits := mathx.SurpriseBits(math.Min(best*8, 1))
	d.env.raise(&alert.Alert{
		Detector: "entropy", Subject: "network", Severity: severityFor(bits, q),
		Summary: fmt.Sprintf("traffic mix changed over %d flows: %s", d.flows, strings.Join(moved, "; ")), Surprise: bits, Details: details,
	})
}

func (d *Entropy) Stats() map[string]any {
	return map[string]any{"ready": d.meters[0][0].Ready(), "alerts": d.alerts}
}
