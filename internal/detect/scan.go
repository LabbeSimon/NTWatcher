// SPDX-License-Identifier: Apache-2.0

package detect

import (
	"fmt"
	"math"
	"net/netip"
	"sort"
	"strings"

	"github.com/LabbeSimon/NTWatcher/internal/alert"
	"github.com/LabbeSimon/NTWatcher/internal/flow"
	"github.com/LabbeSimon/NTWatcher/internal/mathx"
	"github.com/LabbeSimon/NTWatcher/internal/sketch"
)

// Scan repère les machines qui frappent à des portes qui ne s'ouvrent pas.
//
// Une machine saine parle à des services qui existent : ses premières connexions vers un service donné aboutissent
// presque toujours. Un balayeur ne sait pas où sont les services, et échoue presque toujours. Chaque premier
// contact (une adresse et un port jamais vus de cette machine) est une épreuve dont l'issue alimente une marche
// cumulée (voir mathx.Walk). Les nouvelles tentatives vers une porte déjà essayée ne comptent pas : un client qui
// s'acharne sur un serveur en panne n'est pas un balayeur.
type Scan struct {
	env     *env
	walk    mathx.Walk
	hosts   map[netip.Addr]*scanHost
	pace    pace
	bins    int
	dropped uint64
	alerts  uint64
}

type scanHost struct {
	s          float64
	contacts   map[uint64]struct{}
	fails, oks int
	targets    sketch.Distinct
	ports      sketch.Distinct
	portHits   map[uint16]int
	sample     netip.Addr
	nextReport int
	last       int64
}

const (
	scanTheta0      = 0.8 // part des premiers contacts qui aboutissent, machine saine (Jung et al., 2004)
	scanTheta1      = 0.2 // la même, pour un balayeur
	scanMaxContacts = 4096
	scanMaxHosts    = 50000
	scanIdleMs      = 3600_000
	scanTrialsFloor = 2000 // premiers contacts par jour supposés tant qu'on n'en a pas vu davantage
)

func newScan(e *env) *Scan {
	d := &Scan{env: e, hosts: map[netip.Addr]*scanHost{}}
	d.walk = mathx.NewWalk(scanTheta0, scanTheta1, 0)
	d.retune()
	return d
}

func (d *Scan) Name() string { return "scan" }

// retune fixe le seuil de la marche. Le nombre moyen d'épreuves avant une fausse alarme vaut au moins e^h, et
// cette borne s'additionne sur les machines : pour N épreuves par jour sur tout le réseau, on attend au plus
// N·e^(−h) fausses alarmes par jour. D'où h = ln(N / budget).
func (d *Scan) retune() {
	n := d.pace.perDay(d.env.binsPerDay, scanTrialsFloor)
	d.walk.H = math.Min(math.Max(math.Log(n/d.env.budget("scan")), math.Log(1e3)), math.Log(1e9))
}

func (d *Scan) Flow(r *flow.Record) {
	if r.Proto != flow.ProtoTCP {
		return
	}
	failed := r.FailedAttempt()
	if !failed && !r.NewConnection() {
		return
	}
	if !flow.Unicast(r.Dst) {
		return
	}
	local := d.env.Local.Contains(r.Src)
	if !local && !d.env.ScanExternal {
		return
	}
	h := d.hosts[r.Src]
	if h == nil {
		if len(d.hosts) >= scanMaxHosts {
			d.dropped++
			return
		}
		h = &scanHost{contacts: map[uint64]struct{}{}, portHits: map[uint16]int{}}
		d.hosts[r.Src] = h
	}
	h.last = r.Seen
	key := sketch.HashEndpoint(r.Dst, r.DstPort, r.Proto, d.env.Seed)
	if _, again := h.contacts[key]; again {
		return
	}
	if len(h.contacts) >= scanMaxContacts {
		clear(h.contacts)
	}
	h.contacts[key] = struct{}{}
	d.pace.add(1)

	h.s = d.walk.Step(h.s, failed)
	if failed {
		h.fails++
		h.targets.Add(sketch.HashAddr(r.Dst, d.env.Seed))
		h.ports.Add(sketch.Mix64(uint64(r.DstPort) + d.env.Seed))
		if _, known := h.portHits[r.DstPort]; known || len(h.portHits) < 32 {
			h.portHits[r.DstPort]++
		}
		h.sample = r.Dst
	} else {
		h.oks++
	}
	if h.s == 0 {
		// Retour à zéro : la machine s'est disculpée, l'épisode est clos et son décompte repart.
		h.fails, h.oks, h.nextReport = 0, 0, 0
		h.targets.Reset()
		h.ports.Reset()
		clear(h.portHits)
		return
	}
	// La somme est plafonnée : sans cela, un long balayage laisserait une dette que des jours de trafic normal ne
	// suffiraient pas à effacer, et le balayage suivant passerait pour la suite du premier.
	if limit := 2 * d.walk.H; h.s > limit {
		h.s = limit
	}
	if h.s >= d.walk.H && h.fails >= h.nextReport {
		d.report(r.Src, h, local)
		h.nextReport = max(h.fails*10, 10) // prochain signalement quand le balayage aura décuplé
	}
}

func (d *Scan) report(src netip.Addr, h *scanHost, local bool) {
	d.alerts++
	targets, ports := h.targets.Count(), h.ports.Count()
	type hit struct {
		port uint16
		n    int
	}
	var hits []hit
	for p, n := range h.portHits {
		hits = append(hits, hit{p, n})
	}
	sort.Slice(hits, func(i, j int) bool {
		if hits[i].n != hits[j].n {
			return hits[i].n > hits[j].n
		}
		return hits[i].port < hits[j].port
	})
	var top []string
	var topPorts []int
	for i := 0; i < len(hits) && i < 3; i++ {
		top = append(top, fmt.Sprint(hits[i].port))
		topPorts = append(topPorts, int(hits[i].port))
	}
	kind, what := "mixed", fmt.Sprintf("about %.0f hosts and %.0f ports probed", targets, ports)
	switch {
	case targets >= 4*ports:
		kind, what = "horizontal", fmt.Sprintf("about %.0f hosts probed on tcp/%s", targets, strings.Join(top, ", "))
	case ports >= 4*targets:
		kind, what = "vertical", fmt.Sprintf("about %.0f ports probed on %s", ports, h.sample)
	}
	// Poids de la preuve : le logarithme du rapport de vraisemblance de tout l'épisode, converti en bits.
	bits := (float64(h.fails)*d.walk.Fail + float64(h.oks)*d.walk.Succ) / math.Ln2
	bits = math.Min(math.Max(bits, d.walk.H/math.Ln2), 1000)
	sev := alert.Low
	if local {
		switch {
		case h.fails >= 2000:
			sev = alert.Critical
		case h.fails >= 100:
			sev = alert.High
		default:
			sev = alert.Medium
		}
	}
	d.env.raise(&alert.Alert{
		Detector: "scan", Severity: sev, Subject: src.String(), SubjectAddr: src, PeerAddr: h.sample,
		Summary:  fmt.Sprintf("%s scan: %d of %d new TCP connections failed, %s", kind, h.fails, h.fails+h.oks, what),
		Surprise: bits,
		Details: map[string]any{
			"kind": kind, "failed": h.fails, "succeeded": h.oks, "hosts": math.Round(targets), "ports": math.Round(ports),
			"top_ports": topPorts, "example_target": h.sample.String(), "internal_source": local,
		},
	})
}

func (d *Scan) Bin(end int64) {
	d.pace.close(d.env.binsPerDay)
	d.retune()
	if d.bins++; d.bins%10 == 0 {
		for a, h := range d.hosts {
			if end-h.last > scanIdleMs {
				delete(d.hosts, a)
			}
		}
	}
}

func (d *Scan) Stats() map[string]any {
	return map[string]any{
		"sources": len(d.hosts), "threshold_nats": round1(d.walk.H), "alerts": d.alerts, "sources_dropped": d.dropped,
	}
}
