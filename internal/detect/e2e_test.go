// SPDX-License-Identifier: Apache-2.0

package detect_test

import (
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/LabbeSimon/NTWatcher/internal/alert"
	"github.com/LabbeSimon/NTWatcher/internal/detect"
	"github.com/LabbeSimon/NTWatcher/internal/flow"
	"github.com/LabbeSimon/NTWatcher/internal/sim"
)

// Lundi 2 novembre 2026, minuit UTC.
const t0 = int64(1_793_577_600_000)

const day = 24 * time.Hour

type capture struct{ alerts []alert.Alert }

func (c *capture) Send(a *alert.Alert) error { c.alerts = append(c.alerts, *a); return nil }
func (c *capture) Close() error              { return nil }

type outcome struct {
	alerts []alert.Alert
	events []sim.Event
	flows  uint64
	engine *detect.Engine
}

func simulate(o sim.Options, opt detect.Options) outcome {
	c := &capture{}
	mgr := alert.NewManager()
	mgr.Sinks = []alert.Sink{c}
	eng := detect.NewEngine(opt, mgr)
	o.StartMs = t0
	events := sim.Generate(o, func(r *flow.Record) { eng.Process(r) })
	eng.Tick(t0 + int64(o.Days*86400e3))
	return outcome{alerts: c.alerts, events: events, flows: eng.Flows, engine: eng}
}

func describe(t *testing.T, out outcome) {
	t.Helper()
	t.Logf("%d flows, %d alerts", out.flows, len(out.alerts))
	t.Logf("behavior: %v", out.engine.Stats()["behavior"])
	for _, a := range out.alerts {
		t.Logf("  +%5.1fh %s", float64(a.TimeMs-t0)/3600e3, strings.TrimPrefix(a.Text(), a.Time+" "))
	}
}

// Rôles des machines simulées (voir sim.build) : la dernière sauvegarde chaque nuit, une sur sept est un objet
// connecté qui bat à intervalle fixe.
func isIoT(a string, hosts int) bool {
	for i := 6; i < hosts-1; i += 7 {
		if a == sim.HostAddr(i).String() {
			return true
		}
	}
	return false
}

// Quatre jours de trafic ordinaire : le détecteur doit apprendre sans crier. Deux choses sont attendues et ne
// sont pas des erreurs : les objets connectés battent réellement à intervalle fixe, et la sauvegarde nocturne est
// réellement un envoi hors norme les premières nuits.
func TestQuietNetworkStaysQuiet(t *testing.T) {
	const hosts = 25
	out := simulate(sim.Options{Seed: 11, Days: 4, Hosts: hosts}, detect.Options{})
	describe(t, out)
	backup := sim.HostAddr(hosts - 1).String()
	unexpected, beacons := 0, map[string]bool{}
	for _, a := range out.alerts {
		switch {
		case a.Detector == "beacon" && isIoT(a.Subject, hosts):
			beacons[a.Subject] = true
		case a.Detector == "behavior" && a.Subject == backup:
		case a.Detector == "scan", a.Detector == "silence":
			t.Errorf("false alarm: %s", a.Text())
		default:
			if a.Severity >= alert.Medium {
				unexpected++
				t.Logf("unexpected: %s", a.Text())
			}
		}
	}
	// Budget : une fausse alerte par jour au plus, donc quatre en quatre jours.
	if unexpected > 4 {
		t.Errorf("%d unexpected alerts in 4 days, budget is 1 per day", unexpected)
	}
	if len(beacons) < 3 {
		t.Errorf("only %d of the 3 heartbeat devices were recognised as periodic", len(beacons))
	}
}

func attacks() []sim.Attack {
	d3 := 3 * day
	return []sim.Attack{
		{Kind: "beacon", At: d3 + 1*time.Hour, Host: 4, Period: 5 * time.Minute, Jitter: 0.2, Duration: 8 * time.Hour},
		{Kind: "scan", At: d3 + 10*time.Hour, Host: 0, Count: 500, Rate: 20},
		{Kind: "portscan", At: d3 + 11*time.Hour, Host: 1, Count: 1000, Rate: 50},
		{Kind: "sweep", At: d3 + 12*time.Hour, Host: 2, Count: 3000, Rate: 100},
		{Kind: "exfil", At: d3 + 13*time.Hour, Host: 9, Bytes: 3e9, Duration: 2 * time.Hour},
		// Un objet connecté qui n'envoie d'ordinaire que quelques kilo-octets se met à déverser 2 Go.
		{Kind: "exfil", At: d3 + 14*time.Hour, Host: 6, Bytes: 2e9, Duration: 10 * time.Minute},
		{Kind: "flood", At: d3 + 16*time.Hour, Host: 8, Count: 5000, Rate: 200, Duration: 2 * time.Minute},
		{Kind: "silence", At: d3 + 20*time.Hour, Duration: 20 * time.Minute},
		// Un poste de travail, qui envoie couramment des fichiers de plusieurs centaines de mégaoctets, en sort 20 Go.
		{Kind: "exfil", At: d3 + 18*time.Hour, Host: 5, Bytes: 20e9, Duration: 10 * time.Minute},
	}
}

// found cherche une alerte du détecteur donné sur la machine donnée, entre le début de l'attaque et le délai.
func found(out outcome, e sim.Event, detector string, within time.Duration, match func(alert.Alert) bool) (alert.Alert, bool) {
	for _, a := range out.alerts {
		if a.Detector == detector && a.Subject == e.Host.String() && a.TimeMs >= e.StartMs && a.TimeMs <= e.StartMs+within.Milliseconds() &&
			(match == nil || match(a)) {
			return a, true
		}
	}
	return alert.Alert{}, false
}

func TestAttacksAreSeen(t *testing.T) {
	out := simulate(sim.Options{Seed: 11, Days: 4, Hosts: 25, Attacks: attacks()}, detect.Options{})
	describe(t, out)
	ev := out.events
	feature := func(name string) func(alert.Alert) bool {
		return func(a alert.Alert) bool { return a.Details["feature"] == name }
	}
	checks := []struct {
		name     string
		e        sim.Event
		detector string
		within   time.Duration
		match    func(alert.Alert) bool
	}{
		{"beacon every 5 min", ev[0], "beacon", 3 * time.Hour, func(a alert.Alert) bool { return a.PeerAddr == ev[0].Peer }},
		{"horizontal scan", ev[1], "scan", 3 * time.Minute, func(a alert.Alert) bool { return a.Details["kind"] == "horizontal" }},
		{"vertical scan", ev[2], "scan", 3 * time.Minute, func(a alert.Alert) bool { return a.Details["kind"] == "vertical" }},
		{"UDP sweep", ev[3], "behavior", 4 * time.Minute, feature("fanout")},
		{"slow exfiltration", ev[4], "behavior", 45 * time.Minute, feature("upload")},
		{"fast exfiltration", ev[5], "behavior", 3 * time.Minute, feature("upload")},
		{"SYN flood", ev[6], "behavior", 4 * time.Minute, feature("flows_in")},
		{"exporter silence", ev[7], "silence", 15 * time.Minute, nil},
		{"bulk exfiltration", ev[8], "behavior", 5 * time.Minute, feature("upload")},
	}
	for _, c := range checks {
		a, ok := found(out, c.e, c.detector, c.within, c.match)
		if !ok {
			t.Errorf("%s: not detected within %v", c.name, c.within)
			continue
		}
		t.Logf("%-18s seen after %v: %s", c.name, time.Duration(a.TimeMs-c.e.StartMs)*time.Millisecond, a.Summary)
	}
	// L'exfiltration rapide doit nommer sa destination, et le balayage vertical sa cible.
	if a, ok := found(out, ev[5], "behavior", 3*time.Minute, feature("upload")); ok && a.PeerAddr != ev[5].Peer {
		t.Errorf("exfiltration destination: got %v, want %v", a.PeerAddr, ev[5].Peer)
	}
	// L'inondation doit aussi se voir à l'échelle du réseau.
	seen := false
	for _, a := range out.alerts {
		if a.Detector == "entropy" && a.TimeMs >= ev[6].StartMs && a.TimeMs <= ev[6].StartMs+5*60_000 {
			seen = true
		}
	}
	if !seen {
		t.Errorf("SYN flood: no network-wide entropy alert")
	}
	// Le retour de l'exportateur est annoncé.
	if _, ok := found(out, ev[7], "silence", 40*time.Minute, func(a alert.Alert) bool { return a.Severity == alert.Info }); !ok {
		t.Errorf("exporter recovery not reported")
	}
}

// La même entrée doit donner exactement les mêmes alertes : sans cela, impossible de rejouer un incident.
func TestReplayIsDeterministic(t *testing.T) {
	o := sim.Options{Seed: 5, Days: 1.5, Hosts: 12, Attacks: []sim.Attack{
		{Kind: "scan", At: 30 * time.Hour, Host: 0, Count: 300, Rate: 20},
	}}
	render := func() string {
		out := simulate(o, detect.Options{})
		var b strings.Builder
		for _, a := range out.alerts {
			fmt.Fprintln(&b, a.Text(), a.Risk)
		}
		return b.String()
	}
	first, second := render(), render()
	if first != second {
		t.Fatalf("two runs differ:\n%s\n---\n%s", first, second)
	}
	if !strings.Contains(first, "scan") {
		t.Fatalf("the scan was not detected:\n%s", first)
	}
}

// Un exportateur sans drapeaux TCP (pflow) : les balayages restent visibles grâce au repli sur la taille des flux.
func TestScanWithoutTCPFlags(t *testing.T) {
	out := simulate(sim.Options{Seed: 7, Days: 1, Hosts: 12, NoFlags: true, Attacks: []sim.Attack{
		{Kind: "scan", At: 20 * time.Hour, Host: 0, Count: 300, Rate: 20},
	}}, detect.Options{})
	if _, ok := found(out, out.events[0], "scan", 3*time.Minute, nil); !ok {
		describe(t, out)
		t.Fatal("scan not detected without TCP flags")
	}
	for _, a := range out.alerts {
		if a.Detector == "scan" && a.Subject != out.events[0].Host.String() {
			t.Errorf("false scan alarm without flags: %s", a.Text())
		}
	}
}

// Les balayages venus de l'extérieur ne sont suivis que sur demande, et restent de faible gravité.
func TestExternalScanIsOptIn(t *testing.T) {
	mk := func(external bool) []alert.Alert {
		c := &capture{}
		mgr := alert.NewManager()
		mgr.Sinks = []alert.Sink{c}
		eng := detect.NewEngine(detect.Options{ScanExternal: external}, mgr)
		src := netip.MustParseAddr("198.51.100.77")
		for i := 0; i < 200; i++ {
			eng.Process(&flow.Record{
				Seen: t0 + int64(i)*100, Start: t0, End: t0, Src: src, Dst: sim.HostAddr(i % 20), SrcPort: 40000, DstPort: 22,
				Proto: flow.ProtoTCP, TCPFlags: flow.SYN, Packets: 1, Bytes: 60, Exporter: sim.Exporter,
			})
		}
		return c.alerts
	}
	if got := mk(false); len(got) != 0 {
		t.Errorf("external scan reported by default: %v", got[0].Text())
	}
	got := mk(true)
	sort.Slice(got, func(i, j int) bool { return got[i].TimeMs < got[j].TimeMs })
	if len(got) == 0 || got[0].Detector != "scan" || got[0].Severity != alert.Low {
		t.Errorf("external scan with opt-in: %+v", got)
	}
}
