// SPDX-License-Identifier: Apache-2.0

package detect_test

import (
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/LabbeSimon/NTWatcher/internal/alert"
	"github.com/LabbeSimon/NTWatcher/internal/detect"
	"github.com/LabbeSimon/NTWatcher/internal/sim"
)

// Étude de puissance : sur des réseaux tirés au hasard, combien de fois chaque attaque de démonstration est-elle
// vue, en combien de temps, et combien d'alertes un réseau calme donne-t-il par jour ? C'est l'outil qui dit si un
// changement dans un détecteur est un progrès. Trop longue pour tourner à chaque fois :
//
//	NTW_STUDY=20 go test ./internal/detect -run TestPowerStudy -v
func TestPowerStudy(t *testing.T) {
	seeds, _ := strconv.Atoi(os.Getenv("NTW_STUDY"))
	if seeds <= 0 {
		t.Skip("set NTW_STUDY to the number of simulated networks")
	}
	const hosts = 25
	days := 4
	if v, _ := strconv.Atoi(os.Getenv("NTW_STUDY_DAYS")); v >= 2 {
		days = v
	}
	perDay := make([]int, days)
	want := map[string]struct {
		detector string
		match    func(a alert.Alert, e sim.Event) bool
	}{
		"beacon":   {"beacon", func(a alert.Alert, e sim.Event) bool { return a.PeerAddr == e.Peer }},
		"scan":     {"scan", nil},
		"portscan": {"scan", nil},
		"sweep":    {"behavior", func(a alert.Alert, _ sim.Event) bool { return a.Details["feature"] == "fanout" }},
		"exfil": {"behavior", func(a alert.Alert, _ sim.Event) bool {
			f, _ := a.Details["feature"].(string)
			return strings.HasPrefix(f, "upload")
		}},
		"flood":   {"behavior", func(a alert.Alert, _ sim.Event) bool { return a.Details["feature"] == "flows_in" }},
		"silence": {"silence", nil},
	}
	attacks := sim.DemoAttacks(float64(days))
	seen := make([]int, len(attacks))
	delays := make([][]float64, len(attacks))
	quiet := map[string]int{}
	backup := 0
	for seed := 1; seed <= seeds; seed++ {
		out := simulate(sim.Options{Seed: uint64(seed), Days: float64(days), Hosts: hosts, Attacks: attacks}, detect.Options{})
		for i, e := range out.events {
			w := want[e.Kind]
			// Une attaque est vue si l'alerte part avant sa fin, à dix minutes près.
			within := time.Duration(e.EndMs-e.StartMs)*time.Millisecond + 10*time.Minute
			var match func(alert.Alert) bool
			if w.match != nil {
				match = func(a alert.Alert) bool { return w.match(a, e) }
			}
			if a, ok := found(out, e, w.detector, within, match); ok {
				seen[i]++
				delays[i] = append(delays[i], float64(a.TimeMs-e.StartMs)/60_000)
			}
		}
		calm := simulate(sim.Options{Seed: uint64(seed), Days: float64(days), Hosts: hosts}, detect.Options{})
		for _, a := range calm.alerts {
			if a.Detector == "beacon" && isIoT(a.Subject, hosts) {
				continue // les objets connectés battent réellement à intervalle fixe
			}
			if a.Detector == "behavior" && a.Subject == sim.HostAddr(hosts-1).String() {
				backup++ // la sauvegarde nocturne est réellement hors norme les premières nuits
				continue
			}
			quiet[a.Detector+" "+a.Severity.String()]++
			perDay[min(int((a.TimeMs-t0)/86_400_000), days-1)]++
			if os.Getenv("NTW_STUDY_LIST") != "" {
				t.Logf("seed %2d +%5.1fh %s", seed, float64(a.TimeMs-t0)/3600e3, strings.TrimPrefix(a.Text(), a.Time+" "))
			}
		}
	}
	for i, a := range attacks {
		med := "-"
		if d := delays[i]; len(d) > 0 {
			sort.Float64s(d)
			med = fmt.Sprintf("median %.1f min, worst %.1f min", d[len(d)/2], d[len(d)-1])
		}
		what := a.Kind
		if a.Kind == "exfil" {
			what = fmt.Sprintf("exfil %.0f GB in %s", a.Bytes/1e9, a.Duration)
		}
		t.Logf("%-22s host %2d: seen %2d/%d  %s", what, a.Host, seen[i], seeds, med)
	}
	keys := make([]string, 0, len(quiet))
	total := 0
	for k, n := range quiet {
		keys = append(keys, k)
		total += n
	}
	sort.Strings(keys)
	for _, k := range keys {
		t.Logf("quiet network: %-18s %.2f per day", k, float64(quiet[k])/float64(seeds*days))
	}
	t.Logf("quiet network: %.2f alerts per day in all, for a budget of 1", float64(total)/float64(seeds*days))
	rates := make([]string, days)
	for i, n := range perDay {
		rates[i] = fmt.Sprintf("%.2f", float64(n)/float64(seeds))
	}
	t.Logf("quiet network: alerts per network on each day: %s", strings.Join(rates, " "))
	t.Logf("quiet network: the nightly backup was reported %.1f times per network before becoming a habit", float64(backup)/float64(seeds))
}
