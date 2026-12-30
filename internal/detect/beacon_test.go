// SPDX-License-Identifier: Apache-2.0

package detect_test

import (
	"net/netip"
	"testing"

	"github.com/LabbeSimon/NTWatcher/internal/alert"
	"github.com/LabbeSimon/NTWatcher/internal/detect"
	"github.com/LabbeSimon/NTWatcher/internal/flow"
)

// heartbeat fait battre une machine vers un serveur extérieur toutes les cinq minutes pendant le nombre de jours
// demandé, et renvoie les alertes de balise obtenues.
func heartbeat(days int, opt detect.Options) []alert.Alert {
	c := &capture{}
	mgr := alert.NewManager()
	mgr.Sinks = []alert.Sink{c}
	opt.Disabled = []string{"scan", "behavior", "entropy", "silence"}
	eng := detect.NewEngine(opt, mgr)
	src, dst := netip.MustParseAddr("192.168.1.50"), netip.MustParseAddr("203.0.113.7")
	end := t0 + int64(days)*86_400_000
	for at, i := t0, int64(0); at < end; at, i = at+300_000, i+1 {
		// Une gigue de quelques secondes, déterministe : une vraie minuterie n'est pas exacte.
		start := at + (i*7919)%5000
		eng.Process(&flow.Record{
			Seen: start + 1000, Start: start, End: start + 400, Src: src, Dst: dst, SrcPort: uint16(40000 + i%20000), DstPort: 443,
			Proto: flow.ProtoTCP, TCPFlags: flow.SYN | flow.ACK | flow.PSH | flow.FIN, Packets: 8, Bytes: 900,
			Exporter: netip.MustParseAddr("192.168.1.1"),
		})
	}
	eng.Tick(end)
	var out []alert.Alert
	for _, a := range c.alerts {
		if a.Detector == "beacon" {
			out = append(out, a)
		}
	}
	return out
}

// Une balise qui dure est signalée à sa découverte, puis rappelée au rythme demandé seulement : une fois par semaine
// d'origine, et non chaque jour.
func TestBeaconIsReportedOnceThenReminded(t *testing.T) {
	got := heartbeat(6, detect.Options{})
	if len(got) != 1 {
		t.Fatalf("six days of the same heartbeat: %d beacon alerts, want 1", len(got))
	}
	if a := got[0]; a.TimeMs-t0 > 3*3600_000 || a.Peer != "203.0.113.7:443/tcp" {
		t.Errorf("first report %.1f h after the start, about %q", float64(a.TimeMs-t0)/3600e3, a.Peer)
	}
	if got = heartbeat(15, detect.Options{}); len(got) != 3 {
		t.Errorf("fifteen days of the same heartbeat: %d beacon alerts, want 3 (discovery, then one reminder a week)", len(got))
	}
	if got = heartbeat(6, detect.Options{BeaconRepeatMs: 86_400_000}); len(got) != 6 {
		t.Errorf("six days with a daily reminder: %d beacon alerts, want 6", len(got))
	}
}
