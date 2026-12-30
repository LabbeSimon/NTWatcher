// SPDX-License-Identifier: Apache-2.0

package collector

import (
	"context"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/LabbeSimon/NTWatcher/internal/flow"
	"github.com/LabbeSimon/NTWatcher/internal/netflow"
)

func records(n int, now int64) []flow.Record {
	out := make([]flow.Record, n)
	for i := range out {
		out[i] = flow.Record{
			Start: now - 5000, End: now - 1000, Src: netip.AddrFrom4([4]byte{192, 168, 1, byte(10 + i%50)}), Dst: netip.MustParseAddr("203.0.113.5"),
			SrcPort: uint16(40000 + i), DstPort: 443, Proto: flow.ProtoTCP, TCPFlags: flow.SYN | flow.ACK, Packets: 10, Bytes: uint64(1000 + i),
		}
	}
	return out
}

func TestCollectorReceivesEveryVersion(t *testing.T) {
	c, err := Listen("127.0.0.1:0", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	var logs []string
	c.Logf = func(f string, a ...any) { logs = append(logs, f) }
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	now := time.Now().UnixMilli()
	const perVersion = 120
	var got []flow.Record
	ticks := 0
	done := make(chan error, 1)
	go func() {
		done <- c.Run(ctx, func(r *flow.Record) { got = append(got, *r) }, func(int64) {
			ticks++
			if len(got) >= 3*perVersion && c.Exporters()[0].Bad == 1 {
				cancel()
			}
		})
	}()

	out, err := net.Dial("udp", c.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer out.Close()
	for _, v := range []int{5, 9, 10} {
		enc := &netflow.Encoder{Version: v, BootMs: now - 3600_000}
		for _, d := range enc.Encode(records(perVersion, now), now) {
			if _, err := out.Write(d); err != nil {
				t.Fatal(err)
			}
		}
	}
	_, _ = out.Write([]byte("definitely not netflow"))

	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		cancel()
		<-done
		t.Fatalf("timeout: %d flows received, stats %+v", len(got), c.Stats())
	}
	if len(got) != 3*perVersion {
		t.Fatalf("%d flows, want %d", len(got), 3*perVersion)
	}
	for i, r := range got {
		want := records(perVersion, now)[i%perVersion]
		if r.Src != want.Src || r.SrcPort != want.SrcPort || r.Bytes != want.Bytes || r.Exporter != netip.MustParseAddr("127.0.0.1") ||
			r.Seen < now || r.Seen > now+10_000 {
			t.Fatalf("flow %d: %+v", i, r)
		}
	}
	ex := c.Exporters()
	if len(ex) != 1 || ex[0].Flows != 3*perVersion || ex[0].Bad != 1 || ex[0].LastMs < now || c.Stats().Malformed != 1 {
		t.Errorf("exporters %+v, stats %+v", ex, c.Stats())
	}
	if all := strings.Join(logs, "|"); !strings.Contains(all, "new exporter") || !strings.Contains(all, "unreadable datagram") {
		t.Errorf("logs: %q", logs)
	}
	if ticks == 0 {
		t.Error("no tick")
	}
}

func TestCollectorAllowListAndIdleTicks(t *testing.T) {
	c, err := Listen("127.0.0.1:0", []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	ctx, cancel := context.WithCancel(context.Background())
	flows, idle := 0, 0
	done := make(chan error, 1)
	go func() {
		done <- c.Run(ctx, func(*flow.Record) { flows++ }, func(int64) {
			// Le premier appel suit le datagramme refusé ; le suivant vient de l'horloge, sans rien avoir reçu.
			if idle++; idle >= 2 {
				cancel()
			}
		})
	}()
	out, _ := net.Dial("udp", c.Addr().String())
	defer out.Close()
	now := time.Now().UnixMilli()
	for _, d := range (&netflow.Encoder{Version: 5, BootMs: now - 1000}).Encode(records(5, now), now) {
		_, _ = out.Write(d)
	}
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		cancel()
		t.Fatal("no idle tick")
	}
	if flows != 0 || c.Rejected != 1 || len(c.Exporters()) != 0 {
		t.Errorf("flows %d, rejected %d, exporters %v", flows, c.Rejected, c.Exporters())
	}
	for n, want := range map[uint64]bool{1: true, 2: false, 10: true, 11: false, 100: true, 150: false, 2000: false, 1000000: true} {
		if spaced(n) != want {
			t.Errorf("spaced(%d) = %v", n, !want)
		}
	}
}
