// SPDX-License-Identifier: Apache-2.0

package netflow

import (
	"encoding/binary"
	"encoding/hex"
	"net/netip"
	"strings"
	"testing"

	"github.com/LabbeSimon/NTWatcher/internal/flow"
)

var exporter = netip.MustParseAddr("192.0.2.254")

const (
	boot = int64(1_800_000_000_000) // ms
	now  = boot + 3_600_000
)

func sample(n int, withV6 bool) []flow.Record {
	var out []flow.Record
	for i := 0; i < n; i++ {
		r := flow.Record{
			Start: now - int64(60000+i*10), End: now - int64(i*7),
			Src: netip.AddrFrom4([4]byte{192, 168, 1, byte(i)}), Dst: netip.AddrFrom4([4]byte{203, 0, 113, byte(i * 3)}),
			SrcPort: uint16(40000 + i), DstPort: 443, Proto: flow.ProtoTCP, TCPFlags: flow.SYN | flow.ACK | flow.PSH,
			Tos: 0x10, Packets: uint64(10 + i), Bytes: uint64(1500 * (i + 1)), InIf: 2, OutIf: 1,
		}
		if withV6 && i%3 == 0 {
			r.Src = netip.MustParseAddr("fd00::10").Next()
			r.Dst = netip.MustParseAddr("2001:db8::1")
			r.Proto, r.TCPFlags, r.DstPort = flow.ProtoUDP, 0, 53
		}
		out = append(out, r)
	}
	return out
}

func decodeAll(t *testing.T, d *Decoder, grams [][]byte) []flow.Record {
	t.Helper()
	var got []flow.Record
	for _, g := range grams {
		if err := d.Decode(g, exporter, now, func(r *flow.Record) { got = append(got, *r) }); err != nil {
			t.Fatalf("Decode: %v", err)
		}
	}
	return got
}

func sameFlow(a, b flow.Record) bool {
	return a.Src == b.Src && a.Dst == b.Dst && a.SrcPort == b.SrcPort && a.DstPort == b.DstPort && a.Proto == b.Proto &&
		a.TCPFlags == b.TCPFlags && a.Tos == b.Tos && a.Packets == b.Packets && a.Bytes == b.Bytes &&
		a.InIf == b.InIf && a.OutIf == b.OutIf && a.Start == b.Start && a.End == b.End
}

func TestRoundTrip(t *testing.T) {
	for _, c := range []struct {
		name    string
		version int
		v6      bool
	}{{"v5", 5, false}, {"v9", 9, true}, {"ipfix", 10, true}} {
		t.Run(c.name, func(t *testing.T) {
			in := sample(100, c.v6)
			enc := &Encoder{Version: c.version, BootMs: boot, Domain: 7}
			grams := enc.Encode(in, now)
			if len(grams) < 2 {
				t.Fatalf("expected several datagrams, got %d", len(grams))
			}
			d := NewDecoder()
			got := decodeAll(t, d, grams)
			if len(got) != len(in) {
				t.Fatalf("decoded %d flows, want %d", len(got), len(in))
			}
			// L'encodeur regroupe les flux par famille d'adresses : on compare sans tenir compte de l'ordre.
			for _, want := range in {
				found := false
				for _, g := range got {
					if sameFlow(want, g) {
						found = true
						break
					}
				}
				if !found {
					t.Fatalf("flow lost or altered: %+v", want)
				}
			}
			if got[0].Seen != now || got[0].Exporter != exporter {
				t.Errorf("Seen/Exporter not set: %+v", got[0])
			}
			if d.Stats.Lost != 0 || d.Stats.Malformed != 0 || d.Stats.Flows != uint64(len(in)) {
				t.Errorf("stats: %+v", d.Stats)
			}
		})
	}
}

// Un datagramme v5 écrit octet par octet d'après la description de Cisco, sans passer par l'encodeur.
func TestV5Golden(t *testing.T) {
	raw := strings.Join([]string{
		"0005 0001",         // version, nombre de flux
		"0036ee80",          // sysUpTime : 3 600 000 ms
		"6b49d200 1dcd6500", // 1 800 000 000 s, 500 000 000 ns
		"0000002a",          // numéro de séquence
		"00 00 0000",        // type et numéro de moteur, échantillonnage
		"c0a80114 08080808", // 192.168.1.20 → 8.8.8.8
		"00000000",          // prochain saut
		"0003 0001",         // interfaces d'entrée et de sortie
		"00000005 000001f4", // 5 paquets, 500 octets
		"0036d710 0036eac0", // début à 3 594 000 ms, fin à 3 599 040 ms
		"c350 0035",         // ports 50000 → 53
		"00 00 11 00",       // bourrage, drapeaux, protocole 17, ToS
		"0000 0000 18 00 0000",
	}, "")
	b, err := hex.DecodeString(strings.ReplaceAll(raw, " ", ""))
	if err != nil {
		t.Fatal(err)
	}
	var got []flow.Record
	if err := NewDecoder().Decode(b, exporter, 1, func(r *flow.Record) { got = append(got, *r) }); err != nil {
		t.Fatal(err)
	}
	want := flow.Record{
		Seen: 1, Start: 1_800_000_000_500 - 6000, End: 1_800_000_000_500 - 960,
		Src: netip.MustParseAddr("192.168.1.20"), Dst: netip.MustParseAddr("8.8.8.8"),
		SrcPort: 50000, DstPort: 53, Proto: 17, Packets: 5, Bytes: 500, InIf: 3, OutIf: 1, Exporter: exporter,
	}
	if len(got) != 1 || got[0] != want {
		t.Fatalf("got %+v\nwant %+v", got, want)
	}
}

func TestDataBeforeTemplate(t *testing.T) {
	enc := &Encoder{Version: 10, BootMs: boot, TemplateEvery: 1000}
	first := enc.Encode(sample(5, false), now) // porte les gabarits
	second := enc.Encode(sample(5, false), now)
	d := NewDecoder()
	if got := decodeAll(t, d, second); len(got) != 0 || d.Stats.UnknownTemplate != 1 {
		t.Fatalf("data without template: %d flows, stats %+v", len(got), d.Stats)
	}
	if got := decodeAll(t, d, first); len(got) != 5 {
		t.Fatalf("after template: %d flows", len(got))
	}
	if got := decodeAll(t, d, second); len(got) != 5 {
		t.Fatalf("template not kept: %d flows", len(got))
	}
}

// Les gabarits d'un exportateur ne valent pas pour un autre, même avec le même numéro.
func TestTemplatesArePerExporter(t *testing.T) {
	enc := &Encoder{Version: 9, BootMs: boot, TemplateEvery: 1000}
	first := enc.Encode(sample(3, false), now)
	second := enc.Encode(sample(3, false), now)
	d := NewDecoder()
	decodeAll(t, d, first)
	n := 0
	other := netip.MustParseAddr("192.0.2.1")
	if err := d.Decode(second[0], other, now, func(*flow.Record) { n++ }); err != nil || n != 0 {
		t.Fatalf("foreign template used: %d flows, err %v", n, err)
	}
}

func TestSequenceGaps(t *testing.T) {
	for _, version := range []int{5, 9, 10} {
		enc := &Encoder{Version: version, BootMs: boot, MTU: 400}
		grams := enc.Encode(sample(150, false), now)
		if len(grams) < 4 {
			t.Fatalf("v%d: only %d datagrams", version, len(grams))
		}
		d := NewDecoder()
		decodeAll(t, d, append(grams[:1:1], grams[2:]...)) // le deuxième datagramme se perd
		if d.Stats.Lost == 0 {
			t.Errorf("v%d: lost datagram not noticed", version)
		}
	}
}

func TestV5Sampling(t *testing.T) {
	enc := &Encoder{Version: 5, BootMs: boot, Sampling: 1<<14 | 100} // mode 1, un paquet sur cent
	in := sample(1, false)
	got := decodeAll(t, NewDecoder(), enc.Encode(in, now))
	if len(got) != 1 || !got[0].Sampled || got[0].Bytes != in[0].Bytes*100 || got[0].Packets != in[0].Packets*100 {
		t.Fatalf("sampling not applied: %+v", got)
	}
	d := NewDecoder()
	d.Sampling = 10
	if got := decodeAll(t, d, enc.Encode(in, now)); got[0].Bytes != in[0].Bytes*10 {
		t.Fatalf("forced sampling not applied: %+v", got[0])
	}
}

func u16(b []byte, v ...uint16) []byte {
	for _, x := range v {
		b = binary.BigEndian.AppendUint16(b, x)
	}
	return b
}

func u32(b []byte, v ...uint32) []byte {
	for _, x := range v {
		b = binary.BigEndian.AppendUint32(b, x)
	}
	return b
}

// setLen ferme un jeu commencé à l'indice start en y inscrivant sa longueur.
func setLen(b []byte, start int) []byte {
	binary.BigEndian.PutUint16(b[start+2:], uint16(len(b)-start))
	return b
}

// NetFlow v9 : un gabarit d'options annonce un échantillonnage de 1 sur 64, appliqué ensuite aux flux.
func TestV9OptionsSampling(t *testing.T) {
	b := u16(nil, 9, 3)
	b = u32(b, 3_600_000, 1_800_003_600, 0, 1)
	s := len(b)
	b = u16(b, 1, 0, 300, 4, 4, 1, 4, ieSamplingInterval, 4) // portée « système » sur 4 octets, puis l'intervalle
	b = setLen(append(b, 0, 0), s)
	s = len(b)
	b = u16(b, 300, 0)
	b = u32(b, 0, 64)
	b = setLen(b, s)
	s = len(b)
	b = u16(b, 0, 0, 256, 5, ieSrcV4, 4, ieDstV4, 4, ieOctets, 4, iePackets, 4, ieEndUptime, 4)
	b = setLen(b, s)
	s = len(b)
	b = u16(b, 256, 0)
	b = append(b, 10, 0, 0, 1, 10, 0, 0, 2)
	b = u32(b, 1000, 10, 3_599_000)
	b = setLen(b, s)
	var got []flow.Record
	d := NewDecoder()
	if err := d.Decode(b, exporter, now, func(r *flow.Record) { got = append(got, *r) }); err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Bytes != 64000 || got[0].Packets != 640 || !got[0].Sampled {
		t.Fatalf("got %+v", got)
	}
	if got[0].End != 1_800_003_600_000-1000 || got[0].Start != got[0].End {
		t.Fatalf("times: start %d end %d", got[0].Start, got[0].End)
	}
}

// IPFIX : champ de longueur variable, élément propriétaire, drapeaux sur deux octets, dates en secondes.
func TestIPFIXVariableAndEnterpriseFields(t *testing.T) {
	b := u16(nil, 10, 0)
	b = u32(b, 1_800_003_600, 0, 9)
	s := len(b)
	b = u16(b, 2, 0, 400, 8)
	b = u16(b, ieSrcV6, 16, ieDstV6, 16)
	b = u16(b, 0x8000|77, varLen)
	b = u32(b, 29305) // numéro d'entreprise
	b = u16(b, 95, varLen, ieTCPFlags, 2, ieStartSec, 4, ieEndSec, 4, ieOctetsTotal, 3)
	b = setLen(b, s)
	s = len(b)
	b = u16(b, 400, 0)
	src, dst := netip.MustParseAddr("2001:db8::5").As16(), netip.MustParseAddr("::ffff:198.51.100.9").As16()
	b = append(b, src[:]...)
	b = append(b, dst[:]...)
	b = append(b, 3, 'a', 'b', 'c')    // longueur courte
	b = append(b, 255, 0, 2, 'x', 'y') // longueur étendue
	b = u16(b, 0x0012)
	b = u32(b, 1_800_003_000, 1_800_003_500)
	b = append(b, 0x01, 0x00, 0x00) // 65 536 octets sur trois octets
	b = setLen(b, s)
	binary.BigEndian.PutUint16(b[2:], uint16(len(b)))
	var got []flow.Record
	if err := NewDecoder().Decode(b, exporter, now, func(r *flow.Record) { got = append(got, *r) }); err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 {
		t.Fatalf("got %d flows", len(got))
	}
	g := got[0]
	if g.Src != netip.MustParseAddr("2001:db8::5") || g.Dst != netip.MustParseAddr("198.51.100.9") {
		t.Errorf("addresses: %v → %v", g.Src, g.Dst)
	}
	if g.TCPFlags != flow.SYN|flow.ACK || g.Bytes != 65536 || g.Start != 1_800_003_000_000 || g.End != 1_800_003_500_000 {
		t.Errorf("fields: %+v", g)
	}
}

func TestIPFIXTemplateWithdrawal(t *testing.T) {
	enc := &Encoder{Version: 10, BootMs: boot, TemplateEvery: 1000}
	first := enc.Encode(sample(2, false), now)
	second := enc.Encode(sample(2, false), now)
	d := NewDecoder()
	decodeAll(t, d, first)
	w := u16(nil, 10, 24)
	w = u32(w, 1_800_003_600, 2, 0)
	w = u16(w, 2, 8, 2, 0) // retrait de tous les gabarits
	if err := d.Decode(w, exporter, now, func(*flow.Record) {}); err != nil {
		t.Fatal(err)
	}
	if got := decodeAll(t, d, second); len(got) != 0 || d.Stats.Templates != 0 {
		t.Fatalf("template survived its withdrawal: %d flows, %d templates", len(got), d.Stats.Templates)
	}
}

func TestMalformed(t *testing.T) {
	d := NewDecoder()
	valid := (&Encoder{Version: 10, BootMs: boot}).Encode(sample(3, true), now)[0]
	bad := [][]byte{
		nil, {0}, {0, 5}, {0, 9, 0, 1}, {0, 7, 0, 1, 0, 0, 0, 0},
		valid[:len(valid)-5], // longueur annoncée plus grande que le datagramme
	}
	for i, b := range bad {
		if err := d.Decode(b, exporter, now, func(*flow.Record) {}); err == nil {
			t.Errorf("case %d: malformed datagram accepted", i)
		}
	}
	if d.Stats.Malformed != uint64(len(bad)) {
		t.Errorf("Malformed = %d, want %d", d.Stats.Malformed, len(bad))
	}
	// Gabarit sans aucune longueur : il doit être refusé, sinon la lecture des données ne finirait jamais.
	z := u16(nil, 9, 2)
	z = u32(z, 0, 0, 0, 0)
	z = u16(z, 0, 12, 256, 1, ieOctets, 0)
	z = u16(z, 256, 40)
	z = append(z, make([]byte, 36)...)
	if err := d.Decode(z, exporter, now, func(*flow.Record) { t.Error("flow from an empty template") }); err != nil {
		t.Errorf("empty template: %v", err)
	}
}

func TestTemplateLimit(t *testing.T) {
	d := NewDecoder()
	d.MaxTemplates = 10
	for i := 0; i < 50; i++ {
		b := u16(nil, 9, 1)
		b = u32(b, 0, 0, uint32(i), 0)
		b = u16(b, 0, 12, uint16(256+i), 1, ieOctets, 4)
		if err := d.Decode(b, exporter, now, func(*flow.Record) {}); err != nil {
			t.Fatal(err)
		}
	}
	if d.Stats.Templates != 10 {
		t.Fatalf("Templates = %d, want 10", d.Stats.Templates)
	}
}

// Aucune suite d'octets ne doit faire paniquer le décodeur ni le faire tourner sans fin.
func FuzzDecode(f *testing.F) {
	for _, v := range []int{5, 9, 10} {
		for _, g := range (&Encoder{Version: v, BootMs: boot}).Encode(sample(4, v != 5), now) {
			f.Add(g)
		}
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		d := NewDecoder()
		for i := 0; i < 2; i++ { // deux passes : la seconde relit les données avec les gabarits de la première
			_ = d.Decode(b, exporter, now, func(r *flow.Record) {
				if !r.Src.IsValid() || !r.Dst.IsValid() || r.End < r.Start {
					t.Fatalf("inconsistent flow: %+v", *r)
				}
			})
		}
	})
}
