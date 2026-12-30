// SPDX-License-Identifier: Apache-2.0

package store

import (
	"bytes"
	"compress/gzip"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/LabbeSimon/NTWatcher/internal/flow"
)

// Lundi 2 novembre 2026, minuit UTC.
const t0 = int64(1_793_577_600_000)

func ip(s string) netip.Addr { return netip.MustParseAddr(s) }

func samples() []flow.Record {
	exp := ip("192.168.1.1")
	return []flow.Record{
		{Seen: t0 + 500, Start: t0 - 30_000, End: t0 - 1000, Src: ip("192.168.1.10"), Dst: ip("203.0.113.5"), SrcPort: 51000, DstPort: 443,
			Proto: flow.ProtoTCP, TCPFlags: flow.SYN | flow.ACK | flow.FIN, Tos: 0x10, Packets: 42, Bytes: 31337, InIf: 2, OutIf: 1, Exporter: exp},
		{Seen: t0 + 500, Start: t0, End: t0, Src: ip("2001:db8::1"), Dst: ip("2001:db8:ffff::2"), SrcPort: 5353, DstPort: 53,
			Proto: flow.ProtoUDP, Packets: 1, Bytes: 80, Exporter: ip("fe80::1")},
		// Une horloge d'exportateur en avance sur celle du collecteur, des compteurs énormes, pas d'exportateur.
		{Seen: t0 + 900, Start: t0 + 3_600_000, End: t0 + 3_600_500, Src: ip("10.0.0.1"), Dst: ip("10.0.0.2"), Proto: flow.ProtoICMP,
			Packets: 1 << 40, Bytes: 1<<63 + 5, InIf: 4_000_000_000, Sampled: true},
		// Familles mêlées : ne devrait pas arriver, mais rien ne doit se perdre.
		{Seen: t0 + 901, Start: t0 + 901, End: t0 + 902, Src: ip("192.0.2.1"), Dst: ip("2001:db8::9"), Proto: 47, Exporter: exp},
		{Seen: t0 + 800, Start: t0 + 700, End: t0 + 750, Src: ip("::ffff:192.0.2.7"), Dst: ip("192.0.2.8"), Proto: flow.ProtoTCP, Exporter: exp},
	}
}

func readAll(t *testing.T, path string) ([]flow.Record, error) {
	t.Helper()
	var out []flow.Record
	err := ReadFile(path, func(r *flow.Record) error { out = append(out, *r); return nil })
	return out, err
}

func TestRoundTrip(t *testing.T) {
	dir := t.TempDir()
	w := &Writer{Dir: dir}
	in := samples()
	for i := range in {
		if err := w.Write(&in[i]); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	files, err := List(dir)
	if err != nil || len(files) != 1 || filepath.Base(files[0]) != "flows-20261102T000000.ntwf" || FileTime(files[0]) != t0 {
		t.Fatalf("files: %v %v", files, err)
	}
	got, err := readAll(t, files[0])
	if err != nil {
		t.Fatal(err)
	}
	in[4].Src = ip("192.0.2.7") // une adresse IPv4 écrite en IPv6 est rendue en IPv4
	if !reflect.DeepEqual(got, in) {
		for i := range in {
			if i >= len(got) || got[i] != in[i] {
				t.Errorf("record %d:\n got %+v\nwant %+v", i, got[min(i, len(got)-1)], in[i])
			}
		}
	}
	st, _ := os.Stat(files[0])
	t.Logf("%d records in %d bytes", len(in), st.Size())

	// Le même fichier, compressé.
	raw, _ := os.ReadFile(files[0])
	var z bytes.Buffer
	zw := gzip.NewWriter(&z)
	_, _ = zw.Write(raw)
	_ = zw.Close()
	gz := filepath.Join(dir, "flows-20261102T010000.ntwf.gz")
	if err := os.WriteFile(gz, z.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := readAll(t, gz); err != nil || len(got) != len(in) {
		t.Errorf("gzip: %d records, %v", len(got), err)
	}
	if l, _ := Expand([]string{dir, "x.ntwf"}); len(l) != 3 || l[2] != "x.ntwf" {
		t.Errorf("Expand: %v", l)
	}
}

func TestDamagedFiles(t *testing.T) {
	dir := t.TempDir()
	w := &Writer{Dir: dir}
	in := samples()
	for i := range in {
		_ = w.Write(&in[i])
	}
	_ = w.Close()
	files, _ := List(dir)
	raw, _ := os.ReadFile(files[0])

	// Coupé au milieu du dernier flux : les quatre premiers sont rendus, et la coupure est dite.
	cut := filepath.Join(dir, "cut.ntwf")
	_ = os.WriteFile(cut, raw[:len(raw)-5], 0o600)
	got, err := readAll(t, cut)
	if !errors.Is(err, ErrTruncated) || len(got) != len(in)-1 {
		t.Errorf("truncated file: %d records, err %v", len(got), err)
	}
	for name, content := range map[string][]byte{
		"empty": nil, "short": []byte("NTW"), "other": []byte("PNG\x00\x01\x00\x00\x00"), "future": []byte("NTWF\x09\x00\x00\x00"),
		"garbage": append(append([]byte{}, raw[:8]...), 3, 1, 2, 3),
	} {
		p := filepath.Join(dir, name)
		_ = os.WriteFile(p, content, 0o600)
		if _, err := readAll(t, p); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// Un champ ajouté par une version future, à la fin d'un flux, est ignoré.
	one := appendRecord(nil, &in[0], 0)
	one = append(one, 0xAA, 0xBB)
	one[0] += 2
	var out []flow.Record
	if err := Read(bytes.NewReader(append(append([]byte{}, raw[:8]...), one...)), func(r *flow.Record) error { out = append(out, *r); return nil }); err != nil ||
		len(out) != 1 || out[0] != in[0] {
		t.Errorf("trailing field: %v %+v", err, out)
	}
	if _, err := readAll(t, filepath.Join(dir, "missing.ntwf")); err == nil {
		t.Error("missing file accepted")
	}
	stop := errors.New("stop")
	if err := ReadFile(files[0], func(*flow.Record) error { return stop }); !errors.Is(err, stop) {
		t.Errorf("callback error lost: %v", err)
	}
}

func TestRotationAndRetention(t *testing.T) {
	dir := t.TempDir()
	// Des fichiers qui ne sont pas à nous : ils doivent survivre à tout.
	for _, n := range []string{"notes.txt", "flows-old.ntwf"} {
		_ = os.WriteFile(filepath.Join(dir, n), []byte("x"), 0o600)
	}
	w := &Writer{Dir: dir, KeepDays: 2}
	r := samples()[0]
	write := func(at int64, n int) {
		for i := 0; i < n; i++ {
			r.Seen = at + int64(i)
			if err := w.Write(&r); err != nil {
				t.Fatal(err)
			}
		}
	}
	const h = int64(3600_000)
	for i := int64(0); i < 5; i++ { // cinq fichiers d'une heure, un par jour
		write(t0+i*24*h+17_000, 100)
	}
	_ = w.Close()
	names := func() string {
		l, _ := List(dir)
		for i := range l {
			l[i] = strings.TrimSuffix(strings.TrimPrefix(filepath.Base(l[i]), "flows-"), ".ntwf")
		}
		return strings.Join(l, " ")
	}
	// À l'ouverture du cinquième, ceux qui avaient plus de deux jours sont partis.
	if got := names(); got != "20261104T000017 20261105T000017 20261106T000017 old" {
		t.Errorf("after age pruning: %s", got)
	}
	// Deux démarrages dans la même seconde ne s'écrasent pas.
	w2 := &Writer{Dir: dir}
	write2 := func(wr *Writer, at int64) { r.Seen = at; _ = wr.Write(&r); _ = wr.Close() }
	write2(w2, t0+4*24*h+17_000)
	if got := names(); !strings.Contains(got, "20261106T000017 20261106T000018") {
		t.Errorf("name collision: %s", got)
	}
	// Limite de taille : chaque fichier de 100 flux pèse environ 3 ko.
	w3 := &Writer{Dir: dir, MaxBytes: 5000}
	write2(w3, t0+5*24*h)
	if got := names(); got != "20261106T000017 20261106T000018 20261107T000000 old" {
		t.Errorf("after size pruning: %s", got)
	}
	if _, err := os.Stat(filepath.Join(dir, "notes.txt")); err != nil {
		t.Error("a foreign file was removed")
	}
	// Changement d'heure en cours d'écriture.
	w4 := &Writer{Dir: t.TempDir()}
	w = w4
	write(t0+h-50, 100)
	_ = w.Close()
	if l, _ := List(w4.Dir); len(l) != 2 || w4.Written != 100 {
		t.Errorf("hour change: %v, %d written", l, w4.Written)
	} else if a, _ := readAll(t, l[0]); len(a) != 50 {
		t.Errorf("first hour holds %d records", len(a))
	}
}

func TestFilter(t *testing.T) {
	in := samples()
	count := func(f Filter) int {
		n := 0
		for i := range in {
			if f.Match(&in[i]) {
				n++
			}
		}
		return n
	}
	nets := func(s string) []netip.Prefix {
		p, err := ParsePrefixes(s)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	f := NewFilter()
	if count(f) != len(in) {
		t.Error("the empty filter must match everything")
	}
	f.Src = nets("192.168.0.0/16, 10.0.0.1")
	if count(f) != 2 {
		t.Errorf("src: %d", count(f))
	}
	f = NewFilter()
	f.Host = nets("2001:db8::/32")
	if count(f) != 2 {
		t.Errorf("host: %d", count(f))
	}
	f = NewFilter()
	f.Port, f.Proto = 53, int(flow.ProtoUDP)
	if count(f) != 1 {
		t.Errorf("port+proto: %d", count(f))
	}
	f = NewFilter()
	f.DstPort = 443
	f.Dst = nets("203.0.113.0/24")
	f.Exporter = ip("192.168.1.1")
	if count(f) != 1 {
		t.Errorf("dport+dst+exporter: %d", count(f))
	}
	f = NewFilter()
	f.Since, f.Until = t0+800, t0+901
	if count(f) != 2 {
		t.Errorf("time range: %d", count(f))
	}
	if _, err := ParsePrefixes("10.0.0.0/8,nope"); err == nil {
		t.Error("bad prefix accepted")
	}
	for s, want := range map[string]int{"tcp": 6, "UDP": 17, "icmp": 1, "icmpv6": 58, "47": 47} {
		if got, err := ParseProto(s); err != nil || got != want {
			t.Errorf("ParseProto(%q) = %d, %v", s, got, err)
		}
	}
	if _, err := ParseProto("300"); err == nil {
		t.Error("protocol 300 accepted")
	}
}

func TestTop(t *testing.T) {
	top, err := NewTop("src, service")
	if err != nil {
		t.Fatal(err)
	}
	a, b := ip("192.168.1.10"), ip("192.168.1.11")
	web := ip("203.0.113.5")
	add := func(src, dst netip.Addr, sport, dport uint16, bytes uint64) {
		top.Add(&flow.Record{Src: src, Dst: dst, SrcPort: sport, DstPort: dport, Proto: flow.ProtoTCP, Packets: 1, Bytes: bytes})
	}
	add(a, web, 51000, 443, 1000)
	add(a, web, 51001, 443, 500)
	add(web, a, 443, 51000, 9000) // la réponse : même service, vue depuis le serveur
	add(b, web, 40000, 22, 2000)
	rows, err := top.Rows("bytes", 2)
	if err != nil || len(rows) != 2 {
		t.Fatal(rows, err)
	}
	if got := strings.Join(rows[0].Key, " "); got != "203.0.113.5 443/tcp" || rows[0].Bytes != 9000 {
		t.Errorf("first row: %v %+v", got, rows[0].Count)
	}
	if got := strings.Join(rows[1].Key, " "); got != "192.168.1.11 22/tcp" || rows[1].Flows != 1 {
		t.Errorf("second row: %v %+v", got, rows[1].Count)
	}
	rows, _ = top.Rows("flows", 0)
	if len(rows) != 3 || rows[0].Flows != 2 || top.Total.Bytes != 12500 || top.Total.Flows != 4 {
		t.Errorf("by flows: %+v, total %+v", rows, top.Total)
	}
	for _, bad := range []string{"", "host", "service,dport"} {
		if _, err := NewTop(bad); err == nil {
			t.Errorf("NewTop(%q) accepted", bad)
		}
	}
	if _, err := top.Rows("joules", 1); err == nil {
		t.Error("unknown value accepted")
	}
}
