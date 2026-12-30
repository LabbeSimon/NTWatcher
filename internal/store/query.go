// SPDX-License-Identifier: Apache-2.0

package store

import (
	"fmt"
	"net/netip"
	"sort"
	"strconv"
	"strings"

	"github.com/LabbeSimon/NTWatcher/internal/flow"
)

// Filter choisit des flux. Les champs laissés à leur valeur de NewFilter ne filtrent rien.
type Filter struct {
	Src, Dst, Host         []netip.Prefix // Host : l'un ou l'autre bout
	SrcPort, DstPort, Port int            // Port : l'un ou l'autre ; −1 : n'importe lequel
	Proto                  int            // −1 : n'importe lequel
	Since, Until           int64          // heure de réception, en ms ; 0 : pas de borne
	Exporter               netip.Addr
}

// NewFilter renvoie un filtre qui laisse tout passer.
func NewFilter() Filter { return Filter{SrcPort: -1, DstPort: -1, Port: -1, Proto: -1} }

func within(nets []netip.Prefix, a netip.Addr) bool {
	for _, n := range nets {
		if n.Contains(a) {
			return true
		}
	}
	return false
}

// Match dit si le flux passe le filtre.
func (f *Filter) Match(r *flow.Record) bool {
	if f.Since != 0 && r.Seen < f.Since || f.Until != 0 && r.Seen >= f.Until {
		return false
	}
	if f.Proto >= 0 && int(r.Proto) != f.Proto {
		return false
	}
	if f.SrcPort >= 0 && int(r.SrcPort) != f.SrcPort || f.DstPort >= 0 && int(r.DstPort) != f.DstPort {
		return false
	}
	if f.Port >= 0 && int(r.SrcPort) != f.Port && int(r.DstPort) != f.Port {
		return false
	}
	if len(f.Src) > 0 && !within(f.Src, r.Src) || len(f.Dst) > 0 && !within(f.Dst, r.Dst) {
		return false
	}
	if len(f.Host) > 0 && !within(f.Host, r.Src) && !within(f.Host, r.Dst) {
		return false
	}
	if f.Exporter.IsValid() && r.Exporter != f.Exporter {
		return false
	}
	return true
}

// ParsePrefixes lit une liste d'adresses ou de réseaux séparés par des virgules.
func ParsePrefixes(s string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if p, err := netip.ParsePrefix(part); err == nil {
			out = append(out, p.Masked())
			continue
		}
		a, err := netip.ParseAddr(part)
		if err != nil {
			return nil, fmt.Errorf("%q is neither an address nor a network", part)
		}
		out = append(out, netip.PrefixFrom(a, a.BitLen()))
	}
	return out, nil
}

// ParseProto lit un protocole par son nom ou son numéro.
func ParseProto(s string) (int, error) {
	switch strings.ToLower(s) {
	case "tcp":
		return int(flow.ProtoTCP), nil
	case "udp":
		return int(flow.ProtoUDP), nil
	case "icmp":
		return int(flow.ProtoICMP), nil
	case "icmpv6", "icmp6":
		return int(flow.ProtoICMPv6), nil
	}
	n, err := strconv.Atoi(s)
	if err != nil || n < 0 || n > 255 {
		return 0, fmt.Errorf("unknown protocol %q", s)
	}
	return n, nil
}

// Champs par lesquels Top sait regrouper.
const (
	bySrc = 1 << iota
	byDst
	bySrcPort
	byDstPort
	byProto
	byService
	byExporter
)

var topFields = map[string]int{
	"src": bySrc, "dst": byDst, "sport": bySrcPort, "dport": byDstPort, "proto": byProto, "service": byService, "exporter": byExporter,
}

type topKey struct {
	src, dst, exp netip.Addr
	sport, dport  uint16
	proto         uint8
}

// Count additionne des flux.
type Count struct {
	Flows, Packets, Bytes uint64
}

// Top regroupe les flux par une combinaison de champs et additionne leurs volumes.
type Top struct {
	fields int
	names  []string
	m      map[topKey]*Count
	Total  Count
}

// NewTop lit la liste des champs de regroupement : src, dst, sport, dport, proto, exporter, ou service (le port du
// côté serveur, accompagné du protocole).
func NewTop(by string) (*Top, error) {
	t := &Top{m: map[topKey]*Count{}}
	for _, n := range strings.Split(by, ",") {
		n = strings.TrimSpace(n)
		f, ok := topFields[n]
		if !ok {
			return nil, fmt.Errorf("cannot group by %q (want src, dst, sport, dport, proto, service or exporter)", n)
		}
		if t.fields&f == 0 {
			t.fields |= f
			t.names = append(t.names, n)
		}
	}
	if t.fields&byService != 0 && t.fields&(byDstPort|byProto) != 0 {
		return nil, fmt.Errorf("service already carries the port and the protocol: drop dport and proto")
	}
	return t, nil
}

// Fields renvoie le nom des champs de regroupement, dans l'ordre demandé.
func (t *Top) Fields() []string { return t.names }

// Add compte un flux.
func (t *Top) Add(r *flow.Record) {
	var k topKey
	if t.fields&bySrc != 0 {
		k.src = r.Src
	}
	if t.fields&byDst != 0 {
		k.dst = r.Dst
	}
	if t.fields&bySrcPort != 0 {
		k.sport = r.SrcPort
	}
	if t.fields&byDstPort != 0 {
		k.dport = r.DstPort
	}
	if t.fields&byProto != 0 {
		k.proto = r.Proto
	}
	if t.fields&byService != 0 {
		k.proto, k.dport = r.Proto, r.DstPort
		if !r.ClientSide() {
			k.dport = r.SrcPort
		}
	}
	if t.fields&byExporter != 0 {
		k.exp = r.Exporter
	}
	c := t.m[k]
	if c == nil {
		c = &Count{}
		t.m[k] = c
	}
	c.Flows++
	c.Packets += r.Packets
	c.Bytes += r.Bytes
	t.Total.Flows++
	t.Total.Packets += r.Packets
	t.Total.Bytes += r.Bytes
}

// Row est une ligne du classement : la valeur de chaque champ de regroupement, puis les volumes.
type Row struct {
	Key []string
	Count
}

// Rows renvoie les n premiers groupes, classés par octets, paquets ou flux (value vaut bytes, packets ou flows).
func (t *Top) Rows(value string, n int) ([]Row, error) {
	var pick func(c *Count) uint64
	switch value {
	case "bytes":
		pick = func(c *Count) uint64 { return c.Bytes }
	case "packets":
		pick = func(c *Count) uint64 { return c.Packets }
	case "flows":
		pick = func(c *Count) uint64 { return c.Flows }
	default:
		return nil, fmt.Errorf("cannot rank by %q (want bytes, packets or flows)", value)
	}
	rows := make([]Row, 0, len(t.m))
	for k, c := range t.m {
		rows = append(rows, Row{Key: t.render(k), Count: *c})
	}
	sort.Slice(rows, func(i, j int) bool {
		if a, b := pick(&rows[i].Count), pick(&rows[j].Count); a != b {
			return a > b
		}
		return strings.Join(rows[i].Key, " ") < strings.Join(rows[j].Key, " ")
	})
	if n > 0 && len(rows) > n {
		rows = rows[:n]
	}
	return rows, nil
}

func (t *Top) render(k topKey) []string {
	out := make([]string, 0, len(t.names))
	for _, n := range t.names {
		switch n {
		case "src":
			out = append(out, k.src.String())
		case "dst":
			out = append(out, k.dst.String())
		case "sport":
			out = append(out, strconv.Itoa(int(k.sport)))
		case "dport":
			out = append(out, strconv.Itoa(int(k.dport)))
		case "proto":
			out = append(out, flow.ProtoName(k.proto))
		case "service":
			out = append(out, fmt.Sprintf("%d/%s", k.dport, flow.ProtoName(k.proto)))
		case "exporter":
			out = append(out, k.exp.String())
		}
	}
	return out
}
