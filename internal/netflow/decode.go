// SPDX-License-Identifier: Apache-2.0

// Package netflow lit les datagrammes d'export NetFlow v5, NetFlow v9 (RFC 3954) et IPFIX (RFC 7011), et sait en
// écrire pour les essais.
//
// Tout ce qui entre ici vient du réseau et n'a aucune raison d'être honnête : chaque longueur est vérifiée avant
// lecture, la mémoire que peut réclamer un exportateur est plafonnée, et un datagramme mal formé est compté puis
// abandonné sans jamais arrêter le programme.
package netflow

import (
	"encoding/binary"
	"errors"
	"net/netip"

	"github.com/LabbeSimon/NTWatcher/internal/flow"
)

// Erreurs renvoyées par Decode.
var (
	ErrTruncated = errors.New("netflow: truncated or malformed datagram")
	ErrVersion   = errors.New("netflow: unsupported export version")
)

// Éléments d'information reconnus (registre IANA « IPFIX Information Elements », partagé avec NetFlow v9).
const (
	ieOctets           = 1
	iePackets          = 2
	ieProtocol         = 4
	ieTos              = 5
	ieTCPFlags         = 6
	ieSrcPort          = 7
	ieSrcV4            = 8
	ieInIf             = 10
	ieDstPort          = 11
	ieDstV4            = 12
	ieOutIf            = 14
	ieEndUptime        = 21
	ieStartUptime      = 22
	ieOutOctets        = 23
	ieOutPackets       = 24
	ieSrcV6            = 27
	ieDstV6            = 28
	ieICMPv4           = 32
	ieSamplingInterval = 34
	ieSamplerInterval  = 50
	ieIPVersion        = 60
	ieOctetsTotal      = 85
	iePacketsTotal     = 86
	ieICMPv6           = 139
	ieStartSec         = 150
	ieEndSec           = 151
	ieStartMs          = 152
	ieEndMs            = 153
	ieStartUs          = 154
	ieEndUs            = 155
	ieStartNs          = 156
	ieEndNs            = 157
	ieStartDeltaUs     = 158
	ieEndDeltaUs       = 159
	ieSysInitMs        = 160
	ieDurationMs       = 161
	ieInitiatorOctets  = 231
	ieInitiatorPackets = 298
	ieSamplingPktInt   = 305
	ieSamplingPktSpace = 306
)

const (
	varLen       = 0xFFFF     // longueur variable (IPFIX)
	ntpToUnix    = 2208988800 // secondes entre 1900 et 1970
	maxDomains   = 4096
	maxFieldsTpl = 1024
)

type tmplKey struct {
	exporter netip.Addr
	domain   uint32
	id       uint16
}

type domKey struct {
	exporter netip.Addr
	domain   uint32
}

type field struct {
	id     uint16
	length uint16
	skip   bool // élément propriétaire ou champ de portée : sauté sans être lu
}

type template struct {
	fields  []field
	minLen  int
	options bool
}

// Stats compte ce que le décodeur a vu passer.
type Stats struct {
	Datagrams       uint64
	Flows           uint64
	Malformed       uint64
	UnknownTemplate uint64 // jeux de données arrivés avant leur gabarit
	Lost            uint64 // trous dans les numéros de séquence (flux en v5 et IPFIX, datagrammes en v9)
	Templates       int
}

// Decoder garde les gabarits annoncés par chaque exportateur. Il n'est pas protégé contre les accès concurrents.
type Decoder struct {
	Sampling     uint32 // taux d'échantillonnage imposé ; 0 = celui que l'exportateur annonce
	MaxTemplates int
	Stats        Stats

	tmpl     map[tmplKey]*template
	sampling map[domKey]uint32
	nextSeq  map[domKey]uint32
	rec      flow.Record
}

// NewDecoder crée un décodeur vide.
func NewDecoder() *Decoder {
	return &Decoder{
		MaxTemplates: 8192,
		tmpl:         map[tmplKey]*template{},
		sampling:     map[domKey]uint32{},
		nextSeq:      map[domKey]uint32{},
	}
}

// msg porte ce qui vaut pour tout un datagramme.
type msg struct {
	exporter  netip.Addr
	domain    uint32
	seen      int64
	exportMs  int64
	uptime    uint32
	hasUptime bool
	rate      uint32
	emit      func(*flow.Record)
	records   uint32
	unknown   bool
}

func be16(b []byte) uint16 { return binary.BigEndian.Uint16(b) }
func be32(b []byte) uint32 { return binary.BigEndian.Uint32(b) }

// beUint lit un entier non signé gros-boutiste de 1 à 8 octets (IPFIX autorise les encodages réduits).
func beUint(b []byte) uint64 {
	if len(b) > 8 {
		b = b[len(b)-8:]
	}
	var v uint64
	for _, c := range b {
		v = v<<8 | uint64(c)
	}
	return v
}

// Decode analyse un datagramme reçu de exporter à l'instant seen (ms) et appelle emit pour chaque flux. Le Record
// passé à emit est réutilisé d'un appel au suivant : qui veut le garder le copie.
func (d *Decoder) Decode(b []byte, exporter netip.Addr, seen int64, emit func(*flow.Record)) error {
	d.Stats.Datagrams++
	m := &msg{exporter: exporter.Unmap(), seen: seen, emit: emit}
	err := ErrTruncated
	if len(b) >= 4 {
		switch be16(b) {
		case 5:
			err = d.v5(b, m)
		case 9:
			err = d.v9(b, m)
		case 10:
			err = d.ipfix(b, m)
		default:
			err = ErrVersion
		}
	}
	if err != nil {
		d.Stats.Malformed++
	}
	return err
}

func (d *Decoder) sequence(k domKey, seq, advance uint32) {
	if want, ok := d.nextSeq[k]; ok {
		if gap := seq - want; gap != 0 && gap < 1<<20 {
			d.Stats.Lost += uint64(gap)
		}
	} else if len(d.nextSeq) >= maxDomains {
		clear(d.nextSeq)
	}
	d.nextSeq[k] = seq + advance
}

func (d *Decoder) rateFor(k domKey) uint32 {
	if d.Sampling > 0 {
		return d.Sampling
	}
	return d.sampling[k]
}

func (d *Decoder) setRate(k domKey, rate uint32) {
	if rate == 0 {
		return
	}
	if _, ok := d.sampling[k]; !ok && len(d.sampling) >= maxDomains {
		clear(d.sampling)
	}
	d.sampling[k] = rate
}

// finish applique l'échantillonnage, date le flux et le remet à l'appelant.
func (d *Decoder) finish(r *flow.Record, m *msg) {
	if m.rate > 1 {
		r.Packets *= uint64(m.rate)
		r.Bytes *= uint64(m.rate)
		r.Sampled = true
	}
	if r.End < r.Start {
		r.End = r.Start
	}
	r.Seen = m.seen
	r.Exporter = m.exporter
	d.Stats.Flows++
	m.emit(r)
}

// v5 : en-tête de 24 octets, puis des enregistrements fixes de 48 octets, IPv4 seulement.
func (d *Decoder) v5(b []byte, m *msg) error {
	if len(b) < 24 {
		return ErrTruncated
	}
	count := int(be16(b[2:]))
	if count == 0 || len(b) < 24+48*count {
		return ErrTruncated
	}
	uptime := be32(b[4:])
	base := int64(be32(b[8:]))*1000 + int64(be32(b[12:]))/1e6
	m.domain = uint32(be16(b[20:]))
	k := domKey{m.exporter, m.domain}
	d.sequence(k, be32(b[16:]), uint32(count))
	if s := uint32(be16(b[22:]) & 0x3fff); s > 1 {
		d.setRate(k, s)
	}
	m.rate = d.rateFor(k)
	for i := 0; i < count; i++ {
		p := b[24+48*i:]
		r := &d.rec
		*r = flow.Record{
			Src:      netip.AddrFrom4([4]byte(p[0:4])),
			Dst:      netip.AddrFrom4([4]byte(p[4:8])),
			InIf:     uint32(be16(p[12:])),
			OutIf:    uint32(be16(p[14:])),
			Packets:  uint64(be32(p[16:])),
			Bytes:    uint64(be32(p[20:])),
			SrcPort:  be16(p[32:]),
			DstPort:  be16(p[34:]),
			TCPFlags: p[37],
			Proto:    p[38],
			Tos:      p[39],
		}
		// Les dates sont des millisecondes depuis le démarrage de l'exportateur. La différence se fait sur
		// 32 bits signés : elle reste juste quand le compteur repasse par zéro, tous les 49,7 jours.
		r.Start = base - int64(int32(uptime-be32(p[24:])))
		r.End = base - int64(int32(uptime-be32(p[28:])))
		d.finish(r, m)
	}
	return nil
}

// v9 : en-tête de 20 octets, puis des « flowsets » : gabarits (0), gabarits d'options (1), données (≥ 256).
func (d *Decoder) v9(b []byte, m *msg) error {
	if len(b) < 20 {
		return ErrTruncated
	}
	m.uptime, m.hasUptime = be32(b[4:]), true
	m.exportMs = int64(be32(b[8:])) * 1000
	m.domain = be32(b[16:])
	k := domKey{m.exporter, m.domain}
	d.sequence(k, be32(b[12:]), 1)
	for p := b[20:]; len(p) >= 4; {
		id, l := be16(p), int(be16(p[2:]))
		if l < 4 || l > len(p) {
			return ErrTruncated
		}
		body := p[4:l]
		switch {
		case id == 0:
			d.v9Templates(body, m)
		case id == 1:
			d.v9OptionTemplates(body, m)
		case id >= 256:
			m.rate = d.rateFor(k)
			d.data(body, id, m)
		}
		p = p[l:]
	}
	return nil
}

func (d *Decoder) v9Templates(p []byte, m *msg) {
	for len(p) >= 4 {
		id, n := be16(p), int(be16(p[2:]))
		p = p[4:]
		if id < 256 || n == 0 || n > len(p)/4 {
			return
		}
		t := &template{fields: make([]field, n)}
		for i := range t.fields {
			t.fields[i] = field{id: be16(p[4*i:]), length: be16(p[4*i+2:])}
		}
		p = p[4*n:]
		d.store(tmplKey{m.exporter, m.domain, id}, t, false)
	}
}

func (d *Decoder) v9OptionTemplates(p []byte, m *msg) {
	for len(p) >= 6 {
		id, scope, opt := be16(p), int(be16(p[2:])), int(be16(p[4:]))
		p = p[6:]
		if id < 256 || scope%4 != 0 || opt%4 != 0 || scope+opt == 0 || scope+opt > len(p) {
			return
		}
		t := &template{options: true}
		for i := 0; i < scope+opt; i += 4 {
			t.fields = append(t.fields, field{id: be16(p[i:]), length: be16(p[i+2:]), skip: i < scope})
		}
		p = p[scope+opt:]
		d.store(tmplKey{m.exporter, m.domain, id}, t, false)
	}
}

// ipfix : en-tête de 16 octets, puis des « sets » : gabarits (2), gabarits d'options (3), données (≥ 256).
func (d *Decoder) ipfix(b []byte, m *msg) error {
	if len(b) < 16 {
		return ErrTruncated
	}
	total := int(be16(b[2:]))
	if total < 16 || total > len(b) {
		return ErrTruncated
	}
	m.exportMs = int64(be32(b[4:])) * 1000
	seq := be32(b[8:])
	m.domain = be32(b[12:])
	k := domKey{m.exporter, m.domain}
	var err error
	for p := b[16:total]; len(p) >= 4; {
		id, l := be16(p), int(be16(p[2:]))
		if l < 4 || l > len(p) {
			err = ErrTruncated
			break
		}
		body := p[4:l]
		switch {
		case id == 2:
			d.ipfixTemplates(body, m, false)
		case id == 3:
			d.ipfixTemplates(body, m, true)
		case id >= 256:
			m.rate = d.rateFor(k)
			d.data(body, id, m)
		}
		p = p[l:]
	}
	// Le numéro de séquence IPFIX compte les enregistrements de données déjà envoyés. Si un jeu n'a pas pu être
	// lu faute de gabarit, on ne sait pas combien il en portait : la vérification reprendra au message suivant.
	if m.unknown || err != nil {
		delete(d.nextSeq, k)
	} else {
		d.sequence(k, seq, m.records)
	}
	return err
}

func (d *Decoder) ipfixTemplates(p []byte, m *msg, options bool) {
	for len(p) >= 4 {
		id, n := be16(p), int(be16(p[2:]))
		p = p[4:]
		if n == 0 { // retrait de gabarit ; les octets de bourrage passent aussi par ici, sans effet
			d.withdraw(m, id)
			continue
		}
		if options {
			if len(p) < 2 {
				return
			}
			p = p[2:] // nombre de champs de portée : ils se lisent comme les autres
		}
		if id < 256 || n > len(p)/4 {
			return
		}
		t := &template{options: options, fields: make([]field, 0, n)}
		for i := 0; i < n; i++ {
			if len(p) < 4 {
				return
			}
			ie := be16(p)
			f := field{id: ie & 0x7fff, length: be16(p[2:])}
			p = p[4:]
			if ie&0x8000 != 0 { // élément propriétaire : son numéro d'entreprise suit
				if len(p) < 4 {
					return
				}
				p = p[4:]
				f.skip = true
			}
			t.fields = append(t.fields, f)
		}
		d.store(tmplKey{m.exporter, m.domain, id}, t, true)
	}
}

func (d *Decoder) withdraw(m *msg, id uint16) {
	switch {
	case id == 2 || id == 3: // retrait de tous les gabarits du domaine
		for k, t := range d.tmpl {
			if k.exporter == m.exporter && k.domain == m.domain && t.options == (id == 3) {
				delete(d.tmpl, k)
			}
		}
	case id >= 256:
		delete(d.tmpl, tmplKey{m.exporter, m.domain, id})
	}
	d.Stats.Templates = len(d.tmpl)
}

func (d *Decoder) store(k tmplKey, t *template, ipfix bool) {
	if len(t.fields) == 0 || len(t.fields) > maxFieldsTpl {
		return
	}
	for _, f := range t.fields {
		switch {
		case f.length == varLen && ipfix:
			t.minLen++
		case f.length == varLen:
			return // NetFlow v9 n'a pas de longueur variable
		default:
			t.minLen += int(f.length)
		}
	}
	if t.minLen == 0 {
		return // un enregistrement vide ferait tourner la lecture sans fin
	}
	if _, ok := d.tmpl[k]; !ok && len(d.tmpl) >= d.MaxTemplates {
		return
	}
	d.tmpl[k] = t
	d.Stats.Templates = len(d.tmpl)
}

func (d *Decoder) data(p []byte, id uint16, m *msg) {
	t := d.tmpl[tmplKey{m.exporter, m.domain, id}]
	if t == nil {
		d.Stats.UnknownTemplate++
		m.unknown = true
		return
	}
	for len(p) >= t.minLen {
		n, ok := d.record(t, p, m)
		if !ok {
			return
		}
		m.records++
		p = p[n:]
	}
}

// ntpMs convertit une date NTP sur 64 bits (secondes depuis 1900, puis fraction) en millisecondes Unix.
func ntpMs(v uint64) int64 {
	sec := int64(v>>32) - ntpToUnix
	frac := int64((v & 0xffffffff) * 1000 >> 32)
	return sec*1000 + frac
}

// record lit un enregistrement selon son gabarit et renvoie le nombre d'octets consommés.
func (d *Decoder) record(t *template, p []byte, m *msg) (int, bool) {
	var (
		r                       = &d.rec
		off                     int
		startUp, endUp          uint32
		hasStartUp, hasEndUp    bool
		start, end              int64
		sysInit, duration       int64 = 0, -1
		hasOctets, hasPackets   bool
		altOctets, altPackets   uint64
		icmp                    uint16
		hasICMP                 bool
		sampInt, pktInt, pktGap uint64
	)
	*r = flow.Record{}
	for _, f := range t.fields {
		l := int(f.length)
		if f.length == varLen {
			if off >= len(p) {
				return 0, false
			}
			l = int(p[off])
			off++
			if l == 255 {
				if off+2 > len(p) {
					return 0, false
				}
				l = int(be16(p[off:]))
				off += 2
			}
		}
		if off+l > len(p) {
			return 0, false
		}
		v := p[off : off+l]
		off += l
		if f.skip || l == 0 {
			continue
		}
		switch f.id {
		case ieSrcV4:
			if l == 4 {
				r.Src = netip.AddrFrom4([4]byte(v))
			}
		case ieDstV4:
			if l == 4 {
				r.Dst = netip.AddrFrom4([4]byte(v))
			}
		case ieSrcV6:
			if l == 16 {
				r.Src = netip.AddrFrom16([16]byte(v)).Unmap()
			}
		case ieDstV6:
			if l == 16 {
				r.Dst = netip.AddrFrom16([16]byte(v)).Unmap()
			}
		case ieSrcPort:
			r.SrcPort = uint16(beUint(v))
		case ieDstPort:
			r.DstPort = uint16(beUint(v))
		case ieProtocol:
			r.Proto = uint8(beUint(v))
		case ieTos:
			r.Tos = uint8(beUint(v))
		case ieTCPFlags:
			r.TCPFlags = uint8(beUint(v)) // sur deux octets (RFC 7125), les six drapeaux classiques sont en bas
		case ieInIf:
			r.InIf = uint32(beUint(v))
		case ieOutIf:
			r.OutIf = uint32(beUint(v))
		case ieOctets:
			r.Bytes, hasOctets = beUint(v), true
		case iePackets:
			r.Packets, hasPackets = beUint(v), true
		case ieOctetsTotal, ieInitiatorOctets, ieOutOctets:
			if altOctets == 0 {
				altOctets = beUint(v)
			}
		case iePacketsTotal, ieInitiatorPackets, ieOutPackets:
			if altPackets == 0 {
				altPackets = beUint(v)
			}
		case ieICMPv4, ieICMPv6:
			icmp, hasICMP = uint16(beUint(v)), true
		case ieStartUptime:
			startUp, hasStartUp = uint32(beUint(v)), true
		case ieEndUptime:
			endUp, hasEndUp = uint32(beUint(v)), true
		case ieStartSec:
			start = int64(beUint(v)) * 1000
		case ieEndSec:
			end = int64(beUint(v)) * 1000
		case ieStartMs:
			start = int64(beUint(v))
		case ieEndMs:
			end = int64(beUint(v))
		case ieStartUs, ieStartNs:
			if l == 8 {
				start = ntpMs(beUint(v))
			}
		case ieEndUs, ieEndNs:
			if l == 8 {
				end = ntpMs(beUint(v))
			}
		case ieStartDeltaUs:
			start = m.exportMs - int64(beUint(v)/1000)
		case ieEndDeltaUs:
			end = m.exportMs - int64(beUint(v)/1000)
		case ieSysInitMs:
			sysInit = int64(beUint(v))
		case ieDurationMs:
			duration = int64(beUint(v))
		case ieSamplingInterval, ieSamplerInterval:
			sampInt = beUint(v)
		case ieSamplingPktInt:
			pktInt = beUint(v)
		case ieSamplingPktSpace:
			pktGap = beUint(v)
		}
	}
	if t.options {
		// Un enregistrement d'options décrit l'exportateur lui-même. On n'y cherche que son taux d'échantillonnage.
		rate := sampInt
		if pktInt > 0 {
			rate = (pktInt + pktGap) / pktInt
		}
		if rate > 1 && rate < 1<<24 {
			d.setRate(domKey{m.exporter, m.domain}, uint32(rate))
		}
		return off, true
	}
	if !r.Src.IsValid() || !r.Dst.IsValid() {
		return off, true // gabarit sans adresses (événements NAT, statistiques) : rien à en tirer
	}
	if !hasOctets {
		r.Bytes = altOctets
	}
	if !hasPackets {
		r.Packets = altPackets
	}
	if hasICMP && r.DstPort == 0 {
		r.DstPort = icmp // convention de NetFlow v5 : type × 256 + code dans le port de destination
	}
	// Dates relatives au démarrage de l'exportateur : NetFlow v9 donne ce repère dans son en-tête, IPFIX
	// dans l'élément 160. Sans repère, la fin du flux est prise à l'heure d'export et seule la durée est sûre.
	if start == 0 && end == 0 && (hasStartUp || hasEndUp) {
		if !hasStartUp {
			startUp = endUp
		}
		if !hasEndUp {
			endUp = startUp
		}
		switch {
		case m.hasUptime:
			start = m.exportMs - int64(int32(m.uptime-startUp))
			end = m.exportMs - int64(int32(m.uptime-endUp))
		case sysInit > 0:
			start, end = sysInit+int64(startUp), sysInit+int64(endUp)
		default:
			end = m.exportMs
			start = end - int64(int32(endUp-startUp))
		}
	}
	switch {
	case start == 0 && end == 0:
		start, end = m.exportMs, m.exportMs
		if start == 0 {
			start, end = m.seen, m.seen
		}
		if duration > 0 {
			start = end - duration
		}
	case end == 0:
		end = start
		if duration > 0 {
			end = start + duration
		}
	case start == 0:
		start = end
		if duration > 0 {
			start = end - duration
		}
	}
	r.Start, r.End = start, end
	d.finish(r, m)
	return off, true
}
