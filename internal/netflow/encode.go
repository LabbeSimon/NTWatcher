// SPDX-License-Identifier: Apache-2.0

package netflow

import (
	"encoding/binary"

	"github.com/LabbeSimon/NTWatcher/internal/flow"
)

// Encoder fabrique des datagrammes d'export à partir de flux. NTWatcher n'en émet jamais sur le réseau qu'il
// surveille : ce code sert aux essais et au générateur ntwgen, qui joue le rôle d'un exportateur.
type Encoder struct {
	Version       int    // 5, 9 ou 10 (IPFIX)
	BootMs        int64  // démarrage supposé de l'exportateur, en ms Unix
	Domain        uint32 // source ID (v9) ou observation domain (IPFIX)
	MTU           int    // taille maximale d'un datagramme, 1400 par défaut
	TemplateEvery int    // rappel des gabarits tous les N datagrammes, 20 par défaut
	Sampling      uint16 // taux d'échantillonnage annoncé dans l'en-tête v5

	seq   uint32
	count int
}

// Gabarits émis : ceux de softflowd pour NetFlow v9, ceux de pflow (plus les drapeaux TCP) pour IPFIX.
var (
	layoutV9v4 = []field{
		{id: ieSrcV4, length: 4}, {id: ieDstV4, length: 4}, {id: ieStartUptime, length: 4}, {id: ieEndUptime, length: 4},
		{id: ieOctets, length: 8}, {id: iePackets, length: 8}, {id: ieInIf, length: 4}, {id: ieOutIf, length: 4},
		{id: ieSrcPort, length: 2}, {id: ieDstPort, length: 2}, {id: ieProtocol, length: 1}, {id: ieTCPFlags, length: 1},
		{id: ieTos, length: 1}, {id: ieIPVersion, length: 1},
	}
	layoutV9v6 = append([]field{{id: ieSrcV6, length: 16}, {id: ieDstV6, length: 16}}, layoutV9v4[2:]...)

	layoutIPFIXv4 = []field{
		{id: ieSrcV4, length: 4}, {id: ieDstV4, length: 4}, {id: ieInIf, length: 4}, {id: ieOutIf, length: 4},
		{id: iePackets, length: 8}, {id: ieOctets, length: 8}, {id: ieStartMs, length: 8}, {id: ieEndMs, length: 8},
		{id: ieSrcPort, length: 2}, {id: ieDstPort, length: 2}, {id: ieTos, length: 1}, {id: ieProtocol, length: 1},
		{id: ieTCPFlags, length: 2},
	}
	layoutIPFIXv6 = append([]field{{id: ieSrcV6, length: 16}, {id: ieDstV6, length: 16}}, layoutIPFIXv4[2:]...)
)

const (
	tmplV4 = 256
	tmplV6 = 257
)

func layoutLen(l []field) int {
	n := 0
	for _, f := range l {
		n += int(f.length)
	}
	return n
}

func putUint(b []byte, v uint64) {
	for i := len(b) - 1; i >= 0; i-- {
		b[i] = byte(v)
		v >>= 8
	}
}

// Encode répartit les flux en datagrammes datés de nowMs.
func (e *Encoder) Encode(recs []flow.Record, nowMs int64) [][]byte {
	if e.MTU == 0 {
		e.MTU = 1400
	}
	if e.TemplateEvery == 0 {
		e.TemplateEvery = 20
	}
	if e.Version == 5 {
		return e.encodeV5(recs, nowMs)
	}
	return e.encodeTemplated(recs, nowMs)
}

func (e *Encoder) encodeV5(recs []flow.Record, nowMs int64) [][]byte {
	var out [][]byte
	var v4 []flow.Record
	for _, r := range recs {
		if r.Src.Is4() && r.Dst.Is4() {
			v4 = append(v4, r)
		}
	}
	uptime := uint32(nowMs - e.BootMs)
	for len(v4) > 0 {
		n := min(len(v4), 30)
		b := make([]byte, 24+48*n)
		binary.BigEndian.PutUint16(b[0:], 5)
		binary.BigEndian.PutUint16(b[2:], uint16(n))
		binary.BigEndian.PutUint32(b[4:], uptime)
		binary.BigEndian.PutUint32(b[8:], uint32(nowMs/1000))
		binary.BigEndian.PutUint32(b[12:], uint32(nowMs%1000)*1e6)
		binary.BigEndian.PutUint32(b[16:], e.seq)
		binary.BigEndian.PutUint16(b[20:], uint16(e.Domain))
		binary.BigEndian.PutUint16(b[22:], e.Sampling)
		for i, r := range v4[:n] {
			p := b[24+48*i:]
			s, d := r.Src.As4(), r.Dst.As4()
			copy(p[0:], s[:])
			copy(p[4:], d[:])
			binary.BigEndian.PutUint16(p[12:], uint16(r.InIf))
			binary.BigEndian.PutUint16(p[14:], uint16(r.OutIf))
			binary.BigEndian.PutUint32(p[16:], uint32(min(r.Packets, 1<<32-1)))
			binary.BigEndian.PutUint32(p[20:], uint32(min(r.Bytes, 1<<32-1)))
			binary.BigEndian.PutUint32(p[24:], uint32(r.Start-e.BootMs))
			binary.BigEndian.PutUint32(p[28:], uint32(r.End-e.BootMs))
			binary.BigEndian.PutUint16(p[32:], r.SrcPort)
			binary.BigEndian.PutUint16(p[34:], r.DstPort)
			p[37], p[38], p[39] = r.TCPFlags, r.Proto, r.Tos
		}
		e.seq += uint32(n)
		e.count++
		out = append(out, b)
		v4 = v4[n:]
	}
	return out
}

// templateSet écrit les deux gabarits dans un jeu, au format v9 ou IPFIX (identiques pour des éléments standard).
func (e *Encoder) templateSet() []byte {
	l4, l6, setID := layoutV9v4, layoutV9v6, uint16(0)
	if e.Version == 10 {
		l4, l6, setID = layoutIPFIXv4, layoutIPFIXv6, 2
	}
	b := make([]byte, 4, 4+8+4*(len(l4)+len(l6)))
	for i, l := range [][]field{l4, l6} {
		b = binary.BigEndian.AppendUint16(b, tmplV4+uint16(i))
		b = binary.BigEndian.AppendUint16(b, uint16(len(l)))
		for _, f := range l {
			b = binary.BigEndian.AppendUint16(b, f.id)
			b = binary.BigEndian.AppendUint16(b, f.length)
		}
	}
	binary.BigEndian.PutUint16(b[0:], setID)
	binary.BigEndian.PutUint16(b[2:], uint16(len(b)))
	return b
}

func (e *Encoder) putRecord(b []byte, l []field, r *flow.Record) {
	off := 0
	for _, f := range l {
		v := b[off : off+int(f.length)]
		off += int(f.length)
		switch f.id {
		case ieSrcV4:
			a := r.Src.As4()
			copy(v, a[:])
		case ieDstV4:
			a := r.Dst.As4()
			copy(v, a[:])
		case ieSrcV6:
			a := r.Src.As16()
			copy(v, a[:])
		case ieDstV6:
			a := r.Dst.As16()
			copy(v, a[:])
		case ieStartUptime:
			putUint(v, uint64(uint32(r.Start-e.BootMs)))
		case ieEndUptime:
			putUint(v, uint64(uint32(r.End-e.BootMs)))
		case ieStartMs:
			putUint(v, uint64(r.Start))
		case ieEndMs:
			putUint(v, uint64(r.End))
		case ieOctets:
			putUint(v, r.Bytes)
		case iePackets:
			putUint(v, r.Packets)
		case ieInIf:
			putUint(v, uint64(r.InIf))
		case ieOutIf:
			putUint(v, uint64(r.OutIf))
		case ieSrcPort:
			putUint(v, uint64(r.SrcPort))
		case ieDstPort:
			putUint(v, uint64(r.DstPort))
		case ieProtocol:
			v[0] = r.Proto
		case ieTCPFlags:
			putUint(v, uint64(r.TCPFlags))
		case ieTos:
			v[0] = r.Tos
		case ieIPVersion:
			v[0] = 4
			if r.Src.Is6() {
				v[0] = 6
			}
		}
	}
}

func (e *Encoder) encodeTemplated(recs []flow.Record, nowMs int64) [][]byte {
	l4, l6, hdr := layoutV9v4, layoutV9v6, 20
	if e.Version == 10 {
		l4, l6, hdr = layoutIPFIXv4, layoutIPFIXv6, 16
	}
	var out [][]byte
	i := 0
	for i < len(recs) || len(out) == 0 {
		b := make([]byte, hdr, e.MTU)
		sets := 0
		if e.count%e.TemplateEvery == 0 {
			b = append(b, e.templateSet()...)
			sets += 2
		}
		sent := 0
		// Un jeu de données par famille d'adresses, tant qu'il reste de la place.
		for i < len(recs) {
			id, l := uint16(tmplV4), l4
			if recs[i].Src.Is6() || recs[i].Dst.Is6() {
				id, l = tmplV6, l6
			}
			rl := layoutLen(l)
			if len(b)+4+rl > e.MTU {
				break
			}
			start := len(b)
			b = append(b, 0, 0, 0, 0)
			for i < len(recs) && len(b)+rl <= e.MTU {
				six := recs[i].Src.Is6() || recs[i].Dst.Is6()
				if six != (id == tmplV6) {
					break
				}
				b = append(b, make([]byte, rl)...)
				e.putRecord(b[len(b)-rl:], l, &recs[i])
				i++
				sent++
			}
			for (len(b)-start)%4 != 0 {
				b = append(b, 0)
			}
			binary.BigEndian.PutUint16(b[start:], id)
			binary.BigEndian.PutUint16(b[start+2:], uint16(len(b)-start))
		}
		if e.Version == 10 {
			binary.BigEndian.PutUint16(b[0:], 10)
			binary.BigEndian.PutUint16(b[2:], uint16(len(b)))
			binary.BigEndian.PutUint32(b[4:], uint32(nowMs/1000))
			binary.BigEndian.PutUint32(b[8:], e.seq)
			binary.BigEndian.PutUint32(b[12:], e.Domain)
			e.seq += uint32(sent)
		} else {
			binary.BigEndian.PutUint16(b[0:], 9)
			binary.BigEndian.PutUint16(b[2:], uint16(sent+sets))
			binary.BigEndian.PutUint32(b[4:], uint32(nowMs-e.BootMs))
			binary.BigEndian.PutUint32(b[8:], uint32(nowMs/1000))
			binary.BigEndian.PutUint32(b[12:], e.seq)
			binary.BigEndian.PutUint32(b[16:], e.Domain)
			e.seq++
		}
		e.count++
		out = append(out, b)
		if sent == 0 && i < len(recs) {
			break // MTU trop petit pour un seul enregistrement : on s'arrête plutôt que de boucler
		}
	}
	return out
}
