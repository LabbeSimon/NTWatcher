// SPDX-License-Identifier: Apache-2.0

// Package collector reçoit les datagrammes NetFlow et IPFIX.
//
// Il ouvre une seule prise UDP, en écoute, et n'y écrit jamais : NTWatcher ne répond pas aux exportateurs, ne les
// interroge pas et n'envoie rien vers le réseau qu'il observe.
package collector

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sort"
	"time"

	"github.com/LabbeSimon/NTWatcher/internal/flow"
	"github.com/LabbeSimon/NTWatcher/internal/netflow"
)

// Exporter résume ce qu'un exportateur a envoyé.
type Exporter struct {
	Addr      netip.Addr
	Datagrams uint64
	Flows     uint64
	Bad       uint64 // datagrammes illisibles
	LastMs    int64
}

// Collector écoute sur une adresse UDP. Il n'est pas protégé contre les accès concurrents : tout se passe dans la
// boucle de Run, rappels compris.
type Collector struct {
	Allow []netip.Prefix // exportateurs admis ; vide : tous
	// Logf, s'il est fourni, reçoit les anomalies de réception, à un rythme qui décroît quand elles se répètent.
	Logf func(format string, args ...any)

	Rejected uint64 // datagrammes venus d'une source non admise

	conn *net.UDPConn
	dec  *netflow.Decoder
	exp  map[netip.Addr]*Exporter
}

const (
	maxExporters = 4096
	readBuffer   = 8 << 20 // de quoi absorber une salve pendant que l'analyse ferme une fenêtre
	idleTick     = time.Second
)

// Listen ouvre la prise d'écoute. sampling impose un taux d'échantillonnage quand l'exportateur n'en annonce pas.
func Listen(addr string, allow []netip.Prefix, sampling uint32) (*Collector, error) {
	ua, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return nil, err
	}
	conn, err := net.ListenUDP("udp", ua)
	if err != nil {
		return nil, err
	}
	_ = conn.SetReadBuffer(readBuffer)
	dec := netflow.NewDecoder()
	dec.Sampling = sampling
	return &Collector{Allow: allow, conn: conn, dec: dec, exp: map[netip.Addr]*Exporter{}}, nil
}

// Addr renvoie l'adresse d'écoute effective.
func (c *Collector) Addr() net.Addr { return c.conn.LocalAddr() }

// Close ferme la prise.
func (c *Collector) Close() error { return c.conn.Close() }

func (c *Collector) allowed(a netip.Addr) bool {
	if len(c.Allow) == 0 {
		return true
	}
	for _, p := range c.Allow {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// spaced dit si le n-ième incident mérite une ligne de journal : le premier, le dixième, le centième...
func spaced(n uint64) bool {
	for n >= 10 && n%10 == 0 {
		n /= 10
	}
	return n == 1
}

func (c *Collector) logf(format string, args ...any) {
	if c.Logf != nil {
		c.Logf(format, args...)
	}
}

// Run reçoit jusqu'à l'annulation du contexte. Chaque flux décodé est remis à onFlow, avec l'heure de réception
// dans Seen ; le flux est réutilisé d'un appel à l'autre. onTick est appelé après chaque datagramme et au moins
// une fois par seconde, pour que l'horloge de l'analyse avance même quand rien n'arrive.
func (c *Collector) Run(ctx context.Context, onFlow func(*flow.Record), onTick func(nowMs int64)) error {
	buf := make([]byte, 65535)
	for ctx.Err() == nil {
		_ = c.conn.SetReadDeadline(time.Now().Add(idleTick))
		n, from, err := c.conn.ReadFromUDPAddrPort(buf)
		now := time.Now().UnixMilli()
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				onTick(now)
				continue
			}
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		src := from.Addr().Unmap()
		if !c.allowed(src) {
			if c.Rejected++; spaced(c.Rejected) {
				c.logf("datagram from %s rejected: not in the exporter list (%d so far)", src, c.Rejected)
			}
			onTick(now)
			continue
		}
		x := c.exp[src]
		if x == nil {
			if len(c.exp) >= maxExporters {
				if c.Rejected++; spaced(c.Rejected) {
					c.logf("datagram from %s rejected: too many exporters (%d so far)", src, c.Rejected)
				}
				onTick(now)
				continue
			}
			x = &Exporter{Addr: src}
			c.exp[src] = x
			c.logf("new exporter %s", src)
		}
		x.Datagrams++
		x.LastMs = now
		before := c.dec.Stats.Flows
		if err := c.dec.Decode(buf[:n], src, now, onFlow); err != nil {
			if x.Bad++; spaced(x.Bad) {
				c.logf("unreadable datagram from %s: %v (%d so far)", src, err, x.Bad)
			}
		}
		x.Flows += c.dec.Stats.Flows - before
		onTick(now)
	}
	return nil
}

// Stats renvoie les compteurs du décodeur.
func (c *Collector) Stats() netflow.Stats { return c.dec.Stats }

// Exporters renvoie les exportateurs connus, triés par adresse.
func (c *Collector) Exporters() []Exporter {
	out := make([]Exporter, 0, len(c.exp))
	for _, x := range c.exp {
		out = append(out, *x)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Addr.Less(out[j].Addr) })
	return out
}
