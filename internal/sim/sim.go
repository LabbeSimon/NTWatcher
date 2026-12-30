// SPDX-License-Identifier: Apache-2.0

// Package sim fabrique le trafic d'un petit réseau, tel qu'un pare-feu l'exporterait, et y glisse des attaques
// dont il connaît l'heure exacte. Il sert à vérifier que les détecteurs voient ce qu'ils doivent voir et se
// taisent le reste du temps. Toutes les adresses extérieures viennent des plages réservées aux essais (RFC 2544
// et RFC 5737) : rien de ce qui est simulé ne désigne une machine réelle.
package sim

import (
	"container/heap"
	"math"
	"math/rand/v2"
	"net/netip"
	"time"

	"github.com/LabbeSimon/NTWatcher/internal/flow"
)

// Attack décrit un événement à glisser dans le trafic.
type Attack struct {
	Kind     string        // scan, portscan, sweep, exfil, beacon, flood, silence
	At       time.Duration // instant de départ, compté depuis le début de la simulation
	Host     int           // indice de la machine locale concernée
	Count    int           // cibles (scan, portscan, sweep) ou sources (flood)
	Rate     float64       // tentatives par seconde
	Bytes    float64       // exfil : volume total envoyé
	Duration time.Duration // exfil, beacon, flood, silence
	Period   time.Duration // beacon
	Jitter   float64       // beacon : part de la période tirée au hasard à chaque appel
	Port     uint16
}

// Event est la vérité de terrain d'une attaque simulée.
type Event struct {
	Kind             string
	Host, Peer       netip.Addr
	StartMs, EndMs   int64
	FirstSeenMs      int64 // réception du premier flux de l'attaque par le collecteur
	hasFirst, silent bool
}

// Options règle la simulation.
type Options struct {
	Seed    uint64
	StartMs int64
	Days    float64
	Hosts   int  // machines locales, 25 par défaut
	NoFlags bool // exportateur qui ne donne pas les drapeaux TCP (pflow)
	Attacks []Attack
}

// Rôles des machines simulées.
const (
	roleDesk = iota
	rolePhone
	roleIoT
	roleBackup
)

type host struct {
	addr     netip.Addr
	role     int
	rate     float64 // visites par seconde au plus fort de la journée
	fail     float64 // part des connexions qui échouent
	favs     []int   // serveurs habituels
	beatTo   int     // IoT : serveur du constructeur
	beatT    float64 // IoT : période du battement, en secondes
	nextBeat float64
	nextNTP  float64
}

type server struct {
	addr netip.Addr
	port uint16
	udp  bool
}

type item struct {
	r      flow.Record
	attack int // indice de l'attaque d'origine, −1 pour le trafic de fond
}

type recHeap []item

func (h recHeap) Len() int           { return len(h) }
func (h recHeap) Less(i, j int) bool { return h[i].r.Seen < h[j].r.Seen }
func (h recHeap) Swap(i, j int)      { h[i], h[j] = h[j], h[i] }
func (h *recHeap) Push(x any)        { *h = append(*h, x.(item)) }
func (h *recHeap) Pop() any {
	old := *h
	it := old[len(old)-1]
	*h = old[:len(old)-1]
	return it
}

type sim struct {
	o       Options
	rng     *rand.Rand
	heap    recHeap
	servers []server
	hosts   []host
	events  []Event
	gateway netip.Addr
	cur     int // attaque en cours d'émission
}

// Exporter est l'adresse de l'exportateur simulé.
var Exporter = netip.MustParseAddr("192.168.1.1")

const activeTimeoutMs = 60_000 // un flux long est exporté par tranches d'une minute

// HostAddr renvoie l'adresse de la machine locale d'indice i.
func HostAddr(i int) netip.Addr { return netip.AddrFrom4([4]byte{192, 168, 1, byte(10 + i)}) }

func (s *sim) lognorm(median, sigma float64) float64 {
	return median * math.Exp(sigma*s.rng.NormFloat64())
}

func (s *sim) poisson(lambda float64) int {
	if lambda <= 0 {
		return 0
	}
	l, k, p := math.Exp(-lambda), 0, 1.0
	for {
		p *= s.rng.Float64()
		if p <= l {
			return k
		}
		k++
	}
}

func (s *sim) public() netip.Addr {
	return netip.AddrFrom4([4]byte{198, 19, byte(s.rng.IntN(256)), byte(1 + s.rng.IntN(254))})
}

// Generate simule le réseau et remet chaque flux à emit, dans l'ordre de réception. Renvoie la vérité de terrain.
func Generate(o Options, emit func(*flow.Record)) []Event {
	if o.Hosts <= 0 {
		o.Hosts = 25
	}
	if o.Hosts > 200 {
		o.Hosts = 200
	}
	if o.Days <= 0 {
		o.Days = 1
	}
	s := &sim{o: o, rng: rand.New(rand.NewPCG(o.Seed, 0x5eed)), gateway: Exporter, cur: -1}
	s.build()

	total := int(o.Days * 86400)
	// Les attaques sont rangées par seconde de départ ; chacune déroule ensuite son propre calendrier.
	starts := map[int][]int{}
	for i, a := range o.Attacks {
		starts[int(a.At/time.Second)] = append(starts[int(a.At/time.Second)], i)
		s.events = append(s.events, Event{Kind: a.Kind, StartMs: o.StartMs + a.At.Milliseconds(), silent: a.Kind == "silence"})
	}
	flush := func(until int64) {
		for len(s.heap) > 0 && s.heap[0].r.Seen <= until {
			it := heap.Pop(&s.heap).(item)
			if s.muted(it.r.Seen) {
				continue // l'exportateur est en panne : ce qu'il aurait envoyé est perdu
			}
			if it.attack >= 0 {
				if e := &s.events[it.attack]; !e.hasFirst {
					e.FirstSeenMs, e.hasFirst = it.r.Seen, true
				}
			}
			emit(&it.r)
		}
	}
	for sec := 0; sec < total; sec++ {
		t := float64(sec)
		for i := range s.hosts {
			s.background(&s.hosts[i], t)
		}
		for _, i := range starts[sec] {
			s.cur = i
			s.launch(i, t)
			s.cur = -1
		}
		flush(o.StartMs + int64(sec)*1000)
	}
	flush(math.MaxInt64)
	return s.events
}

func (s *sim) muted(seen int64) bool {
	for i := range s.events {
		if e := &s.events[i]; e.silent && seen >= e.StartMs && seen < e.EndMs {
			return true
		}
	}
	return false
}

func (s *sim) build() {
	// Serveurs extérieurs : surtout du HTTPS, un peu de QUIC et quelques services divers.
	ports := []uint16{443, 443, 443, 443, 443, 443, 80, 993, 5223, 8443}
	for i := 0; i < 600; i++ {
		sv := server{addr: netip.AddrFrom4([4]byte{198, 18, byte(i / 250), byte(1 + i%250)}), port: ports[s.rng.IntN(len(ports))]}
		if sv.port == 443 && s.rng.IntN(4) == 0 {
			sv.udp = true
		}
		s.servers = append(s.servers, sv)
	}
	vendors := []int{590, 591, 592} // nuages des objets connectés
	for _, v := range vendors {
		s.servers[v].port, s.servers[v].udp = 8883, false
	}
	for i := 0; i < s.o.Hosts; i++ {
		h := host{addr: HostAddr(i), fail: 0.01 + 0.03*s.rng.Float64()}
		switch {
		case i == s.o.Hosts-1:
			h.role, h.rate = roleBackup, 0.01
		case i%7 == 6:
			h.role, h.rate = roleIoT, 0.0005
			h.beatTo = vendors[s.rng.IntN(len(vendors))]
			h.beatT = []float64{30, 60, 120, 300}[s.rng.IntN(4)]
			h.nextBeat = h.beatT * s.rng.Float64()
		case i%4 == 3:
			h.role, h.rate = rolePhone, 0.01+0.03*s.rng.Float64()
		default:
			h.role, h.rate = roleDesk, 0.03+0.12*s.rng.Float64()
		}
		for j := 0; j < 12; j++ {
			h.favs = append(h.favs, s.zipf())
		}
		h.nextNTP = 1024 * s.rng.Float64()
		s.hosts = append(s.hosts, h)
	}
}

// zipf tire un serveur selon une loi de puissance : quelques-uns concentrent l'essentiel des visites.
func (s *sim) zipf() int {
	u := s.rng.Float64()
	return int(math.Pow(float64(len(s.servers)-10), u*u)) - 1
}

// diurnal donne le niveau d'activité humaine à l'heure h : pic en milieu d'après-midi, creux vers trois heures.
func diurnal(hour float64) float64 {
	c := 0.5 * (1 + math.Cos(2*math.Pi*(hour-15)/24))
	return 0.02 + 0.98*c*c
}

func (s *sim) background(h *host, t float64) {
	hour := math.Mod(float64(s.o.StartMs)/3600e3+t/3600, 24)
	level := 1.0
	switch h.role {
	case roleDesk:
		level = diurnal(hour)
	case rolePhone:
		level = 0.25 + 0.75*diurnal(hour)
	}
	for n := s.poisson(h.rate * level); n > 0; n-- {
		s.visit(h, t+s.rng.Float64())
	}
	if h.role == roleIoT {
		for ; h.nextBeat <= t; h.nextBeat += h.beatT * (0.98 + 0.04*s.rng.Float64()) {
			sv := s.servers[h.beatTo]
			s.conn(h.nextBeat, h.addr, sv.addr, sv.port, flow.ProtoTCP, 600, 900, 0.4, false)
		}
	}
	for ; h.nextNTP <= t; h.nextNTP += 1024 * (0.9 + 0.2*s.rng.Float64()) {
		s.conn(h.nextNTP, h.addr, s.servers[580+s.rng.IntN(4)].addr, 123, flow.ProtoUDP, 76, 76, 0.05, false)
	}
	if h.role == roleBackup {
		// Sauvegarde nocturne : chaque nuit vers deux heures, plusieurs gigaoctets vers le même serveur.
		day := math.Floor(float64(s.o.StartMs)/86400e3 + t/86400)
		at := (day*86400 + 2*3600 + 600*math.Sin(day)) - float64(s.o.StartMs)/1000
		if at >= t && at < t+1 {
			s.conn(at, h.addr, s.servers[595].addr, 443, flow.ProtoTCP, s.lognorm(6e9, 0.2), 2e6, 1800+600*s.rng.Float64(), false)
		}
	}
}

// visit simule la consultation d'un service : une résolution de nom, puis une à quelques connexions rapprochées.
func (s *sim) visit(h *host, t float64) {
	var sv server
	if s.rng.Float64() < 0.7 {
		sv = s.servers[h.favs[s.rng.IntN(len(h.favs))]]
	} else {
		sv = s.servers[s.zipf()]
	}
	if s.rng.Float64() < 0.5 {
		s.conn(t-0.05, h.addr, s.gateway, 53, flow.ProtoUDP, 70, 180, 0.02, false)
	}
	proto := flow.ProtoTCP
	if sv.udp {
		proto = flow.ProtoUDP
	}
	for n := 1 + s.poisson(1.5); n > 0; n-- {
		up := s.lognorm(2500, 1.1)
		if s.rng.Float64() < 0.002 {
			up = s.lognorm(15e6, 1.0) // envoi d'un fichier de temps en temps
		}
		down := math.Min(s.lognorm(40e3, 2.0), 3e9)
		dur := math.Min(s.lognorm(4, 1.4), 7200)
		dur = math.Max(dur, (up+down)/6e6) // débit plafonné à 6 Mo/s
		failed := proto == flow.ProtoTCP && s.rng.Float64() < h.fail
		s.conn(t+1.5*s.rng.Float64(), h.addr, sv.addr, sv.port, proto, up, down, dur, failed)
	}
}

func (s *sim) push(r flow.Record) {
	r.Exporter = Exporter
	if s.o.NoFlags {
		r.TCPFlags = 0
	}
	heap.Push(&s.heap, item{r: r, attack: s.cur})
}

// conn émet les flux d'un échange : un par sens, découpés en tranches si l'échange dure. t est en secondes depuis
// le début de la simulation, up et down en octets de charge utile, dur en secondes.
func (s *sim) conn(t float64, src, dst netip.Addr, port uint16, proto uint8, up, down, dur float64, failed bool) {
	start := s.o.StartMs + int64(t*1000)
	sport := uint16(32768 + s.rng.IntN(28000))
	if failed {
		n := uint64(1 + s.rng.IntN(3)) // le SYN et ses réémissions à 1 s puis 3 s
		end := start + []int64{0, 1000, 3000}[n-1]
		s.push(flow.Record{
			Start: start, End: end, Seen: end + 15000 + int64(s.rng.IntN(30000)),
			Src: src, Dst: dst, SrcPort: sport, DstPort: port, Proto: flow.ProtoTCP, TCPFlags: flow.SYN,
			Packets: n, Bytes: 60 * n, InIf: 2, OutIf: 1,
		})
		return
	}
	end := start + int64(dur*1000)
	idle := int64(5000 + s.rng.IntN(10000)) // délai d'inactivité avant l'export de la dernière tranche
	for dir := 0; dir < 2; dir++ {
		r := flow.Record{Src: src, Dst: dst, SrcPort: sport, DstPort: port, Proto: proto, InIf: 2, OutIf: 1}
		payload, other := up, down
		if dir == 1 {
			r.Src, r.Dst, r.SrcPort, r.DstPort, r.InIf, r.OutIf = dst, src, port, sport, 1, 2
			payload, other = down, up
		}
		// Paquets de données, plus un acquittement pour deux paquets reçus, plus l'ouverture et la fermeture.
		pkts := math.Ceil(payload/1400) + math.Ceil(other/2800) + 1
		if proto == flow.ProtoTCP {
			pkts += 3
		}
		bytes := payload + 40*pkts
		chunks := (end-start)/activeTimeoutMs + 1
		for c := int64(0); c < chunks; c++ {
			cs := start + c*activeTimeoutMs
			ce := min(cs+activeTimeoutMs-1, end)
			part := r
			part.Start, part.End = cs, ce
			part.Packets = uint64(math.Max(1, math.Round(pkts/float64(chunks))))
			part.Bytes = uint64(math.Max(40, math.Round(bytes/float64(chunks))))
			part.Seen = ce + int64(s.rng.IntN(3000))
			if proto == flow.ProtoTCP {
				part.TCPFlags = flow.ACK | flow.PSH
				if c == 0 {
					part.TCPFlags |= flow.SYN
				}
				if c == chunks-1 {
					part.TCPFlags |= flow.FIN
				}
			}
			if c == chunks-1 {
				part.Seen = ce + idle
			}
			s.push(part)
		}
	}
}

// launch déroule l'attaque d'indice i à partir de l'instant t.
func (s *sim) launch(i int, t float64) {
	a := s.o.Attacks[i]
	e := &s.events[i]
	if a.Host >= 0 && a.Host < len(s.hosts) {
		e.Host = s.hosts[a.Host].addr
	}
	me := e.Host
	port := a.Port
	rate := a.Rate
	if rate <= 0 {
		rate = 20
	}
	last := t
	switch a.Kind {
	case "scan": // balayage horizontal : beaucoup d'adresses, un port
		if port == 0 {
			port = 23
		}
		for k := 0; k < a.Count; k++ {
			last = t + float64(k)/rate
			s.conn(last, me, s.public(), port, flow.ProtoTCP, 200, 400, 1, s.rng.Float64() > 0.03)
		}
	case "portscan": // balayage vertical : une adresse, beaucoup de ports
		e.Peer = netip.MustParseAddr("203.0.113.10")
		for k := 0; k < a.Count; k++ {
			last = t + float64(k)/rate
			s.conn(last, me, e.Peer, uint16(1+k), flow.ProtoTCP, 200, 400, 1, s.rng.Float64() > 0.01)
		}
	case "sweep": // balayage UDP : aucun drapeau pour trahir l'échec, seul le nombre de correspondants parle
		if port == 0 {
			port = 161
		}
		for k := 0; k < a.Count; k++ {
			last = t + float64(k)/rate
			start := s.o.StartMs + int64(last*1000)
			s.push(flow.Record{
				Start: start, End: start, Seen: start + 30000 + int64(s.rng.IntN(30000)), Src: me, Dst: s.public(),
				SrcPort: uint16(32768 + s.rng.IntN(28000)), DstPort: port, Proto: flow.ProtoUDP, Packets: 1, Bytes: 78, InIf: 2, OutIf: 1,
			})
		}
	case "exfil":
		e.Peer = netip.MustParseAddr("203.0.113.99")
		if port == 0 {
			port = 443
		}
		last = t + a.Duration.Seconds()
		s.conn(t, me, e.Peer, port, flow.ProtoTCP, a.Bytes, a.Bytes/500, a.Duration.Seconds(), false)
	case "beacon":
		e.Peer = netip.MustParseAddr("203.0.113.66")
		if port == 0 {
			port = 443
		}
		for at := t; at < t+a.Duration.Seconds(); at += a.Period.Seconds() * (1 - a.Jitter*s.rng.Float64()) {
			last = at
			s.conn(at, me, e.Peer, port, flow.ProtoTCP, s.lognorm(900, 0.2), s.lognorm(2500, 0.3), 0.3+s.rng.Float64(), false)
		}
	case "flood": // inondation de SYN venue de sources dispersées
		if port == 0 {
			port = 443
		}
		n := int(rate * a.Duration.Seconds())
		srcs := make([]netip.Addr, max(a.Count, 1))
		for k := range srcs {
			srcs[k] = s.public()
		}
		for k := 0; k < n; k++ {
			last = t + float64(k)/rate
			start := s.o.StartMs + int64(last*1000)
			s.push(flow.Record{
				Start: start, End: start, Seen: start + 15000 + int64(s.rng.IntN(15000)), Src: srcs[s.rng.IntN(len(srcs))], Dst: me,
				SrcPort: uint16(1024 + s.rng.IntN(64000)), DstPort: port, Proto: flow.ProtoTCP, TCPFlags: flow.SYN, Packets: 1, Bytes: 60, InIf: 1, OutIf: 2,
			})
		}
	case "silence":
		e.Host = Exporter
		last = t + a.Duration.Seconds()
	}
	e.EndMs = s.o.StartMs + int64(last*1000)
}

// DemoAttacks renvoie la série d'attaques de démonstration, placée sur le dernier jour d'une simulation de days
// jours : les jours qui précèdent laissent aux détecteurs le temps d'apprendre le réseau.
func DemoAttacks(days float64) []Attack {
	d := time.Duration((days - 1) * float64(24*time.Hour))
	return []Attack{
		// Un implant rappelle son serveur toutes les cinq minutes, à 20 % près.
		{Kind: "beacon", At: d + 1*time.Hour, Host: 4, Period: 5 * time.Minute, Jitter: 0.2, Duration: 8 * time.Hour},
		{Kind: "scan", At: d + 10*time.Hour, Host: 0, Count: 500, Rate: 20},
		{Kind: "portscan", At: d + 11*time.Hour, Host: 1, Count: 1000, Rate: 50},
		{Kind: "sweep", At: d + 12*time.Hour, Host: 2, Count: 3000, Rate: 100},
		// 3 Go qui sortent lentement, à un débit que rien ne distingue d'un envoi ordinaire.
		{Kind: "exfil", At: d + 13*time.Hour, Host: 9, Bytes: 3e9, Duration: 2 * time.Hour},
		// Un objet connecté qui n'envoie d'ordinaire que quelques kilo-octets se met à déverser 2 Go.
		{Kind: "exfil", At: d + 14*time.Hour, Host: 6, Bytes: 2e9, Duration: 10 * time.Minute},
		{Kind: "flood", At: d + 16*time.Hour, Host: 8, Count: 5000, Rate: 200, Duration: 2 * time.Minute},
		{Kind: "silence", At: d + 20*time.Hour, Duration: 20 * time.Minute},
		// Un poste de travail, qui envoie couramment des fichiers de plusieurs centaines de mégaoctets, en sort 20 Go.
		{Kind: "exfil", At: d + 18*time.Hour, Host: 5, Bytes: 20e9, Duration: 10 * time.Minute},
	}
}
