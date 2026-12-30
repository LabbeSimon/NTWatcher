// SPDX-License-Identifier: Apache-2.0

// Package alert met en forme les alertes, écarte les redites, tient le score de risque de chaque machine et remet
// le tout aux sorties configurées. C'est la seule partie de NTWatcher qui parle au monde extérieur.
package alert

import (
	"encoding/json"
	"fmt"
	"math"
	"net/netip"
	"sort"
	"strings"
	"time"
)

// Severity classe les alertes, de la simple information à l'urgence.
type Severity int

const (
	Info Severity = iota
	Low
	Medium
	High
	Critical
)

var severityNames = [...]string{"info", "low", "medium", "high", "critical"}

func (s Severity) String() string {
	if s < Info || s > Critical {
		return "unknown"
	}
	return severityNames[s]
}

// MarshalJSON écrit la gravité par son nom.
func (s Severity) MarshalJSON() ([]byte, error) { return json.Marshal(s.String()) }

// ParseSeverity lit un nom de gravité.
func ParseSeverity(v string) (Severity, error) {
	for i, n := range severityNames {
		if strings.EqualFold(v, n) {
			return Severity(i), nil
		}
	}
	return Info, fmt.Errorf("unknown severity %q (want info, low, medium, high or critical)", v)
}

// Alert est ce que NTWatcher a à dire sur un fait inhabituel.
type Alert struct {
	TimeMs   int64          `json:"-"`
	Time     string         `json:"time"`
	Detector string         `json:"detector"`
	Severity Severity       `json:"severity"`
	Subject  string         `json:"subject"`        // la machine ou l'objet concerné
	Peer     string         `json:"peer,omitempty"` // l'autre bout, s'il y en a un
	Summary  string         `json:"summary"`
	Surprise float64        `json:"surprise_bits"` // −log2 de la probabilité sous le modèle du trafic normal
	Risk     float64        `json:"risk"`          // score de la machine après cette alerte
	Details  map[string]any `json:"details,omitempty"`

	// Key identifie le fait pour écarter les redites ; vide, elle vaut « détecteur|sujet|pair ».
	Key string `json:"-"`
	// HoldMs remplace le délai de silence général pour cette alerte (une balise ne se répète pas d'heure en heure).
	HoldMs int64 `json:"-"`
	// SubjectAddr et PeerAddr servent aux règles d'exclusion.
	SubjectAddr netip.Addr `json:"-"`
	PeerAddr    netip.Addr `json:"-"`
}

// Text rend l'alerte sur une ligne lisible.
func (a *Alert) Text() string {
	peer := ""
	if a.Peer != "" {
		peer = " → " + a.Peer
	}
	return fmt.Sprintf("%s [%s] %s %s%s: %s (%.0f bits)", a.Time, a.Severity, a.Detector, a.Subject, peer, a.Summary, a.Surprise)
}

// Rule écarte les alertes d'un détecteur pour un sujet et un pair donnés.
type Rule struct {
	Detector      string // « * » pour tous
	Subject, Peer netip.Prefix
	AnySubject    bool
	AnyPeer       bool
}

// ParseRule lit une règle « détecteur sujet [pair] ». Sujet et pair sont une adresse, un réseau ou « * ».
func ParseRule(s string) (Rule, error) {
	f := strings.Fields(s)
	if len(f) < 2 || len(f) > 3 {
		return Rule{}, fmt.Errorf("invalid ignore rule %q (want \"detector subject [peer]\")", s)
	}
	r := Rule{Detector: f[0], AnyPeer: true}
	var err error
	if r.Subject, r.AnySubject, err = parseTarget(f[1]); err != nil {
		return Rule{}, fmt.Errorf("ignore rule %q: %v", s, err)
	}
	if len(f) == 3 {
		if r.Peer, r.AnyPeer, err = parseTarget(f[2]); err != nil {
			return Rule{}, fmt.Errorf("ignore rule %q: %v", s, err)
		}
	}
	return r, nil
}

func parseTarget(s string) (netip.Prefix, bool, error) {
	if s == "*" {
		return netip.Prefix{}, true, nil
	}
	if p, err := netip.ParsePrefix(s); err == nil {
		return p.Masked(), false, nil
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, false, fmt.Errorf("%q is neither an address, a network nor *", s)
	}
	return netip.PrefixFrom(a, a.BitLen()), false, nil
}

func (r Rule) matches(a *Alert) bool {
	if r.Detector != "*" && r.Detector != a.Detector {
		return false
	}
	if !r.AnySubject && !(a.SubjectAddr.IsValid() && r.Subject.Contains(a.SubjectAddr)) {
		return false
	}
	if !r.AnyPeer && !(a.PeerAddr.IsValid() && r.Peer.Contains(a.PeerAddr)) {
		return false
	}
	return true
}

// Sink reçoit les alertes retenues.
type Sink interface {
	Send(a *Alert) error
	Close() error
}

type memo struct {
	at       int64
	surprise float64
	severity Severity
}

type risk struct {
	score float64
	at    int64
}

// Stats compte le sort des alertes.
type Stats struct {
	Raised     uint64 // proposées par les détecteurs
	Sent       uint64
	Repeated   uint64 // écartées comme redites
	Ignored    uint64 // écartées par une règle
	BelowLevel uint64 // sous la gravité minimale
	Muted      uint64 // retenues pendant un rejeu
}

// Manager décide de ce qui mérite d'être dit. Il n'est pas protégé contre les accès concurrents : seul le moteur
// l'appelle.
type Manager struct {
	HoldMs      int64    // silence après une alerte sur le même fait
	HalfLifeMs  int64    // demi-vie du score de risque
	MinSeverity Severity // rien n'est envoyé en dessous
	// Mute retient les alertes sans les oublier : elles comptent pour les redites et pour le risque, mais ne partent
	// pas. C'est ce qu'il faut pendant qu'on rejoue des flux anciens pour réapprendre le réseau.
	Mute    bool
	Rules   []Rule
	Sinks   []Sink
	OnError func(error)
	Stats   Stats

	last map[string]memo
	risk map[string]risk
	// Recent garde les dernières alertes envoyées, pour l'interface d'état.
	Recent []Alert
}

// NewManager crée un gestionnaire avec une heure de silence et un score qui se divise par deux toutes les six heures.
func NewManager() *Manager {
	return &Manager{HoldMs: 3600_000, HalfLifeMs: 6 * 3600_000, last: map[string]memo{}, risk: map[string]risk{}}
}

const (
	recentMax     = 200
	riskCap       = 64  // une alerte seule n'ajoute pas plus que cela au score
	escalation    = 1.5 // une redite passe quand même si la surprise a crû d'autant
	maxMemoryKeys = 100000
)

// riskAt renvoie le score d'un sujet à l'instant t : la somme des surprises passées, chacune divisée par deux à
// chaque demi-vie écoulée.
func (m *Manager) riskAt(subject string, t int64) float64 {
	r, ok := m.risk[subject]
	if !ok {
		return 0
	}
	dt := float64(t - r.at)
	if dt < 0 {
		dt = 0
	}
	return r.score * math.Exp2(-dt/float64(m.HalfLifeMs))
}

// Raise soumet une alerte. Elle est envoyée si aucune règle ne l'écarte, si sa gravité suffit et si elle n'est
// pas la redite d'une alerte récente. Renvoie vrai quand l'alerte est partie.
func (m *Manager) Raise(a *Alert) bool {
	m.Stats.Raised++
	for _, r := range m.Rules {
		if r.matches(a) {
			m.Stats.Ignored++
			return false
		}
	}
	if a.Key == "" {
		a.Key = a.Detector + "|" + a.Subject + "|" + a.Peer
	}
	hold := m.HoldMs
	if a.HoldMs > 0 {
		hold = a.HoldMs
	}
	if prev, ok := m.last[a.Key]; ok && a.TimeMs-prev.at < hold &&
		a.Severity <= prev.severity && a.Surprise < escalation*prev.surprise {
		m.Stats.Repeated++
		return false
	}
	if len(m.last) >= maxMemoryKeys {
		m.forget(a.TimeMs)
	}
	m.last[a.Key] = memo{at: a.TimeMs, surprise: a.Surprise, severity: a.Severity}

	a.Risk = math.Round((m.riskAt(a.Subject, a.TimeMs)+math.Min(a.Surprise, riskCap))*10) / 10
	m.risk[a.Subject] = risk{score: a.Risk, at: a.TimeMs}
	a.Surprise = math.Round(a.Surprise*10) / 10
	a.Time = time.UnixMilli(a.TimeMs).UTC().Format(time.RFC3339)

	if m.Mute {
		m.Stats.Muted++
		return false
	}
	if a.Severity < m.MinSeverity {
		m.Stats.BelowLevel++
		return false
	}
	m.Stats.Sent++
	m.Recent = append(m.Recent, *a)
	if len(m.Recent) > recentMax {
		m.Recent = append(m.Recent[:0], m.Recent[len(m.Recent)-recentMax:]...)
	}
	for _, s := range m.Sinks {
		if err := s.Send(a); err != nil && m.OnError != nil {
			m.OnError(err)
		}
	}
	return true
}

// forget oublie les faits anciens quand la mémoire des redites déborde.
func (m *Manager) forget(now int64) {
	for k, v := range m.last {
		if now-v.at > m.HoldMs {
			delete(m.last, k)
		}
	}
	if len(m.last) >= maxMemoryKeys {
		clear(m.last)
	}
	for k := range m.risk {
		if m.riskAt(k, now) < 0.1 {
			delete(m.risk, k)
		}
	}
}

// HostRisk est le score d'une machine.
type HostRisk struct {
	Subject string  `json:"subject"`
	Risk    float64 `json:"risk"`
}

// TopRisk renvoie les n sujets au score le plus élevé à l'instant now.
func (m *Manager) TopRisk(now int64, n int) []HostRisk {
	out := make([]HostRisk, 0, len(m.risk))
	for k := range m.risk {
		if v := m.riskAt(k, now); v >= 0.1 {
			out = append(out, HostRisk{k, math.Round(v*10) / 10})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Risk != out[j].Risk {
			return out[i].Risk > out[j].Risk
		}
		return out[i].Subject < out[j].Subject
	})
	if len(out) > n {
		out = out[:n]
	}
	return out
}

// Close ferme toutes les sorties.
func (m *Manager) Close() {
	for _, s := range m.Sinks {
		if err := s.Close(); err != nil && m.OnError != nil {
			m.OnError(err)
		}
	}
}
