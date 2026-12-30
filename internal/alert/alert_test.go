// SPDX-License-Identifier: Apache-2.0

package alert

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

type capture struct{ got []Alert }

func (c *capture) Send(a *Alert) error { c.got = append(c.got, *a); return nil }
func (c *capture) Close() error        { return nil }

const hour = int64(3600_000)

func mk(t int64, sev Severity, bits float64) *Alert {
	h := netip.MustParseAddr("192.168.1.20")
	return &Alert{TimeMs: t, Detector: "scan", Severity: sev, Subject: h.String(), SubjectAddr: h, Summary: "x", Surprise: bits}
}

func TestManagerDropsRepeatsButLetsEscalationsThrough(t *testing.T) {
	c := &capture{}
	m := NewManager()
	m.Sinks = []Sink{c}
	steps := []struct {
		at   int64
		sev  Severity
		bits float64
		sent bool
	}{
		{0, Medium, 20, true},
		{hour / 2, Medium, 25, false},       // redite
		{hour / 2, High, 25, true},          // plus grave
		{hour/2 + 1, High, 30, false},       // à peine plus surprenante
		{hour/2 + 2, High, 40, true},        // surprise × 1,5 par rapport au dernier envoi (25)
		{hour/2 + 3, Medium, 41, false},     // moins grave, pas assez surprenante
		{2 * hour, Medium, 20, true},        // le silence est écoulé
		{2*hour + 1, Medium, 20, false},     // et recommence
		{2*hour + hour, Medium, 20.1, true}, // une heure après le dernier envoi
	}
	for i, s := range steps {
		if got := m.Raise(mk(s.at, s.sev, s.bits)); got != s.sent {
			t.Errorf("step %d: sent=%v, want %v", i, got, s.sent)
		}
	}
	if m.Stats.Sent != 5 || m.Stats.Repeated != 4 || len(c.got) != 5 {
		t.Errorf("stats %+v, %d captured", m.Stats, len(c.got))
	}
	if c.got[0].Time != "1970-01-01T00:00:00Z" {
		t.Errorf("time %q", c.got[0].Time)
	}
}

func TestManagerRiskDecays(t *testing.T) {
	m := NewManager()
	a := mk(0, Medium, 20)
	m.Raise(a)
	if a.Risk != 20 {
		t.Errorf("risk after first alert: %v", a.Risk)
	}
	b := mk(6*hour, Medium, 10)
	b.Detector = "beacon"
	m.Raise(b)
	if b.Risk != 20 { // 20 / 2 + 10
		t.Errorf("risk after six hours and a second alert: %v", b.Risk)
	}
	huge := mk(6*hour, High, 500)
	huge.Detector = "behavior"
	m.Raise(huge)
	if huge.Risk != 84 { // une alerte seule ne pèse pas plus de 64 bits
		t.Errorf("risk after a huge alert: %v", huge.Risk)
	}
	top := m.TopRisk(12*hour, 5)
	if len(top) != 1 || top[0].Subject != "192.168.1.20" || top[0].Risk != 42 {
		t.Errorf("top risk: %+v", top)
	}
	if got := m.TopRisk(1000*hour, 5); len(got) != 0 {
		t.Errorf("risk never fades: %+v", got)
	}
}

func TestRules(t *testing.T) {
	for _, bad := range []string{"", "scan", "scan a b c", "scan nope", "scan * 300.1.1.1"} {
		if _, err := ParseRule(bad); err == nil {
			t.Errorf("ParseRule(%q) accepted", bad)
		}
	}
	m := NewManager()
	for _, s := range []string{"beacon 192.168.1.30 *", "behavior 192.168.2.0/24", "* 10.0.0.1 203.0.113.0/24"} {
		r, err := ParseRule(s)
		if err != nil {
			t.Fatal(err)
		}
		m.Rules = append(m.Rules, r)
	}
	al := func(det, subj, peer string) *Alert {
		a := &Alert{Detector: det, Subject: subj, Summary: "x", Surprise: 10, Severity: Medium}
		a.SubjectAddr, _ = netip.ParseAddr(subj)
		if peer != "" {
			a.PeerAddr, a.Peer = netip.MustParseAddr(peer), peer
		}
		return a
	}
	cases := []struct {
		a    *Alert
		sent bool
	}{
		{al("beacon", "192.168.1.30", "198.18.0.1"), false},
		{al("beacon", "192.168.1.31", "198.18.0.1"), true},
		{al("scan", "192.168.1.30", ""), true},
		{al("behavior", "192.168.2.77", ""), false},
		{al("behavior", "192.168.3.77", ""), true},
		{al("scan", "10.0.0.1", "203.0.113.9"), false},
		{al("scan", "10.0.0.1", "198.18.0.1"), true},
		{al("scan", "10.0.0.1", ""), true}, // la règle exige un pair
		{al("entropy", "network", ""), true},
	}
	for i, c := range cases {
		if got := m.Raise(c.a); got != c.sent {
			t.Errorf("case %d (%s %s): sent=%v, want %v", i, c.a.Detector, c.a.Subject, got, c.sent)
		}
	}
	if m.Stats.Ignored != 3 {
		t.Errorf("ignored: %d", m.Stats.Ignored)
	}
}

func TestMinSeverityAndMute(t *testing.T) {
	c := &capture{}
	m := NewManager()
	m.Sinks, m.MinSeverity = []Sink{Filter{c, High}}, Medium
	m.Raise(mk(0, Low, 10))
	m.Mute = true
	m.Raise(mk(1, Critical, 60))
	m.Mute = false
	if m.Raise(mk(2, Critical, 60)) {
		t.Error("an alert raised while muted must still count as already said")
	}
	other := mk(3, Medium, 10)
	other.Detector = "beacon"
	m.Raise(other) // passe le gestionnaire, pas le filtre de la sortie
	last := mk(4, High, 10)
	last.Detector = "entropy"
	m.Raise(last)
	if m.Stats.BelowLevel != 1 || m.Stats.Muted != 1 || m.Stats.Sent != 2 || len(c.got) != 1 || c.got[0].Detector != "entropy" {
		t.Errorf("stats %+v, captured %+v", m.Stats, c.got)
	}
	if r := m.TopRisk(4, 1); len(r) != 1 || r[0].Risk < 80 {
		t.Errorf("muted and filtered alerts must still feed the risk score: %+v", r)
	}
	if _, err := ParseSeverity("HIGH"); err != nil {
		t.Error(err)
	}
	if _, err := ParseSeverity("fatal"); err == nil {
		t.Error("unknown severity accepted")
	}
}

func sample() *Alert {
	a := mk(1_793_577_600_000, High, 33.3)
	a.Peer, a.Summary, a.Details = "203.0.113.9", "did \"something\"", map[string]any{"feature": "upload"}
	a.Time = time.UnixMilli(a.TimeMs).UTC().Format(time.RFC3339)
	return a
}

func TestWriterSink(t *testing.T) {
	var b bytes.Buffer
	if err := NewWriterSink(&b, true).Send(sample()); err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	if err := json.Unmarshal(b.Bytes(), &got); err != nil {
		t.Fatalf("%v in %q", err, b.String())
	}
	if got["severity"] != "high" || got["detector"] != "scan" || got["time"] != "2026-11-02T00:00:00Z" || got["surprise_bits"] != 33.3 ||
		got["peer"] != "203.0.113.9" || got["details"].(map[string]any)["feature"] != "upload" {
		t.Errorf("json line: %s", b.String())
	}
	b.Reset()
	_ = NewWriterSink(&b, false).Send(sample())
	if want := "2026-11-02T00:00:00Z [high] scan 192.168.1.20 → 203.0.113.9: did \"something\" (33 bits)\n"; b.String() != want {
		t.Errorf("text line: %q", b.String())
	}
	path := t.TempDir() + "/alerts.jsonl"
	for i := 0; i < 2; i++ { // deux ouvertures : le fichier s'allonge, il n'est pas écrasé
		f, err := NewFileSink(path, true)
		if err != nil {
			t.Fatal(err)
		}
		_ = f.Send(sample())
		_ = f.Close()
	}
	if raw, _ := readFile(path); strings.Count(raw, "\n") != 2 {
		t.Errorf("file sink: %q", raw)
	}
}

func TestWebhook(t *testing.T) {
	var mu sync.Mutex
	var bodies, ctypes, auth []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		bodies, ctypes, auth = append(bodies, string(b)), append(ctypes, r.Header.Get("Content-Type")), append(auth, r.Header.Get("Authorization"))
		mu.Unlock()
		if r.URL.Path == "/fail" {
			http.Error(w, "no", http.StatusInternalServerError)
		}
	}))
	defer srv.Close()
	for _, f := range []string{"json", "text", "discord", "slack"} {
		w, err := NewWebhook(srv.URL, f, map[string]string{"Authorization": "Bearer t"})
		if err != nil {
			t.Fatal(err)
		}
		if err := w.Send(sample()); err != nil {
			t.Fatal(err)
		}
	}
	if !strings.Contains(bodies[0], `"severity":"high"`) || !strings.HasPrefix(bodies[1], "2026-11-02T00:00:00Z [high] scan") ||
		!strings.HasPrefix(bodies[2], `{"content":"2026-`) || !strings.HasPrefix(bodies[3], `{"text":"2026-`) {
		t.Errorf("bodies: %q", bodies)
	}
	if ctypes[0] != "application/json" || !strings.HasPrefix(ctypes[1], "text/plain") || auth[0] != "Bearer t" {
		t.Errorf("headers: %q %q", ctypes, auth)
	}
	w, _ := NewWebhook(srv.URL+"/fail", "", nil)
	if err := w.Send(sample()); err == nil || !strings.Contains(err.Error(), "500") {
		t.Errorf("a failing webhook must report it: %v", err)
	}
	for _, bad := range []string{"ftp://x/y", "not a url", "http://"} {
		if _, err := NewWebhook(bad, "", nil); err == nil {
			t.Errorf("NewWebhook(%q) accepted", bad)
		}
	}
	if _, err := NewWebhook(srv.URL, "xml", nil); err == nil {
		t.Error("unknown format accepted")
	}
}

func TestSyslog(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	s, err := NewSyslog("udp://" + pc.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := s.Send(sample()); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 2048)
	_ = pc.SetReadDeadline(time.Now().Add(5 * time.Second))
	n, _, err := pc.ReadFrom(buf)
	if err != nil {
		t.Fatal(err)
	}
	msg := string(buf[:n])
	// local0 (16) × 8 + erreur (3) = 131 pour une alerte « high ».
	if !strings.HasPrefix(msg, "<131>1 2026-11-02T00:00:00Z ") || !strings.Contains(msg, " ntwatcher - scan - [high] scan 192.168.1.20") {
		t.Errorf("syslog message: %q", msg)
	}
	if _, err := NewSyslog("http://x"); err == nil {
		t.Error("bad syslog target accepted")
	}
}

type slow struct {
	gate chan struct{}
	mu   sync.Mutex
	n    int
}

func (s *slow) Send(*Alert) error {
	<-s.gate
	s.mu.Lock()
	s.n++
	s.mu.Unlock()
	return errors.New("boom")
}
func (s *slow) Close() error { return nil }

func TestAsyncNeverBlocks(t *testing.T) {
	s := &slow{gate: make(chan struct{})}
	var mu sync.Mutex
	errs := 0
	a := NewAsync(s, 2, func(error) { mu.Lock(); errs++; mu.Unlock() })
	dropped := 0
	for i := 0; i < 10; i++ {
		if a.Send(sample()) != nil {
			dropped++
		}
	}
	// Une alerte est en cours d'envoi au plus, deux attendent : au moins sept sont perdues, sans jamais bloquer.
	if dropped < 7 || a.Dropped.Load() != uint64(dropped) {
		t.Errorf("dropped %d, counter %d", dropped, a.Dropped.Load())
	}
	close(s.gate)
	if err := a.Close(); err != nil {
		t.Fatal(err)
	}
	if s.n != 10-dropped || errs != s.n {
		t.Errorf("delivered %d of %d, %d errors reported", s.n, 10-dropped, errs)
	}
}

func readFile(path string) (string, error) {
	b, err := os.ReadFile(path)
	return string(b), err
}
