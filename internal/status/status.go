// SPDX-License-Identifier: Apache-2.0

// Package status sert l'état de NTWatcher par HTTP, en lecture seule.
//
// Le serveur ne touche jamais au moteur d'analyse : celui-ci publie de temps à autre une photographie de son état,
// déjà mise en forme, et les requêtes ne font que la relire. Une requête lente ou malveillante ne peut donc ni
// ralentir l'analyse ni la modifier.
package status

import (
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"sync/atomic"
	"time"
)

type snapshot struct {
	status, alerts, risk, metrics []byte
}

// Server garde la dernière photographie publiée.
type Server struct {
	snap atomic.Pointer[snapshot]
}

// Publish remplace la photographie. status, alerts et risk sont rendus en JSON ; metrics donne les compteurs
// exposés au format texte de Prometheus, sous le préfixe ntwatcher_.
func (s *Server) Publish(status, alerts, risk any, metrics map[string]float64) error {
	var sn snapshot
	var err error
	if sn.status, err = json.MarshalIndent(status, "", "  "); err != nil {
		return err
	}
	if sn.alerts, err = json.Marshal(alerts); err != nil {
		return err
	}
	if sn.risk, err = json.Marshal(risk); err != nil {
		return err
	}
	names := make([]string, 0, len(metrics))
	for n := range metrics {
		names = append(names, n)
	}
	sort.Strings(names)
	var b strings.Builder
	for _, n := range names {
		fmt.Fprintf(&b, "ntwatcher_%s %g\n", n, metrics[n])
	}
	sn.metrics = []byte(b.String())
	s.snap.Store(&sn)
	return nil
}

// Handler renvoie les routes : /healthz, /api/status, /api/alerts, /api/risk et /metrics. Seules les méthodes GET
// et HEAD sont admises.
func (s *Server) Handler() http.Handler {
	serve := func(ctype string, pick func(*snapshot) []byte) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet && r.Method != http.MethodHead {
				w.Header().Set("Allow", "GET, HEAD")
				http.Error(w, "read-only interface", http.StatusMethodNotAllowed)
				return
			}
			sn := s.snap.Load()
			if sn == nil {
				http.Error(w, "starting", http.StatusServiceUnavailable)
				return
			}
			w.Header().Set("Content-Type", ctype)
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("X-Content-Type-Options", "nosniff")
			_, _ = w.Write(pick(sn))
		}
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", serve("text/plain; charset=utf-8", func(*snapshot) []byte { return []byte("ok\n") }))
	mux.HandleFunc("/api/status", serve("application/json", func(sn *snapshot) []byte { return sn.status }))
	mux.HandleFunc("/api/alerts", serve("application/json", func(sn *snapshot) []byte { return sn.alerts }))
	mux.HandleFunc("/api/risk", serve("application/json", func(sn *snapshot) []byte { return sn.risk }))
	mux.HandleFunc("/metrics", serve("text/plain; version=0.0.4; charset=utf-8", func(sn *snapshot) []byte { return sn.metrics }))
	return mux
}

// HTTPServer prépare un serveur aux délais bornés pour l'adresse donnée.
func (s *Server) HTTPServer(addr string) *http.Server {
	return &http.Server{
		Addr: addr, Handler: s.Handler(),
		ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 10 * time.Second, IdleTimeout: 60 * time.Second,
		MaxHeaderBytes: 16 << 10,
	}
}
