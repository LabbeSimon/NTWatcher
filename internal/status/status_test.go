// SPDX-License-Identifier: Apache-2.0

package status

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestServer(t *testing.T) {
	var s Server
	srv := httptest.NewServer(s.Handler())
	defer srv.Close()
	get := func(method, path string) (int, string, http.Header) {
		req, _ := http.NewRequest(method, srv.URL+path, strings.NewReader("x"))
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b), resp.Header
	}
	if code, _, _ := get("GET", "/healthz"); code != http.StatusServiceUnavailable {
		t.Errorf("before the first snapshot: %d", code)
	}
	err := s.Publish(map[string]any{"version": "test", "flows": 42}, []string{"a1", "a2"}, []map[string]any{{"subject": "192.168.1.9", "risk": 31.5}},
		map[string]float64{"flows_total": 42, "alerts_total": 2, "risk_max": 31.5})
	if err != nil {
		t.Fatal(err)
	}
	if code, body, _ := get("GET", "/healthz"); code != 200 || body != "ok\n" {
		t.Errorf("healthz: %d %q", code, body)
	}
	if code, body, h := get("GET", "/api/status"); code != 200 || !strings.Contains(body, `"flows": 42`) || h.Get("Content-Type") != "application/json" ||
		h.Get("X-Content-Type-Options") != "nosniff" {
		t.Errorf("status: %d %q %v", code, body, h)
	}
	if _, body, _ := get("GET", "/api/alerts"); body != `["a1","a2"]` {
		t.Errorf("alerts: %q", body)
	}
	if _, body, _ := get("GET", "/api/risk"); body != `[{"risk":31.5,"subject":"192.168.1.9"}]` {
		t.Errorf("risk: %q", body)
	}
	if _, body, _ := get("GET", "/metrics"); body != "ntwatcher_alerts_total 2\nntwatcher_flows_total 42\nntwatcher_risk_max 31.5\n" {
		t.Errorf("metrics: %q", body)
	}
	// Lecture seule : aucune méthode qui écrit n'est admise, sur aucune route.
	for _, m := range []string{"POST", "PUT", "DELETE", "PATCH"} {
		for _, p := range []string{"/api/status", "/api/alerts", "/metrics", "/healthz"} {
			if code, _, h := get(m, p); code != http.StatusMethodNotAllowed || h.Get("Allow") != "GET, HEAD" {
				t.Errorf("%s %s: %d", m, p, code)
			}
		}
	}
	if code, _, _ := get("GET", "/api/nope"); code != http.StatusNotFound {
		t.Errorf("unknown path: %d", code)
	}
	if code, body, _ := get("HEAD", "/api/status"); code != 200 || body != "" {
		t.Errorf("HEAD: %d %q", code, body)
	}
}
