// SPDX-License-Identifier: Apache-2.0

package alert

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Filter ne laisse passer vers une sortie que les alertes d'une gravité suffisante.
type Filter struct {
	Sink
	Min Severity
}

func (f Filter) Send(a *Alert) error {
	if a.Severity < f.Min {
		return nil
	}
	return f.Sink.Send(a)
}

// WriterSink écrit une alerte par ligne, en texte ou en JSON.
type WriterSink struct {
	mu     sync.Mutex
	w      io.Writer
	json   bool
	closer io.Closer
}

// NewWriterSink écrit sur w (la sortie standard, typiquement).
func NewWriterSink(w io.Writer, asJSON bool) *WriterSink { return &WriterSink{w: w, json: asJSON} }

// NewFileSink ajoute les alertes à la fin d'un fichier, une par ligne.
func NewFileSink(path string, asJSON bool) (*WriterSink, error) {
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o640)
	if err != nil {
		return nil, err
	}
	return &WriterSink{w: f, json: asJSON, closer: f}, nil
}

func (s *WriterSink) Send(a *Alert) error {
	var line []byte
	if s.json {
		b, err := json.Marshal(a)
		if err != nil {
			return err
		}
		line = append(b, '\n')
	} else {
		line = []byte(a.Text() + "\n")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.w.Write(line)
	return err
}

func (s *WriterSink) Close() error {
	if s.closer != nil {
		return s.closer.Close()
	}
	return nil
}

// Webhook envoie chaque alerte par une requête HTTP POST.
type Webhook struct {
	URL     string
	Format  string // json (défaut), text, discord, slack
	Headers map[string]string
	Client  *http.Client
}

// NewWebhook vérifie l'adresse et le format.
func NewWebhook(rawURL, format string, headers map[string]string) (*Webhook, error) {
	u, err := url.Parse(rawURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, fmt.Errorf("invalid webhook URL %q", rawURL)
	}
	switch format {
	case "":
		format = "json"
	case "json", "text", "discord", "slack":
	default:
		return nil, fmt.Errorf("unknown webhook format %q (want json, text, discord or slack)", format)
	}
	return &Webhook{URL: rawURL, Format: format, Headers: headers, Client: &http.Client{Timeout: 10 * time.Second}}, nil
}

func (w *Webhook) Send(a *Alert) error {
	var body []byte
	ctype := "application/json"
	switch w.Format {
	case "text":
		body, ctype = []byte(a.Text()), "text/plain; charset=utf-8"
	case "discord":
		body, _ = json.Marshal(map[string]string{"content": a.Text()})
	case "slack":
		body, _ = json.Marshal(map[string]string{"text": a.Text()})
	default:
		var err error
		if body, err = json.Marshal(a); err != nil {
			return err
		}
	}
	req, err := http.NewRequest(http.MethodPost, w.URL, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", ctype)
	req.Header.Set("User-Agent", "NTWatcher")
	for k, v := range w.Headers {
		req.Header.Set(k, v)
	}
	resp, err := w.Client.Do(req)
	if err != nil {
		return fmt.Errorf("webhook: %w", err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16))
	if resp.StatusCode >= 300 {
		return fmt.Errorf("webhook: %s answered %s", req.URL.Host, resp.Status)
	}
	return nil
}

func (w *Webhook) Close() error { return nil }

// Syslog envoie les alertes à un serveur syslog, au format de la RFC 5424.
type Syslog struct {
	mu      sync.Mutex
	network string
	addr    string
	host    string
	conn    net.Conn
}

// NewSyslog accepte udp://hôte:514, tcp://hôte:514 ou unixgram:///dev/log.
func NewSyslog(target string) (*Syslog, error) {
	u, err := url.Parse(target)
	if err != nil {
		return nil, fmt.Errorf("invalid syslog target %q", target)
	}
	s := &Syslog{network: u.Scheme, addr: u.Host}
	switch u.Scheme {
	case "udp", "tcp":
		if u.Port() == "" {
			s.addr = net.JoinHostPort(u.Hostname(), "514")
		}
	case "unixgram", "unix":
		s.addr = u.Path
	default:
		return nil, fmt.Errorf("invalid syslog target %q (want udp://, tcp:// or unixgram://)", target)
	}
	if s.host, err = os.Hostname(); err != nil || s.host == "" {
		s.host = "-"
	}
	return s, nil
}

// Gravités syslog : critical → 2, high → 3, medium → 4, low → 5, info → 6. Service local0.
var syslogLevel = [...]int{6, 5, 4, 3, 2}

func (s *Syslog) Send(a *Alert) error {
	sev := 6
	if a.Severity >= Info && a.Severity <= Critical {
		sev = syslogLevel[a.Severity]
	}
	msg := fmt.Sprintf("<%d>1 %s %s ntwatcher - %s - %s", 16*8+sev, a.Time, s.host, a.Detector,
		strings.TrimPrefix(a.Text(), a.Time+" "))
	if s.network == "tcp" || s.network == "unix" {
		msg += "\n"
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for attempt := 0; attempt < 2; attempt++ {
		if s.conn == nil {
			c, err := net.DialTimeout(s.network, s.addr, 5*time.Second)
			if err != nil {
				return fmt.Errorf("syslog: %w", err)
			}
			s.conn = c
		}
		_ = s.conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
		if _, err := s.conn.Write([]byte(msg)); err == nil {
			return nil
		}
		s.conn.Close() // connexion rompue : une seconde tentative sur une connexion neuve
		s.conn = nil
	}
	return errors.New("syslog: write failed")
}

func (s *Syslog) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.conn != nil {
		return s.conn.Close()
	}
	return nil
}

// Async place une file d'attente devant une sortie lente : l'analyse ne s'arrête jamais pour attendre un serveur
// qui ne répond pas. Quand la file déborde, l'alerte est perdue pour cette sortie et le compteur Dropped avance.
type Async struct {
	sink    Sink
	ch      chan Alert
	done    chan struct{}
	onError func(error)
	Dropped atomic.Uint64
}

// NewAsync démarre la file ; onError reçoit les échecs d'envoi.
func NewAsync(sink Sink, size int, onError func(error)) *Async {
	a := &Async{sink: sink, ch: make(chan Alert, size), done: make(chan struct{}), onError: onError}
	go func() {
		defer close(a.done)
		for al := range a.ch {
			if err := sink.Send(&al); err != nil && onError != nil {
				onError(err)
			}
		}
	}()
	return a
}

func (a *Async) Send(al *Alert) error {
	select {
	case a.ch <- *al:
		return nil
	default:
		a.Dropped.Add(1)
		return errors.New("alert queue full, alert dropped")
	}
}

// Close vide la file, puis ferme la sortie.
func (a *Async) Close() error {
	close(a.ch)
	<-a.done
	return a.sink.Close()
}
