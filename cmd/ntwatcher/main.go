// SPDX-License-Identifier: Apache-2.0

// Commande ntwatcher : reçoit les flux qu'un pare-feu exporte déjà, les analyse et alerte.
//
// Elle n'agit jamais sur le réseau : elle écoute sur une prise UDP et n'ouvre de connexion sortante que vers les
// sorties d'alertes que la configuration désigne.
package main

import (
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/LabbeSimon/NTWatcher/internal/alert"
	"github.com/LabbeSimon/NTWatcher/internal/config"
	"github.com/LabbeSimon/NTWatcher/internal/detect"
)

// version est fixée à la compilation : go build -ldflags "-X main.version=1.2.3".
var version = "0.1.0-dev"

const usage = `NTWatcher watches a network through the flow records its firewall already
exports (NetFlow v5, NetFlow v9, IPFIX). It only reads, and alerts.

Usage:
  ntwatcher run     [-c FILE]              receive flows, analyse, alert
  ntwatcher replay  [-c FILE] FLOWS...     run the detectors over recorded flows
  ntwatcher query   [filters] FLOWS...     search and rank recorded flows
  ntwatcher check   -c FILE                validate a configuration file
  ntwatcher version

FLOWS are flow files written by "run" (see [record] in the configuration) or
directories of them. "ntwatcher <command> -h" lists the options of a command.
`

func main() {
	log.SetPrefix("ntwatcher: ")
	if os.Getenv("JOURNAL_STREAM") != "" {
		log.SetFlags(0) // sous systemd, le journal date déjà chaque ligne
	}
	args := os.Args[1:]
	cmd := "run"
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		cmd, args = args[0], args[1:]
	}
	var err error
	switch cmd {
	case "run":
		err = cmdRun(args)
	case "replay":
		err = cmdReplay(args)
	case "query":
		err = cmdQuery(args)
	case "check":
		err = cmdCheck(args)
	case "version":
		fmt.Println("ntwatcher", version)
	case "help":
		fmt.Print(usage)
	default:
		if len(os.Args) > 1 && (os.Args[1] == "-h" || os.Args[1] == "--help" || os.Args[1] == "-help") {
			fmt.Print(usage)
			return
		}
		fmt.Fprintf(os.Stderr, "ntwatcher: unknown command %q\n\n%s", cmd, usage)
		os.Exit(2)
	}
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return
		}
		fmt.Fprintln(os.Stderr, "ntwatcher:", err)
		os.Exit(1)
	}
}

// loadConfig lit le fichier indiqué, ou renvoie la configuration d'origine s'il n'y en a pas.
func loadConfig(path string) (*config.Config, error) {
	if path == "" {
		return config.Default(), nil
	}
	return config.Load(path)
}

// spaced dit si le n-ième incident d'une série mérite une ligne de journal : le premier, le dixième, le centième...
func spaced(n uint64) bool {
	for n >= 10 && n%10 == 0 {
		n /= 10
	}
	return n == 1
}

// buildSinks ouvre les sorties d'alertes de la configuration. Les sorties qui passent par le réseau ont leur file
// d'attente : un serveur qui ne répond pas ne retient jamais l'analyse.
func buildSinks(cfg *config.Config) ([]alert.Sink, error) {
	var failures uint64 // les rappels viennent de plusieurs files, mais un compte approximatif suffit ici
	onError := func(err error) {
		if failures++; spaced(failures) {
			log.Printf("alert output: %v (%d failures so far)", err, failures)
		}
	}
	var sinks []alert.Sink
	closeAll := func() {
		for _, s := range sinks {
			_ = s.Close()
		}
	}
	for i, o := range cfg.Outputs {
		var s alert.Sink
		var err error
		switch o.Type {
		case "stdout":
			s = alert.NewWriterSink(os.Stdout, o.Format == "json")
		case "file":
			s, err = alert.NewFileSink(o.Path, o.Format == "json")
		case "webhook":
			var w *alert.Webhook
			if w, err = alert.NewWebhook(o.URL, o.Format, o.Headers); err == nil {
				s = alert.NewAsync(w, 256, onError)
			}
		case "syslog":
			var sl *alert.Syslog
			if sl, err = alert.NewSyslog(o.Target); err == nil {
				s = alert.NewAsync(sl, 256, onError)
			}
		}
		if err != nil {
			closeAll()
			return nil, fmt.Errorf("output #%d (%s): %w", i+1, o.Type, err)
		}
		if o.MinSeverity > cfg.MinSeverity {
			s = alert.Filter{Sink: s, Min: o.MinSeverity}
		}
		sinks = append(sinks, s)
	}
	return sinks, nil
}

func newManager(cfg *config.Config, sinks []alert.Sink) *alert.Manager {
	m := alert.NewManager()
	m.HoldMs, m.HalfLifeMs = cfg.Hold.Milliseconds(), cfg.HalfLife.Milliseconds()
	m.MinSeverity, m.Rules, m.Sinks = cfg.MinSeverity, cfg.Rules, sinks
	var failures uint64
	m.OnError = func(err error) {
		if failures++; spaced(failures) {
			log.Printf("alert output: %v (%d failures so far)", err, failures)
		}
	}
	return m
}

// describe résume une configuration en quelques lignes, pour le journal et pour « check ».
func describe(cfg *config.Config) string {
	var b strings.Builder
	fmt.Fprintf(&b, "listen: udp/%s", cfg.Listen)
	if len(cfg.Exporters) > 0 {
		fmt.Fprintf(&b, " (exporters: %s)", joinStringers(cfg.Exporters))
	} else {
		b.WriteString(" (any exporter)")
	}
	fmt.Fprintf(&b, "\nlocal networks: %s", joinStringers(cfg.Detect.Local))
	on := detect.NewEngine(cfg.Detect, alert.NewManager()).Detectors()
	fmt.Fprintf(&b, "\nanalysis: %s windows, %g false alarm(s) per day accepted, detectors: %s", time.Duration(cfg.Detect.BinMs)*time.Millisecond,
		cfg.Detect.Budget, strings.Join(on, ", "))
	fmt.Fprintf(&b, "\nalerts: from %q up, %d ignore rule(s)", cfg.MinSeverity, len(cfg.Rules))
	for _, o := range cfg.Outputs {
		where := o.Path
		switch o.Type {
		case "webhook":
			where = "(webhook, " + o.Format + ")"
		case "syslog":
			where = o.Target
		case "stdout":
			where = "(" + o.Format + ")"
		}
		fmt.Fprintf(&b, "\n  -> %s %s, from %q up", o.Type, where, max(o.MinSeverity, cfg.MinSeverity))
	}
	if cfg.RecordDir != "" {
		fmt.Fprintf(&b, "\nrecording: %s, %d day(s), %d MiB at most, warm start over %s", cfg.RecordDir, cfg.KeepDays, cfg.MaxBytes>>20, cfg.WarmStart)
	} else {
		b.WriteString("\nrecording: off")
	}
	if cfg.Status != "" {
		fmt.Fprintf(&b, "\nstatus: http://%s (read-only)", cfg.Status)
	} else {
		b.WriteString("\nstatus: off")
	}
	return b.String()
}

func joinStringers[T fmt.Stringer](l []T) string {
	parts := make([]string, len(l))
	for i, v := range l {
		parts[i] = v.String()
	}
	return strings.Join(parts, ", ")
}

// cmdCheck valide une configuration sans rien démarrer : ni écoute, ni fichier créé, ni connexion.
func cmdCheck(args []string) error {
	fs := flag.NewFlagSet("check", flag.ContinueOnError)
	path := fs.String("c", "", "configuration file to validate")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *path == "" {
		return errors.New("check: -c FILE is required")
	}
	cfg, err := config.Load(*path)
	if err != nil {
		return err
	}
	for i, o := range cfg.Outputs {
		switch o.Type {
		case "webhook":
			_, err = alert.NewWebhook(o.URL, o.Format, o.Headers)
		case "syslog":
			_, err = alert.NewSyslog(o.Target)
		case "file":
			if st, e := os.Stat(filepath.Dir(o.Path)); e != nil || !st.IsDir() {
				err = fmt.Errorf("directory %s does not exist", filepath.Dir(o.Path))
			}
		}
		if err != nil {
			return fmt.Errorf("%s: output #%d (%s): %w", *path, i+1, o.Type, err)
		}
	}
	fmt.Printf("%s is valid.\n%s\n", *path, describe(cfg))
	return nil
}
