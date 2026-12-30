// SPDX-License-Identifier: Apache-2.0

package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/LabbeSimon/NTWatcher/internal/alert"
	"github.com/LabbeSimon/NTWatcher/internal/detect"
	"github.com/LabbeSimon/NTWatcher/internal/flow"
	"github.com/LabbeSimon/NTWatcher/internal/store"
)

// tally compte les alertes par gravité au passage.
type tally struct{ n [alert.Critical + 1]int }

func (t *tally) Send(a *alert.Alert) error {
	if a.Severity >= alert.Info && a.Severity <= alert.Critical {
		t.n[a.Severity]++
	}
	return nil
}
func (t *tally) Close() error { return nil }

// cmdReplay fait passer des flux enregistrés devant les détecteurs, à l'heure qu'ils portent. Le résultat ne
// dépend que des fichiers et de la configuration : rejouer deux fois donne deux fois les mêmes alertes.
func cmdReplay(args []string) error {
	fs := flag.NewFlagSet("replay", flag.ContinueOnError)
	fs.Usage = func() {
		fmt.Fprint(fs.Output(), "Usage: ntwatcher replay [options] FLOWS...\n\nRun the detectors over recorded flows and print the alerts.\n\n")
		fs.PrintDefaults()
	}
	path := fs.String("c", "", "configuration file (analysis settings and ignore rules)")
	asJSON := fs.Bool("json", false, "print alerts as JSON lines instead of text")
	send := fs.Bool("send", false, "send alerts to the outputs of the configuration instead of printing them")
	quiet := fs.Bool("q", false, "print the summary only")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() == 0 {
		fs.Usage()
		return errors.New("replay: no flow file given")
	}
	files, err := store.Expand(fs.Args())
	if err != nil {
		return err
	}
	cfg, err := loadConfig(*path)
	if err != nil {
		return err
	}
	count := &tally{}
	sinks := []alert.Sink{count}
	switch {
	case *send:
		out, err := buildSinks(cfg)
		if err != nil {
			return err
		}
		sinks = append(sinks, out...)
	case !*quiet:
		sinks = append(sinks, alert.NewWriterSink(os.Stdout, *asJSON))
	}
	mgr := newManager(cfg, sinks)
	eng := detect.NewEngine(cfg.Detect, mgr)

	begin := time.Now()
	var first, last int64
	var damaged []string
	for _, f := range files {
		err := store.ReadFile(f, func(r *flow.Record) error {
			if first == 0 {
				first = r.Seen
			}
			last = r.Seen
			eng.Process(r)
			return nil
		})
		if errors.Is(err, store.ErrTruncated) {
			damaged = append(damaged, f)
		} else if err != nil {
			return err
		}
	}
	if eng.Flows == 0 {
		return errors.New("replay: no flow in these files")
	}
	eng.Tick(last + cfg.Detect.BinMs) // ferme la dernière fenêtre
	mgr.Close()

	iso := func(ms int64) string { return time.UnixMilli(ms).UTC().Format(time.RFC3339) }
	var parts []string
	for sev := alert.Critical; sev >= alert.Info; sev-- {
		if count.n[sev] > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", count.n[sev], sev))
		}
	}
	if len(parts) == 0 {
		parts = []string{"none"}
	}
	fmt.Fprintf(os.Stderr, "\n%d flows from %s to %s (%.1f days) analysed in %s\nalerts: %s\n", eng.Flows, iso(first), iso(last),
		float64(last-first)/86_400_000, time.Since(begin).Round(time.Millisecond), strings.Join(parts, ", "))
	if top := mgr.TopRisk(last, 5); len(top) > 0 {
		fmt.Fprint(os.Stderr, "highest risk at the end:")
		for _, h := range top {
			fmt.Fprintf(os.Stderr, "  %s (%.0f)", h.Subject, h.Risk)
		}
		fmt.Fprintln(os.Stderr)
	}
	for _, f := range damaged {
		fmt.Fprintf(os.Stderr, "note: %s ends in the middle of a record (interrupted write); everything before was read\n", f)
	}
	return nil
}
