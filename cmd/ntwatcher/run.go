// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/LabbeSimon/NTWatcher/internal/alert"
	"github.com/LabbeSimon/NTWatcher/internal/collector"
	"github.com/LabbeSimon/NTWatcher/internal/config"
	"github.com/LabbeSimon/NTWatcher/internal/detect"
	"github.com/LabbeSimon/NTWatcher/internal/flow"
	"github.com/LabbeSimon/NTWatcher/internal/status"
	"github.com/LabbeSimon/NTWatcher/internal/store"
)

func cmdRun(args []string) error {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	path := fs.String("c", "", "configuration file (without one, listen on udp/2055 and print alerts)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("run: unexpected argument %q", fs.Arg(0))
	}
	cfg, err := loadConfig(*path)
	if err != nil {
		return err
	}
	sinks, err := buildSinks(cfg)
	if err != nil {
		return err
	}
	mgr := newManager(cfg, sinks)
	defer mgr.Close()
	eng := detect.NewEngine(cfg.Detect, mgr)
	started := time.Now()
	log.Printf("version %s\n%s", version, describe(cfg))

	// L'écoute s'ouvre avant le réapprentissage : les exportateurs n'attendent pas, et ce qu'ils envoient entre-temps
	// patiente dans le tampon de la prise.
	col, err := collector.Listen(cfg.Listen, cfg.Exporters, cfg.Sampling)
	if err != nil {
		return err
	}
	defer col.Close()
	col.Logf = log.Printf

	var st *status.Server
	if cfg.Status != "" {
		ln, err := net.Listen("tcp", cfg.Status)
		if err != nil {
			return fmt.Errorf("status interface: %w", err)
		}
		st = &status.Server{}
		srv := st.HTTPServer(cfg.Status)
		go func() {
			if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
				log.Printf("status interface: %v", err)
			}
		}()
		defer func() {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			_ = srv.Shutdown(ctx)
		}()
	}

	var rec *store.Writer
	if cfg.RecordDir != "" {
		if cfg.WarmStart > 0 {
			warmStart(cfg, eng, mgr)
		}
		rec = &store.Writer{Dir: cfg.RecordDir, KeepDays: cfg.KeepDays, MaxBytes: cfg.MaxBytes}
		defer rec.Close()
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	log.Printf("listening on udp/%s", col.Addr())

	var lastPublish, lastFlush int64
	var recFailures uint64
	publish := func(now int64) {
		if st != nil {
			if err := st.Publish(snapshot(cfg, col, eng, mgr, rec, started, now)); err != nil {
				log.Printf("status interface: %v", err)
			}
		}
	}
	publish(time.Now().UnixMilli())
	err = col.Run(ctx, func(r *flow.Record) {
		eng.Process(r)
		if rec != nil {
			if err := rec.Write(r); err != nil {
				if recFailures++; spaced(recFailures) {
					log.Printf("recording: %v (%d flows not recorded so far)", err, recFailures)
				}
			}
		}
	}, func(now int64) {
		eng.Tick(now)
		if rec != nil && now-lastFlush >= 5000 {
			lastFlush = now
			_ = rec.Flush()
		}
		if now-lastPublish >= 2000 {
			lastPublish = now
			publish(now)
		}
	})
	d := col.Stats()
	log.Printf("stopping: %d flows received in %d datagrams, %d alerts sent", d.Flows, d.Datagrams, mgr.Stats.Sent)
	return err
}

// warmStart rejoue les flux enregistrés récemment, alertes retenues, pour que les détecteurs retrouvent leurs
// repères : sans cela, chaque redémarrage coûterait un ou deux jours d'apprentissage.
func warmStart(cfg *config.Config, eng *detect.Engine, mgr *alert.Manager) {
	files, err := store.List(cfg.RecordDir)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			log.Printf("warm start: %v", err)
		}
		return
	}
	begin := time.Now()
	now := begin.UnixMilli()
	since := now - cfg.WarmStart.Milliseconds()
	var flows uint64
	used := 0
	mgr.Mute = true
	for _, f := range files {
		// Un fichier couvre au plus une heure à partir de celle que porte son nom.
		if at := store.FileTime(f); at == 0 || at < since-3600_000 || at > now {
			continue
		}
		used++
		err := store.ReadFile(f, func(r *flow.Record) error {
			if r.Seen >= since && r.Seen <= now {
				eng.Process(r)
				flows++
			}
			return nil
		})
		if err != nil && !errors.Is(err, store.ErrTruncated) { // une fin coupée est la trace normale d'un arrêt brutal
			log.Printf("warm start: %v", err)
		}
	}
	mgr.Mute = false
	eng.Resume(time.Now().UnixMilli())
	if flows > 0 {
		log.Printf("warm start: %d recorded flows from %d file(s) replayed in %s", flows, used, time.Since(begin).Round(time.Millisecond))
	}
}

// snapshot rassemble ce que l'interface d'état publie.
func snapshot(cfg *config.Config, col *collector.Collector, eng *detect.Engine, mgr *alert.Manager, rec *store.Writer,
	started time.Time, now int64) (st, alerts, risk any, metrics map[string]float64) {
	iso := func(ms int64) string { return time.UnixMilli(ms).UTC().Format(time.RFC3339) }
	d := col.Stats()
	exporters := []map[string]any{}
	for _, x := range col.Exporters() {
		exporters = append(exporters, map[string]any{
			"address": x.Addr.String(), "datagrams": x.Datagrams, "flows": x.Flows, "unreadable": x.Bad, "last_seen": iso(x.LastMs),
		})
	}
	top := mgr.TopRisk(now, 50)
	status := map[string]any{
		"version": version, "started": started.UTC().Format(time.RFC3339), "now": iso(now), "listen": "udp/" + col.Addr().String(),
		"budget_per_day": cfg.Detect.Budget, "detectors": eng.Detectors(),
		"collector": map[string]any{
			"datagrams": d.Datagrams, "flows": d.Flows, "malformed": d.Malformed, "data_before_template": d.UnknownTemplate,
			"lost": d.Lost, "templates": d.Templates, "rejected": col.Rejected,
		},
		"exporters": exporters,
		"alerts": map[string]any{
			"raised": mgr.Stats.Raised, "sent": mgr.Stats.Sent, "repeated": mgr.Stats.Repeated, "ignored": mgr.Stats.Ignored,
			"below_min_severity": mgr.Stats.BelowLevel, "muted_during_warm_start": mgr.Stats.Muted,
		},
		"engine": eng.Stats(),
	}
	metrics = map[string]float64{
		"flows_total": float64(d.Flows), "datagrams_total": float64(d.Datagrams), "malformed_datagrams_total": float64(d.Malformed),
		"lost_total": float64(d.Lost), "rejected_datagrams_total": float64(col.Rejected), "exporters": float64(len(exporters)),
		"alerts_sent_total": float64(mgr.Stats.Sent), "alerts_raised_total": float64(mgr.Stats.Raised),
		"uptime_seconds": time.Since(started).Seconds(),
	}
	if len(top) > 0 {
		metrics["risk_max"] = top[0].Risk
	} else {
		metrics["risk_max"] = 0
	}
	if rec != nil {
		status["recording"] = map[string]any{"dir": cfg.RecordDir, "flows_written": rec.Written}
		metrics["flows_recorded_total"] = float64(rec.Written)
	}
	recent := mgr.Recent
	if recent == nil {
		recent = []alert.Alert{}
	}
	if top == nil {
		top = []alert.HostRisk{}
	}
	return status, recent, top, metrics
}

// parseWhen lit un instant : une date RFC 3339, « 2026-12-30 14:00 » (UTC), ou une durée comptée en arrière depuis
// maintenant (« 2h », « 3d »).
func parseWhen(v string, now time.Time) (int64, error) {
	for _, layout := range []string{time.RFC3339, "2006-01-02 15:04:05", "2006-01-02 15:04", "2006-01-02T15:04", "2006-01-02"} {
		if t, err := time.Parse(layout, v); err == nil {
			return t.UnixMilli(), nil
		}
	}
	if d, err := config.ParseDuration(strings.TrimSpace(v)); err == nil {
		return now.Add(-d).UnixMilli(), nil
	}
	return 0, fmt.Errorf("cannot read %q as a time (want 2026-12-30T14:00:00Z, \"2026-12-30 14:00\" or an age such as 2h)", v)
}
