// SPDX-License-Identifier: Apache-2.0

// Commande ntwgen : fabrique le trafic d'un petit réseau imaginaire, avec ou sans attaques, pour essayer NTWatcher
// sans toucher à un vrai réseau.
//
// C'est un outil d'essai, volontairement séparé de ntwatcher : lui seul sait émettre des datagrammes NetFlow, et
// l'outil de surveillance n'embarque rien qui en soit capable.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"time"

	"github.com/LabbeSimon/NTWatcher/internal/flow"
	"github.com/LabbeSimon/NTWatcher/internal/netflow"
	"github.com/LabbeSimon/NTWatcher/internal/sim"
	"github.com/LabbeSimon/NTWatcher/internal/store"
)

const usage = `ntwgen generates the traffic of a small imaginary network (workstations, phones,
connected devices, a nightly backup), with or without attacks, to try NTWatcher
without touching a real network. All outside addresses belong to documentation
and benchmark ranges (198.18.0.0/15, 203.0.113.0/24).

  ntwgen -demo -o demo.ntwf            four days ending now, attacks on the last one
  ntwatcher replay demo.ntwf           ... and what NTWatcher makes of them

  ntwgen -send 127.0.0.1:2055 -realtime      act as a live exporter (IPFIX)

Options:
`

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "ntwgen:", err)
		os.Exit(1)
	}
}

func run() error {
	fs := flag.NewFlagSet("ntwgen", flag.ContinueOnError)
	fs.Usage = func() { fmt.Fprint(fs.Output(), usage); fs.PrintDefaults() }
	out := fs.String("o", "", "write the flows to this `file` (- for standard output)")
	dir := fs.String("dir", "", "write the flows to this `directory`, one file per hour, as \"ntwatcher run\" records them")
	send := fs.String("send", "", "send the flows as NetFlow/IPFIX datagrams to this UDP `address`")
	ver := fs.Int("version", 10, "with -send: export format, 5, 9 or 10 (IPFIX)")
	rate := fs.Int("rate", 5000, "with -send: flows per second (timing of the simulation is not kept)")
	realtime := fs.Bool("realtime", false, "with -send: start now and send each flow when it happens")
	days := fs.Float64("days", 4, "length of the simulation")
	hosts := fs.Int("hosts", 25, "local hosts")
	seed := fs.Uint64("seed", 1, "seed: the same seed gives the same traffic")
	demo := fs.Bool("demo", false, "inject the demonstration attacks on the last day")
	noFlags := fs.Bool("no-tcp-flags", false, "imitate an exporter that does not report TCP flags (pflow)")
	end := fs.String("end", "", "end of the simulation, RFC 3339 (default: now)")
	if err := fs.Parse(os.Args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	targets := 0
	for _, v := range []string{*out, *dir, *send} {
		if v != "" {
			targets++
		}
	}
	if targets != 1 || fs.NArg() > 0 {
		fs.Usage()
		return errors.New("choose exactly one destination: -o, -dir or -send")
	}
	if *days < 0.01 || *days > 60 || *hosts < 2 || *hosts > 200 {
		return errors.New("-days must be between 0.01 and 60, -hosts between 2 and 200")
	}
	if *realtime && *send == "" {
		return errors.New("-realtime only makes sense with -send")
	}
	stop := time.Now()
	if *end != "" {
		var err error
		if stop, err = time.Parse(time.RFC3339, *end); err != nil {
			return fmt.Errorf("-end: %w", err)
		}
	}
	span := time.Duration(*days * 24 * float64(time.Hour))
	start := stop.Add(-span)
	if *realtime {
		start = time.Now()
	}
	o := sim.Options{Seed: *seed, StartMs: start.UnixMilli(), Days: *days, Hosts: *hosts, NoFlags: *noFlags}
	if *demo {
		if *days < 2 {
			return errors.New("-demo needs at least two days: the detectors must learn the network before the attacks")
		}
		o.Attacks = sim.DemoAttacks(*days)
	}

	var emit func(*flow.Record) error
	var finish func() error
	switch {
	case *out != "":
		var w io.Writer = os.Stdout
		var f *os.File
		if *out != "-" {
			var err error
			if f, err = os.Create(*out); err != nil {
				return err
			}
			w = f
		}
		enc := store.NewEncoder(w)
		emit = enc.Write
		finish = func() error {
			err := enc.Flush()
			if f != nil {
				if e := f.Close(); err == nil {
					err = e
				}
			}
			return err
		}
	case *dir != "":
		w := &store.Writer{Dir: *dir}
		emit, finish = w.Write, w.Close
	default:
		if *ver != 5 && *ver != 9 && *ver != 10 {
			return errors.New("-version must be 5, 9 or 10")
		}
		if *rate < 1 {
			return errors.New("-rate must be positive")
		}
		conn, err := net.Dial("udp", *send)
		if err != nil {
			return err
		}
		s := &sender{conn: conn, enc: &netflow.Encoder{Version: *ver, BootMs: o.StartMs - 3600_000}, realtime: *realtime, perSec: *rate, began: time.Now()}
		emit, finish = s.add, func() error {
			err := s.flush()
			if e := conn.Close(); err == nil {
				err = e
			}
			return err
		}
	}

	var n uint64
	var failed error
	events := sim.Generate(o, func(r *flow.Record) {
		if failed == nil {
			n++
			failed = emit(r)
		}
	})
	if err := finish(); failed == nil {
		failed = err
	}
	if failed != nil {
		return failed
	}
	fmt.Fprintf(os.Stderr, "%d flows, %d hosts, from %s to %s\n", n, *hosts, start.UTC().Format(time.RFC3339), start.Add(span).UTC().Format(time.RFC3339))
	for _, e := range events {
		who := e.Host.String()
		if !e.Host.IsValid() {
			who = "the exporter"
		}
		fmt.Fprintf(os.Stderr, "  %-8s %-15s %s, for %s\n", e.Kind, who, time.UnixMilli(e.StartMs).UTC().Format(time.RFC3339),
			(time.Duration(e.EndMs-e.StartMs) * time.Millisecond).Round(time.Second))
	}
	return nil
}

// sender regroupe les flux en datagrammes et les expédie, soit à un débit fixe, soit à l'heure qu'ils portent.
type sender struct {
	conn     net.Conn
	enc      *netflow.Encoder
	batch    []flow.Record
	realtime bool
	perSec   int
	sent     int
	began    time.Time
}

func (s *sender) add(r *flow.Record) error {
	if s.realtime {
		if wait := time.Until(time.UnixMilli(r.Seen)); wait > 0 {
			if err := s.flush(); err != nil {
				return err
			}
			time.Sleep(wait)
		}
	}
	s.batch = append(s.batch, *r)
	if len(s.batch) >= 20 {
		return s.flush()
	}
	return nil
}

func (s *sender) flush() error {
	if len(s.batch) == 0 {
		return nil
	}
	now := s.batch[len(s.batch)-1].Seen
	for _, d := range s.enc.Encode(s.batch, now) {
		if _, err := s.conn.Write(d); err != nil {
			return err
		}
	}
	s.sent += len(s.batch)
	s.batch = s.batch[:0]
	if !s.realtime {
		// Débit fixe : on attend d'être revenu sous le nombre de flux que le temps écoulé autorise.
		if ahead := time.Duration(float64(s.sent)/float64(s.perSec)*float64(time.Second)) - time.Since(s.began); ahead > 0 {
			time.Sleep(ahead)
		}
	}
	return nil
}
