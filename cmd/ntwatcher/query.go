// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/netip"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/LabbeSimon/NTWatcher/internal/flow"
	"github.com/LabbeSimon/NTWatcher/internal/store"
)

var errLimit = errors.New("limit reached")

func tcpFlags(f uint8) string {
	if f == 0 {
		return "-"
	}
	var b strings.Builder
	for _, x := range []struct {
		bit  uint8
		name byte
	}{{flow.SYN, 'S'}, {flow.ACK, 'A'}, {flow.PSH, 'P'}, {flow.FIN, 'F'}, {flow.RST, 'R'}, {flow.URG, 'U'}} {
		if f&x.bit != 0 {
			b.WriteByte(x.name)
		}
	}
	return b.String()
}

func humanBytes(v uint64) string {
	f := float64(v)
	for _, u := range []string{"B", "kB", "MB", "GB", "TB"} {
		if f < 1000 || u == "TB" {
			if u == "B" {
				return fmt.Sprintf("%d B", v)
			}
			return fmt.Sprintf("%.1f %s", f, u)
		}
		f /= 1000
	}
	return ""
}

// cmdQuery cherche dans les flux enregistrés : la liste des flux qui passent un filtre, ou un classement.
func cmdQuery(args []string) error {
	fs := flag.NewFlagSet("query", flag.ContinueOnError)
	fs.Usage = func() {
		fmt.Fprint(fs.Output(), `Usage: ntwatcher query [options] FLOWS...

List the recorded flows matching a filter, or rank them with -top.

  ntwatcher query -host 192.168.1.20 -since 2h /var/lib/ntwatcher/flows
  ntwatcher query -dst 203.0.113.0/24 -top 10 -by src,service flows/

`)
		fs.PrintDefaults()
	}
	src := fs.String("src", "", "source `networks` (comma-separated addresses or CIDR)")
	dst := fs.String("dst", "", "destination `networks`")
	host := fs.String("host", "", "`networks` matched against either end")
	port := fs.Int("port", -1, "port, either side")
	sport := fs.Int("sport", -1, "source port")
	dport := fs.Int("dport", -1, "destination port")
	proto := fs.String("proto", "", "protocol: tcp, udp, icmp, icmpv6 or a number")
	since := fs.String("since", "", "received at or after this `time` (2026-12-30T14:00:00Z, \"2026-12-30 14:00\" in UTC, or an age: 2h, 3d)")
	until := fs.String("until", "", "received before this `time`")
	exporter := fs.String("exporter", "", "flows from this exporter `address` only")
	top := fs.Int("top", 0, "rank instead of listing: show the `N` largest groups")
	by := fs.String("by", "src", "with -top, group by these `fields`: src, dst, sport, dport, proto, service, exporter")
	value := fs.String("value", "bytes", "with -top, rank by bytes, packets or flows")
	limit := fs.Int("limit", 100, "list at most this many flows (0: no limit)")
	asJSON := fs.Bool("json", false, "print JSON lines")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() == 0 {
		fs.Usage()
		return errors.New("query: no flow file given")
	}
	files, err := store.Expand(fs.Args())
	if err != nil {
		return err
	}
	f := store.NewFilter()
	if f.Src, err = store.ParsePrefixes(*src); err != nil {
		return fmt.Errorf("-src: %w", err)
	}
	if f.Dst, err = store.ParsePrefixes(*dst); err != nil {
		return fmt.Errorf("-dst: %w", err)
	}
	if f.Host, err = store.ParsePrefixes(*host); err != nil {
		return fmt.Errorf("-host: %w", err)
	}
	for name, p := range map[string]int{"-port": *port, "-sport": *sport, "-dport": *dport} {
		if p < -1 || p > 65535 {
			return fmt.Errorf("%s: %d is not a port", name, p)
		}
	}
	f.Port, f.SrcPort, f.DstPort = *port, *sport, *dport
	if *proto != "" {
		if f.Proto, err = store.ParseProto(*proto); err != nil {
			return fmt.Errorf("-proto: %w", err)
		}
	}
	now := time.Now()
	if *since != "" {
		if f.Since, err = parseWhen(*since, now); err != nil {
			return fmt.Errorf("-since: %w", err)
		}
	}
	if *until != "" {
		if f.Until, err = parseWhen(*until, now); err != nil {
			return fmt.Errorf("-until: %w", err)
		}
	}
	if *exporter != "" {
		if f.Exporter, err = netip.ParseAddr(*exporter); err != nil {
			return fmt.Errorf("-exporter: %w", err)
		}
	}
	var rank *store.Top
	if *top > 0 {
		if rank, err = store.NewTop(*by); err != nil {
			return fmt.Errorf("-by: %w", err)
		}
		if _, err := rank.Rows(*value, 1); err != nil {
			return fmt.Errorf("-value: %w", err)
		}
	}

	iso := func(ms int64) string { return time.UnixMilli(ms).UTC().Format("2006-01-02T15:04:05Z") }
	tw := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	enc := json.NewEncoder(os.Stdout)
	listed, matched := 0, 0
	if rank == nil && !*asJSON {
		fmt.Fprintln(tw, "RECEIVED\tPROTO\tSOURCE\tDESTINATION\tFLAGS\tPACKETS\tBYTES\tDURATION\tEXPORTER")
	}
	endpoint := func(a netip.Addr, port uint16, proto uint8) string {
		if proto == flow.ProtoTCP || proto == flow.ProtoUDP {
			return netip.AddrPortFrom(a, port).String()
		}
		return a.String()
	}
	var damaged []string
	for _, file := range files {
		err := store.ReadFile(file, func(r *flow.Record) error {
			if !f.Match(r) {
				return nil
			}
			matched++
			switch {
			case rank != nil:
				rank.Add(r)
			case *limit > 0 && listed >= *limit:
				return errLimit
			case *asJSON:
				listed++
				return enc.Encode(map[string]any{
					"received": iso(r.Seen), "start": iso(r.Start), "duration_ms": r.DurationMs(), "proto": flow.ProtoName(r.Proto),
					"src": r.Src.String(), "src_port": r.SrcPort, "dst": r.Dst.String(), "dst_port": r.DstPort, "tcp_flags": tcpFlags(r.TCPFlags),
					"packets": r.Packets, "bytes": r.Bytes, "exporter": r.Exporter.String(), "sampled": r.Sampled,
				})
			default:
				listed++
				fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%d\t%d\t%.1fs\t%s\n", iso(r.Seen), flow.ProtoName(r.Proto), endpoint(r.Src, r.SrcPort, r.Proto),
					endpoint(r.Dst, r.DstPort, r.Proto), tcpFlags(r.TCPFlags), r.Packets, r.Bytes, float64(r.DurationMs())/1000, r.Exporter)
			}
			return nil
		})
		if errors.Is(err, errLimit) {
			break
		}
		if errors.Is(err, store.ErrTruncated) {
			damaged = append(damaged, file)
		} else if err != nil {
			return err
		}
	}
	if rank != nil {
		rows, _ := rank.Rows(*value, *top)
		share := func(c store.Count) float64 {
			part, whole := c.Bytes, rank.Total.Bytes
			switch *value {
			case "packets":
				part, whole = c.Packets, rank.Total.Packets
			case "flows":
				part, whole = c.Flows, rank.Total.Flows
			}
			if whole == 0 {
				return 0
			}
			return 100 * float64(part) / float64(whole)
		}
		if *asJSON {
			for _, row := range rows {
				obj := map[string]any{"bytes": row.Bytes, "packets": row.Packets, "flows": row.Flows, "share_percent": float64(int(share(row.Count)*10)) / 10}
				for i, n := range rank.Fields() {
					obj[n] = row.Key[i]
				}
				if err := enc.Encode(obj); err != nil {
					return err
				}
			}
		} else {
			fmt.Fprintln(tw, strings.ToUpper(strings.Join(rank.Fields(), "\t"))+"\tBYTES\tPACKETS\tFLOWS\t% OF "+strings.ToUpper(*value))
			for _, row := range rows {
				fmt.Fprintf(tw, "%s\t%s\t%d\t%d\t%.1f\n", strings.Join(row.Key, "\t"), humanBytes(row.Bytes), row.Packets, row.Flows, share(row.Count))
			}
			_ = tw.Flush()
			fmt.Fprintf(os.Stderr, "\n%d flows matched: %s, %d packets\n", rank.Total.Flows, humanBytes(rank.Total.Bytes), rank.Total.Packets)
		}
	} else {
		_ = tw.Flush()
		if !*asJSON && *limit > 0 && listed >= *limit {
			fmt.Fprintf(os.Stderr, "\nfirst %d matching flows shown; use -limit to see more, or -top to rank them\n", listed)
		} else if !*asJSON {
			fmt.Fprintf(os.Stderr, "\n%d flows matched\n", matched)
		}
	}
	for _, file := range damaged {
		fmt.Fprintf(os.Stderr, "note: %s ends in the middle of a record (interrupted write); everything before was read\n", file)
	}
	return nil
}
