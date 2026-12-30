// SPDX-License-Identifier: Apache-2.0

// Package config lit le fichier de configuration de NTWatcher.
//
// Tout y est facultatif : sans fichier, NTWatcher écoute sur le port 2055 et écrit ses alertes sur la sortie
// standard. Une clé inconnue est une erreur, pas un réglage ignoré en silence : une faute de frappe dans le nom
// d'un réglage de sécurité ne doit pas passer inaperçue.
package config

import (
	"errors"
	"fmt"
	"math"
	"net/netip"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/LabbeSimon/NTWatcher/internal/alert"
	"github.com/LabbeSimon/NTWatcher/internal/detect"
	"github.com/LabbeSimon/NTWatcher/internal/flow"
)

// Output décrit une sortie d'alertes.
type Output struct {
	Type        string // stdout, file, webhook ou syslog
	Format      string // text ou json ; pour un webhook : json, text, discord ou slack
	Path        string // file
	URL         string // webhook
	Target      string // syslog : udp://hôte:514, tcp://hôte:514 ou unixgram:///dev/log
	Headers     map[string]string
	MinSeverity alert.Severity
}

// Config est la configuration complète.
type Config struct {
	Listen    string         // adresse UDP d'écoute
	Exporters []netip.Prefix // exportateurs admis ; vide : tous
	Sampling  uint32         // taux d'échantillonnage imposé ; 0 : celui que l'exportateur annonce

	Detect detect.Options

	MinSeverity alert.Severity
	Hold        time.Duration
	HalfLife    time.Duration
	Rules       []alert.Rule
	Outputs     []Output

	RecordDir string
	KeepDays  int
	MaxBytes  int64
	WarmStart time.Duration // flux enregistrés rejoués au démarrage pour réapprendre le réseau

	Status string // adresse HTTP de l'interface d'état ; vide : pas d'interface
}

// Default renvoie la configuration utilisée en l'absence de fichier.
func Default() *Config {
	return &Config{
		Listen: ":2055", Detect: detect.DefaultOptions(), MinSeverity: alert.Info, Hold: time.Hour, HalfLife: 6 * time.Hour,
		Outputs: []Output{{Type: "stdout", Format: "text"}}, KeepDays: 7, MaxBytes: 2 << 30, WarmStart: 72 * time.Hour,
	}
}

// Load lit un fichier de configuration.
func Load(path string) (*Config, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	c, err := Parse(string(raw))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return c, nil
}

// section lit les clés d'une table en notant celles qui ont servi et les erreurs rencontrées.
type section struct {
	name string
	t    table
	used map[string]bool
	errs *[]string
}

func (s *section) fail(key, format string, a ...any) {
	*s.errs = append(*s.errs, fmt.Sprintf("%s: %s: %s", s.name, key, fmt.Sprintf(format, a...)))
}

func (s *section) get(key string) (any, bool) {
	s.used[key] = true
	v, ok := s.t[key]
	return v, ok
}

func (s *section) str(key, def string) string {
	v, ok := s.get(key)
	if !ok {
		return def
	}
	x, ok := v.(string)
	if !ok {
		s.fail(key, "want a quoted string")
		return def
	}
	return x
}

func (s *section) num(key string, def, lo, hi float64) float64 {
	v, ok := s.get(key)
	if !ok {
		return def
	}
	var x float64
	switch n := v.(type) {
	case int64:
		x = float64(n)
	case float64:
		x = n
	default:
		s.fail(key, "want a number")
		return def
	}
	if x < lo || x > hi {
		s.fail(key, "%v is out of range (%v to %v)", x, lo, hi)
		return def
	}
	return x
}

func (s *section) integer(key string, def, lo, hi int64) int64 {
	v, ok := s.get(key)
	if !ok {
		return def
	}
	x, ok := v.(int64)
	if !ok {
		s.fail(key, "want a whole number")
		return def
	}
	if x < lo || x > hi {
		s.fail(key, "%d is out of range (%d to %d)", x, lo, hi)
		return def
	}
	return x
}

func (s *section) boolean(key string, def bool) bool {
	v, ok := s.get(key)
	if !ok {
		return def
	}
	x, ok := v.(bool)
	if !ok {
		s.fail(key, "want true or false")
		return def
	}
	return x
}

// list renvoie les éléments d'un tableau, et faux si la clé est absente.
func (s *section) list(key string) ([]any, bool) {
	v, ok := s.get(key)
	if !ok {
		return nil, false
	}
	x, ok := v.([]any)
	if !ok {
		s.fail(key, "want a list: [ ... ]")
		return nil, false
	}
	return x, true
}

func (s *section) strs(key string) ([]string, bool) {
	l, ok := s.list(key)
	if !ok {
		return nil, false
	}
	out := make([]string, 0, len(l))
	for _, v := range l {
		x, isStr := v.(string)
		if !isStr {
			s.fail(key, "want a list of quoted strings")
			return nil, false
		}
		out = append(out, x)
	}
	return out, true
}

// duration accepte "90s", "15m", "6h", "3d", ou un nombre de secondes.
func (s *section) duration(key string, def, lo, hi time.Duration) time.Duration {
	v, ok := s.get(key)
	if !ok {
		return def
	}
	var d time.Duration
	switch x := v.(type) {
	case int64:
		d = time.Duration(x) * time.Second
	case float64:
		d = time.Duration(x * float64(time.Second))
	case string:
		var err error
		if d, err = ParseDuration(x); err != nil {
			s.fail(key, "%v", err)
			return def
		}
	default:
		s.fail(key, "want a duration such as \"90s\", \"6h\" or \"3d\"")
		return def
	}
	if d < lo || d > hi {
		s.fail(key, "%v is out of range (%v to %v)", d, lo, hi)
		return def
	}
	return d
}

// size accepte "500MB", "2GB", ou un nombre d'octets.
func (s *section) size(key string, def int64) int64 {
	v, ok := s.get(key)
	if !ok {
		return def
	}
	switch x := v.(type) {
	case int64:
		if x >= 0 {
			return x
		}
	case string:
		if n, err := ParseSize(x); err == nil {
			return n
		}
	}
	s.fail(key, "want a size such as \"500MB\" or \"2GB\"")
	return def
}

func (s *section) severity(key string, def alert.Severity) alert.Severity {
	v := s.str(key, "")
	if v == "" {
		return def
	}
	sev, err := alert.ParseSeverity(v)
	if err != nil {
		s.fail(key, "%v", err)
		return def
	}
	return sev
}

// done signale les clés que personne n'a lues.
func (s *section) done() {
	var unknown []string
	for k := range s.t {
		if !s.used[k] {
			unknown = append(unknown, k)
		}
	}
	sort.Strings(unknown)
	for _, k := range unknown {
		*s.errs = append(*s.errs, fmt.Sprintf("%s: unknown key %q", s.name, k))
	}
}

// ParseDuration lit une durée ; en plus des unités de Go, « d » compte pour un jour.
func ParseDuration(v string) (time.Duration, error) {
	if n, ok := strings.CutSuffix(v, "d"); ok {
		days, err := strconv.ParseFloat(n, 64)
		if err != nil || days < 0 || days > 36500 {
			return 0, fmt.Errorf("invalid duration %q", v)
		}
		return time.Duration(days * 24 * float64(time.Hour)), nil
	}
	d, err := time.ParseDuration(v)
	if err != nil || d < 0 {
		return 0, fmt.Errorf("invalid duration %q (want something like \"90s\", \"6h\" or \"3d\")", v)
	}
	return d, nil
}

// ParseSize lit une taille en octets, avec un suffixe kB, MB, GB ou TB facultatif (puissances de 1024).
func ParseSize(v string) (int64, error) {
	u := strings.ToUpper(strings.TrimSpace(v))
	mult := float64(1)
	for i, suf := range []string{"KB", "MB", "GB", "TB"} {
		if n, ok := strings.CutSuffix(u, suf); ok {
			u, mult = strings.TrimSpace(n), math.Pow(1024, float64(i+1))
			break
		}
	}
	u = strings.TrimSpace(strings.TrimSuffix(u, "B"))
	n, err := strconv.ParseFloat(u, 64)
	if err != nil || n < 0 || n*mult > math.MaxInt64/2 {
		return 0, fmt.Errorf("invalid size %q", v)
	}
	return int64(n * mult), nil
}

// expand remplace ${NOM} par la variable d'environnement du même nom : un secret (l'adresse d'un webhook, un jeton)
// n'a pas à être écrit dans le fichier. Une variable absente est une erreur.
func expand(v string, missing *[]string) string {
	return os.Expand(v, func(name string) string {
		val, ok := os.LookupEnv(name)
		if !ok {
			*missing = append(*missing, name)
		}
		return val
	})
}

// Parse lit une configuration.
func Parse(src string) (*Config, error) {
	root, err := parseTOML(src)
	if err != nil {
		return nil, err
	}
	c := Default()
	var errs []string
	open := func(name string) *section {
		v, present := root[name]
		t, isTable := v.(table)
		if present && !isTable {
			errs = append(errs, fmt.Sprintf("%s must be a table: [%s]", name, name))
		}
		delete(root, name)
		return &section{name: "[" + name + "]", t: t, used: map[string]bool{}, errs: &errs}
	}

	s := open("listen")
	c.Listen = s.str("address", c.Listen)
	if l, ok := s.strs("exporters"); ok {
		for _, e := range l {
			p, err := parsePrefix(e)
			if err != nil {
				s.fail("exporters", "%v", err)
				continue
			}
			c.Exporters = append(c.Exporters, p)
		}
	}
	c.Sampling = uint32(s.integer("sampling", 0, 0, 1<<24))
	s.done()

	s = open("network")
	if l, ok := s.strs("local"); ok {
		nets, err := flow.ParseNets(l)
		if err != nil {
			s.fail("local", "%v", err)
		} else if len(nets) == 0 {
			s.fail("local", "the list is empty: nothing would be watched")
		} else {
			c.Detect.Local = nets
		}
	}
	s.done()

	s = open("analysis")
	c.Detect.BinMs = s.duration("window", time.Duration(c.Detect.BinMs)*time.Millisecond, 10*time.Second, 10*time.Minute).Milliseconds()
	c.Detect.Budget = s.num("budget", c.Detect.Budget, 1e-3, 1e4)
	c.Detect.Seed = uint64(s.integer("seed", int64(c.Detect.Seed), 0, math.MaxInt64))
	if l, ok := s.strs("disable"); ok {
		known := map[string]bool{"scan": true, "behavior": true, "beacon": true, "entropy": true, "silence": true}
		for _, d := range l {
			if !known[d] {
				s.fail("disable", "unknown detector %q (want scan, behavior, beacon, entropy or silence)", d)
			}
		}
		c.Detect.Disabled = l
	}
	c.Detect.ScanExternal = s.boolean("scan_external", c.Detect.ScanExternal)
	if l, ok := s.list("beacon_ignore_ports"); ok {
		c.Detect.BeaconIgnorePorts = []uint16{}
		for _, v := range l {
			p, isInt := v.(int64)
			if !isInt || p < 0 || p > 65535 {
				s.fail("beacon_ignore_ports", "want a list of port numbers")
				break
			}
			c.Detect.BeaconIgnorePorts = append(c.Detect.BeaconIgnorePorts, uint16(p))
		}
	}
	c.Detect.BeaconRepeatMs = s.duration("beacon_repeat", time.Duration(c.Detect.BeaconRepeatMs)*time.Millisecond, time.Hour, 365*24*time.Hour).Milliseconds()
	c.Detect.SilenceMinMs = s.duration("silence_after", time.Duration(c.Detect.SilenceMinMs)*time.Millisecond, 30*time.Second, 24*time.Hour).Milliseconds()
	c.Detect.MaxHosts = int(s.integer("max_hosts", int64(c.Detect.MaxHosts), 1, 10_000_000))
	s.done()

	s = open("alerts")
	c.MinSeverity = s.severity("min_severity", c.MinSeverity)
	c.Hold = s.duration("hold", c.Hold, time.Second, 30*24*time.Hour)
	c.HalfLife = s.duration("risk_half_life", c.HalfLife, time.Minute, 30*24*time.Hour)
	if l, ok := s.strs("ignore"); ok {
		for _, line := range l {
			r, err := alert.ParseRule(line)
			if err != nil {
				s.fail("ignore", "%v", err)
				continue
			}
			c.Rules = append(c.Rules, r)
		}
	}
	s.done()

	s = open("record")
	c.RecordDir = s.str("dir", "")
	c.KeepDays = int(s.integer("keep_days", int64(c.KeepDays), 0, 36500))
	c.MaxBytes = s.size("max_size", c.MaxBytes)
	c.WarmStart = s.duration("warm_start", c.WarmStart, 0, 365*24*time.Hour)
	s.done()

	s = open("status")
	c.Status = s.str("address", "")
	s.done()

	if v, ok := root["output"]; ok {
		delete(root, "output")
		list, isList := v.([]table)
		if !isList {
			errs = append(errs, "outputs are declared with [[output]], one block per output")
		}
		c.Outputs = nil
		for i, t := range list {
			s := &section{name: fmt.Sprintf("[[output]] #%d", i+1), t: t, used: map[string]bool{}, errs: &errs}
			c.Outputs = append(c.Outputs, readOutput(s, c.MinSeverity))
			s.done()
		}
	}
	rest := make([]string, 0, len(root))
	for k := range root {
		rest = append(rest, k)
	}
	sort.Strings(rest)
	for _, k := range rest {
		errs = append(errs, fmt.Sprintf("unknown section or key %q", k))
	}
	if len(errs) > 0 {
		return nil, errors.New(strings.Join(errs, "\n"))
	}
	return c, nil
}

func parsePrefix(v string) (netip.Prefix, error) {
	if p, err := netip.ParsePrefix(v); err == nil {
		return p.Masked(), nil
	}
	a, err := netip.ParseAddr(v)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("%q is neither an address nor a network", v)
	}
	return netip.PrefixFrom(a, a.BitLen()), nil
}

func readOutput(s *section, floor alert.Severity) Output {
	o := Output{Type: s.str("type", ""), MinSeverity: s.severity("min_severity", floor)}
	var missing []string
	formats := "text, json"
	switch o.Type {
	case "stdout":
	case "file":
		if o.Path = expand(s.str("path", ""), &missing); o.Path == "" {
			s.fail("path", "a file output needs a path")
		}
	case "webhook":
		formats = "json, text, discord, slack"
		if o.URL = expand(s.str("url", ""), &missing); o.URL == "" {
			s.fail("url", "a webhook output needs a url")
		}
		if v, ok := s.get("headers"); ok {
			t, isTable := v.(table)
			if !isTable {
				s.fail("headers", "want an inline table: { Name = \"value\" }")
			}
			o.Headers = map[string]string{}
			for k, hv := range t {
				str, isStr := hv.(string)
				if !isStr {
					s.fail("headers", "header %q must be a quoted string", k)
					continue
				}
				o.Headers[k] = expand(str, &missing)
			}
		}
	case "syslog":
		formats = ""
		if o.Target = expand(s.str("target", ""), &missing); o.Target == "" {
			s.fail("target", "a syslog output needs a target such as \"udp://192.0.2.10:514\"")
		}
	case "":
		s.fail("type", "missing (want stdout, file, webhook or syslog)")
	default:
		s.fail("type", "unknown output type %q (want stdout, file, webhook or syslog)", o.Type)
	}
	if formats != "" {
		def := "text"
		if o.Type != "stdout" {
			def = "json"
		}
		o.Format = s.str("format", def)
		if !strings.Contains(", "+formats+",", ", "+o.Format+",") {
			s.fail("format", "unknown format %q (want %s)", o.Format, strings.ReplaceAll(formats, ", ", " or "))
		}
	}
	for _, name := range missing {
		s.fail("${"+name+"}", "environment variable is not set")
	}
	return o
}
