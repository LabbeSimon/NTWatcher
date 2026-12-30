// SPDX-License-Identifier: Apache-2.0

package config

import (
	"net/netip"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/LabbeSimon/NTWatcher/internal/alert"
)

func TestTOMLSubset(t *testing.T) {
	got, err := parseTOML(`
top = 1 # a comment
[a]
s = "x # not a comment \"q\" \\ \t é \u00e9"   # real comment
lit = 'C:\path # still text'
n = -1_000
f = 2.5e3
yes = true
list = [1, 2,
        3,   # trailing comma, comment inside
       ]
nested = [["a", "b"], []]
inline = { k = "v", n = 2, deep = { z = false } }
empty = {}
[[out]]
type = "one"
[[out]]
type = "two"
tags = ["[x]", "{y}"]
`)
	if err != nil {
		t.Fatal(err)
	}
	want := table{
		"top": int64(1),
		"a": table{
			"s": "x # not a comment \"q\" \\ \t é é", "lit": `C:\path # still text`, "n": int64(-1000), "f": 2500.0, "yes": true,
			"list": []any{int64(1), int64(2), int64(3)}, "nested": []any{[]any{"a", "b"}, []any{}},
			"inline": table{"k": "v", "n": int64(2), "deep": table{"z": false}}, "empty": table{},
		},
		"out": []table{{"type": "one"}, {"type": "two", "tags": []any{"[x]", "{y}"}}},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got  %#v\nwant %#v", got, want)
	}
	bad := map[string]string{
		"a = ":                 "missing value",
		"a = hello":            "must be quoted",
		"a = \"x":              "unterminated",
		"a = 'x":               "unterminated",
		"a = [1, 2":            "",
		"a = [1 2]":            "expected",
		"a = 1 2":              "unexpected",
		"a.b = 1":              "dotted",
		"[a.b]":                "dotted",
		"[a]\n[a]":             "twice",
		"a = 1\na = 2":         "twice",
		"just words":           "key = value",
		"a = \"\"\"x\"\"\"":    "multi-line",
		"a = \"\\q\"":          "unknown escape",
		"a = 0x10":             "cannot read",
		"a = inf":              "cannot read",
		"a = { k = 1, k = 2 }": "twice",
		"a = { k 1 }":          "",
		"[[a]]\n[a]":           "twice",
		"[a]\n[[a]]":           "already defined",
		"a = 1979-05-27":       "cannot read",
	}
	for src, hint := range bad {
		_, err := parseTOML(src)
		if err == nil {
			t.Errorf("%q accepted", src)
		} else if !strings.Contains(err.Error(), hint) || !strings.HasPrefix(err.Error(), "line ") {
			t.Errorf("%q: error %q does not mention %q", src, err, hint)
		}
	}
}

func TestDefaultsAndExample(t *testing.T) {
	empty, err := Parse("")
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(empty, Default()) {
		t.Errorf("an empty file must give the defaults")
	}
	// Le fichier d'exemple documente les valeurs d'origine : il doit donc redonner exactement la configuration par
	// défaut, et le rester.
	raw, err := os.ReadFile("../../examples/ntwatcher.toml")
	if err != nil {
		t.Fatal(err)
	}
	ex, err := Parse(string(raw))
	if err != nil {
		t.Fatal(err)
	}
	def := Default()
	def.Exporters, ex.Exporters = nil, nil // une liste vide et une liste absente disent la même chose
	def.Rules, ex.Rules = nil, nil
	def.Detect.Disabled, ex.Detect.Disabled = nil, nil
	if !reflect.DeepEqual(ex, def) {
		t.Errorf("the example file drifted from the defaults:\n got %+v\nwant %+v", ex, def)
	}
}

func TestFullConfig(t *testing.T) {
	t.Setenv("NTW_TEST_HOOK", "https://hooks.example.org/abc")
	t.Setenv("NTW_TEST_TOKEN", "s3cret")
	c, err := Parse(`
[listen]
address = "192.168.1.5:9995"
exporters = ["192.168.1.1", "10.0.0.0/24"]
sampling = 100

[network]
local = ["192.168.0.0/16"]

[analysis]
window = "30s"
budget = 0.25
disable = ["entropy"]
scan_external = true
beacon_ignore_ports = [123, 5353]
beacon_repeat = "1d"
silence_after = "10m"
seed = 42

[alerts]
min_severity = "low"
hold = "2h"
risk_half_life = "1d"
ignore = ["beacon 192.168.1.30 *"]

[[output]]
type = "file"
path = "/tmp/alerts.jsonl"

[[output]]
type = "webhook"
url = "${NTW_TEST_HOOK}"
format = "discord"
min_severity = "high"
headers = { Authorization = "Bearer ${NTW_TEST_TOKEN}" }

[[output]]
type = "syslog"
target = "udp://192.0.2.10"

[record]
dir = "/var/lib/ntwatcher/flows"
keep_days = 30
max_size = "500MB"
warm_start = "12h"

[status]
address = "127.0.0.1:8079"
`)
	if err != nil {
		t.Fatal(err)
	}
	if c.Listen != "192.168.1.5:9995" || len(c.Exporters) != 2 || c.Exporters[0] != netip.MustParsePrefix("192.168.1.1/32") || c.Sampling != 100 {
		t.Errorf("listen: %+v %v %d", c.Listen, c.Exporters, c.Sampling)
	}
	d := c.Detect
	if len(d.Local) != 1 || d.BinMs != 30_000 || d.Budget != 0.25 || d.Seed != 42 || !d.ScanExternal || d.SilenceMinMs != 600_000 || d.BeaconRepeatMs != 86_400_000 ||
		!reflect.DeepEqual(d.Disabled, []string{"entropy"}) || !reflect.DeepEqual(d.BeaconIgnorePorts, []uint16{123, 5353}) {
		t.Errorf("analysis: %+v", d)
	}
	if c.MinSeverity != alert.Low || c.Hold != 2*time.Hour || c.HalfLife != 24*time.Hour || len(c.Rules) != 1 {
		t.Errorf("alerts: %v %v %v %v", c.MinSeverity, c.Hold, c.HalfLife, c.Rules)
	}
	want := []Output{
		{Type: "file", Format: "json", Path: "/tmp/alerts.jsonl", MinSeverity: alert.Low},
		{Type: "webhook", Format: "discord", URL: "https://hooks.example.org/abc", MinSeverity: alert.High,
			Headers: map[string]string{"Authorization": "Bearer s3cret"}},
		{Type: "syslog", Target: "udp://192.0.2.10", MinSeverity: alert.Low},
	}
	if !reflect.DeepEqual(c.Outputs, want) {
		t.Errorf("outputs:\n got %+v\nwant %+v", c.Outputs, want)
	}
	if c.RecordDir != "/var/lib/ntwatcher/flows" || c.KeepDays != 30 || c.MaxBytes != 500<<20 || c.WarmStart != 12*time.Hour || c.Status != "127.0.0.1:8079" {
		t.Errorf("record/status: %+v", c)
	}
}

func TestMistakesAreReported(t *testing.T) {
	cases := map[string]string{
		"[listen]\nadress = \":2055\"":                          `[listen]: unknown key "adress"`,
		"[listn]\naddress = \":2055\"":                          `unknown section or key "listn"`,
		"budget = 2":                                            `unknown section or key "budget"`,
		"[analysis]\nbudget = \"lots\"":                         "want a number",
		"[analysis]\nbudget = 0":                                "out of range",
		"[analysis]\nwindow = \"1s\"":                           "out of range",
		"[analysis]\nwindow = \"soon\"":                         "invalid duration",
		"[analysis]\ndisable = [\"scans\"]":                     "unknown detector",
		"[analysis]\ndisable = \"scan\"":                        "want a list",
		"[analysis]\nbeacon_ignore_ports = [70000]":             "port numbers",
		"[analysis]\nscan_external = 1":                         "true or false",
		"[network]\nlocal = [\"192.168.0.0/33\"]":               "local",
		"[network]\nlocal = []":                                 "nothing would be watched",
		"[listen]\nexporters = [\"router\"]":                    "neither an address nor a network",
		"[alerts]\nmin_severity = \"loud\"":                     "unknown severity",
		"[alerts]\nignore = [\"scan\"]":                         "invalid ignore rule",
		"[record]\nmax_size = \"big\"":                          "want a size",
		"[record]\nkeep_days = 1.5":                             "whole number",
		"[[output]]\ntype = \"pager\"":                          "unknown output type",
		"[[output]]\nformat = \"json\"":                         "type: missing",
		"[[output]]\ntype = \"file\"":                           "needs a path",
		"[[output]]\ntype = \"stdout\"\nformat = \"xml\"":       "unknown format",
		"[[output]]\ntype = \"stdout\"\npath = \"/x\"":          `unknown key "path"`,
		"[[output]]\ntype = \"webhook\"\nurl = \"${NTW_NOPE}\"": "environment variable is not set",
		"[output]\ntype = \"stdout\"":                           "[[output]]",
		"[listen\naddress = 1":                                  "line 1",
	}
	for src, hint := range cases {
		_, err := Parse(src)
		if err == nil {
			t.Errorf("accepted:\n%s", src)
		} else if !strings.Contains(err.Error(), hint) {
			t.Errorf("%q:\n  error %q\n  does not mention %q", src, err, hint)
		}
	}
	// Plusieurs fautes : toutes sont dites d'un coup.
	_, err := Parse("[listen]\nfoo = 1\n[analysis]\nbar = 2\nbudget = -1")
	if err == nil || strings.Count(err.Error(), "\n") != 2 {
		t.Errorf("want three errors, got: %v", err)
	}
}

func TestDurationsAndSizes(t *testing.T) {
	for in, want := range map[string]time.Duration{"90s": 90 * time.Second, "1h30m": 90 * time.Minute, "3d": 72 * time.Hour, "0.5d": 12 * time.Hour, "0": 0} {
		if got, err := ParseDuration(in); err != nil || got != want {
			t.Errorf("ParseDuration(%q) = %v, %v", in, got, err)
		}
	}
	for _, bad := range []string{"", "3", "-5s", "xd", "1w"} {
		if _, err := ParseDuration(bad); err == nil {
			t.Errorf("ParseDuration(%q) accepted", bad)
		}
	}
	for in, want := range map[string]int64{"0": 0, "1024": 1024, "10kB": 10 << 10, "500MB": 500 << 20, "2 GB": 2 << 30, "1.5gb": 3 << 29, "100B": 100, "1TB": 1 << 40} {
		if got, err := ParseSize(in); err != nil || got != want {
			t.Errorf("ParseSize(%q) = %d, %v", in, got, err)
		}
	}
	for _, bad := range []string{"", "MB", "-1GB", "5XB", "1e30TB"} {
		if _, err := ParseSize(bad); err == nil {
			t.Errorf("ParseSize(%q) accepted", bad)
		}
	}
}
