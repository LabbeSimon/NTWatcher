# Reference

- [Commands](#commands)
- [Configuration](#configuration)
- [Alerts](#alerts)
- [Recorded flows](#recorded-flows)
- [Status interface](#status-interface)
- [Running as a service](#running-as-a-service)

## Commands

`ntwatcher <command> -h` lists the options of a command.

| Command | What it does |
|---|---|
| `ntwatcher run [-c FILE]` | Receive flows, analyse, alert. Without a file: listen on UDP 2055, print alerts as text. Stops cleanly on Ctrl-C or SIGTERM. |
| `ntwatcher replay [-c FILE] FLOWS...` | Run the detectors over recorded flows, at the time they carry. `-json` prints JSON lines, `-q` the summary only, `-send` delivers to the outputs of the configuration instead of printing. |
| `ntwatcher query [filters] FLOWS...` | List the recorded flows that match, or rank them with `-top`. |
| `ntwatcher check -c FILE` | Validate a configuration and print what it means. Opens no socket, creates no file. |
| `ntwatcher version` | Print the version. |

`FLOWS` are flow files or directories of them; `-` reads standard input.

`ntwgen` is a separate test tool. It produces the traffic of an imaginary
network, to a file (`-o`), to a directory of hourly files (`-dir`) or as
NetFlow/IPFIX datagrams (`-send`, with `-version 5`, `9` or `10`). `-demo`
adds nine attacks on the last day. It is the only program here able to emit
flow datagrams, and it is not part of `ntwatcher`.

### Query filters

| Option | Keeps flows |
|---|---|
| `-src`, `-dst` | whose source, destination is in these addresses or networks (comma-separated) |
| `-host` | with either end in these addresses or networks |
| `-sport`, `-dport`, `-port` | with this source port, destination port, or either |
| `-proto` | of this protocol: `tcp`, `udp`, `icmp`, `icmpv6` or a number |
| `-since`, `-until` | received in this period: `2026-12-30T14:00:00Z`, `"2026-12-30 14:00"` (UTC), or an age such as `2h` or `3d` |
| `-exporter` | sent by this exporter |

Without `-top`, matching flows are listed (`-limit`, 100 by default). With
`-top N`, they are grouped `-by` one or several of `src`, `dst`, `sport`,
`dport`, `proto`, `service`, `exporter`, and ranked by `-value` (`bytes`,
`packets` or `flows`). `service` is the server-side port with its protocol.
`-json` prints JSON lines in both modes.

## Configuration

[`examples/ntwatcher.toml`](../examples/ntwatcher.toml) lists every setting
with its default and a comment; it is checked against the code by the tests.
A few rules apply throughout:

- Every setting is optional. An unknown key or section is an error, with its
  name, rather than a setting silently ignored.
- Durations are written `"90s"`, `"15m"`, `"6h"`, `"3d"`. Sizes are written
  `"500MB"`, `"2GB"`, in powers of 1024.
- `${NAME}` in an output's `path`, `url`, `target` or header value is replaced
  by the environment variable of that name, so that a secret stays out of the
  file. A variable that is not set is an error.
- The file is a subset of TOML: tables, `[[output]]` blocks, strings, numbers,
  booleans, arrays and inline tables. Dotted keys, dates and multi-line
  strings are rejected rather than misread.

The one setting that changes what you are told is `budget`, under
`[analysis]`: the number of false alarms a day you accept, all detectors
together. [MATH.md](MATH.md#one-setting-the-budget) explains what it buys.

## Alerts

As text, an alert is one line:

```
2026-11-05T14:02:00Z [medium] behavior 192.168.1.16 → 203.0.113.99: uploaded 187.0 MB to the outside in 60 s; its bursts rarely exceed 54.8 kB, all of it went to 203.0.113.99 (judged against its own history) (18 bits)
```

As JSON, the same alert is one object:

| Field | Meaning |
|---|---|
| `time` | When the fact was established, UTC |
| `detector` | `scan`, `behavior`, `beacon`, `entropy` or `silence` |
| `severity` | `info`, `low`, `medium`, `high` or `critical` |
| `subject` | The local host concerned, the exporter for `silence`, `network` for `entropy` |
| `peer` | The other end, when there is one |
| `summary` | The sentence of the text form |
| `surprise_bits` | −log2 of the probability of the observation under normal traffic: 20 bits is one chance in a million |
| `risk` | Risk score of the subject once this alert is counted |
| `details` | Figures behind the sentence, by detector (below) |

| Detector | `details` |
|---|---|
| `scan` | `kind` (`horizontal`, `vertical`, `mixed`), `failed`, `succeeded`, `hosts`, `ports`, `top_ports`, `example_target`, `internal_source` |
| `behavior` | `feature` (`upload`, `flows_out`, `fanout`, `flows_in`), `total`, `duration_s`, `trigger` (`volume` or `duration`), `usual_high` or `usual_high_s`, `times_usual_high`, `top_peer_share`, `compared_to` (`own history` or `peer group`) |
| `beacon` | `period_s`, `jitter`, `contacts`, `span_s`, `test` (`interval concentration` or `spectral line`), `intervals_in_band`, `intervals_tested`, `local_hosts_using_service` |
| `entropy` | `flows`, then for each distribution that moved (`source_addresses`, `destination_addresses`, `source_ports`, `destination_ports`): `entropy`, `direction`, `top`, `top_share` |
| `silence` | `silence_s`, `usual_high_s` |

### Severity

Severity says how much attention an alert deserves; it never decides whether
an alert exists. That is the job of the probability.

| Detector | Rule |
|---|---|
| `scan` | From a local host: medium, high from 100 failed first contacts, critical from 2000. From outside (`scan_external`): low. |
| `behavior`, `entropy` | By how far the surprise exceeds the alert threshold: under 4 bits low, under 12 medium, beyond high. A behaviour alert is at least medium when the host did a hundred times its usual high. |
| `beacon` | Medium. Low when the same service is used by at least three local hosts, and by three in ten of those that talk to the outside: a server everyone visits is more likely a legitimate service than a command post. |
| `silence` | High when an exporter goes quiet, info when it comes back. |

### Repeats

An alert about the same fact is not sent again within `hold` (one hour) unless
its severity rises or its surprise grows by half. A scan that keeps going is
reported again each time it has grown tenfold, not at each connection. A
regular rendezvous is reported when discovered, then once every
`beacon_repeat` (seven days) for as long as it lasts.

### Ignore rules

`ignore`, under `[alerts]`, lists what you have recognised and do not want to
hear about: `"detector subject [peer]"`, where subject and peer are an
address, a network or `*`, and the detector may be `*`.

```toml
ignore = [
  "beacon 192.168.1.0/24 198.18.2.0/24",  # the heat pump and its cloud
  "behavior 192.168.1.24",                # the backup server does what it does
]
```

An ignored alert does not raise the risk score either.

### Risk score

Each alert adds its surprise, at most 64 bits, to the score of its subject;
the score halves every `risk_half_life` (six hours). It ranks the hosts that
deserve a look first: several small oddities on one machine weigh as much as
one large one. `/api/risk` and the end of a `replay` show the ranking.

### Outputs

One `[[output]]` block per destination; each may set its own `min_severity`.

| Type | Behaviour |
|---|---|
| `stdout` | One line per alert, `format = "text"` or `"json"`. |
| `file` | Appended to `path`, created with mode 640. JSON lines unless `format = "text"`. |
| `webhook` | HTTP POST to `url`. `format`: `json` (the alert object), `text`, `discord` (`{"content": line}`) or `slack` (`{"text": line}`). Optional `headers`. Ten-second timeout. |
| `syslog` | RFC 5424 to `target`: `udp://host:514`, `tcp://host:514` or `unixgram:///dev/log`. Facility local0; critical, high, medium, low, info map to crit, err, warning, notice, info. |

Webhook and syslog outputs have a queue of 256 alerts each, so a server that
does not answer never holds the analysis back. A delivery that fails is logged
and not retried; if the queue is full the alert is dropped for that output.
Keep a `file` output next to them when you need a complete record.

## Recorded flows

With `dir` set under `[record]`, received flows are kept in files named
`flows-YYYYMMDDTHHMMSS.ntwf`: a new file every hour and at every start, never
reopened for writing. A flow takes about 33 bytes in IPv4. Files older than
`keep_days` are removed, then the oldest ones beyond `max_size`; files with
any other name in the directory are left alone. A file cut short by a power
loss is read up to the cut, and the tools say so.

Recorded flows serve three purposes:

- **Queries**, to find out who talked to whom once an alert has named a host.
- **Replay**, to run the detectors again over an incident, with other
  settings if you like. A replay depends only on the files and the
  configuration: twice the same input gives twice the same alerts.
- **Warm start.** When NTWatcher starts, it replays the last `warm_start`
  (three days) of recorded flows with alerts muted, so that every baseline is
  in place again. Without recording, a restart begins learning from nothing.

Files compressed with gzip (`.ntwf.gz`) are read as they are.

The format is documented at the top of
[`internal/store/store.go`](../internal/store/store.go).

## Status interface

With `address` set under `[status]`, NTWatcher serves a read-only HTTP
interface. It answers GET and HEAD only, has no authentication, and should
listen on the loopback address or behind a reverse proxy of yours.

| Path | Content |
|---|---|
| `/healthz` | `ok` |
| `/api/status` | Version, exporters seen, collector counters, alert counters, state of each detector (JSON) |
| `/api/alerts` | The last 200 alerts sent (JSON) |
| `/api/risk` | The 50 highest risk scores (JSON) |
| `/metrics` | Counters in the Prometheus text format |

The analysis publishes a snapshot of its state every two seconds and requests
only read that snapshot back: a slow or hostile client cannot slow the
analysis down, let alone change it.

Metrics, all prefixed `ntwatcher_`: `flows_total`, `datagrams_total`,
`malformed_datagrams_total`, `lost_total`, `rejected_datagrams_total`,
`exporters`, `alerts_raised_total`, `alerts_sent_total`,
`flows_recorded_total`, `risk_max`, `uptime_seconds`.

In `/api/status`, `engine.behavior` shows how far learning has gone:
`hosts_with_own_baseline` counts the hosts already judged on their own
history, and `p_threshold` is the probability under which an observation
becomes an alert at the current size of the network.

## Running as a service

[`examples/ntwatcher.service`](../examples/ntwatcher.service) is a systemd
unit that runs NTWatcher as an unprivileged, dynamically allocated user, with
write access to `/var/lib/ntwatcher` only and no capability. The default port
needs no privilege. The steps are in the comment at its top.
