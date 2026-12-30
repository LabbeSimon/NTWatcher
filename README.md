# NTWatcher

[![Licence](https://img.shields.io/badge/licence-Apache--2.0-blue)](LICENSE)
[![Go](https://img.shields.io/badge/go-1.24%2B-00ADD8)](#build)
[![Dependencies](https://img.shields.io/badge/dependencies-none-brightgreen)](THIRD_PARTY.md)
[![Network](https://img.shields.io/badge/network-read--only-brightgreen)](#read-only-by-construction)
[![Telemetry](https://img.shields.io/badge/telemetry-none-brightgreen)](#read-only-by-construction)

A network watcher that only watches.

Your firewall already knows every conversation on your network, and can export
them as flow records. NTWatcher listens to that export, learns what is normal
for each machine, and tells you when something is not: a host that starts
scanning, a workstation sending out a hundred times what it ever sent, a
device calling the same server every five minutes, an exporter gone quiet.

It leaves pfSense, OPNsense or your router to do their job. It blocks nothing,
changes nothing, and sends nothing to the network it observes. No agent on the
hosts, no port mirroring, no packet capture, no cloud: one static binary fed
with NetFlow v5, NetFlow v9 or IPFIX.

And no threshold to tune. Each detector computes how improbable an observation
is under a model of normal traffic; the only setting is how many false alarms
a day you accept.

**Status: early.** Version 0.1 has been measured on simulated networks and
against a real exporter (softflowd) in a test container. It has not yet spent
weeks on a production network.

## What it notices

| Detector | What it reports | How it decides |
|---|---|---|
| `scan` | A host knocking on doors that do not open: address sweeps, port scans | Sequential test on the outcome of each first connection (threshold random walk, CUSUM) |
| `behavior` | A host far outside its own habits: bytes sent out, flows opened, hosts contacted, flows received, by volume or by duration | Extreme-value model of each host's bursts, calibrated on the whole network |
| `beacon` | A host meeting an outside server at regular intervals | Exact test on the gaps between contacts, and Fisher's test on their spectrum |
| `entropy` | A change in the mix of the whole network, such as a flood from a thousand sources | Entropy of addresses and ports, window by window |
| `silence` | An exporter that stops sending: NTWatcher is blind and says so | Model of each exporter's own rhythm |

Every alert carries its surprise in bits (20 bits is one chance in a million)
and feeds a risk score per host. The models, their sources in the literature
and their limits are in [docs/MATH.md](docs/MATH.md).

## Try it in two minutes

`ntwgen` invents the traffic of a small network, four days of it, and hides
nine attacks in the last one. `ntwatcher replay` then reads it as if it had
been there. Nothing touches a real network.

```sh
CGO_ENABLED=0 go build -o bin/ ./cmd/...
bin/ntwgen -demo -end 2026-11-06T00:00:00Z -o demo.ntwf
bin/ntwatcher replay demo.ntwf
```

A few of the lines it prints:

```
2026-11-05T02:30:00Z [medium] beacon 192.168.1.14 → 203.0.113.66:443/tcp: contacts this server every 5 min (jitter 5%), 20 times over 87 min; 1 local host(s) use this service (21 bits)
2026-11-05T10:00:22Z [medium] scan 192.168.1.10: horizontal scan: 9 of 10 new TCP connections failed, about 9 hosts probed on tcp/23 (16 bits)
2026-11-05T11:00:56Z [high] scan 192.168.1.11: vertical scan: 900 of 909 new TCP connections failed, about 898 ports probed on 203.0.113.10 (1000 bits)
2026-11-05T13:17:00Z [low] behavior 192.168.1.19 → 203.0.113.99: has been uploading to the outside above its usual rate for 16 min (408.8 MB so far); such bursts rarely last more than 3 min, all of it went to 203.0.113.99 (judged against its own history) (14 bits)
2026-11-05T14:02:00Z [medium] behavior 192.168.1.16 → 203.0.113.99: uploaded 187.0 MB to the outside in 60 s; its bursts rarely exceed 54.8 kB, all of it went to 203.0.113.99 (judged against its own history) (18 bits)
2026-11-05T16:01:00Z [high] entropy network: traffic mix changed over 8023 flows: entropy of destination addresses fell to 0.11 (usual bound 0.83, top value 192.168.1.18 with 94% of flows); entropy of destination ports fell to 0.08 (usual bound 0.77, top value 443 with 96% of flows) (57 bits)
2026-11-05T18:06:00Z [medium] behavior 192.168.1.15 → 203.0.113.99: uploaded 9.4 GB to the outside in 5 min; its bursts rarely exceed 34.9 MB, all of it went to 203.0.113.99 (judged against its own history) (14 bits)
2026-11-05T20:03:00Z [high] silence 192.168.1.1: no flow received from this exporter for 3 min (its silences rarely exceed 3 s): NTWatcher is blind on that side (25 bits)

1304033 flows from 2026-11-02T00:00:09Z to 2026-11-06T00:05:35Z (4.0 days) analysed in 803ms
alerts: 7 high, 16 medium, 3 low, 1 info
highest risk at the end:  network (51)  192.168.1.11 (36)  192.168.1.10 (24)  192.168.1.1 (16)  192.168.1.18 (12)
```

Of the 27 alerts, 22 belong to the nine attacks. The other five are worth
knowing, because a real network will produce their like: three connected
devices whose keep-alive to their vendor's cloud is as regular as a beacon
(reported once each), one low alert on the second day while baselines were
still settling, and one device that sent 26 MB when it had never sent more
than 68 kB at a time.

The alert about 192.168.1.19 says where the data went. The recorded flows say
the rest:

```
$ bin/ntwatcher query -host 192.168.1.19 -since "2026-11-05 13:00" -until "2026-11-05 15:00" -top 3 -by dst,service demo.ntwf
DST           SERVICE  BYTES     PACKETS  FLOWS  % OF BYTES
203.0.113.99  443/tcp  3.0 GB    2109513  119    89.8
192.168.1.19  443/tcp  149.4 MB  1157752  521    4.4
198.18.0.1    443/tcp  81.6 MB   73008    225    2.4
```

## Run it on your network

1. **Point your firewall's flow export** at the machine running NTWatcher, UDP
   port 2055. [docs/EXPORTERS.md](docs/EXPORTERS.md) has the settings that
   matter and notes for pfSense, OPNsense, MikroTik and softflowd.
2. **Start it.** Without a configuration it listens on 2055 and prints alerts:

   ```sh
   bin/ntwatcher run
   ```

3. **Make it yours** with a configuration file.
   [examples/ntwatcher.toml](examples/ntwatcher.toml) lists every setting with
   its default: where alerts go (file, webhook for Discord or Slack, syslog),
   which exporters are accepted, where flows are recorded.

   ```sh
   bin/ntwatcher check -c ntwatcher.toml
   bin/ntwatcher run -c ntwatcher.toml
   ```

Then give it time. A scan is reported from the first minute, but habits have
to be learned: each host is judged against the others for two days, and against
its own history after that. A few low alerts in the first days are baselines
settling. What you recognise and do not want to hear about again goes into one
line of `ignore`.

[docs/REFERENCE.md](docs/REFERENCE.md) covers the commands, the alert format,
the outputs, the recorded flows, the status interface and a systemd unit.

## What was measured

All of this comes from the simulator in this repository, whose traffic model
was written for the purpose: daily rhythm, heavy-tailed transfers, phones,
connected devices, a nightly backup. It is a fair test of the mathematics and
no substitute for a real network.

Nine attacks on the last of four days, on 12 random networks of 25 hosts:

| Attack | Seen | Median delay | Worst |
|---|---|---|---|
| Beacon every 5 minutes, 20 % jitter | 12/12 | 90 min | 95 min |
| Address sweep, 500 hosts on tcp/23 | 12/12 | 0.4 min | 0.4 min |
| Port scan, 1000 ports of one host | 12/12 | 0.3 min | 0.3 min |
| UDP sweep, 3000 hosts | 12/12 | 1 min | 1 min |
| Slow exfiltration, 3 GB over 2 hours | 12/12 | 15 min | 22 min |
| Exfiltration from a connected device, 2 GB in 10 minutes | 12/12 | 2 min | 2 min |
| SYN flood on a local host | 12/12 | 1 min | 1 min |
| Exporter silent for 20 minutes | 12/12 | 3 min | 3 min |
| Bulk exfiltration from a workstation, 20 GB in 10 minutes | 12/12 | 5 min | 11 min |

With ten days of history instead of four, on 8 networks, all are seen again,
and the bulk exfiltration within 3 minutes.

On simulated networks without any attack, and for the default budget of one
false alarm a day:

| Network | Alerts a day |
|---|---|
| 25 hosts, 4 days | 0.44 |
| 25 hosts, 10 days | 0.59 |
| 200 hosts, 10 days | 1.3 |

None was above medium. Two things come on top, and are not counted here
because they are real: the regular keep-alives of connected devices, each
reported once when discovered and then once a week until an ignore rule covers
it, and the nightly backup, reported about once before it becomes a habit.
Reproduce the first table with:

```sh
NTW_STUDY=12 go test ./internal/detect -run TestPowerStudy -v
```

On the test machine a replay processes about 1.5 million flows a second on one
core. Peak memory was 35 MB for the 25-host demo and 105 MB for 200 simulated
hosts; it grows with the number of active hosts.

Against a real exporter: softflowd 1.1.1 sending NetFlow v5, NetFlow v9 and
IPFIX, every exported flow received, none unreadable, byte counts and
timestamps right. The check is in
[test/interop/softflowd](test/interop/softflowd).

## Read-only, by construction

- **One listening socket.** NTWatcher opens one UDP socket and only reads from
  it. It never answers an exporter, queries a device, or probes a host.
- **No capture, no privilege.** No raw socket, no promiscuous mode. The default
  port needs no privilege, and the example service runs as an unprivileged
  user with no capability.
- **Outbound connections are the ones you configure**: a webhook, a syslog
  server. There is no update check, no telemetry, no name lookup of the
  addresses it sees.
- **The status interface is off by default**, and when enabled answers GET and
  HEAD only, from a snapshot the analysis publishes.
- **The code that can emit NetFlow** exists for the tests and for `ntwgen`, a
  separate program. It is not linked into `ntwatcher`.

## What it does not do

- It reads flows, not packets: no payload, no host names, no TLS fingerprint.
- It sees what the exporter sees. Traffic between two machines on the same
  switch never crosses the firewall and is invisible.
- It does not block or quarantine. Acting on an alert is your firewall's job,
  or yours.
- It has no web interface: alerts go to your tools, and the status interface
  is JSON.
- Its memory of the network lives in the recorded flows. With recording on, a
  restart replays the last three days and resumes; with recording off, it
  learns again from nothing.
- The daily rhythm of a host is followed; a weekly one is not modelled.
  Something that happens once a week is learned as a habit, after being
  reported the first times.
- It was built with home labs and small networks in mind; large networks are
  untried.

## Build

```sh
git clone https://github.com/LabbeSimon/NTWatcher.git
cd NTWatcher
CGO_ENABLED=0 go build -o bin/ ./cmd/...
go test ./...
```

Go 1.24 or later, nothing else: there is no dependency outside the standard
library, and with `CGO_ENABLED=0` the two binaries are static and can be copied
to any Linux of the same architecture. Development and tests are done on Linux
(amd64). The code also compiles for Linux on ARM, FreeBSD, OpenBSD, macOS and
Windows, where it has not been run yet.

## Documentation

| Page | What's in it |
|---|---|
| [docs/EXPORTERS.md](docs/EXPORTERS.md) | What to ask of an exporter; pfSense, OPNsense, MikroTik, softflowd |
| [docs/REFERENCE.md](docs/REFERENCE.md) | Commands, configuration, alert format, outputs, recorded flows, status interface, service |
| [docs/MATH.md](docs/MATH.md) | The models, where they come from, what is exact and what is approximate |
| [examples/ntwatcher.toml](examples/ntwatcher.toml) | Every setting, with its default |
| [THIRD_PARTY.md](THIRD_PARTY.md) | What a build and the tests rely on |

## Where the ideas come from

[ntopng](https://github.com/ntop/ntopng) showed how readable a network becomes
once every host has a profile and a score.
[SiLK](https://tools.netsa.cert.org/silk/) showed that keeping flows compact
and asking them questions from a command line goes a long way; `ntwatcher
query` is a small tribute. The risk score per host also owes to
behaviour-analytics products, Preempt among them. NTWatcher is not affiliated
with any of these projects and shares no code with them.

## About this project

NTWatcher was imagined and directed by Simon Labbé. Its code, tests and
documentation were written by Claude Mythos 5.2, an AI model made by
Anthropic. The figures quoted here come from running the code, not from
expectation; where something has not been tried, the text says so. Correct
anything that does not match what you observe.

## Licence

Apache-2.0, see [LICENSE](LICENSE) and [NOTICE](NOTICE).
