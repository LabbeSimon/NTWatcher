# Pointing an exporter at NTWatcher

NTWatcher does not capture packets. It listens on one UDP port (2055 unless you
change it) for the flow records a firewall or router exports: NetFlow v5,
NetFlow v9 and IPFIX are recognised on the same port, from any number of
exporters.

What has been tried so far: [softflowd](https://github.com/irino/softflowd)
1.1.1, in all three formats, by the check in
[`test/interop/softflowd`](../test/interop/softflowd). The device notes further
down are drawn from each vendor's documentation and have not yet been tried on
the device itself by this project. If a step is wrong for your version, an
issue or a pull request is welcome.

## What to ask of the exporter

Whatever the device, five settings decide how much NTWatcher can see.

| Setting | Ask for | Why |
|---|---|---|
| Interface | The inside (LAN) interfaces | Flows must carry the real addresses of your machines, before address translation. Exported from the WAN side, every host looks like the firewall. |
| Active timeout | About 60 seconds | A long connection is then reported every minute while it runs. With a 30-minute timeout, an upload in progress is seen 30 minutes late, as one lump. |
| Sampling | Off | Sampled flows keep their volumes (NTWatcher scales them back) but lose most TCP flags: the scan detector ignores them. |
| Format | IPFIX or NetFlow v9 | NetFlow v5 cannot describe IPv6. |
| Destination | The NTWatcher host, UDP 2055 | Both ends of that path should be on a network you trust: NetFlow has no authentication. |

Two more things help but are not always on offer: TCP flags in the records
(they tell a refused connection from an accepted one), and one record per
direction.

## softflowd on a Linux router

```sh
softflowd -i eth1 -n 192.0.2.10:2055 -v 10 -t maxlife=60
```

`-i` is the inside interface, `-n` the NTWatcher host, `-v 10` selects IPFIX
(`9` and `5` work too), and `-t maxlife=60` is the active timeout. This is the
exporter the interoperability check runs: flows, byte counts, timestamps, TCP,
UDP, ICMP and ICMPv6 all arrive as sent.

## pfSense, with the softflowd package

Install **softflowd** from **System > Packages**, then configure it under
**Services > softflowd**
([Netgate's recipe](https://docs.netgate.com/pfsense/en/latest/recipes/netflow-with-softflowd.html)):

- **Interface**: the LAN interfaces to watch.
- **Host** and **Port**: the NTWatcher host and 2055.
- **NetFlow Version**: 9, or 10 for IPFIX.
- **Max Flows**: the package default is fine for a home or small office.

If the page offers timeout settings, set the maximum flow lifetime to 60
seconds; it is the `maxlife` timeout of the command above.

## pfSense Plus, with Packet Flow Data

pfSense Plus 24.03 and later can export straight from the firewall's state
table, without a package, under **Firewall > Packet Flow Data**
([Netgate's documentation](https://docs.netgate.com/pfsense/en/latest/firewall/pflow.html)).
Add an exporter with the NTWatcher host as destination, port 2055, and
**IPFIX** as the flow protocol; then either enable tracking on all rules by
default, or on the rules that pass your LAN traffic.

An exporter that works from a state table rather than from packets may leave
TCP flags out. NTWatcher then recognises a failed connection attempt by its
shape instead: at most three small packets from a client port, and nothing
else. `ntwgen -no-tcp-flags` produces such traffic if you want to see the
difference. Such an exporter may also describe a connection only once it has
ended, in which case a long upload is reported when it finishes.

## OPNsense

NetFlow export is built in, under **Reporting ‣ NetFlow**
([OPNsense manual](https://docs.opnsense.org/manual/netflow.html)). Choose the
LAN interfaces as listening interfaces, version 9 (version 5 is IPv4 only), and
add the NTWatcher host and port as a destination.

## MikroTik RouterOS

```
/ip/traffic-flow/set enabled=yes interfaces=bridge active-flow-timeout=1m
/ip/traffic-flow/target/add dst-address=192.0.2.10 port=2055 version=9
```

Replace `bridge` with your inside interface. The active timeout is 30 minutes
unless set; one minute is what the first line asks for
([MikroTik manual](https://manual.mikrotik.com/docs/diagnostics-monitoring-and-troubleshooting/traffic-flow/)).

## On the NTWatcher side

Name the exporters you expect, so that nothing else can feed the analysis:

```toml
[listen]
address = ":2055"
exporters = ["192.168.1.1"]
```

If your machines have public IPv6 addresses, add their prefix to what counts as
inside. The default list holds the private IPv4 ranges and the IPv6 local
ranges only; here it is with one more prefix at the end:

```toml
[network]
local = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16",
         "fc00::/7", "fe80::/10", "2001:db8:1234::/48"]
```

If the exporter samples one packet in N without saying so in its records, say
it for it with `sampling = N` under `[listen]`.

## Checking that flows arrive

NTWatcher logs `new exporter 192.168.1.1` when the first datagram of a source
arrives. With the [status interface](REFERENCE.md#status-interface) enabled:

```sh
curl -s http://127.0.0.1:8080/api/status
```

Under `collector`, `flows` should grow. `data_before_template` counts NetFlow
v9 and IPFIX records that arrived before the template describing them: it
grows for a moment after a start, until the exporter repeats its templates,
and then stops. `malformed` and `lost` should stay at zero; `rejected` counts
datagrams from sources outside the `exporters` list.

To look at what was received, turn on [recording](REFERENCE.md#recorded-flows)
and ask:

```sh
ntwatcher query -since 10m -top 10 -by src /var/lib/ntwatcher/flows
```

No exporter at hand? `ntwgen -send 127.0.0.1:2055 -realtime` plays one, with
the traffic of an imaginary network.
