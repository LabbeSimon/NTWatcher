#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
#
# Checks that NTWatcher reads what softflowd exports, in NetFlow v5, NetFlow v9
# and IPFIX: every flow softflowd says it exported must arrive, none may be
# unreadable, and a transfer of known size must come out with that size.
# Meant to run in the container described by the Dockerfile next to this file.
set -eu

NTW=${NTWATCHER:-ntwatcher}
work=$(mktemp -d)
fail() { echo "FAIL: $*"; exit 1; }

# Something to talk to: a web server holding a 1 MB file.
mkdir -p "$work/www"
head -c 1000000 /dev/urandom > "$work/www/blob"
busybox httpd -f -p 127.0.0.1:8000 -h "$work/www" &
httpd=$!
trap 'kill $httpd 2>/dev/null || true' EXIT

for version in 5 9 10; do
	dir="$work/v$version"
	mkdir -p "$dir"
	cat > "$dir/ntwatcher.toml" <<CONF
[listen]
address = "127.0.0.1:2055"
[record]
dir = "$dir/flows"
warm_start = "0s"
[status]
address = "127.0.0.1:8079"
CONF
	"$NTW" run -c "$dir/ntwatcher.toml" > "$dir/ntwatcher.log" 2>&1 &
	ntw=$!
	softflowd -i lo -n 127.0.0.1:2055 -v "$version" -d -c "$dir/ctl" -p "$dir/pid" "not udp port 2055" > "$dir/softflowd.log" 2>&1 &
	sfd=$!
	sleep 2

	# Traffic: five downloads of the file, a UDP datagram nobody listens to, pings over IPv4 and IPv6.
	for i in 1 2 3 4 5; do curl -s -o /dev/null http://127.0.0.1:8000/blob; done
	echo hello | nc -u -w 1 127.0.0.1 9999 || true
	ping -q -c 3 127.0.0.1 > /dev/null
	ping -q -c 3 ::1 > /dev/null
	# softflowd reads the kernel capture buffer one full block at a time: on an otherwise silent interface the
	# packets above would wait there forever. A burst of pings to another address pushes them through.
	ping -q -f -c 4000 127.0.0.2 > /dev/null
	sleep 1

	softflowctl -c "$dir/ctl" expire-all > /dev/null
	sleep 2
	softflowctl -c "$dir/ctl" statistics > "$dir/stats.txt"
	exported=$(sed -n 's/^Flows exported: \([0-9]*\).*/\1/p' "$dir/stats.txt")
	status=$(curl -s http://127.0.0.1:8079/api/status)
	softflowctl -c "$dir/ctl" shutdown > /dev/null 2>&1 || kill $sfd
	kill -TERM $ntw
	wait $ntw || true

	num() { echo "$status" | sed -n "s/.*\"$1\": \([0-9]*\).*/\1/p" | head -1; }
	received=$(num flows)
	[ -n "$exported" ] && [ "$exported" -gt 0 ] || { cat "$dir/stats.txt" "$dir/softflowd.log"; fail "v$version: softflowd exported nothing"; }
	[ "$received" = "$exported" ] || { cat "$dir/ntwatcher.log"; fail "v$version: softflowd exported $exported flows, NTWatcher received $received"; }
	[ "$(num malformed)" = 0 ] || fail "v$version: $(num malformed) unreadable datagrams"
	[ "$(num lost)" = 0 ] || fail "v$version: sequence numbers show $(num lost) lost"

	# The five downloads, seen from the server side: 5 MB and their HTTP headers.
	bytes=$("$NTW" query -proto tcp -sport 8000 -top 1 -by src -json "$dir/flows" | sed -n 's/.*"bytes":\([0-9]*\).*/\1/p')
	[ -n "$bytes" ] && [ "$bytes" -ge 5000000 ] && [ "$bytes" -le 5300000 ] || fail "v$version: the downloads add up to ${bytes:-nothing} bytes, expected about 5 MB"
	# Flow times must land today, not at the epoch nor in the far future.
	start=$("$NTW" query -proto tcp -sport 8000 -limit 1 -json "$dir/flows" | sed -n 's/.*"start":"\([0-9-]*\)T.*/\1/p')
	[ "$start" = "$(date -u +%Y-%m-%d)" ] || fail "v$version: a flow starts on $start"
	pings=$("$NTW" query -proto icmp -host 127.0.0.1 -json "$dir/flows" | grep -c '"dst":"127.0.0.1"') || true
	[ "$pings" -ge 1 ] || fail "v$version: the pings to 127.0.0.1 are missing"
	"$NTW" query -proto udp -dport 9999 -json "$dir/flows" | grep -q '"packets":1,' || fail "v$version: the UDP datagram is missing"
	seen="TCP, UDP, ICMP"
	if [ "$version" != 5 ]; then # NetFlow v5 cannot carry IPv6
		"$NTW" query -proto icmpv6 -host ::1 -json "$dir/flows" | grep -q '"src":"::1"' || fail "v$version: the IPv6 pings are missing"
		seen="$seen, ICMPv6"
	fi
	echo "ok: v$version, $received flows received out of $exported exported, $bytes bytes downloaded, $seen flows as expected"
done
echo "softflowd interoperability: all good"
