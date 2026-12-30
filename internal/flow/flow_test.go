// SPDX-License-Identifier: Apache-2.0

package flow

import (
	"net/netip"
	"testing"
)

func TestConnectionOutcome(t *testing.T) {
	cases := []struct {
		name          string
		r             Record
		failed, fresh bool
	}{
		{"SYN sans réponse", Record{Proto: ProtoTCP, TCPFlags: SYN, SrcPort: 50000, DstPort: 23, Packets: 2, Bytes: 120}, true, false},
		{"connexion aboutie, côté client", Record{Proto: ProtoTCP, TCPFlags: SYN | ACK | PSH | FIN, SrcPort: 50000, DstPort: 443, Packets: 12, Bytes: 3000}, false, true},
		{"connexion aboutie, côté serveur", Record{Proto: ProtoTCP, TCPFlags: SYN | ACK | PSH | FIN, SrcPort: 443, DstPort: 50000, Packets: 10, Bytes: 9000}, false, false},
		{"refus du serveur", Record{Proto: ProtoTCP, TCPFlags: RST | ACK, SrcPort: 23, DstPort: 50000, Packets: 1, Bytes: 40}, false, false},
		{"suite d'une longue connexion", Record{Proto: ProtoTCP, TCPFlags: ACK | PSH, SrcPort: 50000, DstPort: 443, Packets: 90, Bytes: 70000}, false, false},
		{"sans drapeaux : sonde", Record{Proto: ProtoTCP, SrcPort: 50000, DstPort: 23, Packets: 1, Bytes: 60}, true, false},
		{"sans drapeaux : échange", Record{Proto: ProtoTCP, SrcPort: 50000, DstPort: 443, Packets: 9, Bytes: 2100}, false, true},
		{"sans drapeaux : refus du serveur", Record{Proto: ProtoTCP, SrcPort: 23, DstPort: 50000, Packets: 1, Bytes: 40}, false, false},
		{"échantillonné", Record{Proto: ProtoTCP, TCPFlags: SYN, SrcPort: 50000, DstPort: 23, Packets: 1, Bytes: 60, Sampled: true}, false, false},
		{"UDP", Record{Proto: ProtoUDP, SrcPort: 50000, DstPort: 53, Packets: 1, Bytes: 70}, false, false},
	}
	for _, c := range cases {
		if got := c.r.FailedAttempt(); got != c.failed {
			t.Errorf("%s: FailedAttempt = %v", c.name, got)
		}
		if got := c.r.NewConnection(); got != c.fresh {
			t.Errorf("%s: NewConnection = %v", c.name, got)
		}
	}
}

func TestNets(t *testing.T) {
	n, err := ParseNets(append([]string{"203.0.113.7"}, DefaultLocal...))
	if err != nil {
		t.Fatal(err)
	}
	for addr, want := range map[string]bool{
		"192.168.1.20": true, "10.200.3.4": true, "172.31.255.1": true, "172.32.0.1": false,
		"8.8.8.8": false, "203.0.113.7": true, "203.0.113.8": false, "fd00::1": true, "2001:db8::1": false,
	} {
		if got := n.Contains(netip.MustParseAddr(addr)); got != want {
			t.Errorf("Contains(%s) = %v", addr, got)
		}
	}
	if _, err := ParseNets([]string{"not-a-network"}); err == nil {
		t.Error("garbage accepted")
	}
	if Unicast(netip.MustParseAddr("224.0.0.251")) || Unicast(netip.MustParseAddr("255.255.255.255")) || !Unicast(netip.MustParseAddr("192.168.1.1")) {
		t.Error("Unicast")
	}
}
