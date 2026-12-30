// SPDX-License-Identifier: Apache-2.0

// Package flow définit l'enregistrement de flux commun à tout NTWatcher : ce que les décodeurs produisent, ce que
// les détecteurs lisent, ce que le magasin conserve.
package flow

import (
	"fmt"
	"net/netip"
)

// Drapeaux TCP. Un flux porte le OU des drapeaux de tous ses paquets.
const (
	FIN uint8 = 0x01
	SYN uint8 = 0x02
	RST uint8 = 0x04
	PSH uint8 = 0x08
	ACK uint8 = 0x10
	URG uint8 = 0x20
)

// Numéros de protocole IP utiles.
const (
	ProtoICMP   uint8 = 1
	ProtoTCP    uint8 = 6
	ProtoUDP    uint8 = 17
	ProtoICMPv6 uint8 = 58
)

// Record est un flux unidirectionnel, tel qu'un exportateur NetFlow ou IPFIX le décrit.
//
// Trois horloges cohabitent. Start et End viennent de l'exportateur (premier et dernier paquet du flux) et ne
// servent qu'en valeur relative : durées, écarts entre connexions. Seen est l'instant où NTWatcher a reçu le flux :
// c'est la seule horloge qui avance toujours dans le même sens, celle qui découpe les fenêtres d'analyse.
type Record struct {
	Seen  int64 // réception, en ms depuis l'époque Unix
	Start int64 // premier paquet, en ms depuis l'époque Unix
	End   int64 // dernier paquet, en ms depuis l'époque Unix

	Src, Dst         netip.Addr
	SrcPort, DstPort uint16
	Proto            uint8
	TCPFlags         uint8
	Tos              uint8

	Packets, Bytes uint64
	InIf, OutIf    uint32

	Exporter netip.Addr
	// Sampled : les compteurs viennent d'un échantillonnage et ont été multipliés par son taux. Les drapeaux TCP
	// d'un tel flux sont incomplets, donc inutilisables pour juger du sort d'une connexion.
	Sampled bool
}

// DurationMs renvoie la durée du flux en millisecondes (jamais négative).
func (r *Record) DurationMs() int64 {
	if r.End > r.Start {
		return r.End - r.Start
	}
	return 0
}

// ClientSide dit si l'émetteur du flux ressemble au client de l'échange, d'après les ports : le service écoute
// sur le port bas, le client part d'un port éphémère. À ports égaux (NTP, IKE, WireGuard), les deux sens se valent
// et la réponse est oui.
func (r *Record) ClientSide() bool {
	if r.Proto != ProtoTCP && r.Proto != ProtoUDP {
		return true
	}
	sp, dp := r.SrcPort, r.DstPort
	switch {
	case dp < 1024 && sp >= 1024:
		return true
	case sp < 1024 && dp >= 1024:
		return false
	}
	return sp >= dp
}

// tinyPacket est la taille en dessous de laquelle un paquet TCP ne porte aucune donnée : SYN avec options en IPv6.
const tinyPacket = 80

// FailedAttempt dit si le flux est une tentative de connexion TCP restée sans suite.
//
// Avec les drapeaux, le critère est exact : le client n'a émis que des SYN, il n'a donc jamais reçu de SYN-ACK à
// acquitter. Certains exportateurs ne donnent pas les drapeaux (pflow, qui lit la table d'états de pf) : on retient
// alors la sonde sans charge utile, trois paquets au plus, partie d'un port de client.
func (r *Record) FailedAttempt() bool {
	if r.Proto != ProtoTCP || r.Sampled {
		return false
	}
	if r.TCPFlags != 0 {
		return r.TCPFlags&SYN != 0 && r.TCPFlags&ACK == 0
	}
	return r.Packets > 0 && r.Packets <= 3 && r.Bytes <= r.Packets*tinyPacket && r.ClientSide()
}

// NewConnection dit si le flux est le début d'une connexion TCP aboutie, vue du côté du client.
func (r *Record) NewConnection() bool {
	if r.Proto != ProtoTCP || r.Sampled {
		return false
	}
	if r.TCPFlags != 0 {
		return r.TCPFlags&(SYN|ACK) == SYN|ACK && r.ClientSide()
	}
	return r.Packets > 0 && !(r.Packets <= 3 && r.Bytes <= r.Packets*tinyPacket) && r.ClientSide()
}

// ProtoName donne le nom usuel d'un protocole IP, ou son numéro.
func ProtoName(p uint8) string {
	switch p {
	case ProtoICMP:
		return "icmp"
	case ProtoTCP:
		return "tcp"
	case ProtoUDP:
		return "udp"
	case ProtoICMPv6:
		return "icmp6"
	case 47:
		return "gre"
	case 50:
		return "esp"
	}
	return fmt.Sprintf("ip/%d", p)
}

// Nets est une liste de réseaux, typiquement « ce qui est chez nous ».
type Nets []netip.Prefix

// DefaultLocal : adresses privées (RFC 1918), lien local et adresses locales uniques IPv6.
var DefaultLocal = []string{
	"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "fc00::/7", "fe80::/10",
}

// ParseNets lit une liste de préfixes ; une adresse seule vaut un préfixe d'un hôte.
func ParseNets(list []string) (Nets, error) {
	out := make(Nets, 0, len(list))
	for _, s := range list {
		if p, err := netip.ParsePrefix(s); err == nil {
			out = append(out, p.Masked())
			continue
		}
		a, err := netip.ParseAddr(s)
		if err != nil {
			return nil, fmt.Errorf("invalid network %q", s)
		}
		out = append(out, netip.PrefixFrom(a, a.BitLen()))
	}
	return out, nil
}

// Contains dit si l'adresse appartient à l'un des réseaux.
func (n Nets) Contains(a netip.Addr) bool {
	for _, p := range n {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

var broadcast4 = netip.AddrFrom4([4]byte{255, 255, 255, 255})

// Unicast dit si l'adresse désigne une machine précise : ni multidiffusion, ni diffusion, ni adresse nulle.
func Unicast(a netip.Addr) bool {
	return a.IsValid() && !a.IsMulticast() && !a.IsUnspecified() && a != broadcast4
}
