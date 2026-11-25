package packet

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"strings"
	"syscall"
	"time"
)

// Observation captures passive OS/TTL signals extracted from a single client Ethernet frame.
type Observation struct {
	SrcMAC        string
	SrcIP         string
	DstIP         string
	IsIPv6        bool
	TTL           int
	IsTCPSYN      bool
	TCPWindow     int
	TCPMSS        int
	TCPWScale     int
	TCPOptionTags string
	IsDHCP        bool
	DHCPHostname  string
	DHCPVendor    string
	DHCPPRL       []int
	Timestamp     time.Time
}

// ParseEthernetFrame parses raw L2 Ethernet frames for IPv4/IPv6 TTL, TCP SYN options,
// and DHCP client fingerprint options (12, 55, 60) with zero external dependencies.
func ParseEthernetFrame(raw []byte) (Observation, bool) {
	if len(raw) < 14 {
		return Observation{}, false
	}
	srcMAC := net.HardwareAddr(raw[6:12]).String()
	etherType := binary.BigEndian.Uint16(raw[12:14])
	payload := raw[14:]

	// Handle single 802.1Q VLAN tag if present.
	if etherType == 0x8100 && len(payload) >= 4 {
		etherType = binary.BigEndian.Uint16(payload[2:4])
		payload = payload[4:]
	}

	switch etherType {
	case 0x0800:
		return parseIPv4(srcMAC, payload)
	case 0x86DD:
		return parseIPv6(srcMAC, payload)
	default:
		return Observation{}, false
	}
}

func parseIPv4(srcMAC string, pkt []byte) (Observation, bool) {
	if len(pkt) < 20 {
		return Observation{}, false
	}
	version := pkt[0] >> 4
	ihl := int(pkt[0]&0x0F) * 4
	if version != 4 || ihl < 20 || len(pkt) < ihl {
		return Observation{}, false
	}
	totalLen := int(binary.BigEndian.Uint16(pkt[2:4]))
	if totalLen > len(pkt) || totalLen < ihl {
		totalLen = len(pkt)
	}
	ttl := int(pkt[8])
	proto := pkt[9]
	srcIP := net.IP(pkt[12:16]).String()
	dstIP := net.IP(pkt[16:20]).String()

	obs := Observation{
		SrcMAC:    srcMAC,
		SrcIP:     srcIP,
		DstIP:     dstIP,
		TTL:       ttl,
		Timestamp: time.Now(),
	}

	l4 := pkt[ihl:totalLen]
	switch proto {
	case 6: // TCP
		parseTCPSYN(l4, &obs)
	case 17: // UDP
		parseUDPDHCP(l4, &obs)
	}
	return obs, true
}

func parseIPv6(srcMAC string, pkt []byte) (Observation, bool) {
	if len(pkt) < 40 || (pkt[0]>>4) != 6 {
		return Observation{}, false
	}
	nextHdr := pkt[6]
	hopLimit := int(pkt[7])
	srcIP := net.IP(pkt[8:24]).String()
	dstIP := net.IP(pkt[24:40]).String()

	obs := Observation{
		SrcMAC:    srcMAC,
		SrcIP:     srcIP,
		DstIP:     dstIP,
		IsIPv6:    true,
		TTL:       hopLimit,
		Timestamp: time.Now(),
	}
	if nextHdr == 6 && len(pkt) >= 40 {
		parseTCPSYN(pkt[40:], &obs)
	}
	return obs, true
}

func parseTCPSYN(tcp []byte, obs *Observation) {
	if len(tcp) < 20 {
		return
	}
	flags := tcp[13]
	isSYN := (flags&0x02) != 0 && (flags&0x10) == 0
	if !isSYN {
		return
	}
	dataOffset := int(tcp[12]>>4) * 4
	if dataOffset < 20 || dataOffset > len(tcp) {
		dataOffset = 20
	}
	obs.IsTCPSYN = true
	obs.TCPWindow = int(binary.BigEndian.Uint16(tcp[14:16]))

	opts := tcp[20:dataOffset]
	var tags []string
	for i := 0; i < len(opts); {
		kind := opts[i]
		if kind == 0 { // EOL
			tags = append(tags, "E")
			break
		}
		if kind == 1 { // NOP
			tags = append(tags, "N")
			i++
			continue
		}
		if i+1 >= len(opts) {
			break
		}
		optLen := int(opts[i+1])
		if optLen < 2 || i+optLen > len(opts) {
			break
		}
		switch kind {
		case 2: // MSS
			tags = append(tags, "M")
			if optLen == 4 {
				obs.TCPMSS = int(binary.BigEndian.Uint16(opts[i+2 : i+4]))
			}
		case 3: // Window Scale
			tags = append(tags, "W")
			if optLen == 3 {
				obs.TCPWScale = int(opts[i+2])
			}
		case 4: // SACK permitted
			tags = append(tags, "S")
		case 8: // Timestamps
			tags = append(tags, "T")
		default:
			tags = append(tags, fmt.Sprintf("%d", kind))
		}
		i += optLen
	}
	obs.TCPOptionTags = strings.Join(tags, ",")
}

func parseUDPDHCP(udp []byte, obs *Observation) {
	if len(udp) < 8 {
		return
	}
	srcPort := binary.BigEndian.Uint16(udp[0:2])
	dstPort := binary.BigEndian.Uint16(udp[2:4])
	if srcPort != 68 || dstPort != 67 {
		return
	}
	dhcp := udp[8:]
	// BOOTP header (236 bytes) + magic cookie 0x63825363 (4 bytes)
	if len(dhcp) < 240 || dhcp[0] != 1 { // op == BOOTREQUEST
		return
	}
	if binary.BigEndian.Uint32(dhcp[236:240]) != 0x63825363 {
		return
	}
	obs.IsDHCP = true
	// Client MAC in chaddr (bytes 28..34)
	if dhcp[1] == 1 && dhcp[2] == 6 {
		obs.SrcMAC = net.HardwareAddr(dhcp[28:34]).String()
	}

	opts := dhcp[240:]
	for i := 0; i < len(opts); {
		code := opts[i]
		if code == 255 {
			break
		}
		if code == 0 {
			i++
			continue
		}
		if i+1 >= len(opts) {
			break
		}
		l := int(opts[i+1])
		if i+2+l > len(opts) {
			break
		}
		val := opts[i+2 : i+2+l]
		switch code {
		case 12: // Hostname
			obs.DHCPHostname = strings.TrimSpace(string(val))
		case 55: // Parameter Request List
			prl := make([]int, len(val))
			for j, b := range val {
				prl[j] = int(b)
			}
			obs.DHCPPRL = prl
		case 60: // Vendor Class Identifier
			obs.DHCPVendor = strings.TrimSpace(string(val))
		}
		i += 2 + l
	}
}

// Sniffer passively observes frames on the hotspot interface using AF_PACKET.
type Sniffer struct {
	ifaceName string
	onObs     func(Observation)
}

// NewSniffer creates a raw packet sniffer bound to ifaceName.
func NewSniffer(ifaceName string, onObs func(Observation)) *Sniffer {
	return &Sniffer{
		ifaceName: ifaceName,
		onObs:     onObs,
	}
}

// Start opens a raw AF_PACKET socket on the hotspot interface and emits observations
// until ctx is cancelled. Requires CAP_NET_RAW / root.
func (s *Sniffer) Start(ctx context.Context) error {
	iface, err := net.InterfaceByName(s.ifaceName)
	if err != nil {
		return fmt.Errorf("lookup interface %s: %w", s.ifaceName, err)
	}

	// ETH_P_ALL in network byte order = htons(0x0003)
	proto := int(htons(0x0003))
	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_RAW, proto)
	if err != nil {
		return fmt.Errorf("open AF_PACKET socket on %s: %w", s.ifaceName, err)
	}
	defer syscall.Close(fd)

	addr := &syscall.SockaddrLinklayer{
		Protocol: uint16(proto),
		Ifindex:  iface.Index,
	}
	if err := syscall.Bind(fd, addr); err != nil {
		return fmt.Errorf("bind AF_PACKET on %s: %w", s.ifaceName, err)
	}

	// Use short receive timeout so ctx cancellation exits promptly.
	tv := syscall.Timeval{Sec: 0, Usec: 500_000}
	_ = syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv)

	localMAC := strings.ToLower(iface.HardwareAddr.String())
	buf := make([]byte, 2048)

	for {
		if ctx.Err() != nil {
			return nil
		}
		n, sa, err := syscall.Recvfrom(fd, buf, 0)
		if err != nil {
			if err == syscall.EAGAIN || err == syscall.EWOULDBLOCK || err == syscall.EINTR {
				continue
			}
			if ctx.Err() != nil {
				return nil
			}
			return fmt.Errorf("recvfrom %s: %w", s.ifaceName, err)
		}
		// Only inspect incoming packets from hotspot clients (PACKET_OUTGOING == 4).
		if ll, ok := sa.(*syscall.SockaddrLinklayer); ok && ll.Pkttype == 4 {
			continue
		}
		obs, ok := ParseEthernetFrame(buf[:n])
		if !ok {
			continue
		}
		if localMAC != "" && strings.EqualFold(obs.SrcMAC, localMAC) {
			continue
		}
		if s.onObs != nil {
			s.onObs(obs)
		}
	}
}

func htons(v uint16) uint16 {
	return (v<<8)&0xff00 | v>>8
}
