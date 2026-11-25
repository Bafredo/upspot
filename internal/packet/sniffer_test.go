package packet

import (
	"encoding/binary"
	"net"
	"testing"
)

func buildEthIPv4TCP(srcMAC, dstMAC string, srcIP, dstIP string, ttl uint8, win uint16, syn bool) []byte {
	eth := make([]byte, 14)
	sm, _ := net.ParseMAC(srcMAC)
	dm, _ := net.ParseMAC(dstMAC)
	copy(eth[0:6], dm)
	copy(eth[6:12], sm)
	binary.BigEndian.PutUint16(eth[12:14], 0x0800)

	ip := make([]byte, 20)
	ip[0] = 0x45
	ip[8] = ttl
	ip[9] = 6 // TCP
	copy(ip[12:16], net.ParseIP(srcIP).To4())
	copy(ip[16:20], net.ParseIP(dstIP).To4())

	// TCP header with MSS (4) + NOP (1) + WScale (3) + SACK (2) + EOL (2) = 12 bytes options => dataOffset = 32
	tcp := make([]byte, 32)
	binary.BigEndian.PutUint16(tcp[0:2], 51234)
	binary.BigEndian.PutUint16(tcp[2:4], 443)
	tcp[12] = 8 << 4
	if syn {
		tcp[13] = 0x02
	}
	binary.BigEndian.PutUint16(tcp[14:16], win)
	// Options: MSS=1460, NOP, WScale=7, SACK, EOL
	tcp[20], tcp[21] = 2, 4
	binary.BigEndian.PutUint16(tcp[22:24], 1460)
	tcp[24] = 1
	tcp[25], tcp[26], tcp[27] = 3, 3, 7
	tcp[28], tcp[29] = 4, 2
	tcp[30] = 0

	binary.BigEndian.PutUint16(ip[2:4], uint16(len(ip)+len(tcp)))

	frame := append(eth, ip...)
	frame = append(frame, tcp...)
	return frame
}

func buildEthIPv4DHCP(srcMAC string, hostname, vendor string, prl []byte) []byte {
	eth := make([]byte, 14)
	sm, _ := net.ParseMAC(srcMAC)
	copy(eth[0:6], []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff})
	copy(eth[6:12], sm)
	binary.BigEndian.PutUint16(eth[12:14], 0x0800)

	ip := make([]byte, 20)
	ip[0] = 0x45
	ip[8] = 128
	ip[9] = 17 // UDP
	copy(ip[12:16], net.ParseIP("0.0.0.0").To4())
	copy(ip[16:20], net.ParseIP("255.255.255.255").To4())

	udp := make([]byte, 8)
	binary.BigEndian.PutUint16(udp[0:2], 68)
	binary.BigEndian.PutUint16(udp[2:4], 67)

	dhcp := make([]byte, 240)
	dhcp[0] = 1 // BOOTREQUEST
	dhcp[1] = 1
	dhcp[2] = 6
	copy(dhcp[28:34], sm)
	binary.BigEndian.PutUint32(dhcp[236:240], 0x63825363)

	// Option 12 hostname
	dhcp = append(dhcp, 12, byte(len(hostname)))
	dhcp = append(dhcp, []byte(hostname)...)
	// Option 60 vendor
	dhcp = append(dhcp, 60, byte(len(vendor)))
	dhcp = append(dhcp, []byte(vendor)...)
	// Option 55 PRL
	dhcp = append(dhcp, 55, byte(len(prl)))
	dhcp = append(dhcp, prl...)
	dhcp = append(dhcp, 255)

	binary.BigEndian.PutUint16(udp[4:6], uint16(8+len(dhcp)))
	binary.BigEndian.PutUint16(ip[2:4], uint16(20+8+len(dhcp)))

	frame := append(eth, ip...)
	frame = append(frame, udp...)
	frame = append(frame, dhcp...)
	return frame
}

func TestParseEthernetFrameTCPSYN(t *testing.T) {
	raw := buildEthIPv4TCP("aa:bb:cc:dd:ee:01", "00:11:22:33:44:55", "10.42.0.25", "1.1.1.1", 128, 64240, true)
	obs, ok := ParseEthernetFrame(raw)
	if !ok {
		t.Fatal("expected ParseEthernetFrame to succeed")
	}
	if obs.SrcMAC != "aa:bb:cc:dd:ee:01" || obs.SrcIP != "10.42.0.25" || obs.TTL != 128 {
		t.Fatalf("unexpected obs header: %+v", obs)
	}
	if !obs.IsTCPSYN || obs.TCPWindow != 64240 || obs.TCPMSS != 1460 || obs.TCPWScale != 7 {
		t.Fatalf("unexpected TCP SYN parsed fields: %+v", obs)
	}
	if obs.TCPOptionTags != "M,N,W,S,E" {
		t.Fatalf("got TCPOptionTags %q, want M,N,W,S,E", obs.TCPOptionTags)
	}
}

func TestParseEthernetFrameDHCP(t *testing.T) {
	raw := buildEthIPv4DHCP("aa:bb:cc:dd:ee:02", "workstation-win", "MSFT 5.0", []byte{1, 3, 6, 15, 249})
	obs, ok := ParseEthernetFrame(raw)
	if !ok {
		t.Fatal("expected DHCP frame to parse")
	}
	if !obs.IsDHCP || obs.DHCPHostname != "workstation-win" || obs.DHCPVendor != "MSFT 5.0" {
		t.Fatalf("unexpected DHCP obs: %+v", obs)
	}
	if len(obs.DHCPPRL) != 5 || obs.DHCPPRL[4] != 249 {
		t.Fatalf("unexpected DHCP PRL: %v", obs.DHCPPRL)
	}
}
