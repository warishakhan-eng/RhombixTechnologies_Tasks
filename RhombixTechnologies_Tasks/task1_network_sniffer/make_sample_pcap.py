"""Generates sample_capture.pcap (synthetic packets) so the sniffer can be demoed
without admin rights or a live network:  python3 sniffer.py -r sample_capture.pcap"""
from scapy.all import ARP, DNS, DNSQR, DNSRR, ICMP, IP, IPv6, TCP, UDP, Ether, Raw, wrpcap
from scapy.layers.inet6 import IPv6ExtHdrDestOpt, ICMPv6EchoRequest, ICMPv6EchoReply, ICMPv6ND_NS

M1, M2 = "aa:bb:cc:11:22:33", "dd:ee:ff:44:55:66"
pk = [
    Ether(src=M1, dst="ff:ff:ff:ff:ff:ff") / ARP(op=1, psrc="192.168.1.10", pdst="192.168.1.1", hwsrc=M1),
    Ether(src=M1, dst=M2) / IP(src="192.168.1.10", dst="8.8.8.8") / UDP(sport=51000, dport=53) / DNS(rd=1, qd=DNSQR(qname="example.com")),
    Ether(src=M2, dst=M1) / IP(src="8.8.8.8", dst="192.168.1.10") / UDP(sport=53, dport=51000) / DNS(qr=1, ancount=1, qd=DNSQR(qname="example.com"), an=DNSRR(rrname="example.com", rdata="93.184.216.34")),
    Ether(src=M1, dst=M2) / IP(src="192.168.1.10", dst="93.184.216.34") / TCP(sport=52000, dport=80, flags="S", seq=100),
    Ether(src=M2, dst=M1) / IP(src="93.184.216.34", dst="192.168.1.10") / TCP(sport=80, dport=52000, flags="SA", seq=500, ack=101),
    Ether(src=M1, dst=M2) / IP(src="192.168.1.10", dst="93.184.216.34") / TCP(sport=52000, dport=80, flags="PA", seq=101, ack=501) / Raw(b"GET /index.html HTTP/1.1\r\nHost: example.com\r\nUser-Agent: demo\r\n\r\n"),
    Ether(src=M1, dst=M2) / IP(src="192.168.1.10", dst="142.250.0.1") / TCP(sport=52100, dport=443, flags="S"),
    Ether(src=M1, dst=M2) / IP(src="192.168.1.10", dst="8.8.4.4") / ICMP(type=8),
    Ether(src=M2, dst=M1) / IP(src="8.8.4.4", dst="192.168.1.10") / ICMP(type=0),
    # HTTP request carrying sensitive headers (hidden by default in the sniffer)
    Ether(src=M1, dst=M2) / IP(src="192.168.1.10", dst="93.184.216.34") / TCP(sport=52001, dport=80, flags="PA") / Raw(b"GET /login HTTP/1.1\r\nHost: example.com\r\nCookie: session=abc123\r\nAuthorization: Bearer secret\r\n\r\n"),
    # IPv6 ICMPv6: ping + neighbor discovery
    Ether(src=M1, dst=M2) / IPv6(src="fe80::1", dst="fe80::2") / ICMPv6EchoRequest(),
    Ether(src=M2, dst=M1) / IPv6(src="fe80::2", dst="fe80::1") / ICMPv6EchoReply(),
    Ether(src=M1, dst="33:33:ff:00:00:02") / IPv6(src="fe80::1", dst="ff02::1:ff00:2") / ICMPv6ND_NS(tgt="fe80::2"),
    # ICMPv6 behind an IPv6 extension header (next-header is NOT 58 in the IPv6 header)
    Ether(src=M1, dst=M2) / IPv6(src="fe80::1", dst="fe80::2") / IPv6ExtHdrDestOpt() / ICMPv6EchoRequest(),
    # both ports well-known (80 and 443): destination port should be counted
    Ether(src=M1, dst=M2) / IP(src="10.0.0.5", dst="10.0.0.6") / TCP(sport=80, dport=443, flags="S"),
]
wrpcap("sample_capture.pcap", pk)
print("created sample_capture.pcap with", len(pk), "packets")
