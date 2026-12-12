#!/usr/bin/env python3
"""
Basic Network Sniffer  |  Rhombix Technologies - Cyber Security Internship, Task 1

Captures live network traffic (or reads a saved .pcap file) and breaks every
packet down layer by layer: Ethernet -> ARP / IPv4 / IPv6 -> TCP / UDP / ICMP
-> DNS / HTTP. At the end it prints traffic statistics.

IMPORTANT: Only capture traffic on networks you own or have permission to monitor.

Examples:
    sudo python3 sniffer.py                       # sniff on default interface
    sudo python3 sniffer.py -i wlan0 -c 50        # 50 packets on wlan0
    sudo python3 sniffer.py -f "tcp port 80"      # BPF filter
    sudo python3 sniffer.py --payload -w out.pcap # show payload + save pcap
    python3 sniffer.py -r out.pcap                # analyse a saved capture
"""

import argparse
import os
import re
import signal
import sys
from collections import Counter
from datetime import datetime

try:
    from scapy.all import (
        ARP, DNS, ICMP, IP, TCP, UDP, Ether, IPv6, Raw,
        PcapWriter, get_if_list, sniff,
    )
    from scapy.layers.inet6 import (
        ICMPv6DestUnreach, ICMPv6EchoReply, ICMPv6EchoRequest,
        ICMPv6ND_NA, ICMPv6ND_NS, ICMPv6ND_RA, ICMPv6ND_RS,
        ICMPv6PacketTooBig, ICMPv6TimeExceeded, ICMPv6Unknown,
    )
except ImportError:
    sys.exit("Scapy is not installed. Run:  pip install scapy")

# ---------------------------------------------------------------- colours ----
USE_COLOR = sys.stdout.isatty()


def c(text, code):
    return f"\033[{code}m{text}\033[0m" if USE_COLOR else str(text)


COLORS = {"TCP": "96", "UDP": "92", "ICMP": "93", "ARP": "95",
          "DNS": "94", "HTTP": "91", "IPv6": "36", "OTHER": "90"}

# ------------------------------------------------------------- lookup data ----
WELL_KNOWN_PORTS = {
    20: "FTP-data", 21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
    67: "DHCP", 68: "DHCP", 80: "HTTP", 110: "POP3", 123: "NTP", 143: "IMAP",
    443: "HTTPS", 445: "SMB", 993: "IMAPS", 995: "POP3S", 3306: "MySQL",
    3389: "RDP", 5432: "PostgreSQL", 8080: "HTTP-alt",
}

TCP_FLAGS = {"F": "FIN", "S": "SYN", "R": "RST", "P": "PSH",
             "A": "ACK", "U": "URG", "E": "ECE", "C": "CWR"}

ICMP_TYPES = {0: "Echo Reply", 3: "Destination Unreachable", 8: "Echo Request",
              11: "Time Exceeded"}

PROTO_NAMES = {1: "ICMP", 6: "TCP", 17: "UDP", 58: "ICMPv6"}

# ICMPv6 message classes -> readable names (Neighbor Discovery replaces ARP in IPv6)
ICMPV6_TYPES = [
    (ICMPv6EchoRequest, "Echo Request"),
    (ICMPv6EchoReply, "Echo Reply"),
    (ICMPv6DestUnreach, "Destination Unreachable"),
    (ICMPv6PacketTooBig, "Packet Too Big"),
    (ICMPv6TimeExceeded, "Time Exceeded"),
    (ICMPv6ND_NS, "Neighbor Solicitation"),
    (ICMPv6ND_NA, "Neighbor Advertisement"),
    (ICMPv6ND_RS, "Router Solicitation"),
    (ICMPv6ND_RA, "Router Advertisement"),
    (ICMPv6Unknown, "other type"),
]

# HTTP headers whose values may contain secrets are hidden unless --show-secrets
SENSITIVE_HEADERS = (b"cookie:", b"authorization:", b"proxy-authorization:", b"set-cookie:")

HTTP_METHODS = (b"GET ", b"POST ", b"PUT ", b"HEAD ", b"DELETE ",
                b"OPTIONS ", b"PATCH ", b"HTTP/1.")


class Stats:
    """Keeps running totals so we can print a summary at the end."""

    def __init__(self):
        self.total = 0
        self.bytes = 0
        self.transport = Counter()   # TCP / UDP / ICMP / ICMPv6 / ARP / Other
        self.apps = Counter()        # DNS / HTTP (application layer only)
        self.src_ips = Counter()
        self.dst_ips = Counter()
        self.ports = Counter()
        self.start = None            # set right before capture begins
        self.first_ts = None         # first / last packet timestamps (for pcap files)
        self.last_ts = None


stats = Stats()
log_file = None
SHOW_SECRETS = False


# ----------------------------------------------------------------- helpers ----
def port_label(port):
    name = WELL_KNOWN_PORTS.get(port)
    return f"{port} ({name})" if name else str(port)


def pick_port(sport, dport):
    """Return the 'service' port: prefer a known destination port, then a known
    source port (reply traffic), otherwise the destination port."""
    if dport in WELL_KNOWN_PORTS:
        return dport
    if sport in WELL_KNOWN_PORTS:
        return sport
    return dport


def flag_names(flags):
    return "+".join(TCP_FLAGS[f] for f in str(flags) if f in TCP_FLAGS) or "none"


SENSITIVE_RE = re.compile(
    rb"(?im)^(cookie|set-cookie|authorization|proxy-authorization):[^\r\n]*")


def redact(data):
    """Hide the value of sensitive HTTP headers inside raw payload bytes.
    Used before any payload is displayed or logged, unless --show-secrets is set.
    Works per packet only: a header split across two TCP packets is not detected
    (no stream reassembly), so part of it may still be shown.
    Note: this only covers these headers - other data (passwords in form bodies,
    FTP/Telnet logins...) can still appear in a payload dump."""
    if SHOW_SECRETS:
        return bytes(data)
    return SENSITIVE_RE.sub(lambda m: m.group(1) + b": [hidden]", bytes(data))


def hexdump(data, width=16, limit=128):
    """Classic hex + ASCII view of the first `limit` bytes."""
    data = bytes(data)[:limit]
    rows = []
    for i in range(0, len(data), width):
        chunk = data[i:i + width]
        hex_part = " ".join(f"{b:02x}" for b in chunk).ljust(width * 3)
        text = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        rows.append(f"      {i:04x}  {hex_part} {text}")
    return "\n".join(rows)


def emit(line=""):
    """Print to screen and (optionally) to the log file without colour codes."""
    print(line)
    if log_file:
        clean = line
        while "\033[" in clean:
            s = clean.index("\033[")
            e = clean.index("m", s)
            clean = clean[:s] + clean[e + 1:]
        log_file.write(clean + "\n")


# --------------------------------------------------------- packet analysis ----
def analyze(pkt, show_payload=False):
    stats.total += 1
    stats.bytes += len(pkt)
    pkt_time = float(pkt.time)
    if stats.first_ts is None:
        stats.first_ts = pkt_time
    stats.last_ts = pkt_time
    ts = datetime.fromtimestamp(pkt_time).strftime("%H:%M:%S.%f")[:-3]
    label = "OTHER"          # what is shown on the packet header line
    transport = "Other"      # counted in the transport-protocol summary
    app = None               # counted in the application-protocol summary
    lines = []

    # --- Layer 2: Ethernet -------------------------------------------------
    if pkt.haslayer(Ether):
        eth = pkt[Ether]
        lines.append(f"    Ethernet : {eth.src} -> {eth.dst}  (type 0x{eth.type:04x})")

    # --- ARP ---------------------------------------------------------------
    if pkt.haslayer(ARP):
        arp = pkt[ARP]
        label = "ARP"
        transport = "ARP"
        op = "who-has (request)" if arp.op == 1 else "is-at (reply)"
        lines.append(f"    ARP      : {op}  {arp.psrc} / {arp.hwsrc} -> {arp.pdst}")
        stats.src_ips[arp.psrc] += 1
        stats.dst_ips[arp.pdst] += 1

    # --- Layer 3: IPv4 / IPv6 ---------------------------------------------
    ip_layer = None
    if pkt.haslayer(IP):
        ip_layer = pkt[IP]
        proto = PROTO_NAMES.get(ip_layer.proto, str(ip_layer.proto))
        lines.append(f"    IPv4     : {ip_layer.src} -> {ip_layer.dst}  "
                     f"proto={proto} ttl={ip_layer.ttl} len={ip_layer.len} id={ip_layer.id}")
    elif pkt.haslayer(IPv6):
        ip_layer = pkt[IPv6]
        label = "IPv6"
        lines.append(f"    IPv6     : {ip_layer.src} -> {ip_layer.dst}  "
                     f"next-header={ip_layer.nh} hop-limit={ip_layer.hlim}")
    if ip_layer is not None:
        stats.src_ips[ip_layer.src] += 1
        stats.dst_ips[ip_layer.dst] += 1

    # --- Layer 4: TCP / UDP / ICMP ----------------------------------------
    if pkt.haslayer(TCP):
        t = pkt[TCP]
        label = transport = "TCP"
        lines.append(f"    TCP      : {port_label(t.sport)} -> {port_label(t.dport)}  "
                     f"flags=[{flag_names(t.flags)}] seq={t.seq} ack={t.ack} win={t.window}")
        stats.ports[pick_port(t.sport, t.dport)] += 1
    elif pkt.haslayer(UDP):
        u = pkt[UDP]
        label = transport = "UDP"
        lines.append(f"    UDP      : {port_label(u.sport)} -> {port_label(u.dport)}  len={u.len}")
        stats.ports[pick_port(u.sport, u.dport)] += 1
    elif pkt.haslayer(ICMP):
        ic = pkt[ICMP]
        label = transport = "ICMP"
        lines.append(f"    ICMP     : type={ic.type} ({ICMP_TYPES.get(ic.type, 'other')}) code={ic.code}")
    elif any(pkt.haslayer(cls) for cls, _ in ICMPV6_TYPES):
        # detected by layer (not by the IPv6 next-header field) so it also works
        # when extension headers sit between IPv6 and ICMPv6
        label = transport = "ICMPv6"
        name = next(n for cls, n in ICMPV6_TYPES if pkt.haslayer(cls))
        lines.append(f"    ICMPv6   : {name}")

    # --- Application layer: DNS -------------------------------------------
    if pkt.haslayer(DNS):
        d = pkt[DNS]
        label = app = "DNS"
        if d.qr == 0 and d.qd is not None:
            q = d.qd.qname.decode(errors="ignore") if isinstance(d.qd.qname, bytes) else d.qd.qname
            lines.append(f"    DNS      : query for {q}")
        elif d.qr == 1:
            answers = []
            for i in range(d.ancount):
                try:
                    rr = d.an[i]
                    answers.append(str(rr.rdata))
                except Exception:
                    break
            lines.append(f"    DNS      : response -> {', '.join(answers) or 'no answers'}")

    # --- Application layer: HTTP (plain text only) ------------------------
    payload = bytes(pkt[Raw].load) if pkt.haslayer(Raw) else b""
    if payload and pkt.haslayer(TCP) and payload.startswith(HTTP_METHODS):
        label = app = "HTTP"
        first = payload.split(b"\r\n", 1)[0].decode(errors="replace")
        lines.append(f"    HTTP     : {first}")
        for hdr in payload.split(b"\r\n")[1:12]:
            low = hdr.lower()
            if low.startswith(SENSITIVE_HEADERS):
                if SHOW_SECRETS:
                    lines.append(f"               {hdr.decode(errors='replace')[:100]}")
                else:
                    name = hdr.split(b":", 1)[0].decode(errors="replace")
                    lines.append(f"               {name}: [hidden - use --show-secrets]")
            elif low.startswith((b"host:", b"user-agent:", b"content-type:")):
                lines.append(f"               {hdr.decode(errors='replace')[:100]}")

    # --- Raw payload -------------------------------------------------------
    if payload:
        lines.append(f"    Payload  : {len(payload)} bytes")
        if show_payload:
            lines.append(hexdump(redact(payload)))

    stats.transport[transport] += 1
    if app:
        stats.apps[app] += 1

    header = c(f"[#{stats.total}] {ts}  {label:<5} {len(pkt)} bytes", COLORS.get(label, "0"))
    emit(header)
    for ln in lines:
        emit(ln)
    emit()


# ----------------------------------------------------------------- summary ----
def print_summary():
    if stats.start is not None:                       # live capture: wall-clock time
        secs = (datetime.now() - stats.start).total_seconds()
    elif stats.first_ts is not None:                  # pcap file: time span of the capture
        secs = stats.last_ts - stats.first_ts
    else:
        secs = 0
    secs = max(secs, 0.001)
    emit(c("=" * 62, "1"))
    emit(c("  CAPTURE SUMMARY", "1"))
    emit(c("=" * 62, "1"))
    emit(f"  Packets : {stats.total}")
    emit(f"  Bytes   : {stats.bytes}  ({stats.bytes / 1024:.1f} KB)")
    emit(f"  Time    : {secs:.1f}s  (~{stats.total / secs:.1f} packets/sec)")

    def section(title, counter, n=5):
        if not counter:
            return
        emit(f"\n  {title}")
        for key, val in counter.most_common(n):
            pct = 100 * val / stats.total
            bar = "#" * max(1, int(pct / 4))
            emit(f"    {str(key):<30} {val:>5}  {pct:5.1f}%  {bar}")

    section("Transport / link protocols", stats.transport, 10)
    section("Application protocols (inside the above)", stats.apps, 10)
    section("Top source IPs", stats.src_ips)
    section("Top destination IPs", stats.dst_ips)
    section("Top ports", Counter({port_label(p): n for p, n in stats.ports.items()}))
    emit()


# -------------------------------------------------------------------- main ----
def parse_args():
    p = argparse.ArgumentParser(
        description="Basic Network Sniffer - Rhombix Technologies (Task 1)",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="Use only on networks you own or are authorised to monitor.")
    p.add_argument("-i", "--interface", help="interface to sniff on (default: auto)")
    p.add_argument("-c", "--count", type=int, default=0,
                   help="stop after N packets (default: unlimited, Ctrl+C to stop)")
    p.add_argument("-f", "--filter", default="",
                   help='BPF filter, e.g. "tcp port 80", "udp", "host 8.8.8.8"')
    p.add_argument("-w", "--write", metavar="FILE.pcap",
                   help="save captured packets to a pcap file (open in Wireshark)")
    p.add_argument("-r", "--read", metavar="FILE.pcap",
                   help="analyse a saved pcap file instead of sniffing live")
    p.add_argument("-l", "--log", metavar="FILE.txt",
                   help="also write the readable output to a text file")
    p.add_argument("--payload", action="store_true",
                   help="show a hex/ASCII dump of packet payloads")
    p.add_argument("--show-secrets", action="store_true",
                   help="show Cookie/Authorization header values (hidden by default)")
    p.add_argument("--list-interfaces", action="store_true",
                   help="list available network interfaces and exit")
    return p.parse_args()


def is_admin():
    if hasattr(os, "geteuid"):
        return os.geteuid() == 0
    try:  # Windows
        import ctypes
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def main():
    global log_file, SHOW_SECRETS
    args = parse_args()
    SHOW_SECRETS = args.show_secrets

    if args.list_interfaces:
        print("Available interfaces:")
        for iface in get_if_list():
            print("  -", iface)
        return

    if not args.read and not is_admin():
        sys.exit("[!] Live capture needs administrator rights.\n"
                 "    Linux/Mac: sudo python3 sniffer.py\n"
                 "    Windows  : run the terminal as Administrator (Npcap required)")

    if args.log:
        log_file = open(args.log, "w", encoding="utf-8")

    writer = PcapWriter(args.write, append=False, sync=True) if args.write else None

    def handle(pkt):
        analyze(pkt, args.payload)
        if writer:
            writer.write(pkt)

    # Ctrl+C -> still print the summary
    signal.signal(signal.SIGINT, lambda *_: (_ for _ in ()).throw(KeyboardInterrupt))

    emit(c("Rhombix Technologies | Basic Network Sniffer", "1"))
    if args.read:
        emit(f"Reading: {args.read}")
    else:
        emit(f"Interface: {args.interface or 'default'} | filter: '{args.filter or 'none'}' | "
             f"count: {args.count or 'unlimited'}  (Ctrl+C to stop)")
    if args.payload or args.write or args.log:
        emit("[!] Payloads, pcaps and logs may contain private data "
             "(--payload redacts Cookie/Authorization only). Keep them secure.")
    emit("-" * 62 + "\n")

    try:
        if args.read:
            sniff(offline=args.read, prn=handle, store=False, count=args.count or 0)
        else:
            stats.start = datetime.now()   # timer starts right before capturing
            sniff(iface=args.interface, filter=args.filter or None,
                  prn=handle, store=False, count=args.count or 0)
    except KeyboardInterrupt:
        emit("\n[!] Stopped by user.\n")
    except PermissionError:
        sys.exit("[!] Permission denied - run as administrator/root.")
    except Exception as exc:
        sys.exit(f"[!] Error: {exc}")
    finally:
        print_summary()
        if writer:
            writer.close()
            print(f"Saved capture to {args.write}")
        if log_file:
            log_file.close()
            print(f"Saved log to {args.log}")


if __name__ == "__main__":
    main()
