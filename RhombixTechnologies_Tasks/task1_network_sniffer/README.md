# Task 1 – Basic Network Sniffer

**Rhombix Technologies · Cyber Security Internship**

A command-line network sniffer written in Python (Scapy). It captures live traffic
(or reads a saved `.pcap` file), decodes every packet layer by layer and prints a
traffic summary at the end. Works on **Windows** and **Linux/macOS**.

> ⚠️ **Legal / ethical note:** only capture traffic on networks you own or have
> explicit permission to monitor. This tool is for learning.

## Features

- Layer-by-layer decoding: **Ethernet → ARP / IPv4 / IPv6 → TCP / UDP / ICMP → DNS / HTTP**
- TCP flags (SYN, ACK, FIN…), sequence numbers, TTL, ports with service names (80 = HTTP, 53 = DNS…)
- DNS queries and answers; plain-text HTTP requests/responses (see *Limitations*)
- Optional hex + ASCII payload dump
- BPF filters (`tcp port 80`, `udp`, `host 8.8.8.8` …)
- Save captures to `.pcap` (open in Wireshark) and logs to `.txt`
- Analyse saved captures offline (no admin rights needed)
- Colour-coded output and a final summary with **separate** transport-protocol (TCP/UDP/ICMP/ICMPv6/ARP) and application-protocol (DNS/HTTP) counts, top source/destination IPs, top ports, packets/sec
- **IPv6 support** including ICMPv6 (ping, Neighbor Discovery)
- **Privacy-aware:** `Cookie` / `Authorization` values are hidden in headers **and** payload dumps by default (`--show-secrets` to reveal)

## Setup

### Windows
1. Install [Python 3.8+](https://www.python.org/downloads/) (tick *Add to PATH*).
2. Install **Npcap** from https://npcap.com (tick *WinPcap API-compatible mode*).
3. `pip install -r requirements.txt`
4. Open **Command Prompt / PowerShell as Administrator**, then run the commands below
   (use `python sniffer.py`, without `sudo`).

### Ubuntu / Linux
```bash
sudo apt update && sudo apt install python3-pip libpcap-dev -y
pip3 install -r requirements.txt
sudo python3 sniffer.py
```
If `sudo` can't find scapy, use `sudo $(which python3) sniffer.py` or install it in a venv
and run `sudo venv/bin/python sniffer.py`.

## Usage

```bash
python3 sniffer.py --list-interfaces              # show interfaces
sudo python3 sniffer.py                           # sniff until Ctrl+C
sudo python3 sniffer.py -c 50                     # stop after 50 packets
sudo python3 sniffer.py -i wlan0                  # choose interface
sudo python3 sniffer.py -f "tcp port 80" --payload   # only HTTP, show payload
sudo python3 sniffer.py -f "udp port 53"          # only DNS
sudo python3 sniffer.py -w my_capture.pcap -l my_log.txt   # save pcap + log
python3 sniffer.py -r sample_capture.pcap         # analyse a file (no admin needed)
```

| Option | Meaning |
|---|---|
| `-i` | interface to sniff on |
| `-c N` | stop after N packets |
| `-f "..."` | BPF capture filter |
| `-w FILE` | save packets to pcap |
| `-r FILE` | read a pcap instead of sniffing |
| `-l FILE` | save readable output to text |
| `--payload` | hex/ASCII payload dump (Cookie/Authorization redacted) |
| `--show-secrets` | show Cookie/Authorization values (hidden by default) |
| `--list-interfaces` | list interfaces |

## Try it without admin rights

`sample_capture.pcap` contains synthetic traffic (ARP, DNS, TCP handshake, HTTP, ICMP):

```bash
python3 sniffer.py -r sample_capture.pcap --payload
```

Sample output:

```
[#6] 11:20:09.716  HTTP  119 bytes
    Ethernet : aa:bb:cc:11:22:33 -> dd:ee:ff:44:55:66  (type 0x0800)
    IPv4     : 192.168.1.10 -> 93.184.216.34  proto=TCP ttl=64 len=105 id=1
    TCP      : 52000 -> 80 (HTTP)  flags=[PSH+ACK] seq=101 ack=501 win=8192
    HTTP     : GET /index.html HTTP/1.1
               Host: example.com
               User-Agent: demo
```

## Security & privacy

Captured traffic can contain passwords, cookies and personal data. Only capture on networks you
are authorised to monitor, and keep `.pcap` / log files private (don't upload real captures to GitHub).

## Limitations

- **HTTP detection is basic:** a packet is labelled HTTP only if the start of an HTTP message
  (`GET `, `POST `, `HTTP/1.1` …) is at the beginning of that packet's payload. There is no TCP stream
  reassembly, so messages split across several packets, or HTTP on unusual setups, may be missed.
  HTTPS/TLS traffic is encrypted and is not decoded.
- Header redaction covers `Cookie`, `Set-Cookie`, `Authorization`, `Proxy-Authorization` only.
  Other data (e.g. passwords in form bodies, FTP/Telnet logins) can still show up with `--payload`.
- Redaction works on one packet at a time. If a header is split across two TCP packets
  (e.g. `Cook` in one packet and `ie: session=...` in the next), it will not be recognised and
  part of it may be displayed. Fixing this needs TCP stream reassembly, which this beginner project
  does not implement.
- `-w` pcap files always contain the raw, unredacted packets.
- Redaction is a safety net, not a guarantee: always treat captures and logs as sensitive.

## How it works

1. `sniff()` (Scapy) puts the interface in capture mode via libpcap/Npcap and hands each frame to a callback.
2. `analyze()` walks the protocol stack with `pkt.haslayer(...)`, extracting fields from each header.
3. Counters track protocols, IPs and ports; `print_summary()` shows them when you press Ctrl+C.

## What I learned

- How packets are built: Ethernet frame → IP packet → TCP/UDP segment → application data
- The TCP three-way handshake (SYN → SYN+ACK → ACK)
- Why unencrypted protocols (HTTP, FTP, Telnet) are risky and why HTTPS matters
- How DNS lookups and ARP requests work on a network

## Files

| File | Purpose |
|---|---|
| `sniffer.py` | the sniffer |
| `make_sample_pcap.py` | generates `sample_capture.pcap` |
| `sample_capture.pcap` | demo traffic |
| `demo_output.txt` | example output |
| `requirements.txt` | dependencies |
