# RhombixTechnologies_Tasks

Cyber Security Internship - Rhombix Technologies

| Task | Folder | Status |
|---|---|---|
| Task 1 - Basic Network Sniffer | [task1_network_sniffer](RhombixTechnologies_Tasks/task1_network_sniffer) | Done |
| Task 2 - Secure File Transfer | [Task2_Secure_File_Transfer](Task2_Secure_File_Transfer) | Done |

## Task 1 - Basic Network Sniffer

A Python network sniffer (Scapy) that captures live traffic or reads a saved .pcap file and decodes each packet layer by layer: Ethernet, ARP, IPv4/IPv6, TCP, UDP, ICMP, ICMPv6, DNS and basic HTTP.

Features: TCP flags, ports and services, BPF filters, saving and reading .pcap files, a final traffic summary, and Cookie/Authorization values hidden by default for privacy.

Tested on Windows (demo mode) and Ubuntu (live capture).

Full instructions, usage and limitations are in the [Task 1 README](RhombixTechnologies_Tasks/task1_network_sniffer/README.md).

Quick demo (no admin rights needed):

```
python3 sniffer.py -r sample_capture.pcap
```

## Task 2 - Secure File Transfer Application

End-to-end encrypted file transfer in Python (AES-256-GCM, RSA-OAEP, RSA-PSS) with access control, JSON audit logs and security alerts.

Full instructions are in the [Task 2 README](Task2_Secure_File_Transfer/README.md).

    python3 sniffer.py -r sample_capture.pcap
