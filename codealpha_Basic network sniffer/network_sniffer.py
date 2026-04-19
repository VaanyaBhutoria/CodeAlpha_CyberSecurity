#!/usr/bin/env python3
"""
============================================================
  Basic Network Sniffer — CodeAlpha Cybersecurity Task 1
============================================================
Description : Captures live network packets and displays
              source/destination IPs, protocols & payloads.
Libraries   : scapy
Usage       : sudo python3 network_sniffer.py
============================================================
"""

from scapy.all import sniff, conf
from scapy.layers.inet import IP, TCP, UDP, ICMP
from scapy.layers.l2 import Ether, ARP
from scapy.layers.dns import DNS
import datetime
import argparse
import sys

# ──────────────────────────────────────────────
# Colour helpers (terminal colours)
# ──────────────────────────────────────────────
class Color:
    HEADER  = "\033[95m"
    BLUE    = "\033[94m"
    CYAN    = "\033[96m"
    GREEN   = "\033[92m"
    YELLOW  = "\033[93m"
    RED     = "\033[91m"
    BOLD    = "\033[1m"
    RESET   = "\033[0m"

def banner():
    print(f"""
{Color.CYAN}{Color.BOLD}
╔══════════════════════════════════════════════╗
║       🔍  Basic Network Sniffer              ║
║       CodeAlpha Cybersecurity — Task 1       ║
╚══════════════════════════════════════════════╝
{Color.RESET}""")

# ──────────────────────────────────────────────
# Protocol resolver
# ──────────────────────────────────────────────
PROTO_MAP = {
    1  : "ICMP",
    6  : "TCP",
    17 : "UDP",
    41 : "IPv6",
    89 : "OSPF",
}

def get_protocol(num):
    return PROTO_MAP.get(num, f"UNKNOWN({num})")

# ──────────────────────────────────────────────
# Payload extractor (safe, printable only)
# ──────────────────────────────────────────────
def extract_payload(packet, max_bytes=64):
    try:
        raw = bytes(packet)[-max_bytes:]
        printable = ''.join(chr(b) if 32 <= b < 127 else '.' for b in raw)
        return printable
    except Exception:
        return ""

# ──────────────────────────────────────────────
# Packet analysis functions per protocol
# ──────────────────────────────────────────────
def analyse_tcp(packet):
    tcp = packet[TCP]
    flags = []
    if tcp.flags.S: flags.append("SYN")
    if tcp.flags.A: flags.append("ACK")
    if tcp.flags.F: flags.append("FIN")
    if tcp.flags.R: flags.append("RST")
    if tcp.flags.P: flags.append("PSH")
    flag_str = "|".join(flags) if flags else "NONE"
    print(f"   {Color.BLUE}▶ TCP{Color.RESET}  "
          f"Port {Color.YELLOW}{tcp.sport}{Color.RESET} → "
          f"{Color.YELLOW}{tcp.dport}{Color.RESET}  "
          f"Flags: {Color.GREEN}{flag_str}{Color.RESET}  "
          f"Seq: {tcp.seq}  Ack: {tcp.ack}")

def analyse_udp(packet):
    udp = packet[UDP]
    print(f"   {Color.BLUE}▶ UDP{Color.RESET}  "
          f"Port {Color.YELLOW}{udp.sport}{Color.RESET} → "
          f"{Color.YELLOW}{udp.dport}{Color.RESET}  "
          f"Len: {udp.len}")

def analyse_icmp(packet):
    icmp = packet[ICMP]
    type_map = {0: "Echo Reply", 8: "Echo Request", 3: "Dest Unreachable",
                11: "Time Exceeded"}
    t = type_map.get(icmp.type, f"Type {icmp.type}")
    print(f"   {Color.BLUE}▶ ICMP{Color.RESET}  "
          f"Type: {Color.GREEN}{t}{Color.RESET}  Code: {icmp.code}")

def analyse_dns(packet):
    dns = packet[DNS]
    if dns.qr == 0:
        qname = dns.qd.qname.decode() if dns.qd else "?"
        print(f"   {Color.BLUE}▶ DNS Query{Color.RESET}  → {Color.CYAN}{qname}{Color.RESET}")
    else:
        print(f"   {Color.BLUE}▶ DNS Response{Color.RESET}  answers: {dns.ancount}")

def analyse_arp(packet):
    arp = packet[ARP]
    op = "Request" if arp.op == 1 else "Reply"
    print(f"   {Color.BLUE}▶ ARP {op}{Color.RESET}  "
          f"{arp.psrc} ({arp.hwsrc}) → {arp.pdst}")

# ──────────────────────────────────────────────
# Main packet callback
# ──────────────────────────────────────────────
packet_count = 0

def process_packet(packet):
    global packet_count
    packet_count += 1
    now = datetime.datetime.now().strftime("%H:%M:%S.%f")[:-3]

    print(f"\n{Color.BOLD}[#{packet_count:04d}] {now}{Color.RESET}")

    # ── Ethernet layer ──
    if packet.haslayer(Ether):
        eth = packet[Ether]
        print(f"   {Color.HEADER}Ethernet{Color.RESET}  "
              f"{eth.src} → {eth.dst}  EtherType: {hex(eth.type)}")

    # ── ARP (non-IP) ──
    if packet.haslayer(ARP):
        analyse_arp(packet)
        return

    # ── IP layer ──
    if packet.haslayer(IP):
        ip = packet[IP]
        proto = get_protocol(ip.proto)
        print(f"   {Color.HEADER}IP{Color.RESET}  "
              f"{Color.GREEN}{ip.src}{Color.RESET} → "
              f"{Color.RED}{ip.dst}{Color.RESET}  "
              f"Protocol: {Color.YELLOW}{proto}{Color.RESET}  "
              f"TTL: {ip.ttl}  Len: {ip.len}")

        # ── Transport layer ──
        if packet.haslayer(TCP):
            analyse_tcp(packet)
            if packet.haslayer(DNS):
                analyse_dns(packet)

        elif packet.haslayer(UDP):
            analyse_udp(packet)
            if packet.haslayer(DNS):
                analyse_dns(packet)

        elif packet.haslayer(ICMP):
            analyse_icmp(packet)

        # ── Payload ──
        payload = extract_payload(packet)
        if payload.strip("."):
            print(f"   {Color.CYAN}Payload{Color.RESET}  {payload}")

    print("   " + "─" * 60)

# ──────────────────────────────────────────────
# Argument parser
# ──────────────────────────────────────────────
def parse_args():
    parser = argparse.ArgumentParser(
        description="Basic Network Sniffer — CodeAlpha Task 1"
    )
    parser.add_argument(
        "-i", "--interface",
        default=None,
        help="Network interface to sniff on (e.g. eth0, wlan0). Default: auto"
    )
    parser.add_argument(
        "-c", "--count",
        type=int, default=0,
        help="Number of packets to capture (0 = unlimited)"
    )
    parser.add_argument(
        "-f", "--filter",
        default="",
        help="BPF filter string (e.g. 'tcp', 'udp port 53', 'icmp')"
    )
    parser.add_argument(
        "-o", "--output",
        default=None,
        help="Save captured packets to a .pcap file"
    )
    return parser.parse_args()

# ──────────────────────────────────────────────
# Entry point
# ──────────────────────────────────────────────
def main():
    banner()
    args = parse_args()

    iface = args.interface or conf.iface
    count = args.count
    bpf   = args.filter
    out   = args.output

    print(f"{Color.BOLD}Interface : {Color.CYAN}{iface}{Color.RESET}")
    print(f"{Color.BOLD}Count     : {Color.CYAN}{'Unlimited' if count == 0 else count}{Color.RESET}")
    print(f"{Color.BOLD}Filter    : {Color.CYAN}{bpf if bpf else 'None'}{Color.RESET}")
    print(f"{Color.BOLD}Output    : {Color.CYAN}{out if out else 'None (live only)'}{Color.RESET}")
    print(f"\n{Color.YELLOW}⚠  Run as root/sudo for full packet capture.{Color.RESET}")
    print(f"{Color.GREEN}✔  Sniffing started … Press Ctrl+C to stop.\n{Color.RESET}")

    try:
        packets = sniff(
            iface=iface,
            count=count,
            filter=bpf,
            prn=process_packet,
            store=bool(out)
        )

        if out:
            from scapy.all import wrpcap
            wrpcap(out, packets)
            print(f"\n{Color.GREEN}✔ Packets saved to: {out}{Color.RESET}")

    except KeyboardInterrupt:
        print(f"\n\n{Color.YELLOW}⚠  Capture stopped by user.{Color.RESET}")
        print(f"{Color.GREEN}✔  Total packets captured: {packet_count}{Color.RESET}")
        sys.exit(0)
    except PermissionError:
        print(f"{Color.RED}✘  Permission denied — please run with sudo.{Color.RESET}")
        sys.exit(1)

if __name__ == "__main__":
    main()