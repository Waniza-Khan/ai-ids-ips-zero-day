"""Packet input (PCAP file or live capture) + cleaning/normalisation.

Every packet becomes a small normalised record (dict). Corrupt/incomplete
packets are dropped and counted.
"""
import math
from collections import Counter
from typing import Iterable, Iterator

from scapy.all import IP, TCP, UDP, ICMP, Raw, PcapReader, sniff

FLAG_BITS = {"F": 0x01, "S": 0x02, "R": 0x04, "P": 0x08, "A": 0x10}


def byte_entropy(data: bytes) -> float:
    """Shannon entropy (bits/byte) of a payload."""
    if not data:
        return 0.0
    n = len(data)
    return -sum(c / n * math.log2(c / n) for c in Counter(data).values())


class CleanStats:
    def __init__(self):
        self.total = 0
        self.kept = 0
        self.dropped_non_ip = 0
        self.dropped_corrupt = 0

    def as_dict(self):
        return dict(total=self.total, kept=self.kept,
                    dropped_non_ip=self.dropped_non_ip,
                    dropped_corrupt=self.dropped_corrupt)


def normalise(pkt, stats: CleanStats):
    """Scapy packet -> normalised record, or None if unusable."""
    stats.total += 1
    try:
        if IP not in pkt:
            stats.dropped_non_ip += 1
            return None
        ip = pkt[IP]
        if ip.version != 4 or ip.len is not None and ip.len < 20:
            stats.dropped_corrupt += 1
            return None
        proto = "other"
        sport = dport = 0
        flags = 0
        if TCP in pkt:
            proto, l4 = "tcp", pkt[TCP]
            sport, dport = int(l4.sport), int(l4.dport)
            flags = int(l4.flags) & 0x3F
        elif UDP in pkt:
            proto, l4 = "udp", pkt[UDP]
            sport, dport = int(l4.sport), int(l4.dport)
        elif ICMP in pkt:
            proto = "icmp"
        payload = bytes(pkt[Raw].load) if Raw in pkt else b""
        size = int(ip.len) if ip.len else len(pkt)
        if size <= 0 or size > 65535:
            stats.dropped_corrupt += 1
            return None
        stats.kept += 1
        return {
            "ts": float(pkt.time), "src": ip.src, "dst": ip.dst,
            "proto": proto, "sport": sport, "dport": dport,
            "flags": flags, "size": size, "plen": len(payload),
            "pent": byte_entropy(payload[:512]),
        }
    except Exception:
        stats.dropped_corrupt += 1
        return None


def read_pcap(path: str, stats: CleanStats) -> Iterator[dict]:
    """Stream a PCAP file (works with truncated files too)."""
    try:
        with PcapReader(str(path)) as rd:
            for pkt in rd:
                rec = normalise(pkt, stats)
                if rec is not None:
                    yield rec
    except EOFError:
        return


def live_capture(iface: str, stats: CleanStats, count: int = 0,
                 timeout: int | None = None) -> Iterator[dict]:
    """Live sniffing (needs root). Collects then yields; for a continuous
    feed use scripts/run_ids.py --live which feeds the detector per packet."""
    pkts = sniff(iface=iface, count=count, timeout=timeout, store=True)
    for p in pkts:
        rec = normalise(p, stats)
        if rec is not None:
            yield rec
