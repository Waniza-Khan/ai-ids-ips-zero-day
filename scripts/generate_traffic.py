#!/usr/bin/env python3
"""Synthetic traffic generator -> PCAP + ground-truth labels.

train_normal.pcap : benign traffic only (used to train the unsupervised model)
test_mixed.pcap   : benign + 6 attack types (never seen by the model)
labels.json       : ip -> attack type (evaluation only; never used in training)
"""
import argparse
import json
import random
import sys
from pathlib import Path

from scapy.all import Ether, IP, TCP, UDP, Raw, wrpcap

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from ids.config import DATA_DIR  # noqa: E402

BASE = 1796083200.0          # 2026-12-01 00:00:00 UTC
CLIENTS = [f"10.0.1.{i}" for i in range(10, 70)]
WEB, DNS, SSH, MAIL = "10.0.0.10", "10.0.0.53", "10.0.0.20", "10.0.0.25"
WORDS = [b"GET", b"/index.html", b"HTTP/1.1", b"Host:", b"bank.local", b"Accept:",
         b"text/html", b"User-Agent:", b"Mozilla/5.0", b"Content-Length:", b"200 OK"]


def text_payload(rng, n):
    out = b""
    while len(out) < n:
        out += rng.choice(WORDS) + b" "
    return out[:n]


def rand_payload(rng, n):
    return rng.randbytes(n)


def pkt(t, src, dst, l4, payload=b""):
    p = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02") / IP(src=src, dst=dst) / l4
    if payload:
        p = p / Raw(payload)
    p.time = t
    return p


def tcp_flow(rng, t, c, s, dport, n_data, kind="tls", sport=None):
    sport = sport or rng.randint(32768, 60999)
    rtt = rng.uniform(0.005, 0.05)
    out = [pkt(t, c, s, TCP(sport=sport, dport=dport, flags="S")),
           pkt(t + rtt, s, c, TCP(sport=dport, dport=sport, flags="SA")),
           pkt(t + 2 * rtt, c, s, TCP(sport=sport, dport=dport, flags="A"))]
    t += 2 * rtt
    for i in range(n_data):
        t += rng.uniform(0.02, 0.25)
        n = rng.randint(40, 300)
        pl = text_payload(rng, n) if kind == "text" else rand_payload(rng, n)
        a, b, sp, dp = (c, s, sport, dport) if i % 2 == 0 else (s, c, dport, sport)
        out.append(pkt(t, a, b, TCP(sport=sp, dport=dp, flags="PA"), pl))
    t += rng.uniform(0.02, 0.1)
    out.append(pkt(t, c, s, TCP(sport=sport, dport=dport, flags="FA")))
    out.append(pkt(t + rtt, s, c, TCP(sport=dport, dport=sport, flags="FA")))
    return out


def udp_flow(rng, t, c, s, dport, qn, rn):
    sport = rng.randint(32768, 60999)
    return [pkt(t, c, s, UDP(sport=sport, dport=dport), rand_payload(rng, qn)),
            pkt(t + 0.01, s, c, UDP(sport=dport, dport=sport), rand_payload(rng, rn))]


def normal_traffic(rng, n_flows, span):
    """Diurnal-ish bursty benign traffic."""
    pk = []
    for _ in range(n_flows):
        t = BASE + span * (rng.random() ** 1.0)
        c = rng.choice(CLIENTS)
        r = rng.random()
        if r < 0.40:
            pk += tcp_flow(rng, t, c, WEB, 443, rng.randint(2, 8), "tls")
        elif r < 0.55:
            pk += tcp_flow(rng, t, c, WEB, 80, rng.randint(2, 6), "text")
        elif r < 0.80:
            pk += udp_flow(rng, t, c, DNS, 53, rng.randint(40, 70), rng.randint(80, 160))
        elif r < 0.88:
            pk += tcp_flow(rng, t, c, SSH, 22, rng.randint(4, 14), "tls")
        elif r < 0.94:
            pk += tcp_flow(rng, t, c, MAIL, 25, rng.randint(2, 6), "text")
        else:
            pk += udp_flow(rng, t, c, "10.0.0.123", 123, 48, 48)
    return pk


# ---------------- attacks (all label by source ip) ----------------
def port_scan(rng, t0, atk):
    pk = []
    for i, port in enumerate(rng.sample(range(1, 2000), 400)):
        t = t0 + i * 0.012
        sp = rng.randint(40000, 60000)
        pk.append(pkt(t, atk, WEB, TCP(sport=sp, dport=port, flags="S")))
        if rng.random() < 0.95:
            pk.append(pkt(t + 0.002, WEB, atk, TCP(sport=port, dport=sp, flags="RA")))
    return pk


def syn_flood(rng, t0, n=1500, dur=8.0):
    pk, srcs = [], []
    for i in range(n):
        src = f"203.0.{rng.randint(113, 120)}.{rng.randint(1, 254)}"
        srcs.append(src)
        pk.append(pkt(t0 + dur * i / n, src, WEB,
                      TCP(sport=rng.randint(1024, 65000), dport=443, flags="S")))
    return pk, srcs


def ssh_brute(rng, t0, atk):
    pk = []
    for i in range(60):
        pk += tcp_flow(rng, t0 + i * 0.6, atk, SSH, 22, 3, "tls")
    return pk


def dns_tunnel(rng, t0, host):
    pk = []
    for i in range(150):
        pk += udp_flow(rng, t0 + i * 0.4, host, "198.51.100.53", 53,
                       rng.randint(200, 400), rng.randint(300, 500))
    return pk


def data_exfil(rng, t0, host):
    sp, pk = 50123, []
    pk += [pkt(t0, host, "203.0.113.99", TCP(sport=sp, dport=8443, flags="S")),
           pkt(t0 + 0.03, "203.0.113.99", host, TCP(sport=8443, dport=sp, flags="SA"))]
    for i in range(300):
        pk.append(pkt(t0 + 0.1 + i * 0.07, host, "203.0.113.99",
                      TCP(sport=sp, dport=8443, flags="PA"), rand_payload(rng, 1400)))
    return pk


def c2_beacon(rng, t0, host, beats=40):
    sp, pk = 51999, []
    pk += [pkt(t0, host, "203.0.113.77", TCP(sport=sp, dport=4444, flags="S")),
           pkt(t0 + 0.04, "203.0.113.77", host, TCP(sport=4444, dport=sp, flags="SA"))]
    for i in range(beats):
        t = t0 + 1 + i * 3.0
        pk.append(pkt(t, host, "203.0.113.77", TCP(sport=sp, dport=4444, flags="PA"),
                      rand_payload(rng, 96)))
        pk.append(pkt(t + 0.05, "203.0.113.77", host, TCP(sport=4444, dport=sp,
                      flags="PA"), rand_payload(rng, 64)))
    return pk


def build(seed, train, outdir: Path):
    rng = random.Random(seed)
    outdir.mkdir(parents=True, exist_ok=True)
    if train:
        span = 3 * 3600
        pk = normal_traffic(rng, 2600, span)
        labels = {}
        name = "train_normal.pcap"
    else:
        span = 6 * 3600
        pk = normal_traffic(rng, 4000, span)
        labels = {}
        H = 3600
        pk += port_scan(rng, BASE + 1 * H + 600, "198.51.100.10");  labels["198.51.100.10"] = "port_scan"
        pk += ssh_brute(rng, BASE + 2 * H + 1800, "198.51.100.20"); labels["198.51.100.20"] = "ssh_bruteforce"
        for t0 in (BASE + 3 * H + 1200, BASE + 3 * H + 3000):
            f, srcs = syn_flood(rng, t0)
            pk += f
            labels.update({s: "syn_flood" for s in srcs})
        pk += data_exfil(rng, BASE + 3 * H + 2700, "10.0.1.201");   labels["10.0.1.201"] = "data_exfiltration"
        pk += dns_tunnel(rng, BASE + 4 * H + 600, "10.0.1.202");    labels["10.0.1.202"] = "dns_tunneling"
        pk += c2_beacon(rng, BASE + 4 * H + 1800, "10.0.1.203");    labels["10.0.1.203"] = "c2_beacon"
        name = "test_mixed.pcap"
    pk.sort(key=lambda p: p.time)
    # sprinkle noise: a few truncated / non-IP frames (cleaning test)
    for i in range(0, len(pk), 997):
        pk[i] = Ether() / Raw(b"\x00" * 10)
        pk[i].time = pk[i - 1].time if i else BASE
    wrpcap(str(outdir / name), pk)
    if labels:
        (outdir / "labels.json").write_text(json.dumps(labels, indent=1))
    print(f"{name}: {len(pk)} packets, {len(labels)} labelled attacker IPs")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=str(DATA_DIR))
    a = ap.parse_args()
    build(1, True, Path(a.out))
    build(2, False, Path(a.out))
