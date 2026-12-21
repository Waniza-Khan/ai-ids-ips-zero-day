import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from ids.config import CFG
from ids.features import build_flows, shannon
from ids.ips import IPS, Firewall, Overrides
from ids.logger import SecureLogger, verify_log
from ids.scoring import classify


def _pkt(ts, src, dst, sport, dport, flags=2, size=60, proto="tcp"):
    return dict(ts=ts, src=src, dst=dst, proto=proto, sport=sport, dport=dport,
                flags=flags, size=size, plen=0, pent=0.0)


def test_entropy():
    assert shannon([1, 1, 1, 1]) == 0
    assert shannon([1, 2, 3, 4]) == pytest.approx(2.0)


def test_flow_direction_and_context():
    # first packet seen is the SERVER reply: client (high port) must still be src
    pk = [_pkt(0, "10.0.0.10", "10.0.1.5", 443, 50000, 0x12),
          _pkt(.1, "10.0.1.5", "10.0.0.10", 50000, 443, 0x10)]
    f = build_flows(pk)
    assert len(f) == 1 and f.iloc[0]["src"] == "10.0.1.5" and f.iloc[0]["dport"] == 443
    scan = [_pkt(i * .01, "9.9.9.9", "10.0.0.10", 40000, 1000 + i) for i in range(50)]
    g = build_flows(scan)
    assert g["src_unique_dports"].iloc[0] == 50


def test_classification_thresholds():
    assert classify(10) == "Normal"
    assert classify(CFG.suspicious_threshold) == "Suspicious"
    assert classify(CFG.zero_day_threshold) == "Zero-Day Threat"


def test_log_tamper_detection(tmp_path):
    lg = SecureLogger(tmp_path / "l.jsonl")
    for i in range(5):
        lg.log("threat", src=f"1.1.1.{i}", score=70)
    assert verify_log(lg.path)[0]
    lines = lg.path.read_text().splitlines()
    # modify an entry
    e = json.loads(lines[2]); e["score"] = 1; lines[2] = json.dumps(e, sort_keys=True)
    lg.path.write_text("\n".join(lines) + "\n")
    ok, _, msg = verify_log(lg.path)
    assert not ok and "mismatch" in msg
    # delete an entry
    del lines[1]
    lg.path.write_text("\n".join(lines) + "\n")
    assert not verify_log(lg.path)[0]


def _ips(tmp_path):
    lg = SecureLogger(tmp_path / "l.jsonl")
    return IPS(Firewall(tmp_path / "fw.sh"), Overrides(tmp_path / "ov.json"), lg), lg


def _row(src, score, label="Zero-Day Threat"):
    return {"src": src, "dst": "10.0.0.10", "proto": "tcp", "dport": 443, "ts": 1.0,
            "threat_score": score, "p_abnormal": .99, "label": label, "_pkts": 3}


def test_ips_actions_and_protection(tmp_path):
    ips, _ = _ips(tmp_path)
    assert ips.decide(_row("8.8.8.8", 90)) == "BLOCK_IP"
    assert ips.decide(_row("8.8.8.8", 70)) == "DROP_FLOW"
    assert ips.decide(_row("8.8.8.8", 45, "Suspicious")) == "THROTTLE"
    assert ips.decide(_row("8.8.8.8", 5, "Normal")) == "ALLOW"
    assert ips.decide(_row("10.0.0.1", 99)) == "ALLOW"       # protected infra


def test_analyst_override_and_escalation(tmp_path):
    ips, lg = _ips(tmp_path)
    ips.analyst_override("8.8.4.4", "allow", "waniza", "false positive")
    assert ips.decide(_row("8.8.4.4", 99)) == "ALLOW"
    ips.ov.set("6.6.6.6", "block")
    assert ips.decide(_row("6.6.6.6", 1, "Normal")) == "BLOCK_IP"
    for _ in range(CFG.strikes_to_block):                    # repeated flags -> block
        act, _ = ips.respond(_row("7.7.7.7", 50, "Suspicious"), 1.0)
    assert "7.7.7.7" in ips.blocked
    assert verify_log(lg.path)[0]


def test_firewall_rejects_invalid_ip(tmp_path):
    fw = Firewall(tmp_path / "fw.sh")
    with pytest.raises(ValueError):
        fw.block_ip("1.1.1.1; rm -rf /")
