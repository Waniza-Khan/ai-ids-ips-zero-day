"""End-to-end streaming pipeline: capture -> window -> features -> ML ->
score -> IPS -> logs. Works for PCAP replay and live capture."""
import csv
import time

import pandas as pd

from .config import CFG, Config
from .features import PortStats, build_flows, flow_id, flow_key
from .scoring import score_flows


class StreamingDetector:
    """Feed packets with add(); windows are scored as they close."""

    PKT_COLS = ["ts", "src", "dst", "proto", "sport", "dport", "flags", "size",
                "flow_id", "threat_score", "label", "action"]

    def __init__(self, det, ips, logger, cfg: Config = CFG, packet_log=None):
        self.det, self.ips, self.logger, self.cfg = det, ips, logger, cfg
        self._pf = open(packet_log, "w", newline="") if packet_log else None
        self._pw = csv.writer(self._pf) if self._pf else None
        if self._pw:
            self._pw.writerow(self.PKT_COLS)
        self.buf: list[dict] = []
        self.win_start: float | None = None
        self.results: list[pd.DataFrame] = []
        self.packets = 0
        self.proc_time = 0.0
        self.response_ms: list[float] = []

    def add(self, rec: dict):
        self.packets += 1
        if self.win_start is None:
            self.win_start = rec["ts"]
        if rec["ts"] - self.win_start >= self.cfg.window_sec:
            self.flush()
            self.win_start = rec["ts"]
        self.buf.append(rec)

    def flush(self):
        if not self.buf:
            return
        t0 = time.perf_counter()
        flows = build_flows(self.buf, self.det.port_stats)
        scored = score_flows(self.det, flows, self.cfg)
        actions = []
        for _, row in scored.iterrows():
            act, ms = self.ips.respond(row, self.buf[-1]["ts"])
            actions.append(act)
            if act != "ALLOW":
                self.response_ms.append(ms)
        scored["action"] = actions
        if self._pw:                       # every packet, with its flow verdict
            info = {r.flow_id: (r.threat_score, r.label, r.action)
                    for r in scored.itertuples()}
            for p in self.buf:
                fid = flow_id(flow_key(p))
                sc, lb, ac = info.get(fid, (0.0, "Normal", "ALLOW"))
                self._pw.writerow([p["ts"], p["src"], p["dst"], p["proto"], p["sport"],
                                   p["dport"], p["flags"], p["size"], fid, sc, lb, ac])
        self.proc_time += time.perf_counter() - t0
        self.results.append(scored)
        self.logger.log("window", ts=self.win_start, packets=len(self.buf),
                        flows=len(scored),
                        threats=int((scored["label"] != "Normal").sum()))
        self.buf = []

    def finish(self) -> pd.DataFrame:
        self.flush()
        if self._pf:
            self._pf.close()
        return pd.concat(self.results, ignore_index=True) if self.results else pd.DataFrame()


def train_flows(packets) -> pd.DataFrame:
    """Window packets (iterable of records) into a flow table for training."""
    cfg, buf, start, dfs = CFG, [], None, []
    for r in packets:
        start = r["ts"] if start is None else start
        if r["ts"] - start >= cfg.window_sec:
            dfs.append(build_flows(buf)); buf, start = [], r["ts"]
        buf.append(r)
    if buf:
        dfs.append(build_flows(buf))
    flows = pd.concat(dfs, ignore_index=True)
    ps = PortStats.fit(flows)
    # recompute port rarity with learned stats
    flows["port_rarity"] = flows["dport"].map(ps.rarity)
    return flows, ps
