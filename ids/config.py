"""Central configuration: thresholds, weights, theme colours."""
from dataclasses import dataclass, field
import os
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = ROOT / "data"
OUTPUT_DIR = ROOT / "output"
MODEL_DIR = ROOT / "models"
REPORT_DIR = ROOT / "reports"
FIG_DIR = REPORT_DIR / "figures"

# Dark-navy SOC theme (shared by dashboard + matplotlib figures)
THEME = {
    "bg": "#0b1026",
    "panel": "#121a3a",
    "panel2": "#18224a",
    "text": "#e8ecff",
    "muted": "#8f9bc7",
    "blue": "#3b82f6",
    "cyan": "#22d3ee",
    "orange": "#f59e0b",
    "red": "#ef4444",
    "green": "#22c55e",
}

CLASSES = ("Normal", "Suspicious", "Zero-Day Threat")


@dataclass
class Config:
    window_sec: float = float(os.environ.get("IDS_WINDOW_SEC", 10.0))  # aggregation window (near real-time)
    # classification thresholds on the 0-100 threat score
    suspicious_threshold: float = 40.0
    zero_day_threshold: float = 65.0
    # IPS action thresholds
    block_threshold: float = 85.0       # >= : block source IP
    # score weights (sum to 1)
    w_anomaly: float = 0.65
    w_context: float = 0.15
    w_rate: float = 0.10
    w_rarity: float = 0.10
    # infrastructure never auto-blocked
    protected_ips: tuple = ("10.0.0.1", "10.0.0.2", "10.0.0.53")
    strikes_to_block: int = 5          # flagged flows before auto-block
    block_ttl_sec: float = 3600.0
    throttle_pps: int = 50
    model_type: str = "iforest"         # iforest | ocsvm
    seed: int = 42


CFG = Config()
