"""Compute the 10 behavioural features for one expired flow.

The output keys and their order come from ml/artifacts/features.json (written by
ml/train.py), the single source of truth. All times are in seconds.
Zero-duration flows return 0.0 for the rate features.
"""

from __future__ import annotations

import json
from pathlib import Path

import numpy as np

from capture.flow_table import ACK, SYN, TCP, Flow

FEATURES_PATH = Path(__file__).resolve().parent.parent / "ml" / "artifacts" / "features.json"
INT_FEATURES = {"total_fwd_packets", "total_bwd_packets", "syn_flag_count", "ack_flag_count"}

_names: list[str] | None = None


def feature_names() -> list[str]:
    global _names
    if _names is None:
        if not FEATURES_PATH.exists():
            raise FileNotFoundError(f"{FEATURES_PATH} not found. Run `python ml/train.py` first.")
        _names = json.loads(FEATURES_PATH.read_text())
    return _names


def compute_features(flow: Flow) -> dict[str, float | int]:
    ts = np.array([p[0] for p in flow.packets], dtype=float)
    lengths = np.array([p[1] for p in flow.packets], dtype=float)
    fwd = sum(1 for p in flow.packets if p[2])
    total = len(flow.packets)
    duration = float(ts.max() - ts.min()) if total else 0.0

    iats = np.diff(ts) if total > 1 else np.array([])
    is_tcp = flow.proto == TCP

    computed = {
        "flow_duration": duration,
        "total_fwd_packets": fwd,
        "total_bwd_packets": total - fwd,
        "flow_bytes_per_sec": float(lengths.sum()) / duration if duration > 0 else 0.0,
        "flow_packets_per_sec": total / duration if duration > 0 else 0.0,
        "flow_iat_mean": float(iats.mean()) if iats.size else 0.0,
        "flow_iat_std": float(iats.std()) if iats.size else 0.0,
        "packet_size_mean": float(lengths.mean()) if total else 0.0,
        "syn_flag_count": sum(1 for p in flow.packets if p[3] & SYN) if is_tcp else 0,
        "ack_flag_count": sum(1 for p in flow.packets if p[3] & ACK) if is_tcp else 0,
    }

    names = feature_names()
    if set(names) != set(computed):
        raise ValueError(f"features.json {names} does not match extractor {sorted(computed)}")
    return {n: (int(computed[n]) if n in INT_FEATURES else float(computed[n])) for n in names}


def flow_to_payload(flow: Flow) -> dict:
    """One entry of the POST /ingest/flows `flows` list."""
    return {
        "src_ip": flow.src_ip,
        "dst_ip": flow.dst_ip,
        "src_port": flow.src_port,
        "dst_port": flow.dst_port,
        "protocol": flow.proto,
        "features": compute_features(flow),
    }