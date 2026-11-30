"""Offline demo fallback: stream ml/artifacts/sample_test.csv to POST /ingest/flows.

    python -m capture.replay                       # ~5 flows/s, ~15% DDoS, until Ctrl+C
    python -m capture.replay --rate 10 --ddos-fraction 0.5 --count 200

No admin rights or packet capture needed. The CSV `label` column is used only to pick
rows for the mix and for the console log; it is not sent to the API.
"""

from __future__ import annotations

import argparse
import csv
import os
import random
import time
from pathlib import Path

import requests

from capture.features import INT_FEATURES, feature_names

SAMPLE = Path(__file__).resolve().parent.parent / "ml" / "artifacts" / "sample_test.csv"
ATTACKER_IP = "192.168.137.45"
VICTIM_IP = "192.168.137.1"


def build_flow(row: dict, names: list[str], is_ddos: bool) -> dict:
    feats = {n: (int(float(row[n])) if n in INT_FEATURES else float(row[n])) for n in names}
    proto = 6 if feats["syn_flag_count"] > 0 or feats["ack_flag_count"] > 0 else 17
    if is_ddos:
        src_ip, dst_port = ATTACKER_IP, (80 if proto == 6 else 53)
    else:
        src_ip, dst_port = f"192.168.137.{random.randint(2, 40)}", random.choice([80, 443, 53])
    return {
        "src_ip": src_ip,
        "dst_ip": VICTIM_IP,
        "src_port": random.randint(1024, 65535),
        "dst_port": dst_port,
        "protocol": proto,
        "features": feats,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    parser.add_argument("--api-url", default=os.environ.get("API_URL", "http://localhost:8000"))
    parser.add_argument("--rate", type=float, default=5.0, help="flows per second")
    parser.add_argument("--ddos-fraction", type=float, default=0.15)
    parser.add_argument("--count", type=int, default=0, help="stop after N flows (0 = forever)")
    args = parser.parse_args()

    if not SAMPLE.exists():
        raise SystemExit(f"{SAMPLE} not found. Run `python ml/train.py` first.")
    names = feature_names()
    with SAMPLE.open(newline="") as fh:
        rows = list(csv.DictReader(fh))
    ddos = [r for r in rows if r.get("label") == "1"]
    benign = [r for r in rows if r.get("label") != "1"]
    if not ddos or not benign:
        ddos = benign = rows  # no usable label column: single pool

    print(f"Replaying to {args.api_url} at {args.rate} flows/s (Ctrl+C to stop)")
    sent = 0
    try:
        while args.count == 0 or sent < args.count:
            is_ddos = random.random() < args.ddos_fraction
            row = random.choice(ddos if is_ddos else benign)
            flow = build_flow(row, names, is_ddos)
            try:
                resp = requests.post(f"{args.api_url}/ingest/flows", json={"flows": [flow]}, timeout=3)
                status = resp.status_code
            except requests.RequestException as exc:
                status = exc.__class__.__name__
            sent += 1
            print(f"[{sent}] true={'DDoS' if is_ddos else 'Benign':6} "
                  f"{flow['src_ip']} -> :{flow['dst_port']} status={status}")
            time.sleep(1.0 / args.rate)
    except KeyboardInterrupt:
        pass
    print(f"Sent {sent} flows.")


if __name__ == "__main__":
    main()