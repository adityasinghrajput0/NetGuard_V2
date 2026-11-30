"""Capture live traffic on one interface, label every expired flow, and append it to
data/local_captured.csv so ml/train.py can merge it in and remove train/serve domain shift.

This script only sniffs and labels; it does not generate any traffic. Run normal
browsing for a `Benign` pass. For a `DDoS` pass, generate traffic yourself from a
second device with a tool you already have permission to use (your README section 4,
Phase 5, names `hping3` for this), while this script runs on the receiving machine.

Usage (admin/root required for live capture):
    python -m ml.collect_local --iface "Wi-Fi" --label Benign --duration 120
    python -m ml.collect_local --iface "Wi-Fi" --label DDoS --duration 30

Only you run this, on your own machine and network, against traffic you generated
or consented to receive.
"""

from __future__ import annotations

import argparse
import csv
import os
import time
from pathlib import Path

from capture.features import compute_features, feature_names
from capture.flow_table import FlowTable, PacketRecord

DATA_DIR = Path(__file__).resolve().parent.parent / "data"
OUT_FILE = DATA_DIR / "local_captured.csv"
VALID_LABELS = ("Benign", "DDoS")


def to_record(pkt) -> PacketRecord | None:
    # Local import: keeps this module importable (and testable) without Scapy installed.
    from scapy.all import IP, TCP, UDP

    if IP not in pkt:
        return None
    ip = pkt[IP]
    sport = dport = flags = 0
    if TCP in pkt:
        sport, dport, flags = pkt[TCP].sport, pkt[TCP].dport, int(pkt[TCP].flags)
    elif UDP in pkt:
        sport, dport = pkt[UDP].sport, pkt[UDP].dport
    return PacketRecord(
        ts=float(pkt.time), src_ip=ip.src, src_port=int(sport), dst_ip=ip.dst,
        dst_port=int(dport), proto=int(ip.proto), length=int(ip.len or len(pkt)), flags=flags,
    )


def append_rows(rows: list[dict], names: list[str]) -> None:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    is_new = not OUT_FILE.exists() or OUT_FILE.stat().st_size == 0
    with OUT_FILE.open("a", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=[*names, "label"])
        if is_new:
            writer.writeheader()
        writer.writerows(rows)


def run(iface: str, label: str, duration: float) -> int:
    from scapy.all import AsyncSniffer

    names = feature_names()
    table = FlowTable()
    collected: list[dict] = []

    def on_packet(pkt) -> None:
        rec = to_record(pkt)
        if rec is not None:
            for flow in table.add(rec):
                collected.append({**compute_features(flow), "label": label})

    sniffer = AsyncSniffer(iface=iface, filter="ip", store=False, prn=on_packet)
    sniffer.start()
    time.sleep(0.5)
    if not sniffer.running:
        raise SystemExit("Sniffer failed to start. Run as admin/root, check Npcap and --iface.")

    print(f"Capturing on {iface} for {duration:.0f}s, labelling every flow '{label}'...")
    end = time.time() + duration
    try:
        while time.time() < end:
            time.sleep(1.0)
            for flow in table.flush(time.time()):
                collected.append({**compute_features(flow), "label": label})
    finally:
        sniffer.stop()
        for flow in table.flush_all():
            collected.append({**compute_features(flow), "label": label})

    append_rows(collected, names)
    print(f"Saved {len(collected)} '{label}' flows to {OUT_FILE}")
    return len(collected)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    parser.add_argument("--iface", default=os.environ.get("INTERFACE"))
    parser.add_argument("--label", required=True, choices=VALID_LABELS)
    parser.add_argument("--duration", type=float, default=120.0, help="seconds to capture")
    args = parser.parse_args()
    if not args.iface:
        parser.error("--iface is required")
    run(args.iface, args.label, args.duration)


if __name__ == "__main__":
    main()