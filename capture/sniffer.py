"""Live packet sniffer: Scapy -> flow table -> 10 features -> POST /ingest/flows.
Also feeds a destination-side rate counter -> POST /ingest/volumetric, which catches
floods that spoof a different source IP/port per packet (see capture/volumetric.py).

Run as admin/root (Npcap is required on Windows):
    python -m capture.sniffer --list-ifaces
    sudo venv/bin/python -m capture.sniffer --iface "Wi-Fi"
    python -m capture.sniffer --iface "Wi-Fi" --no-post      # print only, no API needed
    python -m capture.sniffer --iface "Wi-Fi" --rate-threshold 300   # tune the volumetric alert

AsyncSniffer already runs in its own background thread, so the main thread does
the once-per-second timeout flush and the batched POST.
"""

from __future__ import annotations

import argparse
import logging
import os
import queue
import time

import requests
from scapy.all import IP, TCP, UDP, AsyncSniffer, conf

from capture.features import flow_to_payload
from capture.flow_table import Flow, FlowTable, PacketRecord
from capture.volumetric import RateCounter, VolumetricAlert

log = logging.getLogger("sniffer")


def to_record(pkt) -> PacketRecord | None:
    if IP not in pkt:
        return None
    ip = pkt[IP]
    sport = dport = flags = 0
    if TCP in pkt:
        sport, dport, flags = pkt[TCP].sport, pkt[TCP].dport, int(pkt[TCP].flags)
    elif UDP in pkt:
        sport, dport = pkt[UDP].sport, pkt[UDP].dport
    return PacketRecord(
        ts=float(pkt.time),
        src_ip=ip.src,
        src_port=int(sport),
        dst_ip=ip.dst,
        dst_port=int(dport),
        proto=int(ip.proto),
        length=int(ip.len or len(pkt)),
        flags=flags,
    )


def summarize(payload: dict) -> str:
    f = payload["features"]
    return (f"{payload['src_ip']}:{payload['src_port']} -> {payload['dst_ip']}:{payload['dst_port']} "
            f"proto={payload['protocol']} pkts={f['total_fwd_packets'] + f['total_bwd_packets']} "
            f"dur={f['flow_duration']:.2f}s pps={f['flow_packets_per_sec']:.1f} "
            f"syn={f['syn_flag_count']} ack={f['ack_flag_count']}")


def send(flows: list[Flow], api_url: str, post: bool) -> None:
    if not flows:
        return
    payloads = [flow_to_payload(f) for f in flows]
    for p in payloads:
        print(summarize(p))
    if not post:
        return
    for i in range(0, len(payloads), 500):  # send in chunks of 500
        chunk = payloads[i:i + 500]
        try:
            resp = requests.post(f"{api_url}/ingest/flows", json={"flows": chunk}, timeout=3)
            if resp.status_code >= 400:
                log.warning("API returned %s: %s", resp.status_code, resp.text[:200])
        except requests.RequestException as exc:
            log.warning("API unreachable (%s); dropped %d flows", exc.__class__.__name__, len(chunk))


def send_volumetric(alerts: list[VolumetricAlert], api_url: str, post: bool) -> None:
    if not alerts:
        return
    for a in alerts:
        print(f"[VOLUMETRIC] dst={a.dst_ip}:{a.dst_port} proto={a.protocol} "
              f"rate={a.rate_pps:.0f} pkts/s over {a.window_seconds:.0f}s "
              f"(spoofing-resistant: counted regardless of source)")
    if not post:
        return
    payload = {"alerts": [
        {"dst_ip": a.dst_ip, "dst_port": a.dst_port, "protocol": a.protocol,
         "rate_pps": a.rate_pps, "window_seconds": a.window_seconds}
        for a in alerts
    ]}
    try:
        resp = requests.post(f"{api_url}/ingest/volumetric", json=payload, timeout=3)
        if resp.status_code >= 400:
            log.warning("API returned %s: %s", resp.status_code, resp.text[:200])
    except requests.RequestException as exc:
        log.warning("API unreachable (%s); dropped %d volumetric alerts",
                    exc.__class__.__name__, len(alerts))


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    parser.add_argument("--iface", default=os.environ.get("INTERFACE"))
    parser.add_argument("--api-url", default=os.environ.get("API_URL", "http://localhost:8000"))
    parser.add_argument("--no-post", action="store_true", help="print flows, do not call the API")
    parser.add_argument("--rate-threshold", type=float,
                         default=float(os.environ.get("RATE_THRESHOLD_PPS", "500")),
                         help="packets/sec to one destination before a volumetric alert fires")
    parser.add_argument("--list-ifaces", action="store_true")
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")

    if args.list_ifaces:
        print(conf.ifaces)
        return
    if not args.iface:
        parser.error("--iface is required (use --list-ifaces to see names)")

    table = FlowTable()
    rate_counter = RateCounter(threshold_pps=args.rate_threshold)
    expired: queue.Queue[Flow] = queue.Queue()

    def on_packet(pkt) -> None:
        try:
            rec = to_record(pkt)
            if rec is not None:
                rate_counter.add(rec.dst_ip, rec.dst_port, rec.proto, rec.flags)
                for flow in table.add(rec):
                    expired.put(flow)
        except Exception:  # never let one bad packet kill the sniffer
            log.exception("packet handling failed")

    sniffer = AsyncSniffer(iface=args.iface, filter="ip", store=False, prn=on_packet)
    sniffer.start()
    time.sleep(0.5)
    if not sniffer.running:
        raise SystemExit("Sniffer failed to start. Run as admin/root, check Npcap and --iface.")
    log.info("Sniffing on %s (Ctrl+C to stop)", args.iface)

    def drain(extra: list[Flow]) -> None:
        batch = list(extra)
        while not expired.empty():
            batch.append(expired.get_nowait())
        send(batch, args.api_url, not args.no_post)

    try:
        while True:
            time.sleep(1.0)
            drain(table.flush(time.time()))
            send_volumetric(rate_counter.flush(1.0), args.api_url, not args.no_post)
    except KeyboardInterrupt:
        log.info("Stopping...")
    finally:
        sniffer.stop()
        drain(table.flush_all())


if __name__ == "__main__":
    main()