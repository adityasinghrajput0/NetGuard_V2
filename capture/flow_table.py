"""Bidirectional flow tracker keyed by the canonical 5-tuple.

Scapy-free on purpose: the sniffer converts each packet into a ``PacketRecord``,
so this module (and ``features.py``) can be tested with fake packets.

Rules:
- The first packet of a flow defines the forward direction; the reverse is backward.
- A flow expires on TCP FIN/RST, after 5 s idle, or after 15 s of active duration.
- A packet that arrives after a flow was closed (for example the last ACK after a FIN)
  starts a new short flow. Assumption: acceptable noise for a mini project.
"""

from __future__ import annotations

import threading
from dataclasses import dataclass, field

IDLE_TIMEOUT = 5.0
ACTIVE_TIMEOUT = 15.0

FIN, SYN, RST, ACK = 0x01, 0x02, 0x04, 0x10
TCP, UDP = 6, 17


@dataclass(frozen=True)
class PacketRecord:
    ts: float  # seconds (epoch)
    src_ip: str
    src_port: int
    dst_ip: str
    dst_port: int
    proto: int
    length: int  # IP packet length in bytes
    flags: int = 0  # TCP flag bits; 0 for non-TCP


@dataclass
class Flow:
    src_ip: str  # forward direction = sender of the first packet
    src_port: int
    dst_ip: str
    dst_port: int
    proto: int
    first_ts: float
    last_ts: float
    # (ts, length, is_forward, tcp_flags) in arrival order
    packets: list[tuple[float, int, bool, int]] = field(default_factory=list)


def _key(p: PacketRecord) -> tuple:
    a, b = sorted([(p.src_ip, p.src_port), (p.dst_ip, p.dst_port)])
    return (a, b, p.proto)



class FlowTable:
    def __init__(self, idle_timeout: float = IDLE_TIMEOUT, active_timeout: float = ACTIVE_TIMEOUT):
        self.idle_timeout = idle_timeout
        self.active_timeout = active_timeout
        self._flows: dict[tuple, Flow] = {}
        self._lock = threading.Lock()

    def __len__(self) -> int:
        return len(self._flows)

    def add(self, pkt: PacketRecord) -> list[Flow]:
        """Add a packet. Returns flows that expired because of it (FIN/RST or 15 s limit)."""
        expired: list[Flow] = []
        key = _key(pkt)
        with self._lock:
            flow = self._flows.get(key)
            if flow is not None and pkt.ts - flow.first_ts > self.active_timeout:
                expired.append(self._flows.pop(key))
                flow = None
            if flow is None:
                flow = Flow(pkt.src_ip, pkt.src_port, pkt.dst_ip, pkt.dst_port, pkt.proto,
                            pkt.ts, pkt.ts)
                self._flows[key] = flow
            is_fwd = (pkt.src_ip, pkt.src_port) == (flow.src_ip, flow.src_port)
            flow.packets.append((pkt.ts, pkt.length, is_fwd, pkt.flags))
            flow.last_ts = max(flow.last_ts, pkt.ts)
            if pkt.proto == TCP and pkt.flags & (FIN | RST):
                expired.append(self._flows.pop(key))
        return expired

    def flush(self, now: float) -> list[Flow]:
        """Expire flows idle > idle_timeout or active longer than active_timeout."""
        expired: list[Flow] = []
        with self._lock:
            for key, flow in list(self._flows.items()):
                if (now - flow.last_ts > self.idle_timeout
                        or now - flow.first_ts > self.active_timeout):
                    expired.append(self._flows.pop(key))
        return expired

    def flush_all(self) -> list[Flow]:
        with self._lock:
            flows = list(self._flows.values())
            self._flows.clear()
        return flows