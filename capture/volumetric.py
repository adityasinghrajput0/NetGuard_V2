"""Destination-side rate counter: a second, independent detector that catches floods
even when the attacker spoofs a different source IP/port on every packet.

The flow-based ML classifier (flow_table.py + features.py) groups packets by the
full 5-tuple (src_ip, src_port, dst_ip, dst_port, proto). A spoofed flood defeats that
grouping on purpose: every packet gets its own fake source, so each "flow" has just
1 packet and never accumulates the SYN/rate pattern the model was trained on.

This module ignores source entirely and counts incoming SYN/UDP packets per
(dst_ip, dst_port, proto) — i.e. "how fast is this one destination being hit, no
matter who claims to be sending it." A spoofer cannot hide from this because the
packets still have to actually arrive at the real destination to have any effect.

This complements, not replaces, the ML flow classifier:
- single real attacker, no spoofing -> ML classifier catches it (per-flow pattern)
- spoofed / many-source flood        -> this rate counter catches it (per-destination volume)
"""

from __future__ import annotations

import threading
from collections import defaultdict
from dataclasses import dataclass

SYN = 0x02
TCP, UDP = 6, 17

DEFAULT_THRESHOLD_PPS = 500.0  # packets/sec to one (dst_ip, dst_port) before alerting


@dataclass(frozen=True)
class VolumetricAlert:
    dst_ip: str
    dst_port: int
    protocol: int
    rate_pps: float
    window_seconds: float


class RateCounter:
    """Counts incoming SYN/UDP packets per destination across a caller-driven window.

    Usage mirrors FlowTable: call `add()` per packet, call `flush(window_seconds)`
    about once a window to get back any destinations that crossed the threshold.
    """

    def __init__(self, threshold_pps: float = DEFAULT_THRESHOLD_PPS):
        if threshold_pps <= 0:
            raise ValueError("threshold_pps must be > 0")
        self.threshold_pps = threshold_pps
        self._counts: dict[tuple[str, int, int], int] = defaultdict(int)
        self._lock = threading.Lock()

    def add(self, dst_ip: str, dst_port: int, proto: int, flags: int = 0) -> None:
        """Count one packet if it's TCP-SYN or UDP; everything else is ignored."""
        if proto == TCP and not (flags & SYN):
            return
        if proto not in (TCP, UDP):
            return
        with self._lock:
            self._counts[(dst_ip, dst_port, proto)] += 1

    def flush(self, window_seconds: float) -> list[VolumetricAlert]:
        """Close out the current window: return alerts for destinations over threshold,
        reset all counts for the next window."""
        if window_seconds <= 0:
            raise ValueError("window_seconds must be > 0")
        with self._lock:
            counts = dict(self._counts)
            self._counts.clear()
        alerts = [
            VolumetricAlert(dst_ip, dst_port, proto, count / window_seconds, window_seconds)
            for (dst_ip, dst_port, proto), count in counts.items()
            if count / window_seconds >= self.threshold_pps
        ]
        alerts.sort(key=lambda a: a.rate_pps, reverse=True)
        return alerts