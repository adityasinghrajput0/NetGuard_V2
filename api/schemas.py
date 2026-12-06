"""Pydantic models for flow ingestion and the WebSocket/REST event payload (README 3B, 3C)."""

from __future__ import annotations

from pydantic import BaseModel, Field


class FlowFeatures(BaseModel):
    flow_duration: float
    total_fwd_packets: int
    total_bwd_packets: int
    flow_bytes_per_sec: float
    flow_packets_per_sec: float
    flow_iat_mean: float
    flow_iat_std: float
    packet_size_mean: float
    syn_flag_count: int
    ack_flag_count: int


class FlowIn(BaseModel):
    src_ip: str
    dst_ip: str
    src_port: int = 0
    dst_port: int = 0
    protocol: int
    features: FlowFeatures


class IngestRequest(BaseModel):
    flows: list[FlowIn] = Field(max_length=1000)


class FlowEvent(BaseModel):
    id: int
    timestamp: str  # ISO 8601 UTC, e.g. 2026-11-28T10:30:05Z
    src_ip: str
    dst_ip: str
    dst_port: int
    label: str  # "Benign" | "DDoS"
    confidence: float
    is_alert: bool
    top_reasons: list[str]

class VolumetricAlertIn(BaseModel):
    dst_ip: str
    dst_port: int
    protocol: int
    rate_pps: float
    window_seconds: float


class VolumetricIngestRequest(BaseModel):
    alerts: list[VolumetricAlertIn] = Field(max_length=1000)


class VolumetricEvent(BaseModel):
    """Broadcast-only (not persisted): a destination-side rate alert, independent of
    the per-flow ML classifier. Catches floods that spoof a different source per
    packet, which defeats flow-based grouping. See capture/volumetric.py.
    """

    timestamp: str
    dst_ip: str
    dst_port: int
    protocol: int
    rate_pps: float
    is_alert: bool = True