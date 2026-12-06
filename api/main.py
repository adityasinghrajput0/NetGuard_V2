"""NetGuard AI backend.

    uvicorn api.main:app --reload --port 8000

POST /ingest/flows  -> classify, store in SQLite, broadcast over WebSocket
GET  /flows/recent  -> last 50 records, newest first (hydrates the dashboard)
WS   /ws/flows      -> live JSON events
GET  /health
"""

from __future__ import annotations

import json
import logging
from contextlib import asynccontextmanager
from datetime import datetime, timezone

from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from fastapi.concurrency import run_in_threadpool
from fastapi.middleware.cors import CORSMiddleware

from api.database import FlowLog, SessionLocal, init_db
from api.inference import Detector
from api.schemas import FlowEvent, IngestRequest
from api.schemas import FlowEvent, IngestRequest, VolumetricEvent, VolumetricIngestRequest

log = logging.getLogger("netguard.api")
logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")

detector: Detector | None = None


class ConnectionManager:
    def __init__(self) -> None:
        self.active: list[WebSocket] = []

    async def connect(self, ws: WebSocket) -> None:
        await ws.accept()
        self.active.append(ws)
        log.info("WebSocket client connected (%d total)", len(self.active))

    def disconnect(self, ws: WebSocket) -> None:
        if ws in self.active:
            self.active.remove(ws)
            log.info("WebSocket client disconnected (%d left)", len(self.active))

    async def broadcast(self, events: list[dict]) -> None:
        for ws in list(self.active):
            try:
                for event in events:
                    await ws.send_json(event)
            except Exception:  # noqa: BLE001 - any send failure means a dead client
                self.disconnect(ws)


manager = ConnectionManager()


@asynccontextmanager
async def lifespan(app: FastAPI):
    global detector
    init_db()
    detector = Detector()  # fails fast with a clear message if model.pkl is missing
    log.info("Model loaded; alert threshold %.2f", detector.alert_threshold)
    yield


app = FastAPI(title="NetGuard AI", lifespan=lifespan)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173", "http://127.0.0.1:5173"],
    allow_methods=["*"],
    allow_headers=["*"],
)


def _to_event(row: FlowLog) -> dict:
    return FlowEvent(
        id=row.id,
        timestamp=row.timestamp.strftime("%Y-%m-%dT%H:%M:%SZ"),
        src_ip=row.src_ip,
        dst_ip=row.dst_ip,
        dst_port=row.dst_port,
        label=row.label,
        confidence=row.confidence,
        is_alert=row.is_alert,
        top_reasons=json.loads(row.top_reasons),
    ).model_dump()


def _classify_and_store(req: IngestRequest) -> list[dict]:
    """Blocking work (inference + SQLite); run in a worker thread."""
    predictions = detector.predict([f.features.model_dump() for f in req.flows])
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    logs = [
        FlowLog(
            timestamp=now,
            src_ip=f.src_ip,
            dst_ip=f.dst_ip,
            dst_port=f.dst_port,
            label=p.label,
            confidence=p.confidence,
            is_alert=p.is_alert,
            top_reasons=json.dumps(p.top_reasons),
        )
        for f, p in zip(req.flows, predictions)
    ]
    with SessionLocal() as db:
        db.add_all(logs)
        db.commit()
    return [_to_event(row) for row in logs]


@app.get("/health")
def health() -> dict:
    return {"status": "ok", "model_loaded": detector is not None}


@app.post("/ingest/flows")
async def ingest_flows(req: IngestRequest) -> dict:
    events = await run_in_threadpool(_classify_and_store, req)
    await manager.broadcast(events)
    return {"ingested": len(events), "alerts": sum(e["is_alert"] for e in events)}


@app.get("/flows/recent", response_model=list[FlowEvent])
def recent_flows() -> list[dict]:
    with SessionLocal() as db:
        rows = db.query(FlowLog).order_by(FlowLog.id.desc()).limit(50).all()
        return [_to_event(r) for r in rows]


@app.websocket("/ws/flows")
async def ws_flows(ws: WebSocket) -> None:
    await manager.connect(ws)
    try:
        while True:
            await ws.receive_text()  # keeps the socket open; client messages are ignored
    except WebSocketDisconnect:
        pass
    finally:
        manager.disconnect(ws)

@app.post("/ingest/volumetric")
async def ingest_volumetric(req: VolumetricIngestRequest) -> dict:
    """Broadcast-only: these alerts come from the sniffer's destination-side rate
    counter, not the ML classifier, so there is no per-flow row to store. They catch
    floods where the attacker spoofs a different source per packet."""
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    events = [
        {
            "type": "volumetric",
            **VolumetricEvent(
                timestamp=now, dst_ip=a.dst_ip, dst_port=a.dst_port,
                protocol=a.protocol, rate_pps=a.rate_pps,
            ).model_dump(),
        }
        for a in req.alerts
    ]
    await manager.broadcast(events)
    log.info("volumetric alerts: %s", [(e["dst_ip"], e["dst_port"], round(e["rate_pps"])) for e in events])
    return {"broadcast": len(events)}