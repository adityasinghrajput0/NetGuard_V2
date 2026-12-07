import { useEffect, useState } from "react";
import Gauge from "./components/Gauge.jsx";
import StatusPanel from "./components/StatusPanel.jsx";
import TopSources from "./components/TopSources.jsx";
import FlowTable from "./components/FlowTable.jsx";
import TrafficChart from "./components/TrafficChart.jsx";
import { bucketCounts, isAlertActive, mergeEvent, mergeFlows } from "./utils";


const HOST = import.meta.env.VITE_API_HOST ?? "localhost:8000";
const HTTP_URL = `http://${HOST}`;
const WS_URL = `ws://${HOST}/ws/flows`;

export default function App() {
  const [flows, setFlows] = useState([]);
  const [connected, setConnected] = useState(false);
  const [lastAlert, setLastAlert] = useState(null);
  const [lastVolumetric, setLastVolumetric] = useState(null);
  const [now, setNow] = useState(Date.now());
  const [onlyFloods, setOnlyFloods] = useState(false);
  const [sourceFilter, setSourceFilter] = useState(null);
  const [frozen, setFrozen] = useState(null); // snapshot of flows while the log is paused

  // One tick per second drives the rolling chart and the banner auto-clear.
  useEffect(() => {
    const timer = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(timer);
  }, []);

  // Hydrate from /flows/recent, then stream over WebSocket with automatic reconnection.
  useEffect(() => {
    let closed = false;
    let socket = null;
    let timer = null;
    let attempt = 0;

    async function hydrate() {
      try {
        const res = await fetch(`${HTTP_URL}/flows/recent`);
        if (!res.ok || closed) return;
        const recent = await res.json();
        const hydrated = recent.map((e) => ({ ...e, ts: Date.parse(e.timestamp) }));
        setFlows((prev) => mergeFlows(prev, hydrated));
      } catch {
        // API not reachable yet; the WebSocket reconnect loop will trigger hydrate() again.
      }
    }

    function connect() {
      socket = new WebSocket(WS_URL);
      socket.onopen = () => {
        if (closed) return;
        attempt = 0;
        setConnected(true);
        hydrate();
      };
      socket.onmessage = (message) => {
        if (closed) return;
        const event = JSON.parse(message.data);
        const receivedAt = Date.now();
        if (event.type === "volumetric") {
          setLastVolumetric({
            dst_ip: event.dst_ip, dst_port: event.dst_port,
            rate_pps: event.rate_pps, receivedAt
          });
          return;
        }
        const flow = { ...event, ts: receivedAt };
        setFlows((prev) => mergeEvent(prev, flow));
        if (flow.is_alert) {
          setLastAlert({ src_ip: flow.src_ip, confidence: flow.confidence, receivedAt });
        }
      };
      socket.onclose = () => {
        if (closed) return;
        setConnected(false);
        timer = setTimeout(connect, Math.min(1000 * 2 ** attempt++, 5000));
      };
      socket.onerror = () => socket.close();
    }

    hydrate();
    connect();
    return () => {
      closed = true;
      clearTimeout(timer);
      socket?.close();
    };
  }, []);

  // Chart ends at the last *finished* second so the right edge doesn't dip while a second is still filling.
  const series = bucketCounts(flows, now - 1000);
  const sum = (xs) => xs.reduce((a, b) => a + b, 0);
  const benign60 = sum(series.benign);
  const ddos60 = sum(series.ddos);
  const activeAlert = isAlertActive(lastAlert, now) ? lastAlert : null;
  const activeVolumetric = isAlertActive(lastVolumetric, now) ? lastVolumetric : null;

  const total = benign60 + ddos60;
  const cutoff = Math.floor(now / 1000) - 60;
  const counts = new Map();
  for (const f of flows) {
    if (f.label === "DDoS" && Math.floor(f.ts / 1000) > cutoff) counts.set(f.src_ip, (counts.get(f.src_ip) ?? 0) + 1);
  }
  const sources = [...counts.entries()].map(([ip, count]) => ({ ip, count })).sort((a, b) => b.count - a.count).slice(0, 5);
  
  const logFlows = frozen ?? flows;
  const pickSource = (ip) => setSourceFilter((cur) => (cur === ip ? null : ip));

  return (
    <div className="app">
      <header className="topbar" data-enter>
        <span className="wordmark">NetGuard</span>
        <span className={`live ${connected ? "live-on" : "live-off"}`}>
          <i aria-hidden="true" />
          {connected ? "Live" : "Reconnecting…"}
        </span>
      </header>

      <main>
        <StatusPanel alert={activeAlert} volumetric={activeVolumetric} total={total} flood={ddos60} />

        <dl className="figures" data-enter>
          <div>
            <dt>Flows in the last minute</dt>
            <dd>{total.toLocaleString()}</dd>
          </div>
          <div>
            <dt>Flagged as flood</dt>
            <dd className={ddos60 ? "hot" : ""}>{ddos60.toLocaleString()}</dd>
          </div>
        </dl>

        <section className="block panel" data-enter aria-labelledby="chart-h">
          <div className="panel-head">
            <h2 id="chart-h">Flows per second</h2>
            <p className="key">
              <span><i className="k-normal" />Normal</span>
              <span><i className="k-flood" />Flood</span>
            </p>
          </div>
          <TrafficChart series={series} />
          <div className="panel-split">
            <div className="split-cell">
              <h3>Traffic mix</h3>
              <Gauge normal={benign60} flood={ddos60} />
            </div>
            <div className="split-cell">
              <h3>Top flood sources</h3>
              <TopSources sources={sources} selected={sourceFilter} onSelect={pickSource} />
            </div>
          </div>
        </section>

        <section className="block" data-enter aria-labelledby="log-h">
          <div className="block-head">
            <h2 id="log-h">Flow log</h2>
            <div className="controls">
              {sourceFilter && (
                <button type="button" className="chip" onClick={() => setSourceFilter(null)} title="Clear source filter">
                  <span className="mono">{sourceFilter}</span>
                  <span aria-hidden="true">×</span>
                  <span className="sr-only">Clear source filter</span>
                </button>
              )}
              <button
                type="button"
                className="ghost"
                aria-pressed={Boolean(frozen)}
                onClick={() => setFrozen(frozen ? null : flows)}
              >
                {frozen ? "Resume" : "Pause"}
              </button>
              <label className="toggle">
                <input type="checkbox" checked={onlyFloods} onChange={(e) => setOnlyFloods(e.target.checked)} />
                <span>Floods only</span>
              </label>
            </div>
          </div>
          <FlowTable flows={logFlows} onlyFloods={onlyFloods} source={sourceFilter} paused={Boolean(frozen)} />
        </section>
      </main>
    </div>
  );
}
