import { Activity, Wifi, WifiOff } from "lucide-react";
import { useEffect, useState } from "react";
import AlertBanner from "./components/AlertBanner.jsx";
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
  const [now, setNow] = useState(Date.now());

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
        const flow = { ...event, ts: Date.now() };
        setFlows((prev) => mergeEvent(prev, flow));
        if (flow.is_alert) {
          setLastAlert({ src_ip: flow.src_ip, confidence: flow.confidence, receivedAt: flow.ts });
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

  const series = bucketCounts(flows, now);
  const sum = (xs) => xs.reduce((a, b) => a + b, 0);
  const benign60 = sum(series.benign);
  const ddos60 = sum(series.ddos);
  const activeAlert = isAlertActive(lastAlert, now) ? lastAlert : null;

  return (
    <div className="app">
      <header className="header">
        <div className="brand">
          <Activity size={26} />
          <div>
            <h1>NetGuard AI</h1>
            <p>Real-time DDoS detection · SYN &amp; UDP floods</p>
          </div>
        </div>
        <div className="stats">
          <div className="stat">
            <span className="stat-value">{benign60}</span>
            <span className="stat-label">Benign (60s)</span>
          </div>
          <div className="stat">
            <span className="stat-value stat-ddos">{ddos60}</span>
            <span className="stat-label">DDoS (60s)</span>
          </div>
          <div className={`chip ${connected ? "chip-on" : "chip-off"}`}>
            {connected ? <Wifi size={16} /> : <WifiOff size={16} />}
            {connected ? "Live" : "Reconnecting…"}
          </div>
        </div>
      </header>

      <AlertBanner alert={activeAlert} />

      <section className="card">
        <h2>Traffic: last 60 seconds</h2>
        <TrafficChart series={series} />
      </section>

      <section className="card">
        <h2>Recent flows</h2>
        <FlowTable flows={flows} />
      </section>
    </div>
  );
}