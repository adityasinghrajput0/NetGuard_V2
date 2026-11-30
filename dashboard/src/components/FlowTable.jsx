import { formatTime } from "../utils";

/** Last 20 classified flows, newest first. */
export default function FlowTable({ flows }) {
  const rows = flows.slice(0, 20);
  return (
    <div className="table-wrap">
      <table>
        <thead>
          <tr>
            <th>Time</th>
            <th>Source IP</th>
            <th>Dest Port</th>
            <th>Prediction</th>
            <th>Confidence</th>
            <th>Top Trigger Feature</th>
          </tr>
        </thead>
        <tbody>
          {rows.length === 0 && (
            <tr>
              <td colSpan={6} className="empty">
                Waiting for traffic…
              </td>
            </tr>
          )}
          {rows.map((f) => (
            <tr key={f.id} className={f.label === "DDoS" ? "row-ddos" : ""}>
              <td>{formatTime(f.ts)}</td>
              <td className="mono">{f.src_ip}</td>
              <td className="mono">{f.dst_port}</td>
              <td>
                <span className={`badge ${f.label === "DDoS" ? "badge-ddos" : "badge-benign"}`}>
                  {f.label}
                </span>
              </td>
              <td>{(f.confidence * 100).toFixed(1)}%</td>
              <td className="mono">{f.top_reasons?.[0] ?? "-"}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}