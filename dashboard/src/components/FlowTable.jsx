import { Fragment, useState } from "react";
import { formatTime } from "../utils";

const SIGNALS = {
  flow_packets_per_sec: (v) => `${v} packets/s`,
  flow_bytes_per_sec: (v) => `${v} bytes/s`,
  flow_duration: (v) => `lasted ${v}s`,
  flow_iat_mean: (v) => `${v}s between packets`,
  flow_iat_std: (v) => `${v}s timing spread`,
  packet_size_mean: (v) => `${v}-byte packets`,
  syn_flag_count: (v) => `${v} SYN flags`,
  ack_flag_count: (v) => `${v} ACK flags`,
  total_fwd_packets: (v) => `${v} packets sent`,
  total_bwd_packets: (v) => `${v} packets back`,
};

function num(raw) {
  const n = Number(raw);
  if (!Number.isFinite(n)) return raw;
  return Math.abs(n) >= 1000 ? Math.round(n).toLocaleString() : String(Number(n.toPrecision(3)));
}

/** "flow_packets_per_sec: 18452" -> "18,452 packets/s" */
function signal(reason) {
  if (!reason) return "–";
  const [name, value] = reason.split(": ");
  return SIGNALS[name] ? SIGNALS[name](num(value)) : reason;
}

/** Last classified flows, newest first. `onlyFloods` hides benign rows. */
export default function FlowTable({ flows, onlyFloods, source, paused }) {
  const [openId, setOpenId] = useState(null);
  const rows = flows
    .filter((f) => (!onlyFloods || f.label === "DDoS") && (!source || f.src_ip === source))
    .slice(0, 25);
  return (
    <div className={`table-wrap ${paused ? "is-paused" : ""}`}>
      {paused && <p className="paused-note" role="status">Log paused. New flows keep arriving; resume to see them.</p>}
      <table>
        <thead>
          <tr>
            <th>Time</th>
            <th>Source</th>
            <th className="num">Port</th>
            <th>Verdict</th>
            <th className="num">Confidence</th>
            <th className="evidence">Main signal</th>
          </tr>
        </thead>
        <tbody>
          {rows.length === 0 && (
            <tr>
              <td colSpan={6} className="empty">
                {source ? `No ${onlyFloods ? "flood " : ""}flows from ${source} in the recent log.` : onlyFloods ? "No floods in the recent log." : "Waiting for traffic…"}
              </td>
            </tr>
          )}
          {rows.map((f) => {
            const flood = f.label === "DDoS";
            const open = openId === f.id;
            return (
              <Fragment key={f.id}>
                <tr
                  className={`row-click ${flood ? "row-flood" : ""} ${open ? "row-open" : ""}`}
                  onClick={() => setOpenId(open ? null : f.id)}
                >
                  <td className="mono muted">
                    <button
                      type="button"
                      className="row-btn"
                      aria-expanded={open}
                      aria-label={`${open ? "Hide" : "Show"} details for ${f.src_ip}`}
                      onClick={(e) => { e.stopPropagation(); setOpenId(open ? null : f.id); }}
                    >
                      <span className="caret" aria-hidden="true">›</span>
                    </button>
                    {formatTime(f.ts)}
                  </td>
                  <td className="mono">{f.src_ip}</td>
                  <td className="mono num">{f.dst_port}</td>
                  <td>
                    <span className={`verdict ${flood ? "verdict-flood" : ""}`}>
                      <i aria-hidden="true" />
                      {flood ? "Flood" : "Normal"}
                    </span>
                  </td>
                  <td className="mono num">{(f.confidence * 100).toFixed(1)}%</td>
                  <td className="mono muted evidence">{signal(f.top_reasons?.[0])}</td>
                </tr>
                {open && (
                  <tr className="row-detail">
                    <td colSpan={6}>
                      <p>
                        {flood ? "Flagged as a flood" : "Looks normal"} at {(f.confidence * 100).toFixed(1)}% confidence.
                        Signals the model weighed most:
                      </p>
                      <ul>
                        {(f.top_reasons?.length ? f.top_reasons : []).map((r) => (
                          <li key={r} className="mono">{signal(r)}</li>
                        ))}
                        {!f.top_reasons?.length && <li className="muted">No signals recorded.</li>}
                      </ul>
                    </td>
                  </tr>
                )}
              </Fragment>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}
