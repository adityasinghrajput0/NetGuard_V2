/** Half-ring split of Normal vs Flood, like a speedometer with two arcs. */
export default function Gauge({ normal, flood }) {
  const total = normal + flood;
  const R = 70;
  const C = Math.PI * R; // half circumference
  const floodLen = total ? (flood / total) * C : 0;
  const arc = `M ${90 - R} 90 A ${R} ${R} 0 0 1 ${90 + R} 90`;
  const pct = total ? Math.round((flood / total) * 100) : 0;
  return (
    <figure className="gauge" aria-label={`${pct}% of recent traffic is flood`}>
      <svg viewBox="0 0 180 100" role="img" aria-hidden="true">
        <path d={arc} className="g-track" />
        <path d={arc} className="g-normal" strokeDasharray={`${C - floodLen} ${C}`} strokeDashoffset={-floodLen} />
        {floodLen > 0 && <path d={arc} className="g-flood" strokeDasharray={`${floodLen} ${C}`} />}
      </svg>
      <figcaption>
        <strong>{pct}%</strong>
        <span>of flows are floods</span>
      </figcaption>
    </figure>
  );
}
