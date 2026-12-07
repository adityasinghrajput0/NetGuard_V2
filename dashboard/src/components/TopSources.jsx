/** Ranked list of the sources behind the most flood flows, with proportional bars. */
export default function TopSources({ sources, selected, onSelect }) {
  const max = sources[0]?.count || 1;
  return (
    <ol className="sources">
      {sources.length === 0 && <li className="sources-empty">No flood sources in the last minute.</li>}
      {sources.map((s, i) => (
        <li key={s.ip}>
          <button
            type="button"
            className={`source ${selected === s.ip ? "source-on" : ""}`}
            aria-pressed={selected === s.ip}
            title="Show this source in the flow log"
            onClick={() => onSelect(s.ip)}
          >
            <span className="rank">{i + 1}</span>
            <span className="ip mono">{s.ip}</span>
            <span className="bar"><i style={{ width: `${(s.count / max) * 100}%` }} /></span>
            <span className="count mono">{s.count}</span>
          </button>
        </li>
      ))}
    </ol>
  );
}
