import {
  CategoryScale,
  Chart as ChartJS,
  Filler,
  LineElement,
  LinearScale,
  PointElement,
} from "chart.js";
import { useMemo, useRef } from "react";
import { Line } from "react-chartjs-2";

ChartJS.register(CategoryScale, LinearScale, PointElement, LineElement, Filler);

const TICK = "#A1A1A6"; // Sub
const GRID = "#1D1D20"; // Hairline
const NORMAL = "#6149DE"; // Deep Violet
const FLOOD = "#EEE9FF"; // Glow
const MONO = { family: "Geist Mono", size: 11 };

function series(label, data, color, fill) {
  return {
    label,
    data,
    borderColor: color,
    backgroundColor: fill,
    fill: true,
    tension: 0.4,
    cubicInterpolationMode: "monotone",
    // only the newest point is marked; hover never touches the chart itself
    pointRadius: (ctx) => (ctx.dataIndex === ctx.dataset.data.length - 1 ? 4 : 0),
    pointBackgroundColor: color,
    pointBorderColor: "#121214",
    pointBorderWidth: 2,
    borderWidth: 2,
  };
}

const options = {
  responsive: true,
  maintainAspectRatio: false,
  animation: { duration: 900, easing: "linear" },
  events: [], // no Chart.js hover/tooltip: hover is an overlay (see TrafficChart), so it can't disturb the lines
  plugins: { legend: { display: false }, tooltip: { enabled: false } },
  scales: {
    x: {
      grid: { color: GRID, drawTicks: false },
      border: { color: GRID },
      ticks: {
        color: TICK,
        maxTicksLimit: 5,
        maxRotation: 0,
        padding: 8,
        font: MONO,
        callback(value) {
          const secs = 59 - value;
          return secs <= 0 ? "now" : `${secs + 1}s ago`;
        },
      },
    },
    y: {
      beginAtZero: true,
      suggestedMax: 5,
      border: { display: false },
      grid: { color: GRID, drawTicks: false },
      ticks: { color: TICK, precision: 0, maxTicksLimit: 5, padding: 10, font: MONO },
    },
  },
};

/** Weighted 1-2-1 moving average: removes the per-second jitter without hiding a spike. */
function smooth(values) {
  return values.map((v, i) => {
    const a = values[i - 1] ?? v;
    const b = values[i + 1] ?? v;
    return Math.round(((a + 2 * v + b) / 4) * 100) / 100;
  });
}

/** Rolling 60 s line chart. `series` = { labels, benign, ddos } from bucketCounts().
 * Hover is a DOM overlay (crosshair, two dots, a card) moved with CSS transforms,
 * so it glides and never triggers a Chart.js redraw. */
export default function TrafficChart({ series: s }) {
  const chartRef = useRef(null);
  const wrapRef = useRef(null);

  const data = useMemo(
    () => ({
      labels: s.labels,
      datasets: [
        series("Normal", smooth(s.benign), NORMAL, "rgba(97,73,222,0.22)"),
        series("Flood", smooth(s.ddos), FLOOD, "rgba(238,233,255,0.10)"),
      ],
    }),
    [s],
  );

  const q = (sel) => wrapRef.current?.querySelector(sel);
  const pxRef = useRef(null);
  const rafRef = useRef(0);

  // The line animates for ~1s after each data tick, so re-place the overlay every frame
  // from the points Chart.js is actually drawing (not from the new data values).
  function loop() {
    if (pxRef.current == null) return;
    place(pxRef.current);
    rafRef.current = requestAnimationFrame(loop);
  }

  function hide() {
    pxRef.current = null;
    cancelAnimationFrame(rafRef.current);
    for (const sel of [".chart-cross", ".chart-tip", ".dot-n", ".dot-f"]) {
      const el = q(sel);
      if (el) {
        el.style.opacity = 0;
        el.dataset.on = "";
      }
    }
  }

  function onMove(e) {
    const chart = chartRef.current;
    const wrap = wrapRef.current;
    if (!chart || !wrap) return;
    const px = e.clientX - wrap.getBoundingClientRect().left;
    const { left, right } = chart.chartArea;
    if (px < left - 4 || px > right + 4) return hide();
    const starting = pxRef.current == null;
    pxRef.current = px;
    place(px);
    if (starting) rafRef.current = requestAnimationFrame(loop);
  }

  function place(px) {
    const chart = chartRef.current;
    if (!chart) return;
    const { left, right, top, bottom } = chart.chartArea;

    const last = s.labels.length - 1;
    const idx = Math.max(0, Math.min(last, Math.round(chart.scales.x.getValueForPixel(px))));
    const pt = (i) => chart.getDatasetMeta(i).data[idx];
    const x = pt(0)?.x ?? chart.scales.x.getPixelForValue(idx);
    const yN = pt(0)?.y ?? chart.scales.y.getPixelForValue(0);
    const yF = pt(1)?.y ?? chart.scales.y.getPixelForValue(0);
    const ago = last - idx;

    const tip = q(".chart-tip");
    q(".t-time").textContent = ago === 0 ? "now" : `${ago + 1}s ago`;
    q(".t-normal").textContent = Math.round(s.benign[idx] ?? 0);
    q(".t-flood").textContent = Math.round(s.ddos[idx] ?? 0);
    const flip = x > left + (right - left) * 0.62;

    const parts = [
      [q(".chart-cross"), `translate(${x}px, ${top}px)`, { height: `${bottom - top}px` }],
      [q(".dot-n"), `translate(${x - 5}px, ${yN - 5}px)`, {}],
      [q(".dot-f"), `translate(${x - 5}px, ${yF - 5}px)`, {}],
      [tip, `translate(${flip ? x - tip.offsetWidth - 14 : x + 14}px, ${top + 8}px)`, {}],
    ];
    for (const [el, transform, extra] of parts) {
      Object.assign(el.style, extra);
      if (!el.dataset.on) {
        // first frame of a hover: jump into place (no slide from the old spot), then glide
        el.style.transition = "opacity 0.15s";
        el.style.transform = transform;
        void el.offsetWidth;
        el.style.transition = "";
        el.dataset.on = "1";
      } else {
        el.style.transform = transform;
      }
      el.style.opacity = 1;
    }
  }

  return (
    <div className="chart-wrap" ref={wrapRef} onMouseMove={onMove} onMouseLeave={hide}>
      <Line ref={chartRef} data={data} options={options} />
      <div className="chart-cross" aria-hidden="true" />
      <i className="chart-dot dot-n" aria-hidden="true" />
      <i className="chart-dot dot-f" aria-hidden="true" />
      <div className="chart-tip" aria-hidden="true">
        <span className="t-time" />
        <span className="t-row"><i className="k-normal" />Normal <b className="t-normal" /></span>
        <span className="t-row"><i className="k-flood" />Flood <b className="t-flood" /></span>
      </div>
    </div>
  );
}
