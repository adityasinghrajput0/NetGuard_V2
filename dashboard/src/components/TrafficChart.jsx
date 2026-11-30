import {
  CategoryScale,
  Chart as ChartJS,
  Filler,
  Legend,
  LinearScale,
  LineElement,
  PointElement,
  Tooltip,
} from "chart.js";
import { Line } from "react-chartjs-2";

ChartJS.register(CategoryScale, LinearScale, PointElement, LineElement, Tooltip, Legend, Filler);

const GRID = "rgba(148, 163, 184, 0.08)";
const TICK = "#64748b";

function dataset(label, data, color, fill) {
  return {
    label,
    data,
    borderColor: color,
    backgroundColor: fill,
    fill: true,
    tension: 0.3,
    pointRadius: 0,
    borderWidth: 2,
  };
}

const options = {
  responsive: true,
  maintainAspectRatio: false,
  animation: false,
  interaction: { mode: "index", intersect: false },
  plugins: { legend: { labels: { color: "#94a3b8" } } },
  scales: {
    x: { ticks: { color: TICK, maxTicksLimit: 7, maxRotation: 0 }, grid: { color: GRID } },
    y: {
      beginAtZero: true,
      suggestedMax: 5,
      ticks: { color: TICK, precision: 0 },
      grid: { color: GRID },
    },
  },
};

/** Rolling 60 s chart. `series` = { labels, benign, ddos } from bucketCounts(). */
export default function TrafficChart({ series }) {
  const data = {
    labels: series.labels,
    datasets: [
      dataset("Benign flows/sec", series.benign, "#22c55e", "rgba(34, 197, 94, 0.12)"),
      dataset("DDoS flows/sec", series.ddos, "#ef4444", "rgba(239, 68, 68, 0.15)"),
    ],
  };
  return (
    <div className="chart-wrap">
      <Line data={data} options={options} />
    </div>
  );
}