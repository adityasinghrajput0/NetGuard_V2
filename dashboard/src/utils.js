// Pure helpers (no React) so they can be tested in plain Node.
//
// A "flow" in the UI is the API event plus `ts`: the time in ms the dashboard
// attributes it to (arrival time for live events, server timestamp for hydrated ones).

export const WINDOW_SECONDS = 60;
export const ALERT_CLEAR_MS = 10_000;
export const MAX_FLOWS = 300;

/** Add one live flow to the front of the list (newest first), ignoring duplicates. */
export function mergeEvent(prev, flow, cap = MAX_FLOWS) {
  if (prev.some((f) => f.id === flow.id)) return prev;
  return [flow, ...prev].slice(0, cap);
}

/** Merge hydrated flows (from /flows/recent) with what we already have; existing entries win. */
export function mergeFlows(prev, incoming, cap = MAX_FLOWS) {
  const byId = new Map();
  for (const f of incoming) byId.set(f.id, f);
  for (const f of prev) byId.set(f.id, f);
  return [...byId.values()].sort((a, b) => b.id - a.id).slice(0, cap);
}

/** Per-second flow counts for the last `seconds` seconds; index seconds-1 is "now". */
export function bucketCounts(flows, nowMs, seconds = WINDOW_SECONDS) {
  const nowSec = Math.floor(nowMs / 1000);
  const benign = new Array(seconds).fill(0);
  const ddos = new Array(seconds).fill(0);
  for (const f of flows) {
    const age = Math.max(0, nowSec - Math.floor(f.ts / 1000));
    if (age >= seconds) continue;
    (f.label === "DDoS" ? ddos : benign)[seconds - 1 - age] += 1;
  }
  const labels = Array.from({ length: seconds }, (_, i) => `${i - (seconds - 1)}s`);
  return { labels, benign, ddos };
}

/** True while the most recent alert is younger than ALERT_CLEAR_MS. */
export function isAlertActive(lastAlert, nowMs) {
  return Boolean(lastAlert) && nowMs - lastAlert.receivedAt < ALERT_CLEAR_MS;
}

export function formatTime(ms) {
  return new Date(ms).toLocaleTimeString([], { hour12: false });
}