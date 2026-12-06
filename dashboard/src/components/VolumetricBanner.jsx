import { Radar } from "lucide-react";

/** Second, independent alert line: fires from the destination-side rate counter,
 * not the ML classifier — so it still catches a flood that spoofs a different
 * source IP/port per packet. Visually distinct (amber) from the red ML banner so
 * it's clear which detector caught it. Renders nothing when no alert is active. */
export default function VolumetricBanner({ alert }) {
  if (!alert) return null;
  return (
    <div className="banner banner-volumetric" role="alert">
      <Radar size={24} />
      <div className="banner-text">
        <strong>HIGH-RATE FLOOD (rate-based, source-independent)</strong>
        <span>
          <code>{alert.dst_ip}:{alert.dst_port}</code> · {Math.round(alert.rate_pps)} pkts/sec
        </span>
      </div>
    </div>
  );
}