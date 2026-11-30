import { ShieldAlert, ShieldCheck } from "lucide-react";

/** Red flashing banner while an alert is active; calm status strip otherwise (fixed height). */
export default function AlertBanner({ alert }) {
  if (!alert) {
    return (
      <div className="banner banner-ok">
        <ShieldCheck size={22} />
        <span>Monitoring: no active attack</span>
      </div>
    );
  }
  return (
    <div className="banner banner-alert" role="alert">
      <ShieldAlert size={30} />
      <div className="banner-text">
        <strong>DDoS ATTACK DETECTED</strong>
        <span>
          Source <code>{alert.src_ip}</code> · confidence {(alert.confidence * 100).toFixed(0)}%
        </span>
      </div>
    </div>
  );
}