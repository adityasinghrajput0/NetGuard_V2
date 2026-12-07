/** The one thing the page answers: are we under attack right now?
 * Calm sentence when clear; the whole panel turns vermilion when an alert is active. */
export default function StatusPanel({ alert, volumetric, total, flood }) {
  const attacked = Boolean(alert || volumetric);
  const pct = alert ? Math.round(alert.confidence * 100) : null;

  return (
    <section
      className={`status ${attacked ? "status-hot" : ""}`}
      role={attacked ? "alert" : "status"}
      aria-live="polite"
      data-enter
    >
            <h1 className="status-line">
        {attacked ? (
          <>
            Under Attack
          </>
        ) : (
          <>
            {flood ? "Quiet Now" : "All Clear"}
          </>
        )}
      </h1>
      <p className="status-detail">
        {alert && (
          <>
            <code>{alert.src_ip}</code> is sending flood traffic (model confidence {pct}%).
          </>
        )}
        {!alert && volumetric && (
          <>
            Traffic to <code>{volumetric.dst_ip}:{volumetric.dst_port}</code> is far above normal.
          </>
        )}
        {!attacked &&
          (total === 0
            ? "Waiting for the first flows to arrive."
            : flood
              ? `The attack stopped. ${flood} of ${total.toLocaleString()} flows in the last minute were floods.`
              : `${total.toLocaleString()} flows checked in the last minute, none flagged.`)}
      </p>
      {alert && volumetric && (
        <p className="status-extra">
          Rate detector agrees: <code>{volumetric.dst_ip}:{volumetric.dst_port}</code> at{" "}
          {Math.round(volumetric.rate_pps).toLocaleString()} packets per second.
        </p>
      )}
    </section>
  );
}
