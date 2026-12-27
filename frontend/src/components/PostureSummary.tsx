import { AlertTriangle, CheckCircle2 } from "lucide-react";
import { buildSparklinePoints, count, severityMark, signed, unobservedSources } from "../formatting";
import type { DashboardSummary, ScanRecord, Severity } from "../types";
import { SeverityTag, Tag } from "./ui";

const SEVERITIES: Severity[] = ["critical", "high", "medium", "low"];

interface PostureSummaryProps {
  dashboard: DashboardSummary;
  latestScan: ScanRecord;
}

/** The state of the workspace in one panel: the score, what is open, and how much data is involved. */
export function PostureSummary({ dashboard, latestScan }: PostureSummaryProps) {
  const { findingsBySeverity, findingsByStatus, slaSummary, scanTrend, postureScore } = dashboard;
  const scores = dashboard.recentScans.filter((scan) => scan.status === "completed").map((scan) => scan.postureScore).reverse();
  const line = buildSparklinePoints(scores, 200, 32);
  const worst = SEVERITIES.find((severity) => findingsBySeverity[severity] > 0);
  const total = SEVERITIES.reduce((sum, severity) => sum + findingsBySeverity[severity], 0);
  const sources = latestScan.sourceOutcomes?.length ?? 0;
  const missed = unobservedSources(latestScan).length;
  const active = findingsByStatus.open + findingsByStatus.in_review;

  return (
    <section aria-label="Summary" className="rounded-xl border border-rule bg-surface">
      <div className="grid lg:grid-cols-[minmax(0,20rem)_minmax(0,1fr)]">
        <div className="flex flex-col border-b border-rule p-5 lg:border-b-0 lg:border-r lg:p-6">
          <h2 className="text-sm font-medium text-muted">Posture score</h2>
          <p className="mt-1 flex items-baseline gap-2">
            <span className="text-5xl font-semibold tracking-tight text-ink tabular-nums">{postureScore}</span>
            <span className="text-sm text-muted">of 100</span>
            {scanTrend && scanTrend.postureScoreDelta !== 0 && (
              <Tag className={scanTrend.postureScoreDelta > 0 ? "bg-ok-soft text-ok" : "bg-danger-soft text-danger"}>
                {signed(scanTrend.postureScoreDelta)} since last scan
              </Tag>
            )}
          </p>
          <div className="relative mt-4 h-1.5 rounded-sm bg-rule" aria-hidden="true">
            <div className="h-full rounded-sm bg-accent" style={{ width: `${postureScore}%` }} />
          </div>
          <p className="mt-3 text-sm text-ink-2">
            <strong className="font-semibold text-ink">{postureScore >= 80 ? "Good" : postureScore >= 50 ? "Fair" : "Poor"}</strong>.
            {worst && dashboard.scoreIfWorstFixed != null && ` Fixing the ${count(findingsBySeverity[worst], `${worst} finding`)} would raise it to ${dashboard.scoreIfWorstFixed}.`}
          </p>
          {line && (
            <figure className="mt-4">
              <svg
                viewBox="0 0 200 32"
                className="w-full overflow-visible"
                role="img"
                aria-label={`Posture score over the last ${scores.length} scans, from ${scores[0]} to ${scores[scores.length - 1]}`}
              >
                <polyline fill="none" className="stroke-accent" strokeWidth="1.5" vectorEffect="non-scaling-stroke" points={line} />
                {line.split(" ").map((point) => {
                  const [x, y] = point.split(",").map(Number) as [number, number];
                  return <rect key={point} x={x - 1.5} y={y - 1.5} width="3" height="3" className="fill-accent" />;
                })}
              </svg>
              <figcaption className="mt-1 text-xs text-muted">Last {scores.length} scans</figcaption>
            </figure>
          )}
          {sources > 0 && (
            <p className="mt-4 flex items-start gap-2 text-sm text-ink-2 lg:mt-auto lg:pt-4">
              {missed === 0 ? (
                <CheckCircle2 className="mt-0.5 size-4 shrink-0 text-ok" aria-hidden="true" />
              ) : (
                <AlertTriangle className="mt-0.5 size-4 shrink-0 text-warn" aria-hidden="true" />
              )}
              {missed === 0 ? `Every source was fully checked (${sources} of ${sources})` : `${sources - missed} of ${count(sources, "source")} fully checked`}
            </p>
          )}
        </div>

        <div className="flex flex-col">
          <div className="flex-1 p-5 lg:p-6">
            <div className="flex flex-wrap items-baseline justify-between gap-x-4 gap-y-1">
              <h2 className="text-sm font-medium text-muted">Findings that need action</h2>
              <a href="#/findings" className="text-sm font-medium text-accent hover:underline">
                Review {active === 1 ? "it" : `all ${active}`}
              </a>
            </div>
            {total === 0 ? (
              <p className="mt-3 text-sm text-ink">Nothing is open.</p>
            ) : (
              <div className="mt-4 flex h-3 gap-px overflow-hidden rounded-sm" aria-hidden="true">
                {SEVERITIES.filter((severity) => findingsBySeverity[severity] > 0).map((severity) => (
                  <div key={severity} className={severityMark(severity)} style={{ flexGrow: findingsBySeverity[severity] }} />
                ))}
              </div>
            )}
            <dl className="mt-4 grid grid-cols-2 gap-x-6 gap-y-3 sm:grid-cols-4">
              {SEVERITIES.map((severity) => (
                <div key={severity}>
                  <dt className="text-sm">
                    <SeverityTag severity={severity} />
                  </dt>
                  <dd className="mt-0.5 text-2xl font-semibold text-ink tabular-nums">
                    <a href={`#/findings?severity=${severity}`} className="hover:text-accent hover:underline">
                      {findingsBySeverity[severity].toLocaleString("en-AU")}
                    </a>
                  </dd>
                </div>
              ))}
            </dl>
            {slaSummary && total > 0 && (
              <p className="mt-4 text-sm">
                {slaSummary.breachedCount > 0 ? (
                  <a href="#/findings?due=1" className="font-semibold text-danger hover:underline">
                    {slaSummary.breachedCount} overdue, oldest {slaSummary.oldestOpenDays} days
                  </a>
                ) : slaSummary.dueSoonCount > 0 ? (
                  <a href="#/findings?due=1" className="font-medium text-warn hover:underline">
                    {slaSummary.dueSoonCount} due in the next 7 days
                  </a>
                ) : (
                  <span className="text-muted">None overdue</span>
                )}
              </p>
            )}
          </div>

          <div className="grid grid-cols-1 divide-y divide-rule border-t border-rule sm:grid-cols-3 sm:divide-x sm:divide-y-0">
            <Fact href="#/inventory" label={dashboard.sensitiveAssets === 1 ? "sensitive item" : "sensitive items"} value={dashboard.sensitiveAssets} />
            <Fact href="#/inventory?exposed=1" label="open to too many people" value={dashboard.exposedAssets} />
            <Fact href="#/inventory?shadow=1" label="out of place" value={dashboard.shadowAssets} />
          </div>
        </div>
      </div>
    </section>
  );
}

function Fact({ label, value, href }: { label: string; value: number; href: string }) {
  return (
    <a href={href} className="group flex items-baseline gap-2 px-5 py-4 transition-colors duration-150 last:rounded-br-xl hover:bg-sunken focus-visible:-outline-offset-2 lg:px-6">
      <span className="text-xl font-semibold text-ink tabular-nums">{value.toLocaleString("en-AU")}</span>
      <span className="text-sm text-ink-2 group-hover:underline">{label}</span>
    </a>
  );
}
