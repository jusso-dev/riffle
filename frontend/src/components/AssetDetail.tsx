import { useEffect, useRef, useState, type ReactNode } from "react";
import { X } from "lucide-react";
import { riffleApi } from "../api";
import {
  connectorLabel,
  contentUnknown,
  findingStatusLabel,
  inspectionNote,
  labelAlignmentText,
  missedInItem,
  mechanismLabel,
} from "../formatting";
import type { AssetDetailResponse, AssetLabelRecommendation } from "../types";
import { FoundIn } from "./FoundIn";
import { MaskedValues } from "./MaskedValues";
import { Command, Marking } from "./ui";

interface AssetDetailProps {
  assetId: string;
  onClose: () => void;
  onOpenGraph: (assetId: string) => void;
}

/** Everything known about one item: what matched, who can reach it, its findings and its label. */
export function AssetDetail({ assetId, onClose, onOpenGraph }: AssetDetailProps) {
  const [detail, setDetail] = useState<AssetDetailResponse | null>(null);
  const [label, setLabel] = useState<AssetLabelRecommendation | null>(null);
  const [problem, setProblem] = useState<string | null>(null);
  const panel = useRef<HTMLElement>(null);

  useEffect(() => {
    let current = true;
    setDetail(null);
    setLabel(null);
    setProblem(null);
    panel.current?.focus();
    Promise.all([riffleApi.getAssetDetail(assetId), riffleApi.getAssetLabelRecommendation(assetId).catch(() => null)])
      .then(([loaded, recommendation]) => {
        if (!current) return;
        setDetail(loaded);
        setLabel(recommendation);
      })
      .catch((err: unknown) => current && setProblem(err instanceof Error ? err.message : "The item could not be loaded."));
    return () => {
      current = false;
    };
  }, [assetId]);

  const asset = detail?.asset;
  const note = asset && inspectionNote(asset);

  return (
    <section
      ref={panel}
      tabIndex={-1}
      aria-label="Item details"
      className="scroll-mt-20 space-y-5 rounded-xl border border-rule bg-surface p-5 outline-none xl:sticky xl:top-20 xl:col-span-5 xl:max-h-[calc(100vh-6rem)] xl:self-start xl:overflow-y-auto"
    >
      <div className="flex items-start justify-between gap-3">
        <div className="min-w-0">
          <h2 className="text-base font-semibold text-ink [overflow-wrap:anywhere]">{asset?.name ?? (problem ? "Item" : "Loading")}</h2>
          {asset && <p className="mt-0.5 text-xs text-muted [overflow-wrap:anywhere]">{asset.canonicalUri}</p>}
        </div>
        <button type="button" onClick={onClose} aria-label="Close details" className="rounded p-1.5 text-ink-2 hover:bg-sunken">
          <X className="h-4 w-4" aria-hidden="true" />
        </button>
      </div>

      {problem && (
        <p role="alert" className="text-sm font-medium text-danger">
          {problem}
        </p>
      )}

      {detail && asset && (
        <>
          <dl className="grid grid-cols-[auto_1fr] gap-x-5 gap-y-2 text-sm text-ink">
            {note && (
              <Fact name="Last scan">
                {note}
                {missedInItem(asset).map((missed) => (
                  <span key={missed} className="block text-xs text-muted [overflow-wrap:anywhere]">
                    {missed}
                  </span>
                ))}
              </Fact>
            )}
            {asset.ownerDisplayName && <Fact name="Owner">{asset.ownerDisplayName}</Fact>}
            <Fact name="Label">{asset.declaredLabel ?? "None"}</Fact>
          </dl>

          <div className="space-y-5">
            <div>
              <h3 className="mb-1 text-sm font-semibold text-ink">What it holds, with most characters hidden</h3>
              {asset.classification.hits.length > 0 ? (
                <MaskedValues values={asset.classification.hits} counts={asset.classification.countsByRule} />
              ) : (
                <p className="text-sm text-muted">{contentUnknown(asset) ? "Its content could not be read." : asset.inspectionStatus === "partly-inspected" ? "Nothing sensitive in the part that was read." : "Nothing sensitive."}</p>
              )}
            </div>
            {asset.classification.foundIn && asset.classification.foundIn.length > 0 && (
              <div>
                <h3 className="mb-1 text-sm font-semibold text-ink">Where in the file</h3>
                <FoundIn parts={asset.classification.foundIn} total={asset.classification.foundInCount ?? asset.classification.foundIn.length} />
              </div>
            )}
            <Block title={`Who can reach it (${detail.accessPathCount.toLocaleString("en-AU")})`} empty="No access was found." total={detail.accessPathCount} shown={20}>
              {detail.accessPaths.slice(0, 20).map((path, index) => (
                <li key={index}>
                  <span className="font-medium">{path.identityName}</span>
                  {path.anonymous ? (
                    <span className="text-danger"> (anyone)</span>
                  ) : (
                    path.external && <span className="text-high"> (outside the organisation)</span>
                  )}
                  <span className="block text-muted">{mechanismLabel(path.accessMechanism)}</span>
                </li>
              ))}
            </Block>
            <Block
              title={`Findings (${detail.findings.length}) and copies (${detail.copyCount.toLocaleString("en-AU")})`}
              empty="No findings and no copies."
              total={detail.findings.length + detail.copyCount}
              shown={detail.findings.length + 10}
            >
              {detail.findings.map((finding) => (
                <li key={finding.id}>
                  <span className="font-medium">{finding.title}</span>
                  <span className="block text-muted">{findingStatusLabel(finding.status)}</span>
                </li>
              ))}
              {detail.duplicateSiblings.slice(0, 10).map((copy) => (
                <li key={copy.assetId}>
                  <span className="font-medium">Copy: {copy.name}</span>
                  <span className="block text-muted [overflow-wrap:anywhere]">
                    {connectorLabel(copy.connectorType)}, {copy.repositoryName}
                  </span>
                </li>
              ))}
            </Block>
          </div>

          {asset.isSensitive && (
            <button type="button" onClick={() => onOpenGraph(asset.id)} className="text-sm font-medium text-accent hover:underline">
              Show who can reach it
            </button>
          )}

          {label && (
            <div className="space-y-2 text-sm text-ink-2">
              <div className="flex flex-wrap items-center gap-2">
                <h3 className="text-sm font-semibold text-ink">Suggested label</h3>
                {/* An unread file could hold anything, so nothing is suggested for it. */}
                {label.alignmentStatus !== "not-inspected" && <Marking level={label.recommendedPspfLevel} label={label.recommendedPurviewLabel} />}
                <span className={label.actionRequired ? "font-medium text-danger" : label.alignmentStatus === "not-inspected" ? "text-warn" : "text-ok"}>
                  {labelAlignmentText(label.alignmentStatus)}
                </span>
              </div>
              <ul className="list-disc space-y-0.5 pl-4">
                {label.rationale.map((line, index) => (
                  <li key={index}>{line}</li>
                ))}
              </ul>
              {label.actionRequired && (
                <Command label="Review, then run it yourself" command={label.remediationCommand} />
              )}
            </div>
          )}
        </>
      )}
    </section>
  );
}

function Fact({ name, children }: { name: string; children: ReactNode }) {
  return (
    <>
      <dt className="text-muted">{name}</dt>
      <dd>{children}</dd>
    </>
  );
}

function Block({ title, empty, total, shown, children }: { title: string; empty: string; total: number; shown: number; children: ReactNode }) {
  return (
    <div>
      <h3 className="text-sm font-semibold text-ink">{title}</h3>
      {total === 0 ? (
        <p className="mt-2 text-xs text-muted">{empty}</p>
      ) : (
        <ul className="mt-1 divide-y divide-rule border-y border-rule text-sm text-ink [&>li]:py-2">{children}</ul>
      )}
      {total > shown && <p className="mt-2 text-xs text-muted">And {(total - shown).toLocaleString("en-AU")} more.</p>}
    </div>
  );
}
