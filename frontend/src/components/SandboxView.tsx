import { useRef, useState, type FormEvent } from "react";
import { riffleApi } from "../api";
import { count, dataClassLabel } from "../formatting";
import type { ClassificationResult } from "../types";
import { Marking, PRIMARY_BUTTON, SeverityTag } from "./ui";

// Every number and key here is made up.
const SAMPLES: Array<{ label: string; filename: string; content: string }> = [
  {
    label: "Payroll file",
    filename: "payroll-sample.csv",
    content: [
      "Tax File Number (TFN): 865 414 088",
      "Supplier ABN: 51 824 753 556",
      "Direct Debit BSB 062-000 Account 10482931",
    ].join("\n"),
  },
  {
    label: "Grant applicants",
    filename: "grants-applicants.txt",
    content: [
      "OFFICIAL: Sensitive",
      "Medicare Card Number: 2428 77910 1/2",
      "NSW Driver Licence: AB123456",
      "VIC Driver Licence No: 045829104",
      "WA Driver Licence: 7654321",
    ].join("\n"),
  },
  {
    label: "Health and visa numbers",
    filename: "citizen-intake.txt",
    content: [
      "Individual Healthcare Identifier (IHI): 8003 6012 3456 7894",
      "Healthcare Provider HPI-I: 8003611234567892",
      "DVA Gold Card File Number: NX123456",
      "Home Affairs Visa Grant Number: 1234567890123",
      "ABRS Director Identification Number: 036 123 456 789 012",
      "NDIS Participant Number: 430 829 145",
    ].join("\n"),
  },
  {
    label: "Marked briefing",
    filename: "briefing.eml",
    content: [
      "X-Protective-Marking: VER=2018.4, NS=gov.au, SEC=PROTECTED, CAVEAT=SH:NATIONAL-CABINET, CAVEAT=RI:REL-FVEY",
      "PROTECTED // NATIONAL CABINET // AUSTEO",
      "Prepared under LEGAL PRIVILEGE for inter-agency consultation.",
    ].join("\n"),
  },
  {
    label: "Cloud keys",
    filename: "deploy.env",
    content: [
      "AWS_ACCESS_KEY_ID=AKIA3X9Q7M2N4P8R6T1W",
      "aws_secret_access_key=k9P3mX7qR2vT8wZ4bN6cF1hJ5dL0yS9uA3eG7iK2",
      "GITHUB_TOKEN=ghp_A9b8C7d6E5f4G3h2J1k0L9m8N7p6Q5r4S3t2",
    ].join("\n"),
  },
  {
    label: "Application settings",
    filename: "web.config",
    content: [
      '<?xml version="1.0" encoding="utf-8"?>',
      "<configuration>",
      "  <connectionStrings>",
      '    <add name="HrPayrollSql" connectionString="Server=sql-syd.internal;Database=Payroll;User Id=payroll_svc;Password=S3cur3IisP4ss99!;" />',
      "  </connectionStrings>",
      "  <appSettings>",
      '    <add key="Default_TFN" value="123 456 782" />',
      '    <add key="Order_Number" value="865414088" />',
      '    <add key="HuggingFaceToken" value="hf_a' + 'BcDeFgHiJkLmNoPqRsTuVwXyZ1234567890" />',
      "  </appSettings>",
      "</configuration>",
    ].join("\n"),
  },
  {
    label: "Ordinary text",
    filename: "handbook.txt",
    content: [
      "Welcome to our official website and public staff directory.",
      "This route is protected by TLS and uses a secret recipe for scones.",
      "Invalid TFN 123 456 783 and invalid Medicare 2428 77911 1.",
    ].join("\n"),
  },
];

const INPUT = "w-full rounded-md border border-rule-strong bg-surface px-3 text-ink";

/** Shows what Riffle would find in a piece of text, without scanning or storing anything. */
export function SandboxView() {
  const [filename, setFilename] = useState(SAMPLES[0]!.filename);
  const [content, setContent] = useState(SAMPLES[0]!.content);
  const [pattern, setPattern] = useState("");
  const [result, setResult] = useState<ClassificationResult | null>(null);
  const [running, setRunning] = useState(false);
  const [problem, setProblem] = useState<string | null>(null);

  const latest = useRef(0);

  // A result describes the text it came from, so it goes when the text changes.
  const change = (apply: () => void) => {
    latest.current++;
    apply();
    setResult(null);
    setProblem(null);
  };

  const check = async (event: FormEvent) => {
    event.preventDefault();
    const request = ++latest.current;
    setRunning(true);
    setProblem(null);
    try {
      const rules = pattern.trim()
        ? [{ id: "sandbox-custom", name: "Your pattern", pattern: pattern.trim(), severity: "high" as const, caseInsensitive: true }]
        : undefined;
      const found = await riffleApi.classifyPreview(filename, content, rules);
      if (request === latest.current) setResult(found);
    } catch (err) {
      if (request !== latest.current) return;
      setResult(null);
      setProblem(err instanceof Error ? err.message : "The text could not be checked.");
    } finally {
      setRunning(false);
    }
  };

  return (
    <div className="grid grid-cols-1 items-start gap-6 lg:grid-cols-2">
      <form onSubmit={(event) => void check(event)} className="space-y-4 rounded-xl border border-rule bg-surface p-5">
        <label className="block space-y-1">
          <span className="block text-sm font-medium text-ink-2">Start from a sample</span>
          <select
            value={SAMPLES.find((sample) => sample.content === content)?.label ?? ""}
            onChange={(event) => {
              const sample = SAMPLES.find((candidate) => candidate.label === event.target.value);
              if (sample) {
                change(() => {
                  setFilename(sample.filename);
                  setContent(sample.content);
                });
              }
            }}
            className={`${INPUT} h-9 text-sm`}
          >
            <option value="" disabled>
              Your own text
            </option>
            {SAMPLES.map((sample) => (
              <option key={sample.label} value={sample.label}>
                {sample.label}
              </option>
            ))}
          </select>
        </label>
        <label className="block space-y-1">
          <span className="block text-sm font-medium text-ink-2">Text</span>
          <textarea
            rows={12}
            value={content}
            spellCheck={false}
            onChange={(event) => change(() => setContent(event.target.value))}
            className={`${INPUT} py-3 font-mono text-xs`}
          />
        </label>
        <label className="block space-y-1">
          <span className="block text-sm font-medium text-ink-2">File name</span>
          <input
            type="text"
            value={filename}
            spellCheck={false}
            onChange={(event) => change(() => setFilename(event.target.value))}
            className={`${INPUT} h-9 text-sm`}
          />
        </label>
        <label className="block space-y-1">
          <span className="block text-sm font-medium text-ink-2">Your own pattern, if you have one</span>
          <input
            type="text"
            value={pattern}
            spellCheck={false}
            onChange={(event) => change(() => setPattern(event.target.value))}
            placeholder="CASE-[0-9]{6}"
            className={`${INPUT} h-9 font-mono text-xs`}
          />
        </label>
        <button type="submit" disabled={running || !content.trim()} className={PRIMARY_BUTTON}>
          {running ? "Checking" : "Check the text"}
        </button>
      </form>

      <section aria-label="Result" aria-live="polite" className="rounded-xl border border-rule bg-surface p-5">
        <h2 className="text-[0.9375rem] font-semibold text-ink">What Riffle found</h2>
        {problem && <p className="mt-2 text-sm font-medium text-danger">{problem}</p>}
        {!result && !problem && <p className="mt-2 text-sm text-muted">Check some text to see what Riffle would find in it. The text is not kept.</p>}
        {result && <Result result={result} />}
      </section>
    </div>
  );
}

function Result({ result }: { result: ClassificationResult }) {
  const { highestLevel, caveats } = result.pspf;
  const total = Object.values(result.countsByRule).reduce((sum, found) => sum + found, 0);
  return (
    <div className="mt-2 space-y-4">
      <p className="text-sm text-ink-2">
        {result.hits.length === 0 ? "Nothing sensitive." : count(total, "match")}
        {total > result.hits.length && `, and the first ${result.hits.length} of them are below`}
      </p>
      {highestLevel && (
        <p className="flex flex-wrap items-center gap-2 text-sm text-ink-2">
          Marked
          <Marking level={highestLevel} />
          {caveats.length > 0 && caveats.join(", ")}
        </p>
      )}
      {result.hits.length > 0 && (
        <ul className="divide-y divide-rule border-t border-rule">
          {result.hits.map((hit, index) => (
            <li key={`${hit.ruleId}-${index}`} className="flex flex-wrap items-start justify-between gap-2 py-3 text-sm">
              <div className="min-w-0">
                <span className="block font-medium text-ink">{hit.ruleId === "CUSTOM-RULE" ? hit.ruleName : dataClassLabel(hit.ruleId)}</span>
                <span className="block font-mono text-xs text-ink-2 [overflow-wrap:anywhere]">{hit.maskedValue}</span>
                <span className="block text-xs text-muted">
                  {hit.checksumVerified ? "Confirmed by its checksum" : `Matched by its pattern and nearby words, ${hit.confidence} confidence`}
                </span>
              </div>
              <SeverityTag severity={hit.severity} />
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}
