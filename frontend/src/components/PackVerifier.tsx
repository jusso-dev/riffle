import { useEffect, useRef, useState, type ChangeEvent } from "react";
import { riffleApi } from "../api";
import { count } from "../formatting";
import type { EvidenceKey, SignatureState } from "../types";
import { SECONDARY_BUTTON, SMALL_BUTTON, Section } from "./ui";

interface Verdict {
  file: string;
  intact: boolean;
  what: string;
  signature: SignatureState;
  signedBy?: string | null;
  notes: string[];
}

/** Says whether a file Riffle exported has been changed since, and who signed it. */
export function PackVerifier() {
  const input = useRef<HTMLInputElement>(null);
  const [key, setKey] = useState<EvidenceKey | null>(null);
  const [copied, setCopied] = useState("");
  const [checking, setChecking] = useState(false);
  const [verdict, setVerdict] = useState<Verdict | null>(null);
  const [problem, setProblem] = useState<string | null>(null);

  useEffect(() => {
    let current = true;
    // A server without a key says so, and that is not a problem to report.
    riffleApi.getEvidenceKey().then(
      (found) => current && setKey(found),
      () => undefined,
    );
    return () => {
      current = false;
    };
  }, []);

  const check = async (event: ChangeEvent<HTMLInputElement>) => {
    const file = event.target.files?.[0];
    event.target.value = "";
    if (!file) return;
    setChecking(true);
    setProblem(null);
    setVerdict(null);
    try {
      setVerdict(await read(file));
    } catch (err) {
      setProblem(err instanceof Error ? err.message : "The file could not be checked.");
    } finally {
      setChecking(false);
    }
  };

  const copy = async (text: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopied("Copied");
    } catch {
      setCopied("Not copied. The browser only allows copying over HTTPS or on this computer.");
    }
  };

  return (
    <Section
      title="Check evidence"
      info="For an assessor pack or an evidence file that Riffle exported. Give your assessor the key by another route than the file, such as by phone. A file signed with any other key did not come from here."
      description={
        key && (
          <span className="flex flex-wrap items-center gap-x-2 gap-y-1">
            <span>This server signs with the key</span>
            <span className="font-mono text-xs text-ink-2">{key.fingerprint}</span>
            <button type="button" onClick={() => void copy(key.fingerprint)} aria-label="Copy the key" className={SMALL_BUTTON}>
              Copy
            </button>
            <span role="status" className="text-xs">
              {copied}
            </span>
          </span>
        )
      }
      actions={
        <>
          <input ref={input} type="file" accept=".zip,.json,application/zip,application/json" onChange={(event) => void check(event)} className="hidden" aria-label="Evidence to check" />
          <button type="button" disabled={checking} onClick={() => input.current?.click()} className={SECONDARY_BUTTON}>
            {checking ? "Checking" : "Choose a file"}
          </button>
        </>
      }
    >
      {(problem || verdict) && (
        <div role="status" className="space-y-1 p-5 text-sm">
          {problem && <p className="font-medium text-danger">{problem}</p>}
          {verdict && <Result verdict={verdict} />}
        </div>
      )}
    </Section>
  );
}

function Result({ verdict }: { verdict: Verdict }) {
  const isOurs = verdict.intact && verdict.signature === "trusted";
  return (
    <>
      <p className={`font-semibold ${!verdict.intact ? "text-danger" : isOurs ? "text-ok" : "text-ink"}`}>{headline(verdict)}</p>
      <p className="text-ink-2 [overflow-wrap:anywhere]">
        {verdict.file}: {verdict.what}
      </p>
      {verdict.intact && verdict.signature === "unknown-key" && (
        <p className="text-ink-2">
          Its key is <span className="font-mono text-xs">{verdict.signedBy}</span>. Compare it with the one its sender gave you.
        </p>
      )}
      {verdict.notes.length > 0 && (
        <ul className="list-disc pl-5 text-ink-2">
          {verdict.notes.map((note) => (
            <li key={note}>{note}</li>
          ))}
        </ul>
      )}
    </>
  );
}

function headline({ intact, signature }: Verdict): string {
  if (!intact) return "This file has been changed, or is incomplete.";
  if (signature === "trusted") return "Unchanged, and signed by this server.";
  if (signature === "unknown-key") return "Unchanged, and signed by another server.";
  return "It matches its checksums, but it is not signed, so nothing shows who made it.";
}

async function read(file: File): Promise<Verdict> {
  if (file.name.toLowerCase().endsWith(".json")) {
    const result = await riffleApi.verifyEvidence(file);
    return {
      file: file.name,
      intact: result.valid,
      what: [result.organisationName, count(result.findingsCount, "finding")].filter(Boolean).join(", "),
      signature: result.signature,
      signedBy: result.signedBy,
      notes: result.error ? [result.error] : [],
    };
  }
  const result = await riffleApi.verifyAssessorPack(file);
  return {
    file: file.name,
    intact: result.valid,
    what: [result.organisationName, result.workspaceId && `workspace ${result.workspaceId}`, `${count(result.filesVerified, "file")} intact`].filter(Boolean).join(", "),
    signature: result.signature,
    signedBy: result.signedBy,
    // The headline already says when a pack is not signed.
    notes: [...result.errors, ...result.warnings].filter((note) => !note.startsWith("The pack is not signed")),
  };
}
