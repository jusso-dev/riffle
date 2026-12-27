import { useState } from "react";
import { Copy } from "lucide-react";
import { riffleApi } from "../api";
import { SMALL_BUTTON } from "./ui";

const TRACKERS = [
  ["jira", "Jira"],
  ["servicenow", "ServiceNow"],
] as const;

/** Copies a ticket for a work tracker. It holds no sample of the data itself. */
export function CopyTicket({ findingId }: { findingId: string }) {
  const [message, setMessage] = useState("");

  const copy = async (tracker: "jira" | "servicenow", name: string) => {
    const draft = await riffleApi.getFindingTicketDraft(findingId, tracker).catch(() => null);
    if (!draft) {
      setMessage("The ticket could not be loaded. Try again.");
      return;
    }
    try {
      await navigator.clipboard.writeText(JSON.stringify(draft, null, 2));
      setMessage(`${name} ticket copied`);
    } catch {
      setMessage("Not copied. The browser only allows copying over HTTPS or on this computer.");
    }
  };

  return (
    <div className="flex flex-wrap items-center gap-1.5 text-2xs">
      {TRACKERS.map(([tracker, name]) => (
        <button
          key={tracker}
          type="button"
          onClick={() => void copy(tracker, name)}
          className={SMALL_BUTTON}
        >
          <Copy className="h-3 w-3" aria-hidden="true" />
          Copy for {name}
        </button>
      ))}
      <span role="status" className="text-muted">
        {message}
      </span>
    </div>
  );
}
