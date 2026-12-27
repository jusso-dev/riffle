import { count, formatDay, type Due } from "../formatting";

/** When a finding has to be fixed by, under the policy. */
export function DueDate({ due }: { due: Due | null }) {
  if (!due) return null;
  return (
    <span className={`whitespace-nowrap ${due.state === "overdue" ? "font-semibold text-danger" : due.state === "soon" ? "font-medium text-warn" : "text-ink-2"}`}>
      {due.state === "overdue"
        ? `${count(-due.daysLeft, "day")} overdue`
        : due.daysLeft === 0
          ? "Due today"
          : due.state === "soon"
            ? `Due in ${count(due.daysLeft, "day")}`
            : `Due ${formatDay(due.date)}`}
    </span>
  );
}
