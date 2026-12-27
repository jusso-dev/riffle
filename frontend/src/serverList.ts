import { useCallback, useEffect, useRef, useState } from "react";

/** How many rows are asked for at a time. */
const PAGE = 100;
/** The most the server sends at once. */
const LARGEST_PAGE = 1_000;

export interface Range {
  offset: number;
  limit: number;
}

export interface ServerList<Page, Row> {
  rows: Row[];
  /** The newest answer, or null until there is one. */
  latest: Page | null;
  loading: boolean;
  problem: string | null;
  more: () => void;
  retry: () => void;
}

/** What to ask for next: a new question starts again, and a refresh keeps as many rows as are shown. */
export function firstRange(isNewQuestion: boolean, shown: number): Range {
  return { offset: 0, limit: isNewQuestion ? PAGE : Math.min(Math.max(shown, PAGE), LARGEST_PAGE) };
}

/** Adds a page to the rows already shown. A row can move between pages while someone is reading. */
export function joinRows<Row extends { id: string }>(shown: Row[], next: Row[]): Row[] {
  const known = new Set(shown.map((row) => row.id));
  return [...shown, ...next.filter((row) => !known.has(row.id))];
}

/**
 * A list that the server searches, sorts and sends a page at a time, because a large organisation has
 * more results than a browser can hold. The rows shown stay until the answer to a new question arrives.
 *
 * `load` and `rowsOf` have to be the same functions each time, and `query` the same object until it changes.
 * Nothing is loaded while `query` is null. A new `version` loads the same rows again.
 */
export function useServerList<Query, Page, Row extends { id: string }>(
  load: (query: Query & Range) => Promise<Page>,
  query: Query | null,
  rowsOf: (page: Page) => Row[],
  version: unknown,
): ServerList<Page, Row> {
  const [{ rows, latest }, setAnswer] = useState<{ rows: Row[]; latest: Page | null }>({ rows: [], latest: null });
  const [loading, setLoading] = useState(true);
  const [problem, setProblem] = useState<string | null>(null);
  const request = useRef(0);
  const asked = useRef<{ query: Query | null; range: Range }>({ query: null, range: firstRange(true, 0) });
  const shown = useRef(0);
  shown.current = rows.length;

  const ask = useCallback(
    async (range: Range) => {
      if (query === null) return;
      const mine = ++request.current;
      asked.current = { query, range };
      setLoading(true);
      try {
        const page = await load({ ...query, ...range });
        // A slower answer to an older question must not replace this one.
        if (mine !== request.current) return;
        setAnswer((before) => ({ latest: page, rows: joinRows(range.offset === 0 ? [] : before.rows, rowsOf(page)) }));
        setProblem(null);
      } catch (err) {
        if (mine === request.current) setProblem(err instanceof Error && err.message ? err.message : "Riffle could not be reached.");
      }
      if (mine === request.current) setLoading(false);
    },
    [load, query, rowsOf],
  );

  useEffect(() => {
    void ask(firstRange(asked.current.query !== query, shown.current));
    return () => {
      request.current++;
    };
  }, [ask, query, version]);

  return {
    rows,
    latest,
    loading,
    problem,
    more: () => void ask({ offset: rows.length, limit: PAGE }),
    retry: () => void ask(asked.current.range),
  };
}

/** Follows something being typed, once the typing pauses. */
export function useSettled(value: string, delay = 200): string {
  const [settled, setSettled] = useState(value);
  useEffect(() => {
    const timer = window.setTimeout(() => setSettled(value), delay);
    return () => window.clearTimeout(timer);
  }, [value, delay]);
  return settled;
}
