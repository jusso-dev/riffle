import { useCallback, useEffect, useRef, useState } from "react";

export const TAB_IDS = [
  "posture",
  "findings",
  "inventory",
  "graph",
  "sources",
  "compliance",
  "governance",
  "sandbox",
] as const;

export type TabId = (typeof TAB_IDS)[number];

/** Reads the open view from a URL fragment such as "#/findings". Anything else opens the overview. */
export function tabFromHash(hash: string): TabId {
  const name = hash.replace(/^#\/?/, "").split(/[/?]/, 1)[0];
  return TAB_IDS.find((id) => id === name) ?? "posture";
}

/** Reads the item open within a view, such as the finding in "#/findings/fnd-1". */
export function itemFromHash(hash: string): string | null {
  const item = hash.replace(/^#\/?/, "").split("?", 1)[0]!.split("/")[1];
  try {
    return item ? decodeURIComponent(item) : null;
  } catch {
    return null;
  }
}

/** Reads a filter such as "critical" in "#/findings?severity=critical". */
export function filterFromHash(hash: string, name: string): string | null {
  const start = hash.indexOf("?");
  return start < 0 ? null : new URLSearchParams(hash.slice(start + 1)).get(name);
}

/** Puts a filter in the address, or takes it out when it is back to normal. */
export function withFilter(hash: string, name: string, value: string | null): string {
  const [path = "", query = ""] = hash.split("?", 2);
  const params = new URLSearchParams(query);
  if (value === null) params.delete(name);
  else params.set(name, value);
  const text = params.toString();
  return text ? `${path}?${text}` : path;
}

/** A filter kept in the address, so a view can be shared and survives a refresh. */
export function useFilter<T extends string>(name: string, normal: T): [T, (value: T) => void] {
  const read = useCallback(() => (filterFromHash(window.location.hash, name) as T | null) ?? normal, [name, normal]);
  const [value, setValue] = useState<T>(read);
  const timer = useRef(0);

  useEffect(() => {
    const onHashChange = () => setValue(read());
    window.addEventListener("hashchange", onHashChange);
    return () => {
      window.removeEventListener("hashchange", onHashChange);
      window.clearTimeout(timer.current);
    };
  }, [read]);

  const change = useCallback(
    (next: T) => {
      setValue(next);
      // Browsers limit how often the address may change, and typing in a search changes it often.
      window.clearTimeout(timer.current);
      timer.current = window.setTimeout(() => {
        window.history.replaceState(null, "", withFilter(window.location.hash || "#/", name, next === normal ? null : next));
      }, 250);
    },
    [name, normal],
  );
  return [value, change];
}

export function useFlag(name: string, normal = false): [boolean, (value: boolean) => void] {
  const [value, change] = useFilter(name, normal ? "1" : "0");
  return [value === "1", (next) => change(next ? "1" : "0")];
}

export interface Route {
  tab: TabId;
  item: string | null;
}

const currentRoute = (): Route => ({ tab: tabFromHash(window.location.hash), item: itemFromHash(window.location.hash) });

/** Keeps what is open in the URL, so it survives a refresh, can be shared, and the back button works. */
export function useRoute(): [Route, (tab: TabId, item?: string | null) => void] {
  const [route, setRoute] = useState<Route>(currentRoute);

  useEffect(() => {
    const onHashChange = () => {
      setRoute((before) => {
        const next = currentRoute();
        if (next.tab !== before.tab) window.scrollTo(0, 0);
        return next;
      });
    };
    window.addEventListener("hashchange", onHashChange);
    return () => window.removeEventListener("hashchange", onHashChange);
  }, []);

  const open = useCallback((tab: TabId, item?: string | null) => {
    // Opening an item leaves the filters of the list behind it alone.
    const query = tab === currentRoute().tab ? window.location.hash.split("?", 2)[1] : undefined;
    window.location.hash = `/${tab}${item ? `/${encodeURIComponent(item)}` : ""}${query ? `?${query}` : ""}`;
  }, []);

  return [route, open];
}
