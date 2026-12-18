// Folding events fetched from the history endpoint into the live list,
// without duplicates and in chronological order. Pure, so it is tested
// without a browser (test/compare.test.mjs).

import type { EventInfo } from "./types";

/**
 * `older` arrives newest first from the server; the result is the known
 * list with the older events in front of it, every id once.
 */
export function withOlder(known: EventInfo[], older: EventInfo[]): EventInfo[] {
  const ids = new Set(known.map((event) => event.id));
  const fresh = older.filter((event) => !ids.has(event.id)).reverse();
  return [...fresh, ...known];
}
