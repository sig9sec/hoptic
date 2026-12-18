// Comparing vantages: what the other hoptics see when this one cannot
// reach a destination. Pure functions over the live snapshot, so they are
// tested without a browser (test/compare.test.mjs).

import type { SnapshotTarget } from "./types";

/** Rounds that must all miss the destination before a target is "down". */
const DOWN_ROUNDS = 3;

/** A vantage that stops reporting is neither up nor down: silent once it
 * has missed this many rounds, or after this long when its cadence is
 * unknown (a satellite's is). */
const SILENT_ROUNDS = 5;
const SILENT_MS = 5 * 60_000;

/** What a vantage's own rounds say about the destination right now. */
export type Reach = "up" | "down" | "silent";

export function reach(target: SnapshotTarget, now = Date.now()): Reach {
  const last = target.rounds[target.rounds.length - 1];
  if (!last) return "silent";
  const limit = target.round_ms > 0 ? SILENT_ROUNDS * target.round_ms : SILENT_MS;
  if (now - last.completed_at_ms > limit) return "silent";
  const recent = target.rounds.slice(-DOWN_ROUNDS);
  return recent.every((round) => !round.target_found) ? "down" : "up";
}

/** How the other vantages see a destination this one cannot reach. */
export interface Comparison {
  /** Vantages that reach the destination right now. */
  up: string[];
  /** Vantages that do not. */
  down: string[];
}

/**
 * `null` unless the target is down and at least one other vantage has a
 * current view of the same destination. A silent vantage proves nothing,
 * so it is left out.
 */
export function compare(
  target: SnapshotTarget,
  others: SnapshotTarget[],
  now = Date.now(),
): Comparison | null {
  if (reach(target, now) !== "down") return null;
  const comparison: Comparison = { up: [], down: [] };
  for (const other of others) {
    const state = reach(other, now);
    if (state === "up") comparison.up.push(other.vantage);
    if (state === "down") comparison.down.push(other.vantage);
  }
  return comparison.up.length + comparison.down.length > 0 ? comparison : null;
}

/** One sentence a person can act on. */
export function comparisonText(vantage: string, comparison: Comparison): string {
  const { up, down } = comparison;
  if (down.length === 0) {
    return `Reached from ${join(up)}: the problem is on the ${vantage} side.`;
  }
  if (up.length === 0) {
    return `Not reached from ${join(down)} either: the destination, or something they share, is failing.`;
  }
  return `Reached from ${join(up)}, not from ${join(down)}.`;
}

function join(names: string[]): string {
  if (names.length <= 1) return names.join("");
  return `${names.slice(0, -1).join(", ")} and ${names[names.length - 1]}`;
}
