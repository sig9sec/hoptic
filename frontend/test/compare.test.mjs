import assert from "node:assert/strict";
import test from "node:test";
import { compare, comparisonText, reach } from "../src/compare.ts";
import { withOlder } from "../src/history.ts";

const NOW = 1_700_000_000_000;

/** A vantage's target whose last `misses` rounds all missed the destination. */
function target(vantage, { rounds = 3, misses = 0, ageMs = 0, roundMs = 30_000 } = {}) {
  return {
    id: `${vantage}|example.com|icmp|0|auto`,
    vantage,
    host: "example.com",
    protocol: "icmp",
    port: 0,
    family: "auto",
    round_ms: roundMs,
    rounds: Array.from({ length: rounds }, (_, index) => ({
      target_found: index < rounds - misses,
      completed_at_ms: NOW - ageMs - (rounds - 1 - index) * roundMs,
    })),
  };
}

test("a target is down only when the last rounds all miss the destination", () => {
  assert.equal(reach(target("desk"), NOW), "up");
  assert.equal(reach(target("desk", { misses: 1 }), NOW), "up");
  assert.equal(reach(target("desk", { misses: 2 }), NOW), "up");
  assert.equal(reach(target("desk", { misses: 3 }), NOW), "down");
  // fewer rounds than the threshold still count when every one of them missed
  assert.equal(reach(target("desk", { rounds: 1, misses: 1 }), NOW), "down");
});

test("a vantage without a current view is silent, not up or down", () => {
  assert.equal(reach(target("desk", { rounds: 0 }), NOW), "silent");
  assert.equal(reach(target("desk", { misses: 3, ageMs: 4 * 30_000 }), NOW), "down");
  assert.equal(reach(target("desk", { misses: 3, ageMs: 6 * 30_000 }), NOW), "silent");
  // a satellite's cadence is unknown, so five minutes is the silence threshold
  assert.equal(
    reach(target("sat", { misses: 3, ageMs: 4 * 60_000, roundMs: 0 }), NOW),
    "down",
  );
  assert.equal(
    reach(target("sat", { misses: 3, ageMs: 6 * 60_000, roundMs: 0 }), NOW),
    "silent",
  );
});

test("a reachable target needs no comparison", () => {
  const desk = target("desk");
  const server = target("server", { misses: 3 });
  assert.equal(compare(desk, [server], NOW), null);
});

test("other vantages that reach the destination point at this vantage", () => {
  const desk = target("desk", { misses: 3 });
  const comparison = compare(desk, [target("server"), target("phone")], NOW);
  assert.deepEqual(comparison, { up: ["server", "phone"], down: [] });
  assert.equal(
    comparisonText("desk", comparison),
    "Reached from server and phone: the problem is on the desk side.",
  );
});

test("other vantages that also miss point at the destination or the shared path", () => {
  const desk = target("desk", { misses: 3 });
  const comparison = compare(desk, [target("server", { misses: 3 })], NOW);
  assert.deepEqual(comparison, { up: [], down: ["server"] });
  assert.equal(
    comparisonText("desk", comparison),
    "Not reached from server either: the destination, or something they share, is failing.",
  );
});

test("a split result names both sides", () => {
  const desk = target("desk", { misses: 3 });
  const comparison = compare(
    desk,
    [target("server"), target("phone", { misses: 3 })],
    NOW,
  );
  assert.deepEqual(comparison, { up: ["server"], down: ["phone"] });
  assert.equal(
    comparisonText("desk", comparison),
    "Reached from server, not from phone.",
  );
});

test("silent vantages prove nothing", () => {
  const desk = target("desk", { misses: 3 });
  const silent = [target("server", { rounds: 0 }), target("phone", { misses: 3, ageMs: 60 * 60_000 })];
  assert.equal(compare(desk, silent, NOW), null, "nothing current to compare with");
  const partial = compare(desk, [...silent, target("tablet")], NOW);
  assert.deepEqual(partial, { up: ["tablet"], down: [] });
});

test("older events go in front of the known ones, each id once", () => {
  const event = (id) => ({ id, at_ms: id, severity: "info", kind: "k", message: "m" });
  const ids = (events) => events.map((entry) => entry.id);
  // the server answers newest first
  assert.deepEqual(ids(withOlder([event(3), event(4)], [event(2), event(1)])), [1, 2, 3, 4]);
  // an event that reached the feed live is not repeated
  assert.deepEqual(ids(withOlder([event(3), event(4)], [event(3), event(2)])), [2, 3, 4]);
  assert.deepEqual(ids(withOlder([], [event(2)])), [2]);
  assert.deepEqual(ids(withOlder([event(3)], [])), [3]);
});
