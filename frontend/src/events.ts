// The event feed: analysis events (route changes, latency anomalies,
// rate limiting, unreachability) newest first, with a filter that follows
// the selected target.

import { store } from "./state";
import { EventInfo } from "./types";

export function renderFeed(container: HTMLElement, onlySelected: boolean): void {
  const selected = store.selected;
  const hostOf = (targetId?: string) =>
    store.targets.find((target) => target.id === targetId)?.host ?? "";
  const events = [...store.events]
    .reverse()
    .filter((event) => !onlySelected || event.target_id === selected);

  if (events.length === 0) {
    const p = document.createElement("p");
    p.className = "empty";
    p.textContent = "no events yet";
    container.replaceChildren(p);
    return;
  }
  const list = document.createElement("ul");
  list.className = "feed";
  for (const event of events) {
    list.appendChild(renderItem(event, hostOf(event.target_id)));
  }
  // The live feed holds the latest events only; the rest is in the
  // database, one page per click.
  if (store.historyExhausted) {
    container.replaceChildren(list);
    return;
  }
  const more = document.createElement("p");
  more.className = "feed-more";
  const button = document.createElement("button");
  button.type = "button";
  button.className = "secondary";
  button.textContent = "older events";
  button.addEventListener("click", () => void store.loadOlderEvents());
  more.append(button);
  container.replaceChildren(list, more);
}

function renderItem(event: EventInfo, host: string): HTMLLIElement {
  const li = document.createElement("li");
  li.className = `event sev-${event.severity}`;
  const dot = document.createElement("span");
  dot.className = `dot ${sevClass(event.severity)}`;
  dot.title = event.kind;
  const time = document.createElement("time");
  time.dateTime = new Date(event.at_ms).toISOString();
  time.textContent = new Date(event.at_ms).toLocaleTimeString();
  const target = document.createElement("span");
  target.className = "event-target";
  target.textContent = host;
  const message = document.createElement("span");
  message.className = "event-message";
  message.textContent = event.message;
  if (event.detail) {
    li.title = event.detail;
  }
  li.append(dot, time, target, message);
  return li;
}

function sevClass(severity: string): string {
  switch (severity) {
    case "critical":
      return "red";
    case "warning":
      return "yellow";
    default:
      return "blue";
  }
}
