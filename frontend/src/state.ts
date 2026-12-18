// Client state: the rounds received from the server, plus one WebSocket
// connection that keeps them current.

import { withOlder } from "./history";
import {
  RING_ROUNDS,
  CapacityResult,
  EventInfo,
  Round,
  ServerMessage,
  SnapshotTarget,
} from "./types";

export type ClientTarget = SnapshotTarget;

export type Connection = "connecting" | "open" | "reconnecting";

/** Live events kept before the oldest ones fall off. */
const LIVE_EVENTS = 300;
/** How many stored events one click of "older events" fetches. */
const HISTORY_PAGE = 100;

export interface RunningProbe {
  host: string;
  addr: string;
  protocol: string;
  port: number;
  /** The satellite running it, for a trace the central delegated. */
  vantage?: string | null;
  rounds: Round[];
  expectedRounds: number;
  error?: string;
  done: boolean;
}

class Store {
  targets: ClientTarget[] = [];
  events: EventInfo[] = [];
  historyExhausted = false;
  private loadingHistory = false;
  /** Events fetched from history never fall off the end of the live list. */
  private historyLoaded = 0;
  probes = new Map<string, RunningProbe>();
  /** Line capacity tests of this vantage, oldest first. */
  capacity: CapacityResult[] = [];
  capacityRunning = false;
  capacityError: string | null = null;
  selected: string | null = null;
  connection: Connection = "connecting";
  localVantage = "";
  private listeners: Array<() => void> = [];

  subscribe(fn: () => void): void {
    this.listeners.push(fn);
  }

  private emit(): void {
    for (const fn of this.listeners) fn();
  }

  selectedTarget(): ClientTarget | null {
    return this.targets.find((target) => target.id === this.selected) ?? null;
  }

  applySnapshot(
    targets: SnapshotTarget[],
    events: EventInfo[],
    localVantage: string,
  ): void {
    const stillThere = targets.some((target) => target.id === this.selected);
    this.targets = targets;
    this.events = events;
    this.historyLoaded = 0;
    this.historyExhausted = false;
    this.localVantage = localVantage;
    if (!stillThere) {
      this.selected = targets[0]?.id ?? null;
    }
    this.emit();
  }

  applyCapacity(result: CapacityResult | null, error?: string | null): void {
    this.capacityRunning = false;
    this.capacityError = error ?? null;
    if (result) {
      this.capacity.push(result);
      if (this.capacity.length > 200) this.capacity.shift();
    }
    this.emit();
  }

  applyEvent(event: EventInfo): void {
    this.events.push(event);
    while (this.events.length > LIVE_EVENTS + this.historyLoaded) {
      this.events.shift();
    }
    this.emit();
  }

  /** Fetch the page of stored events just older than the oldest one
   * known, and put it in front of the feed. A short page means the
   * history is exhausted; a failed fetch is simply retried on the next
   * click. */
  async loadOlderEvents(): Promise<void> {
    const oldest = this.events[0];
    if (!oldest || this.historyExhausted || this.loadingHistory) return;
    this.loadingHistory = true;
    try {
      const response = await fetch(`/api/events?before=${oldest.id}&limit=${HISTORY_PAGE}`);
      if (!response.ok) return;
      const body = (await response.json()) as { events: EventInfo[] };
      const merged = withOlder(this.events, body.events);
      this.historyLoaded += merged.length - this.events.length;
      this.events = merged;
      this.historyExhausted = body.events.length < HISTORY_PAGE;
    } catch {
      // nothing changes; the button stays
    } finally {
      this.loadingHistory = false;
      this.emit();
    }
  }

  applyProbeStarted(message: Extract<ServerMessage, { type: "probe_started" }>): void {
    this.probes.set(message.probe_id, {
      host: message.host,
      addr: message.addr,
      protocol: message.protocol,
      port: message.port,
      vantage: message.vantage ?? null,
      rounds: [],
      expectedRounds: message.rounds,
      done: false,
    });
    this.emit();
  }

  applyProbeRound(probeId: string, round: Round): void {
    this.probes.get(probeId)?.rounds.push(round);
    this.emit();
  }

  applyProbeDone(probeId: string, error?: string | null): void {
    // A probe that fails before starting (bad host, no route) never sends
    // probe_started; still show its error instead of ignoring it.
    let probe = this.probes.get(probeId);
    if (!probe) {
      probe = {
        host: "unknown host",
        addr: "",
        protocol: "",
        port: 0,
        rounds: [],
        expectedRounds: 0,
        done: false,
      };
      this.probes.set(probeId, probe);
    }
    probe.done = true;
    probe.error = error ?? undefined;
    // Keep the session list short: drop the oldest finished probes.
    while (this.probes.size > 10) {
      const oldestDone = [...this.probes.keys()].find((id) => this.probes.get(id)?.done);
      if (oldestDone === undefined) break;
      this.probes.delete(oldestDone);
    }
    this.emit();
  }

  /** Returns false when the round is for a target this client does not
   * know, which should not happen: the caller treats it as a stale
   * connection and reconnects for a fresh snapshot. */
  applyRound(targetId: string, round: Round): boolean {
    const target = this.targets.find((item) => item.id === targetId);
    if (!target) return false;
    target.rounds.push(round);
    while (target.rounds.length > RING_ROUNDS) {
      target.rounds.shift();
    }
    target.probed_addr = round.probed_addr;
    this.emit();
    return true;
  }

  select(id: string): void {
    this.selected = id;
    this.emit();
  }

  setConnection(connection: Connection): void {
    this.connection = connection;
    this.emit();
  }
}

export const store = new Store();

let reconnectTimer: number | null = null;

export function connect(): void {
  const protocol = location.protocol === "https:" ? "wss" : "ws";
  const socket = new WebSocket(`${protocol}://${location.host}/ws`);

  socket.onopen = () => store.setConnection("open");
  socket.onclose = () => {
    store.setConnection("reconnecting");
    reconnect();
  };
  socket.onerror = () => socket.close();
  socket.onmessage = (event) => {
    let message: ServerMessage;
    try {
      message = JSON.parse(event.data as string);
    } catch {
      return;
    }
    if (message.type === "snapshot") {
      store.applySnapshot(message.targets, message.events, message.local_vantage);
    } else if (message.type === "round") {
      if (!store.applyRound(message.target_id, message.round)) {
        socket.close();
      }
    } else if (message.type === "event") {
      store.applyEvent(message.event);
    } else if (message.type === "probe_started") {
      store.applyProbeStarted(message);
    } else if (message.type === "probe_round") {
      store.applyProbeRound(message.probe_id, message.round);
    } else if (message.type === "probe_done") {
      store.applyProbeDone(message.probe_id, message.error);
    } else if (message.type === "capacity") {
      store.applyCapacity(message.result, message.error);
    }
  };
}

function reconnect(): void {
  if (reconnectTimer !== null) return;
  reconnectTimer = window.setTimeout(() => {
    reconnectTimer = null;
    store.setConnection("connecting");
    connect();
  }, 2000);
}
