// Client state: the rounds received from the server, plus one WebSocket
// connection that keeps them current.

import { RING_ROUNDS, EventInfo, Round, ServerMessage, SnapshotTarget } from "./types";

export type ClientTarget = SnapshotTarget;

export type Connection = "connecting" | "open" | "reconnecting";

class Store {
  targets: ClientTarget[] = [];
  events: EventInfo[] = [];
  selected: string | null = null;
  connection: Connection = "connecting";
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

  applySnapshot(targets: SnapshotTarget[], events: EventInfo[]): void {
    const stillThere = targets.some((target) => target.id === this.selected);
    this.targets = targets;
    this.events = events;
    if (!stillThere) {
      this.selected = targets[0]?.id ?? null;
    }
    this.emit();
  }

  applyEvent(event: EventInfo): void {
    this.events.push(event);
    if (this.events.length > 300) {
      this.events.shift();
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
      store.applySnapshot(message.targets, message.events);
    } else if (message.type === "round") {
      if (!store.applyRound(message.target_id, message.round)) {
        socket.close();
      }
    } else if (message.type === "event") {
      store.applyEvent(message.event);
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
