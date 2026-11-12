// Wire types, mirroring the serde output of src/live.rs.

export interface Hop {
  ttl: number;
  addr: string | null;
  rtt_us: number | null;
  destination: boolean;
  reply: string | null;
  hostname: string | null;
  asn: number | null;
  asn_org: string | null;
  city: string | null;
  country: string | null;
  latitude: number | null;
  longitude: number | null;
}

export interface Round {
  completed_at_ms: number;
  duration_ms: number;
  reason: string;
  target_found: boolean;
  probed_addr: string;
  hops: Hop[];
}

export interface TargetInfo {
  id: string;
  host: string;
  protocol: string;
  port: number;
  round_ms: number;
  probed_addr?: string;
}

export interface SnapshotTarget extends TargetInfo {
  rounds: Round[];
}

export interface EventInfo {
  id: number;
  at_ms: number;
  severity: "info" | "warning" | "critical" | string;
  kind: string;
  message: string;
  detail?: string;
  target_id?: string;
}

export type ServerMessage =
  | { type: "snapshot"; now_ms: number; targets: SnapshotTarget[]; events: EventInfo[] }
  | { type: "round"; target_id: string; round: Round }
  | { type: "event"; event: EventInfo };

/** How many rounds the server keeps per target (src/live.rs RING_ROUNDS). */
export const RING_ROUNDS = 90;
