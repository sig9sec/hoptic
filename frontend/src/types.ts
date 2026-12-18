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
  ix?: string;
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
  vantage: string;
  host: string;
  protocol: string;
  port: number;
  /** Configured address family: "auto", "ipv4", or "ipv6". */
  family: string;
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

export interface RouteRun {
  hash: string;
  start_ms: number;
  end_ms: number;
  rounds: number;
  hop_count: number;
}

export interface HopSeriesPoint {
  addr: string;
  hour_ms: number;
  samples: number;
  timeouts: number;
  p50_us: number | null;
  p95_us: number | null;
  p99_us: number | null;
  jitter_us: number | null;
}

/** One line capacity test (src/capacity.rs CapacityResult). */
export interface CapacityResult {
  vantage: string;
  at_ms: number;
  server: string;
  download_bps: number;
  upload_bps: number;
  probe_host: string | null;
  idle_rtt_us: number | null;
  download_rtt_us: number | null;
  upload_rtt_us: number | null;
}

export type ServerMessage =
  | {
      type: "snapshot";
      now_ms: number;
      local_vantage: string;
      targets: SnapshotTarget[];
      events: EventInfo[];
    }
  | { type: "round"; target_id: string; round: Round }
  | { type: "event"; event: EventInfo }
  | {
      type: "probe_started";
      probe_id: string;
      host: string;
      addr: string;
      protocol: string;
      port: number;
      rounds: number;
      /** The satellite running it, for a trace the central delegated. */
      vantage?: string;
    }
  | { type: "probe_round"; probe_id: string; round: Round }
  | { type: "probe_done"; probe_id: string; error?: string | null }
  | { type: "capacity"; result: CapacityResult | null; error?: string | null };

/** How many rounds the server keeps per target (src/live.rs RING_ROUNDS). */
export const RING_ROUNDS = 90;
