export type TunnelEngine = "l2tpv3" | "easytier" | "paqet";

export interface TunnelTelemetry {
  name: string;
  type: TunnelEngine;
  interface: string;
  local_ip: string;
  remote_ip: string;
  role?: string;
  running: boolean;
  reachable: boolean;
  status: string;
  latency_ms: number | null;
  rx_rate: string;
  tx_rate: string;
  rx_mbps: number;
  tx_mbps: number;
  rx_bytes: number;
  tx_bytes: number;
}

export interface ForwardItem {
  port: number;
  protocol?: string;
  tunnel: string;
  remote: string;
  active: boolean;
  status_str?: string;
  connections?: number;
}

export interface HostMetrics {
  hostname: string;
  cpu_percent: number;
  cpu_cores: number;
  mem_percent: number;
  mem_used_bytes: number;
  mem_total_bytes: number;
  disk_percent: number;
  disk_used_bytes: number;
  disk_total_bytes: number;
  uptime_seconds: number;
  load_avg: string;
}

export interface OverviewResponse {
  version: string;
  web_port?: number;
  engines?: string[];
  forward_mode: "none" | "haproxy" | "socat" | "nftables";
  timestamp: string;
  local_public_ip: string | null;
  host?: HostMetrics;
  tunnel_counts?: {
    l2tpv3: number;
    easytier: number;
    paqet?: number;
  };
  tunnels: TunnelTelemetry[];
  forwards: ForwardItem[];
  services: {
    tunnel: string;
    easytier?: string;
    paqet?: string;
    forward_daemon: string;
    watchdog: string;
    haproxy: string;
  };
  cron: {
    forward: { enabled: boolean; schedule: string };
    easytier: { enabled: boolean; schedule: string };
    dns: { enabled: boolean; schedule: string };
  };
}

export interface ProbeListenerStatus {
  running: boolean;
  port: number;
  token: string;
  raw_ip_supported: boolean;
  raw_tcp_supported?: boolean;
  tls_supported: boolean;
  firewall_note?: string | null;
  error: string | null;
  message?: string;
}

export interface TunnelTestRow {
  id: string;
  engine: TunnelEngine;
  protocol: string;
  label: string;
  status: "pass" | "blocked" | "skipped" | "untested";
  note: string;
  reachable: boolean;
  sent: number;
  received: number;
  loss_pct: number | null;
  avg_ms: number | null;
  min_ms: number | null;
  max_ms: number | null;
  jitter_ms: number | null;
  tx_mbps?: number | null;
  rx_mbps?: number | null;
  throughput_mbps?: number | null;
}

export interface HolePunchRow {
  id: string;
  engine: TunnelEngine;
  protocol: string;
  label: string;
  status: "pass" | "blocked" | "skipped";
  note: string;
  reachable: boolean;
  sent: number;
  received: number;
  loss_pct: number | null;
  avg_ms: number | null;
  jitter_ms: number | null;
}

export interface HolePunchReport {
  target: string;
  target_ip: string;
  port: number;
  duration_sec: number;
  passed_count: number;
  results: HolePunchRow[];
}

export interface RemotePanelConn {
  url: string;
  baseUrl: string;
  token: string;
  host: string;
  username: string;
}

export interface TunnelTestReport {
  target: string;
  target_ip: string;
  probe_port: number;
  mode: "two_way" | "one_way";
  diag_summary?: string | null;
  readiness: {
    l2tpv3_ready: boolean;
    easytier_ready: boolean;
    paqet_ready?: boolean;
    raw_ip_capable: boolean;
  };
  icmp: {
    reachable: boolean;
    sent: number;
    received: number;
    loss_pct: number;
    avg_ms: number | null;
    min_ms: number | null;
    max_ms: number | null;
    jitter_ms: number | null;
  };
  tcp_ports: { port: number; open: boolean; latency_ms: number | null }[];
  results: TunnelTestRow[];
  recommended: {
    engine: TunnelEngine;
    protocol: string;
    label: string;
    avg_ms: number | null;
    jitter_ms: number | null;
    loss_pct: number | null;
    tx_mbps?: number | null;
    rx_mbps?: number | null;
    throughput_mbps?: number | null;
    reason: string;
    prefill: {
      mode: TunnelEngine;
      remote_ip: string;
      encap_type: "ip" | "udp";
      et_protocol: string;
    } | null;
  };
}

export function normalizeRemotePanelUrl(rawUrl: string): { baseUrl: string; host: string } {
  let clean = rawUrl.trim().replace(/\/+$/, "");
  if (!/^https?:\/\//i.test(clean)) {
    clean = `http://${clean}`;
  }
  const u = new URL(clean);
  return { baseUrl: `${u.origin}${u.pathname.replace(/\/+$/, "")}`, host: u.hostname };
}

async function remoteApiFetch<T>(
  baseUrl: string,
  path: string,
  token?: string,
  init?: RequestInit
): Promise<T> {
  const headers: Record<string, string> = {
    "Content-Type": "application/json",
    ...(init?.headers as Record<string, string> | undefined),
  };
  if (token) headers["Authorization"] = `Bearer ${token}`;
  const res = await fetch(`${baseUrl}${path}`, {
    credentials: "omit",
    ...init,
    headers,
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(data.detail || data.message || `HTTP ${res.status}`);
  }
  return data as T;
}

export const remoteApi = {
  login: (baseUrl: string, username: string, password: string) =>
    remoteApiFetch<{ ok: boolean; username: string; token: string }>(baseUrl, "/api/auth/login", undefined, {
      method: "POST",
      body: JSON.stringify({ username, password }),
    }),
  checkAuth: (baseUrl: string, token: string) =>
    remoteApiFetch<{ authenticated: boolean; username?: string }>(baseUrl, "/api/auth/me", token),
  overview: (baseUrl: string, token: string) =>
    remoteApiFetch<OverviewResponse>(baseUrl, "/api/overview", token),
  setListener: (baseUrl: string, token: string, action: "start" | "stop", port: number, probeToken: string) =>
    remoteApiFetch<ProbeListenerStatus>(baseUrl, "/api/tester/listener", token, {
      method: "POST",
      body: JSON.stringify({ action, port, token: probeToken }),
    }),
  runTest: (
    baseUrl: string,
    token: string,
    payload: { target_ip: string; port: number; token: string; count: number; speed_test: boolean }
  ) =>
    remoteApiFetch<TunnelTestReport>(baseUrl, "/api/tester/run", token, {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  holePunch: (
    baseUrl: string,
    token: string,
    payload: { target_ip: string; port: number; token: string; duration_sec: number }
  ) =>
    remoteApiFetch<HolePunchReport>(baseUrl, "/api/tester/hole-punch", token, {
      method: "POST",
      body: JSON.stringify(payload),
    }),
};

export async function apiFetch<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(path, {
    credentials: "include",
    headers: {
      "Content-Type": "application/json",
      ...(init?.headers || {}),
    },
    ...init,
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(data.detail || data.message || `HTTP ${res.status}`);
  }
  return data as T;
}

export function copyToClipboard(text: string): boolean {
  if (navigator.clipboard && window.isSecureContext) {
    navigator.clipboard.writeText(text).catch(() => {});
    return true;
  }
  const ta = document.createElement("textarea");
  ta.value = text;
  ta.setAttribute("readonly", "");
  ta.style.position = "fixed";
  ta.style.top = "-9999px";
  ta.style.left = "-9999px";
  document.body.appendChild(ta);
  ta.select();
  ta.setSelectionRange(0, text.length);
  let ok = false;
  try {
    ok = document.execCommand("copy");
  } catch {
    ok = false;
  }
  document.body.removeChild(ta);
  return ok;
}

export function formatBytes(bytes: number): string {
  if (!bytes || bytes <= 0) return "0 B";
  const units = ["B", "KB", "MB", "GB", "TB"];
  let val = bytes;
  let idx = 0;
  while (val >= 1024 && idx < units.length - 1) {
    val /= 1024;
    idx++;
  }
  return idx === 0 ? `${Math.round(val)} B` : `${val.toFixed(1)} ${units[idx]}`;
}

export function formatUptime(seconds: number): string {
  if (!seconds || seconds <= 0) return "0m";
  const d = Math.floor(seconds / 86400);
  const h = Math.floor((seconds % 86400) / 3600);
  const m = Math.floor((seconds % 3600) / 60);
  if (d > 0) return `${d}d ${h}h`;
  if (h > 0) return `${h}h ${m}m`;
  return `${m}m`;
}
