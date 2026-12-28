export interface TunnelTelemetry {
  name: string;
  type: "l2tpv3" | "easytier";
  interface: string;
  local_ip: string;
  remote_ip: string;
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
  engines?: string[];
  forward_mode: "none" | "haproxy" | "socat" | "nftables";
  timestamp: string;
  local_public_ip: string | null;
  host?: HostMetrics;
  tunnel_counts?: {
    l2tpv3: number;
    easytier: number;
  };
  tunnels: TunnelTelemetry[];
  forwards: ForwardItem[];
  services: {
    tunnel: string;
    easytier?: string;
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
