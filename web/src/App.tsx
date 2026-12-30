import React, { useCallback, useEffect, useState } from "react";
import {
  Activity,
  ArrowLeftRight,
  Check,
  ChevronDown,
  Copy,
  Cpu,
  Eye,
  EyeOff,
  Globe,
  KeyRound,
  LogOut,
  Menu,
  Network,
  Pause,
  Pencil,
  Play,
  Plus,
  Radar,
  RefreshCw,
  ScrollText,
  Server,
  Shield,
  Trash2,
  X,
} from "lucide-react";
import {
  apiFetch,
  copyToClipboard,
  formatBytes,
  formatUptime,
  OverviewResponse,
  ProbeListenerStatus,
  TunnelEngine,
  TunnelTestReport,
} from "./api";
import { t } from "./i18n";
import { installLiquidRipples } from "./motion";
import { HudBackdrop } from "./components/HudBackdrop";
import { LiveTopologyMap } from "./components/LiveTopologyMap";
import { RadialGauge } from "./components/RadialGauge";
import { ThroughputChart, TrafficPoint } from "./components/ThroughputChart";
import { BridgeTesterCard } from "./components/BridgeTesterCard";
import { TunnelModal, TunnelPrefill } from "./components/TunnelModal";
import type { TunnelTelemetry } from "./api";

type NavTab = "overview" | "tunnels" | "forwards" | "dns" | "tester" | "system" | "logs";

interface ToastItem {
  id: number;
  kind: "positive" | "warning" | "negative";
  text: string;
}

export function App() {
  const [authChecked, setAuthChecked] = useState(false);
  const [authenticated, setAuthenticated] = useState(false);
  const [username, setUsername] = useState("admin");
  const [password, setPassword] = useState("");
  const [showLoginPw, setShowLoginPw] = useState(false);
  const [loginError, setLoginError] = useState<string | null>(null);
  const [loggingIn, setLoggingIn] = useState(false);

  const [tab, setTab] = useState<NavTab>("overview");
  const [drawerOpen, setDrawerOpen] = useState(false);
  const [liveEnabled, setLiveEnabled] = useState(true);

  const [overview, setOverview] = useState<OverviewResponse | null>(null);
  const [history, setHistory] = useState<TrafficPoint[]>([]);
  const [l2tpTunnels, setL2tpTunnels] = useState<Record<string, any>[]>([]);
  const [etTunnels, setEtTunnels] = useState<Record<string, any>[]>([]);
  const [paqetTunnels, setPaqetTunnels] = useState<Record<string, any>[]>([]);
  const [tunnelFilter, setTunnelFilter] = useState<"all" | TunnelEngine>("all");
  const [collapsedPeers, setCollapsedPeers] = useState<Record<string, boolean>>({});

  // Modals
  const [tunnelModalOpen, setTunnelModalOpen] = useState(false);
  const [tunnelModalMode, setTunnelModalMode] = useState<TunnelEngine>("l2tpv3");
  const [editTunnelObj, setEditTunnelObj] = useState<Record<string, any> | null>(null);
  const [tunnelPrefill, setTunnelPrefill] = useState<TunnelPrefill | null>(null);
  const [deleteTarget, setDeleteTarget] = useState<{ name: string; mode: TunnelEngine } | null>(null);

  // Forwards form
  const [fwdTunnel, setFwdTunnel] = useState("");
  const [fwdPorts, setFwdPorts] = useState("");
  const [fwdProto, setFwdProto] = useState<"tcp" | "udp" | "both">("tcp");

  // DNS state
  const [dnsStatus, setDnsStatus] = useState<Record<string, any> | null>(null);
  const [dnsResults, setDnsResults] = useState<Record<string, any>[]>([]);
  const [dnsScanning, setDnsScanning] = useState(false);
  const [customDnsIp, setCustomDnsIp] = useState("");

  // System / Cron / TCP
  const [fwdCronMin, setFwdCronMin] = useState(60);
  const [etCronMin, setEtCronMin] = useState(60);
  const [dnsCronHours, setDnsCronHours] = useState(4);
  const [tcpOutput, setTcpOutput] = useState("");

  // Tunnel Tester
  const [testerTarget, setTesterTarget] = useState("");
  const [testerPort, setTesterPort] = useState(20999);
  const [testerToken, setTesterToken] = useState("vortex-probe");
  const [testerCount, setTesterCount] = useState(5);
  const [testerSpeedTest, setTesterSpeedTest] = useState(true);
  const [testerRunning, setTesterRunning] = useState(false);
  const [testerReport, setTesterReport] = useState<TunnelTestReport | null>(null);
  const [listenerStatus, setListenerStatus] = useState<ProbeListenerStatus | null>(null);
  const [listenerPort, setListenerPort] = useState(20999);
  const [listenerToken, setListenerToken] = useState("vortex-probe");
  const [listenerBusy, setListenerBusy] = useState(false);

  // Logs & Password
  const [logService, setLogService] = useState("vortexl2-forward-daemon.service");
  const [availableServices, setAvailableServices] = useState<string[]>([
    "vortexl2-forward-daemon.service",
    "vortexl2-tunnel.service",
    "vortexl2-watchdog.service",
    "vortexl2-web.service",
  ]);
  const [logOutput, setLogOutput] = useState("");
  const [webPort, setWebPort] = useState<number>(8080);
  const [webPortInput, setWebPortInput] = useState<string>("8080");
  const [webPortBusy, setWebPortBusy] = useState(false);
  const [webPortRedirectUrl, setWebPortRedirectUrl] = useState<string | null>(null);
  const [curPw, setCurPw] = useState("");
  const [newPw, setNewPw] = useState("");
  const [copiedCmd, setCopiedCmd] = useState<string | null>(null);

  const [toasts, setToasts] = useState<ToastItem[]>([]);

  const pushToast = useCallback((kind: "positive" | "warning" | "negative", text: string) => {
    const id = Date.now() + Math.random();
    setToasts((prev) => [...prev.slice(-3), { id, kind, text }]);
    setTimeout(() => {
      setToasts((prev) => prev.filter((x) => x.id !== id));
    }, 4200);
  }, []);

  useEffect(() => {
    return installLiquidRipples();
  }, []);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        setDrawerOpen(false);
        setDeleteTarget(null);
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  useEffect(() => {
    apiFetch<{ authenticated: boolean; username?: string }>("/api/auth/me")
      .then((res) => {
        setAuthenticated(res.authenticated);
        if (res.username) setUsername(res.username);
      })
      .catch(() => setAuthenticated(false))
      .finally(() => setAuthChecked(true));
  }, []);

  const refreshOverview = useCallback(async () => {
    try {
      const data = await apiFetch<OverviewResponse>("/api/overview");
      setOverview(data);
      if (data.web_port) setWebPort(data.web_port);
      const totalRx = data.tunnels.reduce((s, x) => s + (x.rx_mbps || 0), 0);
      const totalTx = data.tunnels.reduce((s, x) => s + (x.tx_mbps || 0), 0);
      setHistory((prev) => [...prev.slice(-29), { time: data.timestamp, rxMbps: totalRx, txMbps: totalTx }]);
      const fwdEligible = data.tunnels.filter((x) => x.type !== "paqet");
      if (fwdEligible.length > 0) {
        setFwdTunnel((prev) => (prev && fwdEligible.some((x) => x.name === prev) ? prev : fwdEligible[0].name));
      }
    } catch (err: any) {
      if (String(err.message).includes("401") || String(err.message).includes("Authentication")) {
        setAuthenticated(false);
      }
    }
  }, []);

  const refreshTunnels = useCallback(async () => {
    try {
      const [etRes, l2Res, pqRes] = await Promise.all([
        apiFetch<{ tunnels: Record<string, any>[] }>("/api/tunnels/easytier").catch(() => ({ tunnels: [] })),
        apiFetch<{ tunnels: Record<string, any>[] }>("/api/tunnels/l2tpv3").catch(() => ({ tunnels: [] })),
        apiFetch<{ tunnels: Record<string, any>[] }>("/api/tunnels/paqet").catch(() => ({ tunnels: [] })),
      ]);
      setEtTunnels(etRes.tunnels || []);
      setL2tpTunnels(l2Res.tunnels || []);
      setPaqetTunnels(pqRes.tunnels || []);
    } catch {
      // ignore
    }
  }, []);

  const refreshDns = useCallback(async () => {
    try {
      const res = await apiFetch<Record<string, any>>("/api/dns");
      setDnsStatus(res);
      if (res.check_interval_hours) setDnsCronHours(Number(res.check_interval_hours));
    } catch {
      // ignore
    }
  }, []);

  const refreshLogs = useCallback(async (svc?: string) => {
    const target = svc || logService;
    try {
      const res = await apiFetch<{ service: string; available_services: string[]; output: string }>(
        `/api/logs?service=${encodeURIComponent(target)}&lines=80`
      );
      setAvailableServices(res.available_services);
      setLogOutput(res.output);
    } catch (err: any) {
      setLogOutput(err.message || "Failed to load logs");
    }
  }, [logService]);

  const refreshListenerStatus = useCallback(async () => {
    try {
      const st = await apiFetch<ProbeListenerStatus>("/api/tester/listener");
      setListenerStatus(st);
      if (st.port) setListenerPort(st.port);
      if (st.token) setListenerToken(st.token);
    } catch {
      // ignore
    }
  }, []);

  const refreshWebPort = useCallback(async () => {
    try {
      const res = await apiFetch<{ port: number }>("/api/system/web-port");
      if (res.port) {
        setWebPort(res.port);
        setWebPortInput(String(res.port));
      }
    } catch {
      // ignore
    }
  }, []);

  useEffect(() => {
    if (!authenticated) return;
    refreshOverview();
  }, [authenticated, refreshOverview]);

  useEffect(() => {
    if (!authenticated || !liveEnabled) return;
    const timer = setInterval(() => {
      refreshOverview();
    }, 2000);
    return () => clearInterval(timer);
  }, [authenticated, liveEnabled, refreshOverview]);

  useEffect(() => {
    if (!authenticated) return;
    if (tab === "tunnels" || tab === "overview") refreshTunnels();
    if (tab === "dns") refreshDns();
    if (tab === "tester") refreshListenerStatus();
    if (tab === "logs") {
      refreshLogs();
      refreshWebPort();
    }
  }, [authenticated, tab, refreshTunnels, refreshDns, refreshListenerStatus, refreshLogs, refreshWebPort]);

  const handleLogin = async (e: React.FormEvent) => {
    e.preventDefault();
    setLoginError(null);
    setLoggingIn(true);
    try {
      await apiFetch("/api/auth/login", {
        method: "POST",
        body: JSON.stringify({ username, password }),
      });
      setAuthenticated(true);
      setPassword("");
    } catch (err: any) {
      setLoginError(err.message || "Login failed");
    } finally {
      setLoggingIn(false);
    }
  };

  const handleLogout = async () => {
    await apiFetch("/api/auth/logout", { method: "POST" }).catch(() => {});
    setAuthenticated(false);
  };

  const handleSwitchForwardMode = async (mode: string) => {
    try {
      const res = await apiFetch<{ message: string }>("/api/mode/forward", {
        method: "POST",
        body: JSON.stringify({ forward_mode: mode }),
      });
      if (mode === "haproxy") setFwdProto("tcp");
      pushToast("positive", res.message);
      await refreshOverview();
    } catch (err: any) {
      pushToast("negative", err.message);
    }
  };

  const handleRestartTunnel = async (name: string, mode: TunnelEngine) => {
    try {
      const res = await apiFetch<{ message: string }>(`/api/tunnels/${mode}/${encodeURIComponent(name)}/restart`, {
        method: "POST",
      });
      pushToast("positive", res.message);
      await refreshOverview();
      await refreshTunnels();
    } catch (err: any) {
      pushToast("negative", err.message);
    }
  };

  const handlePingPaqet = async (name: string) => {
    try {
      const res = await apiFetch<{ ok: boolean; message: string }>(`/api/tunnels/paqet/${encodeURIComponent(name)}/ping`, {
        method: "POST",
      });
      pushToast(res.ok ? "positive" : "warning", res.message);
    } catch (err: any) {
      pushToast("negative", err.message);
    }
  };

  const handleConfirmDelete = async () => {
    if (!deleteTarget) return;
    try {
      const res = await apiFetch<{ message: string }>(
        `/api/tunnels/${deleteTarget.mode}/${encodeURIComponent(deleteTarget.name)}`,
        { method: "DELETE" }
      );
      pushToast("positive", res.message);
      setDeleteTarget(null);
      await refreshOverview();
      await refreshTunnels();
    } catch (err: any) {
      pushToast("negative", err.message);
    }
  };

  const handleAddForwards = async (e: React.FormEvent) => {
    e.preventDefault();
    const fwdTunnels = (overview?.tunnels || []).filter((x) => x.type !== "paqet");
    const targetTunnel = fwdTunnel || fwdTunnels[0]?.name;
    if (!targetTunnel) {
      pushToast("negative", "Create a tunnel first");
      return;
    }
    try {
      const res = await apiFetch<{ message: string }>("/api/forwards/add", {
        method: "POST",
        body: JSON.stringify({ tunnel_name: targetTunnel, ports: fwdPorts, protocol: fwdProto }),
      });
      pushToast("positive", res.message);
      setFwdPorts("");
      await refreshOverview();
    } catch (err: any) {
      pushToast("negative", err.message);
    }
  };

  const handleRemoveForward = async (tunnelName: string, port: number) => {
    try {
      const res = await apiFetch<{ message: string }>("/api/forwards/remove", {
        method: "POST",
        body: JSON.stringify({ tunnel_name: tunnelName, ports: String(port) }),
      });
      pushToast("positive", res.message);
      await refreshOverview();
    } catch (err: any) {
      pushToast("negative", err.message);
    }
  };

  const handleScanDns = async () => {
    setDnsScanning(true);
    try {
      const res = await apiFetch<{ ok: boolean; best: any; applied_message: string; results: any[] }>(
        "/api/dns/scan?apply_best=true",
        { method: "POST" }
      );
      setDnsResults(res.results || []);
      if (res.best) {
        pushToast("positive", `Best DNS: ${res.best.name} (${res.best.ip}) — ${res.best.score_ms}ms`);
      } else {
        pushToast("negative", "No working DNS found");
      }
      await refreshDns();
    } catch (err: any) {
      pushToast("negative", err.message);
    } finally {
      setDnsScanning(false);
    }
  };

  const handleApplyDns = async (ip: string, name: string) => {
    try {
      const res = await apiFetch<{ message: string }>(
        `/api/dns/apply?ip=${encodeURIComponent(ip)}&name=${encodeURIComponent(name)}`,
        { method: "POST" }
      );
      pushToast("positive", res.message);
      await refreshDns();
    } catch (err: any) {
      pushToast("negative", err.message);
    }
  };

  const handleCron = async (target: "forward" | "easytier" | "dns", enabled: boolean, interval: number) => {
    try {
      const res = await apiFetch<{ message: string }>("/api/cron", {
        method: "POST",
        body: JSON.stringify({ target, enabled, interval }),
      });
      pushToast("positive", res.message);
      await refreshOverview();
      if (target === "dns") await refreshDns();
    } catch (err: any) {
      pushToast("negative", err.message);
    }
  };

  const handleWatchdog = async (action: "start" | "stop" | "restart") => {
    try {
      const res = await apiFetch<{ status: string }>("/api/watchdog", {
        method: "POST",
        body: JSON.stringify({ action }),
      });
      pushToast("positive", `Watchdog: ${res.status}`);
      await refreshOverview();
    } catch (err: any) {
      pushToast("negative", err.message);
    }
  };

  const handleTcpOptimize = async () => {
    try {
      const res = await apiFetch<{ ok: boolean; output: string }>("/api/system/tcp-optimize", { method: "POST" });
      setTcpOutput(res.output);
      pushToast(res.ok ? "positive" : "negative", res.ok ? "TCP optimization applied" : "Partial failure");
    } catch (err: any) {
      pushToast("negative", err.message);
    }
  };

  const handleToggleListener = async (action: "start" | "stop") => {
    setListenerBusy(true);
    try {
      const res = await apiFetch<ProbeListenerStatus>("/api/tester/listener", {
        method: "POST",
        body: JSON.stringify({ action, port: Number(listenerPort), token: listenerToken }),
      });
      setListenerStatus(res);
      pushToast("positive", res.message || (action === "start" ? "Probe listener enabled" : "Probe listener stopped"));
    } catch (err: any) {
      pushToast("negative", err.message);
    } finally {
      setListenerBusy(false);
    }
  };

  const handleRunTunnelTest = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!testerTarget.trim()) return;
    const pktCount = Number(testerCount);
    if (!Number.isInteger(pktCount) || pktCount < 2 || pktCount > 1000) {
      pushToast("negative", "Packets must be between 2 and 1000");
      return;
    }
    setTesterRunning(true);
    try {
      const res = await apiFetch<TunnelTestReport>("/api/tester/run", {
        method: "POST",
        body: JSON.stringify({
          target_ip: testerTarget.trim(),
          port: Number(testerPort),
          token: testerToken,
          count: pktCount,
          speed_test: testerSpeedTest,
        }),
      });
      setTesterReport(res);
      pushToast(
        res.mode === "two_way" ? "positive" : "warning",
        res.mode === "two_way"
          ? `Two-way probe complete: ${res.recommended.label}`
          : "One-way fallback complete (remote probe port unreachable)"
      );
    } catch (err: any) {
      pushToast("negative", err.message);
    } finally {
      setTesterRunning(false);
    }
  };

  const handleBenchmarkActiveTunnel = async (tun: TunnelTelemetry) => {
    const pktCount = Number(testerCount);
    const count = Number.isInteger(pktCount) && pktCount >= 2 && pktCount <= 1000 ? pktCount : 10;
    setTesterRunning(true);
    try {
      const res = await apiFetch<TunnelTestReport>("/api/tester/tunnel-benchmark", {
        method: "POST",
        body: JSON.stringify({
          tunnel_type: tun.type,
          tunnel_name: tun.name,
          port: Number(testerPort),
          token: testerToken,
          count,
          speed_test: testerSpeedTest,
        }),
      });
      setTesterReport(res);
      pushToast(
        res.mode === "two_way" ? "positive" : "warning",
        res.mode === "two_way"
          ? `Real tunnel benchmark complete (${tun.name})`
          : `Benchmark finished for ${tun.name} (check remote Probe Listener)`
      );
    } catch (err: any) {
      pushToast("negative", err.message);
    } finally {
      setTesterRunning(false);
    }
  };

  const openCreateWithPrefill = (prefill: TunnelPrefill | null, fallbackMode: TunnelEngine = "easytier") => {
    setEditTunnelObj(null);
    setTunnelPrefill(prefill);
    setTunnelModalMode(prefill?.mode || fallbackMode);
    setTunnelModalOpen(true);
  };

  const handleChangeWebPort = async (e: React.FormEvent) => {
    e.preventDefault();
    const parsed = Number(webPortInput);
    if (!Number.isInteger(parsed) || parsed < 1 || parsed > 65535) {
      pushToast("negative", "Port must be between 1 and 65535");
      return;
    }
    setWebPortBusy(true);
    setWebPortRedirectUrl(null);
    try {
      const res = await apiFetch<{
        ok: boolean;
        port: number;
        restarting: boolean;
        message: string;
      }>("/api/system/web-port", {
        method: "POST",
        body: JSON.stringify({ port: parsed }),
      });
      setWebPort(res.port);
      setWebPortInput(String(res.port));
      if (res.restarting) {
        const nextUrlObj = new URL(window.location.href);
        nextUrlObj.port = String(res.port);
        const nextUrl = nextUrlObj.toString();
        const healthUrl = `${nextUrlObj.origin}/api/health`;
        setWebPortRedirectUrl(nextUrl);
        pushToast("positive", `Port changed to ${res.port}. Restarting panel & redirecting...`);
        const startedAt = Date.now();
        const poll = async () => {
          if (Date.now() - startedAt > 9000) return;
          try {
            await fetch(healthUrl, {
              mode: "no-cors",
              cache: "no-store",
            });
            window.location.href = nextUrl;
            return;
          } catch {
            setTimeout(poll, 500);
          }
        };
        setTimeout(poll, 900);
      } else {
        pushToast("positive", res.message);
      }
    } catch (err: any) {
      pushToast("negative", err.message || "Failed to update web panel port");
    } finally {
      setWebPortBusy(false);
    }
  };

  const handleChangePassword = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      const res = await apiFetch<{ message: string }>("/api/auth/password", {
        method: "POST",
        body: JSON.stringify({ current_password: curPw, new_password: newPw }),
      });
      pushToast("positive", res.message);
      setCurPw("");
      setNewPw("");
    } catch (err: any) {
      pushToast("negative", err.message);
    }
  };

  const handleCopy = (cmd: string) => {
    if (copyToClipboard(cmd)) {
      setCopiedCmd(cmd);
      setTimeout(() => setCopiedCmd(null), 1800);
    }
  };

  if (!authChecked) {
    return (
      <>
        <HudBackdrop />
        <div className="login-wrap">
          <div className="glass-card" style={{ padding: 24 }}>Loading VortexL2...</div>
        </div>
      </>
    );
  }

  if (!authenticated) {
    return (
      <>
        <HudBackdrop />
        <div className="login-wrap">
          <div className="glass-card-strong login-card">
          <div style={{ display: "flex", alignItems: "center", gap: 12, marginBottom: 20 }}>
            <div className="brand-mark">
              <Network size={20} />
            </div>
            <div>
              <div className="brand-title">{t.appTitle}</div>
              <div className="brand-sub">{t.appSubtitle}</div>
            </div>
          </div>

          <h1 className="page-title" style={{ fontSize: 20, marginBottom: 4 }}>{t.loginTitle}</h1>
          <p className="page-subtitle" style={{ marginBottom: 18 }}>{t.loginSubtitle}</p>

          <form onSubmit={handleLogin} style={{ display: "flex", flexDirection: "column", gap: 14 }}>
            <div className="field">
              <label className="field-label">{t.username}</label>
              <input className="input" value={username} onChange={(e) => setUsername(e.target.value)} required />
            </div>
            <div className="field">
              <label className="field-label">{t.password}</label>
              <div style={{ position: "relative" }}>
                <input
                  className="input"
                  type={showLoginPw ? "text" : "password"}
                  style={{ paddingInlineEnd: 38 }}
                  placeholder="••••••••"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  required
                  autoFocus
                />
                <button
                  type="button"
                  className="btn btn-icon btn-sm"
                  onClick={() => setShowLoginPw(!showLoginPw)}
                  aria-label="Toggle password visibility"
                  style={{ position: "absolute", insetInlineEnd: 4, top: 4, width: 30, height: 30, border: "none", background: "transparent" }}
                >
                  {showLoginPw ? <EyeOff size={14} /> : <Eye size={14} />}
                </button>
              </div>
            </div>
            {loginError && (
              <div className="pill pill-negative" style={{ height: "auto", padding: "8px 12px", borderRadius: 10, whiteSpace: "normal" }}>
                {loginError}
              </div>
            )}
            <button type="submit" className="btn btn-primary" style={{ height: 40, marginTop: 4 }} disabled={loggingIn}>
              <KeyRound size={15} />
              <span>{loggingIn ? t.signingIn : t.signIn}</span>
            </button>
          </form>
        </div>
      </div>
      </>
    );
  }

  const navItems: { id: NavTab; label: string; icon: React.ReactNode }[] = [
    { id: "overview", label: t.navOverview, icon: <Activity size={16} /> },
    { id: "tunnels", label: t.navTunnels, icon: <Network size={16} /> },
    { id: "forwards", label: t.navForwards, icon: <ArrowLeftRight size={16} /> },
    { id: "dns", label: t.navDns, icon: <Globe size={16} /> },
    { id: "tester", label: t.navTester, icon: <Radar size={16} /> },
    { id: "system", label: t.navSystem, icon: <Shield size={16} /> },
    { id: "logs", label: t.navLogs, icon: <ScrollText size={16} /> },
  ];

  const activeTunnelsCount = overview?.tunnels.filter((x) => x.running).length || 0;
  const totalTunnelsCount = overview?.tunnels.length || 0;
  const totalRxMbps = overview?.tunnels.reduce((s, x) => s + (x.rx_mbps || 0), 0) || 0;
  const totalTxMbps = overview?.tunnels.reduce((s, x) => s + (x.tx_mbps || 0), 0) || 0;
  const validLatencies = (overview?.tunnels || []).map((x) => x.latency_ms).filter((v): v is number => v !== null);
  const avgLatency = validLatencies.length > 0 ? validLatencies.reduce((a, b) => a + b, 0) / validLatencies.length : null;
  const activeForwardsCount = overview?.forwards.filter((f) => f.active).length || 0;
  const totalForwardsCount = overview?.forwards.length || 0;

  const l2tpCount = overview?.tunnel_counts?.l2tpv3 ?? l2tpTunnels.length;
  const etCount = overview?.tunnel_counts?.easytier ?? etTunnels.length;
  const pqCount = overview?.tunnel_counts?.paqet ?? paqetTunnels.length;
  const activeNavIdx = Math.max(0, navItems.findIndex((x) => x.id === tab));

  const renderSidebarContent = (isMobile = false) => (
    <>
      <div className="brand-row" style={{ justifyContent: "space-between" }}>
        <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
          <div className="brand-mark">
            <Network size={19} />
          </div>
          <div>
            <div className="brand-title">{t.appTitle}</div>
            <div className="brand-sub mono">v{overview?.version || "4.8.0"}</div>
          </div>
        </div>
        {isMobile && (
          <button type="button" className="btn btn-icon btn-sm" onClick={() => setDrawerOpen(false)} aria-label="Close menu">
            <X size={16} />
          </button>
        )}
      </div>

      <div style={{ marginBottom: 12, paddingInline: 4, display: "flex", gap: 6, flexWrap: "wrap" }}>
        <span className="pill pill-udp mono">L2TPv3 · {l2tpCount}</span>
        <span className="pill pill-accent mono">ET · {etCount}</span>
        <span className="pill pill-paqet mono">PQ · {pqCount}</span>
        <span className="pill pill-neutral mono">{(overview?.forward_mode || "none").toUpperCase()}</span>
      </div>

      <nav
        className="nav-list"
        aria-label="Main navigation"
        style={{ "--nav-idx": activeNavIdx } as React.CSSProperties}
      >
        <span className="nav-slider" aria-hidden="true" />
        {navItems.map((item) => (
          <button
            key={item.id}
            type="button"
            className={`nav-item ${tab === item.id ? "active" : ""}`}
            onClick={() => {
              setTab(item.id);
              setDrawerOpen(false);
            }}
          >
            {item.icon}
            <span>{item.label}</span>
          </button>
        ))}
      </nav>

      <div className="sidebar-footer">
        <button type="button" className="btn btn-sm btn-danger" style={{ width: "100%" }} onClick={handleLogout} title={t.signOut}>
          <LogOut size={14} />
          <span>{t.signOut}</span>
        </button>
      </div>
    </>
  );

  const allTunnelCards: Array<Record<string, any> & { _type: TunnelEngine }> = [
    ...l2tpTunnels.map((x): Record<string, any> & { _type: TunnelEngine } => ({ ...x, _type: "l2tpv3" })),
    ...etTunnels.map((x): Record<string, any> & { _type: TunnelEngine } => ({ ...x, _type: "easytier" })),
    ...paqetTunnels.map((x): Record<string, any> & { _type: TunnelEngine } => ({ ...x, _type: "paqet" })),
  ].sort((a, b) => String(a.name).localeCompare(String(b.name)));
  const filteredTunnelCards =
    tunnelFilter === "all"
      ? allTunnelCards
      : allTunnelCards.filter((x) => x._type === tunnelFilter);
  const filterIdx = tunnelFilter === "all" ? 0 : tunnelFilter === "l2tpv3" ? 1 : tunnelFilter === "easytier" ? 2 : 3;

  const host = overview?.host;
  const peakMbps = history.reduce((m, p) => Math.max(m, p.rxMbps + p.txMbps), 0);
  const tunnelHealthPct = totalTunnelsCount > 0 ? Math.round((activeTunnelsCount / totalTunnelsCount) * 100) : 0;

  return (
    <>
      <HudBackdrop />
      <div className="app-shell">
      <aside className="sidebar">{renderSidebarContent(false)}</aside>

      <div
        className={`drawer-backdrop ${drawerOpen ? "open" : ""}`}
        aria-hidden={!drawerOpen}
        onClick={() => setDrawerOpen(false)}
      >
        <div className="drawer-panel" onClick={(e) => e.stopPropagation()}>
          {renderSidebarContent(true)}
        </div>
      </div>

      <div className="main-area">
        <header className="mobile-topbar">
          <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
            <button type="button" className="btn btn-icon btn-sm" onClick={() => setDrawerOpen(true)} aria-label="Open menu">
              <Menu size={17} />
            </button>
            <span style={{ fontWeight: 700 }}>{t.appTitle}</span>
            <span className="pill pill-accent mono">L2TP + ET + PQ</span>
          </div>
          <button
            type="button"
            className="btn btn-primary btn-sm"
            onClick={() => {
              setEditTunnelObj(null);
              setTunnelPrefill(null);
              setTunnelModalMode("l2tpv3");
              setTunnelModalOpen(true);
            }}
          >
            <Plus size={14} />
            <span>{t.newTunnel}</span>
          </button>
        </header>

        <main className="canvas">
          <div key={tab} className="tab-stage">
          {/* OVERVIEW TAB */}
          {tab === "overview" && (
            <>
              <div className="page-header">
                <div>
                  <div className="page-title-row">
                    <span className="page-marker" aria-hidden="true" />
                    <h1 className="page-title">{t.navOverview}</h1>
                  </div>
                  <p className="page-subtitle">
                    <span className="mono">{host?.hostname || "vortex"}</span> ·{" "}
                    <span className="mono">{overview?.local_public_ip || "0.0.0.0"}</span> ·{" "}
                    <span className="mono">{overview?.timestamp || "--:--:--"}</span>
                  </p>
                </div>
                <div className="header-actions">
                  <span className="live-tag ltr-isolate">
                    <span className="live-pulse" />
                    {liveEnabled ? "SYSTEM // LIVE" : "SYSTEM // PAUSED"}
                  </span>
                  <button type="button" className="btn" onClick={() => setLiveEnabled(!liveEnabled)}>
                    {liveEnabled ? <Pause size={14} /> : <Play size={14} />}
                    <span>{liveEnabled ? t.liveOn : t.livePaused}</span>
                  </button>
                  <button
                    type="button"
                    className="btn btn-primary"
                    onClick={() => {
                      setEditTunnelObj(null);
                      setTunnelPrefill(null);
                      setTunnelModalMode("l2tpv3");
                      setTunnelModalOpen(true);
                    }}
                  >
                    <Plus size={15} />
                    <span>{t.newTunnel}</span>
                  </button>
                </div>
              </div>

              <section className="grid grid-4">
                <div className="glass-card gauge-card">
                  <RadialGauge percent={host?.cpu_percent ?? 0} color="#a855f7" label={t.cpuLabel} />
                  <div className="gauge-meta">
                    <span className="kpi-label">{t.cpuLabel}</span>
                    <span className="kpi-value">
                      <span className="num">{host?.cpu_cores ?? 1}</span> {t.coresUnit}
                    </span>
                    <span className="kpi-sub">
                      {t.loadLabel} <span className="num">{host?.load_avg?.split("·")[0]?.trim() || "0.00"}</span>
                    </span>
                  </div>
                </div>

                <div className="glass-card gauge-card">
                  <RadialGauge percent={host?.mem_percent ?? 0} color="#22d3ee" label={t.memoryLabel} />
                  <div className="gauge-meta">
                    <span className="kpi-label">{t.memoryLabel}</span>
                    <span className="kpi-value">
                      <span className="num">{formatBytes(host?.mem_used_bytes ?? 0)}</span>
                    </span>
                    <span className="kpi-sub">
                      {t.ofLabel} <span className="num">{formatBytes(host?.mem_total_bytes ?? 0)}</span>
                    </span>
                  </div>
                </div>

                <div className="glass-card gauge-card">
                  <RadialGauge percent={host?.disk_percent ?? 0} color="#e879f9" label={t.diskLabel} />
                  <div className="gauge-meta">
                    <span className="kpi-label">{t.diskLabel}</span>
                    <span className="kpi-value">
                      <span className="num">{formatBytes(host?.disk_used_bytes ?? 0)}</span>
                    </span>
                    <span className="kpi-sub">
                      {t.ofLabel} <span className="num">{formatBytes(host?.disk_total_bytes ?? 0)}</span>
                    </span>
                  </div>
                </div>

                <div className="glass-card gauge-card">
                  <RadialGauge
                    percent={tunnelHealthPct}
                    color={activeTunnelsCount === totalTunnelsCount && totalTunnelsCount > 0 ? "#34d399" : "#fbbf24"}
                    label={t.tunnelHealthLabel}
                  />
                  <div className="gauge-meta">
                    <span className="kpi-label">{t.tunnelHealthLabel}</span>
                    <span className="kpi-value">
                      <span className="num">{activeTunnelsCount} / {totalTunnelsCount}</span>
                    </span>
                    <span className="kpi-sub">
                      <span className="num">
                        {avgLatency !== null ? `${avgLatency.toFixed(1)} ms` : "-"} · {formatUptime(host?.uptime_seconds ?? 0)}
                      </span>
                    </span>
                  </div>
                </div>
              </section>

              <div className="grid grid-overview">
                <section className="glass-card">
                  <div className="page-header" style={{ marginBottom: 12 }}>
                    <div>
                      <h2 style={{ margin: 0, fontSize: 15, fontWeight: 600 }}>{t.throughputTitle}</h2>
                      <div style={{ fontSize: 12, color: "var(--ink-muted)", marginTop: 2 }}>
                        <bdi>{t.totalLabel}: <span className="num">{(totalRxMbps + totalTxMbps).toFixed(2)} Mbps</span></bdi>
                        {" · "}
                        <bdi>{t.peakLabel}: <span className="num">{peakMbps.toFixed(2)} Mbps</span></bdi>
                      </div>
                    </div>
                    <div className="ltr-isolate" style={{ display: "flex", gap: 12, fontSize: 12, color: "var(--ink-secondary)" }}>
                      <span style={{ display: "inline-flex", alignItems: "center", gap: 5 }}>
                        <span className="dot" style={{ color: "#34d399" }} /> RX {totalRxMbps.toFixed(1)}M
                      </span>
                      <span style={{ display: "inline-flex", alignItems: "center", gap: 5 }}>
                        <span className="dot" style={{ color: "#22d3ee" }} /> TX {totalTxMbps.toFixed(1)}M
                      </span>
                    </div>
                  </div>
                  <ThroughputChart points={history} />
                </section>

                <section className="glass-card" style={{ display: "flex", flexDirection: "column", gap: 10 }}>
                  <div className="page-header" style={{ marginBottom: 2 }}>
                    <h2 style={{ margin: 0, fontSize: 15, fontWeight: 600 }}>{t.servicesTitle}</h2>
                    <span className="pill pill-accent mono">
                      FWD: {(overview?.forward_mode || "none").toUpperCase()} ({activeForwardsCount}/{totalForwardsCount})
                    </span>
                  </div>
                  {[
                    { label: "Forward Daemon", state: overview?.services.forward_daemon || "inactive" },
                    { label: "Watchdog", state: overview?.services.watchdog || "inactive" },
                    { label: "L2TPv3 Service", state: overview?.services.tunnel || "inactive" },
                    { label: "EasyTier Mesh", state: overview?.services.easytier || "inactive" },
                    { label: "Paqet Engine", state: overview?.services.paqet || "inactive" },
                    { label: "HAProxy", state: overview?.services.haproxy || "inactive" },
                  ].map((svc) => (
                    <div key={svc.label} className="service-row">
                      <div style={{ display: "flex", alignItems: "center", gap: 9 }}>
                        <span className={`status-diamond ${svc.state === "active" ? "ok" : "down"}`} />
                        <span style={{ fontSize: 13, fontWeight: 500 }}>{svc.label}</span>
                      </div>
                      <span className={`pill ${svc.state === "active" ? "pill-positive" : "pill-neutral"}`}>
                        {svc.state === "active" ? t.stateActive : t.stateInactive}
                      </span>
                    </div>
                  ))}
                </section>
              </div>

              <section className="glass-card">
                <div className="page-header" style={{ marginBottom: 10 }}>
                  <div className="page-title-row">
                    <span className="page-marker" aria-hidden="true" />
                    <h2 style={{ margin: 0, fontSize: 15, fontWeight: 600 }}>{t.topologyTitle}</h2>
                  </div>
                  <span className="kpi-label ltr-isolate">{t.topologyTag}</span>
                </div>
                <LiveTopologyMap
                  tunnels={overview?.tunnels || []}
                  hostname={host?.hostname || "vortex"}
                  publicIp={overview?.local_public_ip || null}
                  thisServerLabel={t.thisServer}
                  noTunnelsLabel={t.noTunnels}
                  onSelectTunnel={(tunName, tunType) => {
                    const list = tunType === "easytier" ? etTunnels : tunType === "paqet" ? paqetTunnels : l2tpTunnels;
                    const found = list.find((x) => x.name === tunName);
                    if (found) {
                      setEditTunnelObj(found);
                      setTunnelPrefill(null);
                      setTunnelModalMode(tunType);
                      setTunnelModalOpen(true);
                    } else {
                      setTab("tunnels");
                    }
                  }}
                />
              </section>

              <section className="glass-card">
                <div className="page-header" style={{ marginBottom: 12 }}>
                  <h2 style={{ margin: 0, fontSize: 15, fontWeight: 600 }}>{t.tunnelsTitle}</h2>
                </div>
                {!overview?.tunnels.length ? (
                  <p style={{ color: "var(--ink-muted)", margin: 0 }}>{t.noTunnels}</p>
                ) : (
                  <div className="table-wrap">
                    <table>
                      <thead>
                        <tr>
                          <th>{t.colName}</th>
                          <th>{t.colType}</th>
                          <th>{t.colInterface}</th>
                          <th>{t.colTarget}</th>
                          <th>{t.colStatus}</th>
                          <th className="num-col">{t.colPing}</th>
                          <th className="num-col">{t.colRate}</th>
                          <th className="num-col">{t.colTotal}</th>
                          <th className="num-col">{t.colActions}</th>
                        </tr>
                      </thead>
                      <tbody>
                        {overview.tunnels.map((tun) => (
                          <tr key={tun.name}>
                            <td style={{ fontWeight: 600 }}>
                              <div style={{ display: "inline-flex", alignItems: "center", gap: 9 }}>
                                <span className={`status-diamond ${tun.reachable ? "ok" : tun.running ? "warn" : "down"}`} />
                                <span>{tun.name}</span>
                              </div>
                            </td>
                            <td>
                              <span className={`pill ${tun.type === "easytier" ? "pill-accent" : tun.type === "paqet" ? "pill-paqet" : "pill-udp"} mono`} style={{ height: 20, fontSize: 10 }}>
                                {(tun.type || "l2tpv3").toUpperCase()}
                              </span>
                            </td>
                            <td><span className="mono">{tun.interface}</span></td>
                            <td><span className="mono">{tun.remote_ip}</span></td>
                            <td>
                              <span className={`pill ${tun.reachable ? "pill-positive" : tun.running ? "pill-warning" : "pill-negative"}`}>
                                <span className="dot" />
                                {tun.reachable ? t.connected : tun.running ? t.upNoReply : t.stopped}
                              </span>
                            </td>
                            <td className="num-col"><span className="num">{tun.latency_ms !== null ? `${tun.latency_ms.toFixed(1)} ms` : "-"}</span></td>
                            <td className="num-col">
                              <span className="num">{tun.rx_rate} / {tun.tx_rate}</span>
                            </td>
                            <td className="num-col">
                              <span className="num">{formatBytes(tun.rx_bytes)} / {formatBytes(tun.tx_bytes)}</span>
                            </td>
                            <td className="num-col">
                              <button type="button" className="btn btn-sm" onClick={() => handleRestartTunnel(tun.name, tun.type || "l2tpv3")}>
                                <RefreshCw size={13} />
                                <span>{t.restart}</span>
                              </button>
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </section>
            </>
          )}

          {/* TUNNELS TAB */}
          {tab === "tunnels" && (
            <>
              <div className="page-header">
                <div>
                  <div className="page-title-row">
                    <span className="page-marker" aria-hidden="true" />
                    <h1 className="page-title">{t.navTunnels}</h1>
                  </div>
                </div>
                <div className="header-actions">
                  <div
                    className="seg-control seg-4"
                    role="group"
                    aria-label={t.engineLabel}
                    style={{ "--seg-idx": filterIdx } as React.CSSProperties}
                  >
                    <span className="seg-thumb" aria-hidden="true" />
                    <button
                      type="button"
                      className={`seg-btn ${tunnelFilter === "all" ? "active" : ""}`}
                      onClick={() => setTunnelFilter("all")}
                    >
                      <span>{t.filterAll}</span>
                      <span className="pill pill-neutral num" style={{ height: 18, paddingInline: 6, fontSize: 10.5 }}>
                        {allTunnelCards.length}
                      </span>
                    </button>
                    <button
                      type="button"
                      className={`seg-btn ${tunnelFilter === "l2tpv3" ? "active" : ""}`}
                      onClick={() => setTunnelFilter("l2tpv3")}
                    >
                      <span>L2TPv3</span>
                      <span className="pill pill-neutral num" style={{ height: 18, paddingInline: 6, fontSize: 10.5 }}>
                        {l2tpTunnels.length}
                      </span>
                    </button>
                    <button
                      type="button"
                      className={`seg-btn ${tunnelFilter === "easytier" ? "active" : ""}`}
                      onClick={() => setTunnelFilter("easytier")}
                    >
                      <span>EasyTier</span>
                      <span className="pill pill-neutral num" style={{ height: 18, paddingInline: 6, fontSize: 10.5 }}>
                        {etTunnels.length}
                      </span>
                    </button>
                    <button
                      type="button"
                      className={`seg-btn ${tunnelFilter === "paqet" ? "active" : ""}`}
                      onClick={() => setTunnelFilter("paqet")}
                    >
                      <span>Paqet</span>
                      <span className="pill pill-neutral num" style={{ height: 18, paddingInline: 6, fontSize: 10.5 }}>
                        {paqetTunnels.length}
                      </span>
                    </button>
                  </div>
                  <button
                    type="button"
                    className="btn btn-primary"
                    onClick={() => {
                      setEditTunnelObj(null);
                      setTunnelPrefill(null);
                      setTunnelModalMode(
                        tunnelFilter === "easytier" ? "easytier" : tunnelFilter === "paqet" ? "paqet" : "l2tpv3"
                      );
                      setTunnelModalOpen(true);
                    }}
                  >
                    <Plus size={15} />
                    <span>{t.newTunnel}</span>
                  </button>
                </div>
              </div>

              {!filteredTunnelCards.length ? (
                <div className="glass-card">
                  <p style={{ color: "var(--ink-muted)", margin: 0 }}>{t.noTunnels}</p>
                </div>
              ) : (
                <div key={tunnelFilter} className="grid grid-2 mode-pane-enter">
                  {filteredTunnelCards.map((tun) => {
                    const ttype = tun._type;
                    const peersOpen = !collapsedPeers[tun.name];
                    return (
                    <div key={tun.name} className="glass-card tunnel-card" style={{ display: "flex", flexDirection: "column", gap: 14, height: "100%" }}>
                      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start", gap: 10 }}>
                        <div style={{ display: "flex", alignItems: "flex-start", gap: 10 }}>
                          <span className={`status-diamond ${tun.running ? "ok" : "down"}`} style={{ marginTop: 7 }} />
                          <div>
                            <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                              <span style={{ fontSize: 16, fontWeight: 700 }}>{tun.name}</span>
                              <span className={`pill ${ttype === "easytier" ? "pill-accent" : ttype === "paqet" ? "pill-paqet" : "pill-udp"} mono`} style={{ height: 20, fontSize: 10 }}>
                                {ttype.toUpperCase()}
                              </span>
                              {ttype === "paqet" && (
                                <span className="pill pill-neutral mono" style={{ height: 20, fontSize: 10 }}>
                                  {String(tun.role || "client").toUpperCase()}
                                </span>
                              )}
                            </div>
                            <div className="mono" style={{ fontSize: 12, color: "var(--ink-muted)" }}>
                              {ttype === "paqet"
                                ? `${tun.interface || "eth0"} · ${tun.local_ip || "-"}`
                                : tun.interface_name !== tun.name
                                ? tun.interface_name
                                : tun.hostname && tun.hostname !== tun.name
                                ? tun.hostname
                                : ttype === "easytier"
                                ? `RPC:${tun.rpc_port || 15888}`
                                : "L2TPv3"}
                            </div>
                          </div>
                        </div>
                        <span className={`pill ${tun.running ? "pill-positive" : "pill-negative"}`}>
                          {tun.running ? t.running : t.stopped}
                        </span>
                      </div>

                      {ttype === "paqet" ? (
                        <div className="grid grid-2" style={{ gap: 10, fontSize: 12.5 }}>
                          <div>
                            <div style={{ color: "var(--ink-muted)" }}>{tun.role === "server" ? "Listen" : "Server"}</div>
                            <div className="mono">{tun.role === "server" ? `:${tun.port}` : (tun.server_addr || "-")}</div>
                          </div>
                          <div>
                            <div style={{ color: "var(--ink-muted)" }}>KCP / Cipher</div>
                            <div className="mono">{`${tun.kcp_mode || "fast"} / ${tun.kcp_block || "aes"}`}</div>
                          </div>
                          <div>
                            <div style={{ color: "var(--ink-muted)" }}>Connections / MTU</div>
                            <div className="mono">{`${tun.conn || 1} conn · ${tun.mtu || 1350}B`}</div>
                          </div>
                          <div>
                            <div style={{ color: "var(--ink-muted)" }}>{tun.role === "server" ? "iptables" : "SOCKS5 / Forwards"}</div>
                            <div className="mono">
                              {tun.role === "server"
                                ? (tun.auto_iptables !== false ? "Auto NOTRACK+RST" : "Manual")
                                : `${tun.socks5_enabled !== false ? (tun.socks5_listen || "127.0.0.1:1080") : "off"} · ${(tun.forward_rules || []).length} fwd`}
                            </div>
                          </div>
                        </div>
                      ) : (
                        <div className="grid grid-2" style={{ gap: 10, fontSize: 12.5 }}>
                          <div>
                            <div style={{ color: "var(--ink-muted)" }}>Local</div>
                            <div className="mono">{tun.interface_ip || tun.local_ip}</div>
                          </div>
                          <div>
                            <div style={{ color: "var(--ink-muted)" }}>Remote / Peer</div>
                            <div className="mono">{tun.remote_ip || tun.peer_ip || "-"}</div>
                          </div>
                          <div>
                            <div style={{ color: "var(--ink-muted)" }}>Forward Target</div>
                            <div className="mono">{tun.remote_forward_ip || "-"}</div>
                          </div>
                          <div>
                            <div style={{ color: "var(--ink-muted)" }}>Transport</div>
                            <div className="mono">
                              {ttype === "easytier"
                                ? `${String(tun.protocol || "tcp").toUpperCase()}:${tun.port}`
                                : tun.encap_type === "udp"
                                ? `UDP:${tun.udp_port}`
                                : "IP"}
                            </div>
                          </div>
                        </div>
                      )}

                      {ttype === "easytier" && (tun.backup_peers?.length > 0 || tun.external_node) && (
                        <div style={{ display: "flex", flexWrap: "wrap", gap: 6 }}>
                          {tun.backup_peers?.length > 0 && (
                            <span className="pill pill-neutral mono">
                              +{tun.backup_peers.length} backup {tun.backup_peers.length === 1 ? "peer" : "peers"}
                            </span>
                          )}
                          {tun.external_node && <span className="pill pill-neutral mono">relay: {tun.external_node}</span>}
                        </div>
                      )}

                      {Array.isArray(tun.peers) && tun.peers.length > 0 && (
                        <div className="accordion-card">
                          <button
                            type="button"
                            className="accordion-trigger"
                            aria-expanded={peersOpen}
                            onClick={() =>
                              setCollapsedPeers((prev) => ({ ...prev, [tun.name]: !prev[tun.name] }))
                            }
                          >
                            <span>{t.peerStats} ({tun.peers.length})</span>
                            <ChevronDown size={14} className={`accordion-chevron ${peersOpen ? "open" : ""}`} />
                          </button>
                          <div className={`collapse-panel ${peersOpen ? "open" : ""}`}>
                            <div className="collapse-inner">
                              <div className="table-wrap" style={{ paddingTop: 6 }}>
                                <table>
                                  <thead>
                                    <tr>
                                      <th>Peer IP</th>
                                      <th>Cost</th>
                                      <th className="num-col">Latency</th>
                                      <th className="num-col">Loss</th>
                                    </tr>
                                  </thead>
                                  <tbody>
                                    {tun.peers.map((p: any, idx: number) => (
                                      <tr key={idx}>
                                        <td><span className="mono">{p.ipv4}</span></td>
                                        <td>
                                          {(() => {
                                            const c = String(p.cost || "").toLowerCase();
                                            if (c === "p2p") return <span className="pill pill-positive mono" style={{ height: 19, fontSize: 10 }}>P2P</span>;
                                            if (c.includes("relay")) return <span className="pill pill-warning mono" style={{ height: 19, fontSize: 10 }}>RELAY</span>;
                                            if (c === "local") return <span className="pill pill-neutral mono" style={{ height: 19, fontSize: 10 }}>LOCAL</span>;
                                            return <span className="mono">{p.cost}</span>;
                                          })()}
                                        </td>
                                        <td className="num-col"><span className="num">{p.latency || "-"}</span></td>
                                        <td className="num-col"><span className="num">{p.loss || "-"}</span></td>
                                      </tr>
                                    ))}
                                  </tbody>
                                </table>
                              </div>
                            </div>
                          </div>
                        </div>
                      )}

                      <div style={{ display: "flex", flexWrap: "wrap", gap: 8, marginTop: "auto" }}>
                        {ttype === "paqet" && tun.role === "client" && (
                          <button type="button" className="btn btn-sm" onClick={() => handlePingPaqet(tun.name)}>
                            <Radar size={13} />
                            <span>Ping</span>
                          </button>
                        )}
                        {ttype === "paqet" && tun.role === "server" && tun.iptables_rules && (
                          <button
                            type="button"
                            className="btn btn-sm"
                            onClick={() => {
                              copyToClipboard(String(tun.iptables_rules));
                              pushToast("positive", "Copied Paqet iptables rules");
                            }}
                          >
                            <Copy size={13} />
                            <span>iptables</span>
                          </button>
                        )}
                        <button
                          type="button"
                          className="btn btn-sm"
                          onClick={() => {
                            setEditTunnelObj(tun);
                            setTunnelPrefill(null);
                            setTunnelModalMode(ttype);
                            setTunnelModalOpen(true);
                          }}
                        >
                          <Pencil size={13} />
                          <span>{t.edit}</span>
                        </button>
                        <button type="button" className="btn btn-sm" onClick={() => handleRestartTunnel(tun.name, ttype)}>
                          <RefreshCw size={13} />
                          <span>{t.restart}</span>
                        </button>
                        <button
                          type="button"
                          className="btn btn-sm btn-danger"
                          onClick={() => setDeleteTarget({ name: tun.name, mode: ttype })}
                        >
                          <Trash2 size={13} />
                          <span>{t.delete}</span>
                        </button>
                      </div>
                    </div>
                    );
                  })}
                </div>
              )}
            </>
          )}

          {/* PORT FORWARDS TAB */}
          {tab === "forwards" && (
            <>
              <div className="page-header">
                <div>
                  <h1 className="page-title">{t.navForwards}</h1>
                </div>
                <div className="header-actions">
                  <button
                    type="button"
                    className="btn"
                    onClick={() =>
                      apiFetch<{ message: string }>("/api/forwards/reload", { method: "POST" })
                        .then((r) => pushToast("positive", r.message))
                        .catch((e) => pushToast("negative", e.message))
                    }
                  >
                    <Check size={14} />
                    <span>{t.validateReload}</span>
                  </button>
                  <button
                    type="button"
                    className="btn"
                    onClick={() =>
                      apiFetch<{ message: string }>("/api/forwards/restart-daemon", { method: "POST" })
                        .then((r) => pushToast("positive", r.message))
                        .catch((e) => pushToast("negative", e.message))
                    }
                  >
                    <RefreshCw size={14} />
                    <span>{t.restartDaemon}</span>
                  </button>
                </div>
              </div>

              <section className="glass-card">
                <h2 style={{ margin: "0 0 12px", fontSize: 15, fontWeight: 600 }}>{t.forwardEngine}</h2>
                <div className="grid grid-4">
                  {[
                    { id: "none", title: "Disabled", desc: "Port forwarding off" },
                    { id: "nftables", title: "nftables", desc: "Kernel-speed TCP & UDP NAT" },
                    { id: "socat", title: "Socat", desc: "Per-port TCP & UDP services" },
                    { id: "haproxy", title: "HAProxy", desc: "High-performance TCP proxy" },
                  ].map((eng) => {
                    const active = overview?.forward_mode === eng.id;
                    return (
                      <button
                        key={eng.id}
                        type="button"
                        className={`glass-card engine-card ${active ? "active" : ""}`}
                        onClick={() => handleSwitchForwardMode(eng.id)}
                      >
                        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 4 }}>
                          <span style={{ fontWeight: 700, color: "var(--ink-primary)" }}>{eng.title}</span>
                          {active && <span className="pill pill-accent">Active</span>}
                        </div>
                        <div style={{ fontSize: 12, color: "var(--ink-muted)" }}>{eng.desc}</div>
                      </button>
                    );
                  })}
                </div>
              </section>

              <section className="glass-card">
                <h2 style={{ margin: "0 0 12px", fontSize: 15, fontWeight: 600 }}>{t.addForwards}</h2>
                <form onSubmit={handleAddForwards} className="grid grid-form-4" style={{ alignItems: "end" }}>
                  <div className="field">
                    <label className="field-label">{t.tunnelLabel}</label>
                    <select
                      className="select"
                      value={fwdTunnel || (overview?.tunnels || []).find((x) => x.type !== "paqet")?.name || ""}
                      onChange={(e) => setFwdTunnel(e.target.value)}
                    >
                      {(overview?.tunnels || []).filter((tun) => tun.type !== "paqet").map((tun) => (
                        <option key={tun.name} value={tun.name}>
                          {tun.name} [{(tun.type || "l2tpv3").toUpperCase()}] ({tun.remote_ip})
                        </option>
                      ))}
                    </select>
                  </div>
                  <div className="field">
                    <label className="field-label">{t.portsLabel}</label>
                    <input
                      className="input mono"
                      value={fwdPorts}
                      onChange={(e) => setFwdPorts(e.target.value)}
                      placeholder="443, 8443, 20000-20010"
                      required
                    />
                  </div>
                  <div className="field">
                    <label className="field-label">{t.protocolLabel}</label>
                    <select
                      className="select"
                      value={overview?.forward_mode === "haproxy" ? "tcp" : fwdProto}
                      disabled={overview?.forward_mode === "haproxy"}
                      onChange={(e) => setFwdProto(e.target.value as "tcp" | "udp" | "both")}
                    >
                      <option value="tcp">TCP</option>
                      <option value="udp">UDP</option>
                      <option value="both">TCP + UDP</option>
                    </select>
                  </div>
                  <button type="submit" className="btn btn-primary" style={{ height: 38 }}>
                    <Plus size={15} />
                    <span>{t.addForwards}</span>
                  </button>
                </form>
              </section>

              <section className="glass-card">
                {!overview?.forwards.length ? (
                  <p style={{ color: "var(--ink-muted)", margin: 0 }}>{t.noForwards}</p>
                ) : (
                  <div className="table-wrap">
                    <table>
                      <thead>
                        <tr>
                          <th>{t.colPort}</th>
                          <th>{t.colProto}</th>
                          <th>{t.colTunnel}</th>
                          <th>{t.colTarget}</th>
                          <th>{t.colStatus}</th>
                          <th className="num-col">{t.colConns}</th>
                          <th className="num-col">{t.colActions}</th>
                        </tr>
                      </thead>
                      <tbody>
                        {overview.forwards.map((f) => {
                          const proto = String(f.protocol || "tcp").toLowerCase();
                          const protoClass = proto === "udp" ? "pill-udp" : proto === "both" ? "pill-both" : "pill-accent";
                          return (
                            <tr key={`${f.tunnel}-${f.port}`}>
                              <td><span className="mono">{f.port}</span></td>
                              <td>
                                <span className={`pill ${protoClass} mono`}>
                                  {proto === "both" ? "TCP+UDP" : proto.toUpperCase()}
                                </span>
                              </td>
                              <td>{f.tunnel}</td>
                              <td><span className="mono">{f.remote}</span></td>
                              <td>
                                <span className={`pill ${f.active ? "pill-positive" : "pill-negative"}`}>
                                  <span className="dot" />
                                  {f.active ? t.stateActive : t.stateInactive}
                                </span>
                              </td>
                              <td className="num-col"><span className="num">{f.connections ?? 0}</span></td>
                              <td className="num-col">
                                <button
                                  type="button"
                                  className="btn btn-sm btn-danger"
                                  onClick={() => handleRemoveForward(f.tunnel, f.port)}
                                >
                                  <Trash2 size={13} />
                                </button>
                              </td>
                            </tr>
                          );
                        })}
                      </tbody>
                    </table>
                  </div>
                )}
              </section>
            </>
          )}

          {/* DNS MANAGER TAB */}
          {tab === "dns" && (
            <>
              <div className="page-header">
                <div>
                  <h1 className="page-title">{t.dnsTitle}</h1>
                </div>
                <button type="button" className="btn btn-primary" onClick={handleScanDns} disabled={dnsScanning}>
                  <RefreshCw size={14} />
                  <span>{dnsScanning ? t.scanningDns : t.scanApplyDns}</span>
                </button>
              </div>

              <div className="grid grid-3">
                <div className="glass-card">
                  <div className="kpi-label">System DNS</div>
                  <div className="kpi-value mono" style={{ fontSize: 20, marginTop: 6 }}>
                    {dnsStatus?.system_dns || "-"}
                  </div>
                </div>
                <div className="glass-card">
                  <div className="kpi-label">Saved Best DNS</div>
                  <div className="kpi-value mono" style={{ fontSize: 20, marginTop: 6 }}>
                    {dnsStatus?.saved_dns || "-"}
                  </div>
                  <div className="kpi-sub">{dnsStatus?.saved_dns_name || "-"}</div>
                </div>
                <div className="glass-card">
                  <div className="kpi-label">Auto-Check Cron</div>
                  <div style={{ marginTop: 8 }}>
                    <span className={`pill ${dnsStatus?.cron_enabled ? "pill-positive" : "pill-neutral"}`}>
                      {dnsStatus?.cron_schedule || "Disabled"}
                    </span>
                  </div>
                </div>
              </div>

              <section className="glass-card">
                <div className="grid grid-2" style={{ alignItems: "end" }}>
                  <div className="field">
                    <label className="field-label">Custom DNS IPv4</label>
                    <div className="inline-row">
                      <input
                        className="input mono"
                        value={customDnsIp}
                        onChange={(e) => setCustomDnsIp(e.target.value)}
                        placeholder="1.1.1.1"
                      />
                      <button
                        type="button"
                        className="btn btn-primary"
                        onClick={() => customDnsIp && handleApplyDns(customDnsIp, "Custom")}
                      >
                        {t.apply}
                      </button>
                    </div>
                  </div>
                  <div className="field">
                    <label className="field-label">Auto-Check Interval (1-24 hours)</label>
                    <div className="inline-row">
                      <input
                        className="input mono"
                        type="number"
                        min={1}
                        max={24}
                        value={dnsCronHours}
                        onChange={(e) => setDnsCronHours(Number(e.target.value))}
                      />
                      <button type="button" className="btn btn-primary" onClick={() => handleCron("dns", true, dnsCronHours)}>
                        Enable
                      </button>
                      <button type="button" className="btn btn-danger" onClick={() => handleCron("dns", false, dnsCronHours)}>
                        Disable
                      </button>
                    </div>
                  </div>
                </div>
              </section>

              {dnsResults.length > 0 && (
                <section className="glass-card">
                  <div className="table-wrap">
                    <table>
                      <thead>
                        <tr>
                          <th>Provider</th>
                          <th>IP</th>
                          <th className="num-col">Avg Score</th>
                          <th className="num-col">chatgpt.com</th>
                          <th className="num-col">one.one.one.one</th>
                          <th className="num-col">Action</th>
                        </tr>
                      </thead>
                      <tbody>
                        {dnsResults.map((r) => (
                          <tr key={r.ip}>
                            <td>{r.name}</td>
                            <td className="mono">{r.ip}</td>
                            <td className="num-col num">{r.score_ms} ms</td>
                            <td className="num-col num">{r.latency1_ms} ms</td>
                            <td className="num-col num">{r.latency2_ms} ms</td>
                            <td className="num-col">
                              <button type="button" className="btn btn-sm" onClick={() => handleApplyDns(r.ip, r.name)}>
                                {t.apply}
                              </button>
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </section>
              )}
            </>
          )}

          {/* TUNNEL TESTER TAB */}
          {tab === "tester" && (
            <>
              <div className="page-header">
                <div>
                  <div className="page-title-row">
                    <span className="page-marker" aria-hidden="true" />
                    <h1 className="page-title">{t.testerTitle}</h1>
                  </div>
                  <p className="page-subtitle">
                    Probe L2TPv3 (IP Proto 115 &amp; UDP), EasyTier (TCP, UDP, WS, WSS, WG), and Paqet (Raw TCP PSH+ACK) against a remote server
                  </p>
                </div>
              </div>

              <BridgeTesterCard
                localPublicIp={overview?.local_public_ip || null}
                defaultPort={testerPort}
                defaultToken={testerToken}
                tunnels={overview?.tunnels || []}
                onCreatePrefill={(prefill: TunnelPrefill) => openCreateWithPrefill(prefill)}
                onBenchmarkReport={(report: TunnelTestReport) => setTesterReport(report)}
                onToast={pushToast}
              />

              <div className="grid grid-2 grid-start">
                <section className="glass-card" style={{ display: "flex", flexDirection: "column", gap: 14 }}>
                  <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                    <Radar size={17} />
                    <h2 style={{ margin: 0, fontSize: 15, fontWeight: 600 }}>Test Remote Server</h2>
                  </div>
                  <form onSubmit={handleRunTunnelTest} style={{ display: "flex", flexDirection: "column", gap: 12 }}>
                    <div className="field">
                      <label className="field-label">Remote Server IP or Hostname</label>
                      <input
                        className="input mono"
                        value={testerTarget}
                        onChange={(e) => setTesterTarget(e.target.value)}
                        placeholder="5.6.7.8"
                        required
                      />
                      {(overview?.tunnels || []).filter((x) => x.running && (x.type !== "paqet" || (x.role || "client") !== "server")).length > 0 && (
                        <div style={{ display: "flex", flexWrap: "wrap", gap: 6, marginTop: 6, alignItems: "center" }}>
                          <span style={{ fontSize: 11.5, color: "var(--ink-muted)" }}>Benchmark active tunnel:</span>
                          {(overview?.tunnels || [])
                            .filter((x) => x.running && (x.type !== "paqet" || (x.role || "client") !== "server"))
                            .map((tun) => (
                              <button
                                key={`${tun.type}:${tun.name}`}
                                type="button"
                                className="btn btn-sm mono"
                                disabled={testerRunning}
                                onClick={() => handleBenchmarkActiveTunnel(tun)}
                                title={`Run Ping, Jitter & Speed benchmark strictly inside ${tun.name}`}
                              >
                                {tun.name} ({tun.type.toUpperCase()})
                              </button>
                            ))}
                        </div>
                      )}
                    </div>
                    <div className="grid grid-3">
                      <div className="field">
                        <label className="field-label">Probe Port</label>
                        <input
                          className="input mono"
                          type="number"
                          min={1}
                          max={65535}
                          value={testerPort}
                          onChange={(e) => setTesterPort(Number(e.target.value))}
                        />
                      </div>
                      <div className="field">
                        <label className="field-label">Probe Token</label>
                        <input
                          className="input mono"
                          value={testerToken}
                          onChange={(e) => setTesterToken(e.target.value)}
                        />
                      </div>
                      <div className="field">
                        <label className="field-label">Packets (2–1000)</label>
                        <input
                          className="input mono"
                          type="number"
                          min={2}
                          max={1000}
                          value={testerCount}
                          onChange={(e) => setTesterCount(Number(e.target.value))}
                        />
                      </div>
                    </div>
                    <label
                      style={{
                        display: "inline-flex",
                        alignItems: "center",
                        gap: 8,
                        fontSize: 12.5,
                        color: "var(--ink-secondary)",
                        cursor: "pointer",
                        userSelect: "none",
                      }}
                    >
                      <input
                        type="checkbox"
                        checked={testerSpeedTest}
                        onChange={(e) => setTesterSpeedTest(e.target.checked)}
                        style={{ accentColor: "var(--accent)", width: 15, height: 15 }}
                      />
                      <span>Run Bandwidth Speed Test (↓ RX / ↑ TX Mbps on passing transports)</span>
                    </label>
                    <button type="submit" className="btn btn-primary" style={{ alignSelf: "flex-start" }} disabled={testerRunning}>
                      <Radar size={15} />
                      <span>{testerRunning ? t.runningTest : t.runTest}</span>
                    </button>
                  </form>
                </section>

                <section className="glass-card" style={{ display: "flex", flexDirection: "column", gap: 14 }}>
                  <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
                    <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                      <Server size={17} />
                      <h2 style={{ margin: 0, fontSize: 15, fontWeight: 600 }}>{t.probeListenerTitle}</h2>
                    </div>
                    <span className={`pill ${listenerStatus?.running ? "pill-positive" : "pill-neutral"}`}>
                      <span className="dot" />
                      {listenerStatus?.running ? `Listening :${listenerStatus.port}` : "Stopped"}
                    </span>
                  </div>
                  <p style={{ margin: 0, fontSize: 12.5, color: "var(--ink-muted)" }}>
                    Enable this on the remote server so two-way probes can verify L2TPv3 IP-115, UDP, TCP, WS, WSS, WG, and Paqet Raw TCP (PSH+ACK) directly.
                  </p>
                  {listenerStatus?.running && listenerStatus.firewall_note && (
                    <div className="pill pill-warning" style={{ height: "auto", padding: "6px 10px", borderRadius: 10, whiteSpace: "normal" }}>
                      {listenerStatus.firewall_note}
                    </div>
                  )}
                  <div className="grid grid-2">
                    <div className="field">
                      <label className="field-label">Listen Port (TCP + UDP)</label>
                      <input
                        className="input mono"
                        type="number"
                        min={1}
                        max={65535}
                        value={listenerPort}
                        disabled={Boolean(listenerStatus?.running)}
                        onChange={(e) => setListenerPort(Number(e.target.value))}
                      />
                    </div>
                    <div className="field">
                      <label className="field-label">Shared Token</label>
                      <input
                        className="input mono"
                        value={listenerToken}
                        disabled={Boolean(listenerStatus?.running)}
                        onChange={(e) => setListenerToken(e.target.value)}
                      />
                    </div>
                  </div>
                  <div style={{ display: "flex", gap: 8, flexWrap: "wrap", alignItems: "center" }}>
                    {!listenerStatus?.running ? (
                      <button
                        type="button"
                        className="btn btn-primary"
                        disabled={listenerBusy}
                        onClick={() => handleToggleListener("start")}
                      >
                        <Play size={14} />
                        <span>{t.startListener}</span>
                      </button>
                    ) : (
                      <button
                        type="button"
                        className="btn btn-danger"
                        disabled={listenerBusy}
                        onClick={() => handleToggleListener("stop")}
                      >
                        <Pause size={14} />
                        <span>{t.stopListener}</span>
                      </button>
                    )}
                    <button
                      type="button"
                      className="btn btn-sm"
                      onClick={() => handleCopy(`sudo vortexl2 probe-listen --port ${listenerPort} --token ${listenerToken}`)}
                    >
                      {copiedCmd === `sudo vortexl2 probe-listen --port ${listenerPort} --token ${listenerToken}` ? (
                        <Check size={13} />
                      ) : (
                        <Copy size={13} />
                      )}
                      <span>Copy CLI Listener</span>
                    </button>
                  </div>
                </section>
              </div>

              {testerReport && (
                <>
                  <section className="glass-card mode-pane-enter" style={{ display: "flex", flexDirection: "column", gap: 12 }}>
                    <div className="page-header">
                      <div style={{ display: "flex", flexDirection: "column", gap: 4 }}>
                        <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
                          <span className={`pill ${testerReport.mode === "two_way" ? "pill-positive" : "pill-warning"}`}>
                            {testerReport.mode === "two_way" ? "TWO-WAY FULL PROBE" : "ONE-WAY FALLBACK"}
                          </span>
                          <span className={`pill ${testerReport.readiness.l2tpv3_ready ? "pill-udp" : "pill-neutral"}`}>
                            L2TPv3 Kernel: {testerReport.readiness.l2tpv3_ready ? "Ready" : "Missing"}
                          </span>
                          <span className={`pill ${testerReport.readiness.easytier_ready ? "pill-accent" : "pill-neutral"}`}>
                            EasyTier Bin: {testerReport.readiness.easytier_ready ? "Ready" : "Missing"}
                          </span>
                          <span className={`pill ${testerReport.readiness.paqet_ready ? "pill-paqet" : "pill-neutral"}`}>
                            Paqet Bin: {testerReport.readiness.paqet_ready ? "Ready" : "Missing"}
                          </span>
                          <span className={`pill ${testerReport.icmp.reachable ? "pill-positive" : "pill-negative"} mono`}>
                            ICMP: {testerReport.icmp.reachable ? `${testerReport.icmp.avg_ms} ms (${testerReport.icmp.loss_pct}% loss)` : "Blocked"}
                          </span>
                          {(testerReport.recommended.rx_mbps != null || testerReport.recommended.tx_mbps != null) && (
                            <span className="pill pill-accent mono">
                              Speed: ↓ {testerReport.recommended.rx_mbps ?? "-"} / ↑ {testerReport.recommended.tx_mbps ?? "-"} Mbps
                            </span>
                          )}
                        </div>
                        <h2 style={{ margin: "6px 0 0", fontSize: 17, fontWeight: 700 }}>
                          Recommended: {testerReport.recommended.label}
                        </h2>
                        <p style={{ margin: 0, fontSize: 13, color: "var(--ink-secondary)" }}>
                          {testerReport.recommended.reason}
                        </p>
                        {testerReport.diag_summary && testerReport.mode === "two_way" && (
                          <p style={{ margin: "6px 0 0", fontSize: 12.5, color: "var(--warning, #f59e0b)", fontWeight: 500 }}>
                            {testerReport.diag_summary}
                          </p>
                        )}
                        {testerReport.tcp_ports && testerReport.tcp_ports.length > 0 && (
                          <div style={{ display: "flex", gap: 6, flexWrap: "wrap", marginTop: 6 }}>
                            {testerReport.tcp_ports.map((tp) => (
                              <span
                                key={tp.port}
                                className={`pill ${tp.open ? "pill-positive" : "pill-neutral"} mono`}
                              >
                                :{tp.port} {tp.open ? `open (${tp.latency_ms}ms)` : "closed/timeout"}
                              </span>
                            ))}
                          </div>
                        )}
                      </div>
                      {testerReport.recommended.prefill && (
                        <button
                          type="button"
                          className="btn btn-primary"
                          onClick={() => openCreateWithPrefill(testerReport.recommended.prefill)}
                        >
                          <Plus size={15} />
                          <span>{t.createRecommended}</span>
                        </button>
                      )}
                    </div>
                  </section>

                  <section className="glass-card mode-pane-enter">
                    <div className="table-wrap">
                      <table>
                        <thead>
                          <tr>
                            <th>Tunnel / Transport</th>
                            <th>{t.colStatus}</th>
                            <th className="num-col">Loss</th>
                            <th className="num-col">Avg Ping</th>
                            <th className="num-col">Jitter</th>
                            <th className="num-col">Speed (↓ / ↑)</th>
                            <th>Notes</th>
                            <th className="num-col">{t.colActions}</th>
                          </tr>
                        </thead>
                        <tbody>
                          {testerReport.results.map((row) => {
                            const pillCls =
                              row.status === "pass"
                                ? "pill-positive"
                                : row.status === "blocked"
                                ? "pill-negative"
                                : row.status === "skipped"
                                ? "pill-warning"
                                : "pill-neutral";
                            const speedText =
                              row.rx_mbps != null || row.tx_mbps != null
                                ? `↓ ${row.rx_mbps ?? "-"} / ↑ ${row.tx_mbps ?? "-"} Mbps`
                                : row.throughput_mbps != null
                                ? `~${row.throughput_mbps} Mbps`
                                : "-";
                            return (
                              <tr key={row.id}>
                                <td style={{ fontWeight: 600 }}>{row.label}</td>
                                <td>
                                  <span className={`pill ${pillCls}`}>
                                    <span className="dot" />
                                    {row.status.toUpperCase()}
                                  </span>
                                </td>
                                <td className="num-col num">{row.loss_pct !== null ? `${row.loss_pct}%` : "-"}</td>
                                <td className="num-col num">{row.avg_ms !== null ? `${row.avg_ms} ms` : "-"}</td>
                                <td className="num-col num">{row.jitter_ms !== null ? `${row.jitter_ms} ms` : "-"}</td>
                                <td className="num-col num" style={{ color: speedText !== "-" ? "var(--accent-bright)" : "var(--ink-muted)" }}>
                                  {speedText}
                                </td>
                                <td style={{ color: "var(--ink-muted)", fontSize: 12.5 }}>{row.note}</td>
                                <td className="num-col">
                                  <button
                                    type="button"
                                    className="btn btn-sm"
                                    onClick={() =>
                                      openCreateWithPrefill({
                                        mode: row.engine,
                                        remote_ip: testerReport.target_ip,
                                        encap_type: row.engine === "l2tpv3" && row.protocol === "udp" ? "udp" : "ip",
                                        et_protocol: row.engine === "easytier" ? row.protocol : "wss",
                                      })
                                    }
                                  >
                                    Use
                                  </button>
                                </td>
                              </tr>
                            );
                          })}
                        </tbody>
                      </table>
                    </div>
                  </section>
                </>
              )}
            </>
          )}

          {/* SYSTEM, WATCHDOG & CRON TAB */}
          {tab === "system" && (
            <>
              <div className="page-header">
                <h1 className="page-title">{t.navSystem}</h1>
              </div>

              <div className="grid grid-2 grid-start">
                <section className="glass-card" style={{ display: "flex", flexDirection: "column", gap: 14 }}>
                  <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
                    <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                      <Shield size={17} />
                      <h2 style={{ margin: 0, fontSize: 15, fontWeight: 600 }}>{t.watchdogTitle}</h2>
                    </div>
                    <span className={`pill ${overview?.services.watchdog === "active" ? "pill-positive" : "pill-neutral"}`}>
                      {overview?.services.watchdog || "inactive"}
                    </span>
                  </div>
                  <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
                    <button type="button" className="btn btn-primary" onClick={() => handleWatchdog("start")}>
                      Start & Enable
                    </button>
                    <button type="button" className="btn" onClick={() => handleWatchdog("restart")}>
                      Restart
                    </button>
                    <button type="button" className="btn btn-danger" onClick={() => handleWatchdog("stop")}>
                      Stop & Disable
                    </button>
                  </div>
                </section>

                <section className="glass-card" style={{ display: "flex", flexDirection: "column", gap: 14 }}>
                  <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
                    <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                      <Cpu size={17} />
                      <h2 style={{ margin: 0, fontSize: 15, fontWeight: 600 }}>{t.tcpOptTitle}</h2>
                    </div>
                    <span className="pill pill-accent mono">BBR + FQ</span>
                  </div>
                  <div style={{ display: "flex", gap: 8, flexWrap: "wrap", alignItems: "center" }}>
                    <button type="button" className="btn btn-primary" onClick={handleTcpOptimize}>
                      {t.applyTcpOpt}
                    </button>
                  </div>
                </section>
              </div>

              {tcpOutput && (
                <section className="glass-card mode-pane-enter" style={{ display: "flex", flexDirection: "column", gap: 10 }}>
                  <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 8 }}>
                    <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                      <Cpu size={16} />
                      <h2 style={{ margin: 0, fontSize: 15, fontWeight: 600 }}>{t.tcpOptOutputTitle}</h2>
                    </div>
                    <button type="button" className="btn btn-icon btn-sm" onClick={() => setTcpOutput("")} aria-label="Close output">
                      <X size={14} />
                    </button>
                  </div>
                  <pre className="log-view" style={{ maxHeight: 260 }}>{tcpOutput}</pre>
                </section>
              )}

              <section className="glass-card">
                <h2 style={{ margin: "0 0 14px", fontSize: 15, fontWeight: 600 }}>{t.cronTitle}</h2>
                <div className="grid grid-2">
                  <div className="field">
                    <label className="field-label">
                      Forward Daemon Auto-Restart (minutes) —{" "}
                      <span className="mono">{overview?.cron.forward.schedule || "Disabled"}</span>
                    </label>
                    <div className="inline-row">
                      <input
                        className="input mono"
                        type="number"
                        min={1}
                        max={1440}
                        value={fwdCronMin}
                        onChange={(e) => setFwdCronMin(Number(e.target.value))}
                      />
                      <button type="button" className="btn btn-primary" onClick={() => handleCron("forward", true, fwdCronMin)}>
                        Enable
                      </button>
                      <button type="button" className="btn btn-danger" onClick={() => handleCron("forward", false, fwdCronMin)}>
                        Disable
                      </button>
                    </div>
                  </div>

                  <div className="field">
                    <label className="field-label">
                      EasyTier Tunnels Auto-Restart (minutes) —{" "}
                      <span className="mono">{overview?.cron.easytier.schedule || "Disabled"}</span>
                    </label>
                    <div className="inline-row">
                      <input
                        className="input mono"
                        type="number"
                        min={1}
                        max={1440}
                        value={etCronMin}
                        onChange={(e) => setEtCronMin(Number(e.target.value))}
                      />
                      <button type="button" className="btn btn-primary" onClick={() => handleCron("easytier", true, etCronMin)}>
                        Enable
                      </button>
                      <button type="button" className="btn btn-danger" onClick={() => handleCron("easytier", false, etCronMin)}>
                        Disable
                      </button>
                    </div>
                  </div>
                </div>
              </section>
            </>
          )}

          {/* LOGS & SETTINGS TAB */}
          {tab === "logs" && (
            <>
              <div className="page-header">
                <h1 className="page-title">{t.navLogs}</h1>
              </div>

              <section className="glass-card" style={{ display: "flex", flexDirection: "column", gap: 12 }}>
                <div className="page-header">
                  <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                    <Server size={16} />
                    <h2 style={{ margin: 0, fontSize: 15, fontWeight: 600 }}>{t.logsTitle}</h2>
                  </div>
                  <div className="inline-row" style={{ flex: "1 1 260px", justifyContent: "flex-end" }}>
                    <select
                      className="select mono"
                      style={{ flex: "1 1 200px", maxWidth: 320 }}
                      value={logService}
                      onChange={(e) => {
                        setLogService(e.target.value);
                        refreshLogs(e.target.value);
                      }}
                    >
                      {availableServices.map((s) => (
                        <option key={s} value={s}>
                          {s}
                        </option>
                      ))}
                    </select>
                    <button type="button" className="btn" onClick={() => refreshLogs()} aria-label="Refresh logs">
                      <RefreshCw size={14} />
                    </button>
                  </div>
                </div>
                <pre className="log-view">{logOutput || "No logs available"}</pre>
              </section>

              <div className="grid grid-2 grid-start">
                <div style={{ display: "flex", flexDirection: "column", gap: 16 }}>
                  <section className="glass-card">
                    <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 8, marginBottom: 12, flexWrap: "wrap" }}>
                      <h2 style={{ margin: 0, fontSize: 15, fontWeight: 600 }}>{t.webPortTitle}</h2>
                      <span className="pill pill-accent mono">:{webPort}</span>
                    </div>
                    <form onSubmit={handleChangeWebPort} style={{ display: "flex", flexDirection: "column", gap: 12 }}>
                      <div className="field">
                        <label className="field-label">{t.webPortLabel}</label>
                        <input
                          className="input mono"
                          type="number"
                          min={1}
                          max={65535}
                          value={webPortInput}
                          onChange={(e) => setWebPortInput(e.target.value)}
                          required
                        />
                      </div>
                      <p style={{ margin: 0, fontSize: 12, color: "var(--ink-muted)" }}>
                        Persists to web_config.yaml, opens UFW if active, and restarts vortexl2-web.service. Ensure the port is open in your Cloud Security Group.
                      </p>
                      {webPortRedirectUrl && (
                        <div className="pill pill-positive" style={{ height: "auto", padding: "8px 12px", borderRadius: 10, whiteSpace: "normal" }}>
                          <span>
                            Restarting on :{webPort} —{" "}
                            <a href={webPortRedirectUrl} style={{ color: "inherit", textDecoration: "underline" }}>
                              Open {webPortRedirectUrl}
                            </a>
                          </span>
                        </div>
                      )}
                      <button type="submit" className="btn btn-primary" style={{ alignSelf: "flex-start" }} disabled={webPortBusy}>
                        {webPortBusy ? "..." : t.applyWebPort}
                      </button>
                    </form>
                  </section>

                  <section className="glass-card">
                    <h2 style={{ margin: "0 0 12px", fontSize: 15, fontWeight: 600 }}>{t.changePasswordTitle}</h2>
                    <form onSubmit={handleChangePassword} style={{ display: "flex", flexDirection: "column", gap: 12 }}>
                      <div className="field">
                        <label className="field-label">Current Password</label>
                        <input className="input" type="password" value={curPw} onChange={(e) => setCurPw(e.target.value)} required />
                      </div>
                      <div className="field">
                        <label className="field-label">New Password</label>
                        <input className="input" type="password" minLength={4} value={newPw} onChange={(e) => setNewPw(e.target.value)} required />
                      </div>
                      <button type="submit" className="btn btn-primary" style={{ alignSelf: "flex-start" }}>
                        {t.save}
                      </button>
                    </form>
                  </section>
                </div>

                <section className="glass-card" style={{ display: "flex", flexDirection: "column", gap: 10 }}>
                  <h2 style={{ margin: "0 0 4px", fontSize: 15, fontWeight: 600 }}>{t.cliRefTitle}</h2>
                  {[
                    "sudo vortexl2 status --json",
                    "sudo vortexl2 list --json",
                    "sudo vortexl2 test 1.2.3.4",
                    "sudo vortexl2 probe-listen --port 20999",
                    "sudo vortexl2 restart all",
                    "sudo vortexl2 monitor",
                    `sudo vortexl2 web-port ${webPort}`,
                    `sudo vortexl2 web --port ${webPort}`,
                  ].map((cmd) => (
                    <div
                      key={cmd}
                      style={{
                        display: "flex",
                        alignItems: "center",
                        justifyContent: "space-between",
                        gap: 8,
                        padding: "8px 10px",
                        borderRadius: 10,
                        background: "rgba(12, 10, 22, 0.65)",
                        border: "1px solid var(--glass-border)",
                      }}
                    >
                      <code className="mono" style={{ fontSize: 12, overflowWrap: "anywhere", minWidth: 0 }}>
                        {cmd}
                      </code>
                      <button type="button" className="btn btn-sm" onClick={() => handleCopy(cmd)}>
                        {copiedCmd === cmd ? <Check size={13} /> : <Copy size={13} />}
                        <span>{copiedCmd === cmd ? t.copied : t.copy}</span>
                      </button>
                    </div>
                  ))}
                </section>
              </div>
            </>
          )}
          </div>
        </main>
      </div>

      <TunnelModal
        open={tunnelModalOpen}
        mode={tunnelModalMode}
        editTunnel={editTunnelObj}
        prefill={tunnelPrefill}
        onClose={() => {
          setTunnelModalOpen(false);
          setTunnelPrefill(null);
        }}
        onSaved={(msg) => {
          pushToast("positive", msg);
          refreshOverview();
          refreshTunnels();
        }}
        onError={(msg) => pushToast("negative", msg)}
      />

      {deleteTarget && (
        <div className="modal-backdrop" role="dialog" aria-modal="true">
          <div className="glass-card-strong modal-panel" style={{ maxWidth: 440 }}>
            <h2 className="page-title" style={{ fontSize: 18, marginBottom: 8 }}>{t.confirmDeleteTitle}</h2>
            <p style={{ color: "var(--ink-secondary)", margin: "0 0 18px" }}>
              {t.confirmDeleteBody} <strong className="mono">{deleteTarget.name}</strong>
            </p>
            <div style={{ display: "flex", justifyContent: "flex-end", gap: 10 }}>
              <button type="button" className="btn" onClick={() => setDeleteTarget(null)}>
                {t.cancel}
              </button>
              <button type="button" className="btn btn-danger" onClick={handleConfirmDelete}>
                {t.delete} {deleteTarget.name}
              </button>
            </div>
          </div>
        </div>
      )}

      <div className="toast-stack" aria-live="polite">
        {toasts.map((toast) => (
          <div
            key={toast.id}
            className={`glass-card-strong toast ${
              toast.kind === "positive"
                ? "pill-positive"
                : toast.kind === "warning"
                ? "pill-warning"
                : "pill-negative"
            }`}
          >
            <span>{toast.text}</span>
            <button
              type="button"
              className="btn btn-icon btn-sm"
              style={{ width: 24, height: 24 }}
              onClick={() => setToasts((prev) => prev.filter((x) => x.id !== toast.id))}
            >
              <X size={12} />
            </button>
          </div>
        ))}
      </div>
    </div>
    </>
  );
}

export default App;
