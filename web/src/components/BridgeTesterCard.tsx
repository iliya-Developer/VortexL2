import React, { useEffect, useState } from "react";
import { Link2, Unlink, Radar, Plus, CheckCircle2, AlertTriangle, XCircle, Loader2, Gauge } from "lucide-react";
import {
  apiFetch,
  HolePunchReport,
  HolePunchRow,
  normalizeRemotePanelUrl,
  remoteApi,
  RemotePanelConn,
  TunnelTelemetry,
  TunnelTestReport,
  TunnelTestRow,
} from "../api";
import { TunnelPrefill } from "./TunnelModal";

const STORAGE_KEY = "vortexl2_remote_panel_v1";

interface Props {
  localPublicIp: string | null;
  defaultPort: number;
  defaultToken: string;
  tunnels: TunnelTelemetry[];
  onCreatePrefill: (prefill: TunnelPrefill) => void;
  onBenchmarkReport?: (report: TunnelTestReport) => void;
  onToast: (kind: "positive" | "warning" | "negative", text: string) => void;
}

interface BridgeResult {
  direct: TunnelTestReport | null;
  reverse: TunnelTestReport | null;
  localHp: HolePunchReport | null;
  remoteHp: HolePunchReport | null;
  errors: string[];
}

function summarizePassing(report: TunnelTestReport | null) {
  if (!report || report.mode !== "two_way") return [];
  return report.results.filter((r) => r.status === "pass" && r.reachable);
}

function getBestHpRows(hp: HolePunchReport | null): HolePunchRow[] {
  if (!hp) return [];
  return hp.results.filter((r) => r.status === "pass" && r.reachable);
}

function formatRecSummary(report: TunnelTestReport | null, fallbackMsg: string): string {
  if (!report) return fallbackMsg;
  const passing = summarizePassing(report);
  if (passing.length === 0) return report.diag_summary || fallbackMsg;
  const rec = report.recommended;
  const spd =
    rec.rx_mbps != null || rec.tx_mbps != null
      ? ` · ↓ ${rec.rx_mbps ?? "-"} / ↑ ${rec.tx_mbps ?? "-"} Mbps`
      : rec.throughput_mbps != null
      ? ` · ~${rec.throughput_mbps} Mbps`
      : "";
  return `${passing.length} passing · best: ${rec.label} (${rec.avg_ms ?? "-"} ms, ${rec.jitter_ms ?? "-"} ms jit, ${rec.loss_pct ?? 0}% loss${spd})`;
}

export const BridgeTesterCard: React.FC<Props> = ({
  localPublicIp,
  defaultPort,
  defaultToken,
  tunnels,
  onCreatePrefill,
  onBenchmarkReport,
  onToast,
}) => {
  const [remoteUrl, setRemoteUrl] = useState("");
  const [remoteUser, setRemoteUser] = useState("admin");
  const [remotePass, setRemotePass] = useState("");
  const [conn, setConn] = useState<RemotePanelConn | null>(null);
  const [connecting, setConnecting] = useState(false);

  const [localIpOverride, setLocalIpOverride] = useState(localPublicIp || "");
  const [remoteIpOverride, setRemoteIpOverride] = useState("");
  const [probePort, setProbePort] = useState(defaultPort);
  const [packetCount, setPacketCount] = useState(5);
  const [speedTest, setSpeedTest] = useState(true);

  const benchmarkableTunnels = tunnels.filter(
    (tun) => tun.running && (tun.type !== "paqet" || (tun.role || "client") !== "server")
  );
  const [selectedTunnelKey, setSelectedTunnelKey] = useState("");
  const [benchResult, setBenchResult] = useState<TunnelTestReport | null>(null);

  const [running, setRunning] = useState(false);
  const [stepMsg, setStepMsg] = useState("");
  const [bridgeResult, setBridgeResult] = useState<BridgeResult | null>(null);

  useEffect(() => {
    if (localPublicIp && !localIpOverride) setLocalIpOverride(localPublicIp);
  }, [localPublicIp, localIpOverride]);

  useEffect(() => {
    if (benchmarkableTunnels.length > 0 && !benchmarkableTunnels.some((t) => `${t.type}:${t.name}` === selectedTunnelKey)) {
      const first = benchmarkableTunnels[0];
      setSelectedTunnelKey(`${first.type}:${first.name}`);
    }
  }, [tunnels, selectedTunnelKey]);

  useEffect(() => {
    try {
      const saved = localStorage.getItem(STORAGE_KEY);
      if (!saved) return;
      const parsed = JSON.parse(saved) as Partial<RemotePanelConn>;
      if (parsed.url) setRemoteUrl(parsed.url);
      if (parsed.username) setRemoteUser(parsed.username);
      if (parsed.host) setRemoteIpOverride(parsed.host);
      if (parsed.baseUrl && parsed.token) {
        remoteApi
          .checkAuth(parsed.baseUrl, parsed.token)
          .then((res) => {
            if (res.authenticated) {
              setConn(parsed as RemotePanelConn);
            }
          })
          .catch(() => {
            localStorage.setItem(STORAGE_KEY, JSON.stringify({ ...parsed, token: "" }));
          });
      }
    } catch {
      // ignore invalid saved state
    }
  }, []);

  const handleConnect = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!remoteUrl.trim() || !remoteUser.trim() || !remotePass) {
      onToast("negative", "Enter Remote Panel URL, username, and password");
      return;
    }
    setConnecting(true);
    try {
      const { baseUrl, host } = normalizeRemotePanelUrl(remoteUrl);
      const loginRes = await remoteApi.login(baseUrl, remoteUser.trim(), remotePass);
      let detectedHost = host;
      try {
        const ov = await remoteApi.overview(baseUrl, loginRes.token);
        if (ov.local_public_ip) detectedHost = ov.local_public_ip;
      } catch {
        // fallback to URL host
      }
      const nextConn: RemotePanelConn = {
        url: remoteUrl.trim(),
        baseUrl,
        token: loginRes.token,
        host: detectedHost,
        username: remoteUser.trim(),
      };
      setConn(nextConn);
      setRemotePass("");
      setRemoteIpOverride(detectedHost);
      localStorage.setItem(STORAGE_KEY, JSON.stringify(nextConn));
      onToast("positive", `Connected to remote panel (${detectedHost})`);
    } catch (err: any) {
      onToast("negative", err.message || "Failed to connect to remote panel");
    } finally {
      setConnecting(false);
    }
  };

  const handleDisconnect = () => {
    setConn(null);
    setBridgeResult(null);
    setBenchResult(null);
    localStorage.removeItem(STORAGE_KEY);
    onToast("positive", "Disconnected remote panel bridge");
  };

  const runBridgeTest = async () => {
    if (!conn) return;
    const localIp = localIpOverride.trim();
    const remoteIp = remoteIpOverride.trim();
    if (!localIp || !remoteIp) {
      onToast("negative", "Both Local IP and Remote IP are required");
      return;
    }
    const port = Math.max(1, Math.min(65535, Number(probePort) || defaultPort));
    const count = Math.max(2, Math.min(1000, Number(packetCount) || 5));
    const sharedToken = (defaultToken || "vortex-probe").trim() || "vortex-probe";

    setRunning(true);
    setBridgeResult(null);
    const errors: string[] = [];
    let direct: TunnelTestReport | null = null;
    let reverse: TunnelTestReport | null = null;
    let localHp: HolePunchReport | null = null;
    let remoteHp: HolePunchReport | null = null;

    try {
      // Phase 1: Direct (Local -> Remote)
      setStepMsg("1/3 · Starting remote listener & testing Direct (Local → Remote)...");
      try {
        await remoteApi.setListener(conn.baseUrl, conn.token, "start", port, sharedToken);
        direct = await apiFetch<TunnelTestReport>("/api/tester/run", {
          method: "POST",
          body: JSON.stringify({
            target_ip: remoteIp,
            port,
            token: sharedToken,
            count,
            speed_test: speedTest,
          }),
        });
      } catch (err: any) {
        errors.push(`Direct test error: ${err.message || err}`);
      } finally {
        await remoteApi.setListener(conn.baseUrl, conn.token, "stop", port, sharedToken).catch(() => {});
      }

      // Phase 2: Reverse (Remote -> Local)
      setStepMsg("2/3 · Starting local listener & testing Reverse (Remote → Local)...");
      try {
        await apiFetch("/api/tester/listener", {
          method: "POST",
          body: JSON.stringify({ action: "start", port, token: sharedToken }),
        });
        reverse = await remoteApi.runTest(conn.baseUrl, conn.token, {
          target_ip: localIp,
          port,
          token: sharedToken,
          count,
          speed_test: speedTest,
        });
      } catch (err: any) {
        errors.push(`Reverse test error: ${err.message || err}`);
      } finally {
        await apiFetch("/api/tester/listener", {
          method: "POST",
          body: JSON.stringify({ action: "stop", port, token: sharedToken }),
        }).catch(() => {});
      }

      // Phase 3: Simultaneous Hole-Punch (Local <-> Remote in parallel)
      setStepMsg("3/3 · Running Simultaneous Hole-Punch (UDP / Paqet Raw TCP / TCP)...");
      try {
        const [lHp, rHp] = await Promise.all([
          apiFetch<HolePunchReport>("/api/tester/hole-punch", {
            method: "POST",
            body: JSON.stringify({
              target_ip: remoteIp,
              port,
              token: sharedToken,
              duration_sec: 3.0,
            }),
          }),
          remoteApi.holePunch(conn.baseUrl, conn.token, {
            target_ip: localIp,
            port,
            token: sharedToken,
            duration_sec: 3.0,
          }),
        ]);
        localHp = lHp;
        remoteHp = rHp;
      } catch (err: any) {
        errors.push(`Hole-punch error: ${err.message || err}`);
      }

      setBridgeResult({ direct, reverse, localHp, remoteHp, errors });
      onToast(
        errors.length === 0 ? "positive" : "warning",
        errors.length === 0 ? "Bridge test completed (Direct + Reverse + Hole-Punch)" : "Bridge test finished with warnings"
      );
    } finally {
      await apiFetch("/api/tester/listener", {
        method: "POST",
        body: JSON.stringify({ action: "stop", port, token: sharedToken }),
      }).catch(() => {});
      await remoteApi.setListener(conn.baseUrl, conn.token, "stop", port, sharedToken).catch(() => {});
      setRunning(false);
      setStepMsg("");
    }
  };

  const runActiveTunnelBridgeBenchmark = async () => {
    if (!conn || !selectedTunnelKey) return;
    const [tunnelType, ...rest] = selectedTunnelKey.split(":");
    const tunnelName = rest.join(":");
    if (!tunnelType || !tunnelName) return;

    const port = Math.max(1, Math.min(65535, Number(probePort) || defaultPort));
    const count = Math.max(2, Math.min(1000, Number(packetCount) || 5));
    const sharedToken = (defaultToken || "vortex-probe").trim() || "vortex-probe";

    setRunning(true);
    setBenchResult(null);
    try {
      setStepMsg(`1/2 · Starting remote probe listener on :${port} for real tunnel benchmark...`);
      await remoteApi.setListener(conn.baseUrl, conn.token, "start", port, sharedToken);

      setStepMsg(`2/2 · Benchmarking actual traffic through ${tunnelName} (${tunnelType.toUpperCase()})...`);
      const rep = await apiFetch<TunnelTestReport>("/api/tester/tunnel-benchmark", {
        method: "POST",
        body: JSON.stringify({
          tunnel_type: tunnelType,
          tunnel_name: tunnelName,
          port,
          token: sharedToken,
          count,
          speed_test: speedTest,
        }),
      });
      setBenchResult(rep);
      onBenchmarkReport?.(rep);
      onToast(
        rep.mode === "two_way" ? "positive" : "warning",
        rep.mode === "two_way" ? `Real tunnel benchmark passed (${tunnelName})` : `Tunnel benchmark incomplete (${tunnelName})`
      );
    } catch (err: any) {
      onToast("negative", err.message || "Active tunnel benchmark failed");
    } finally {
      await remoteApi.setListener(conn.baseUrl, conn.token, "stop", port, sharedToken).catch(() => {});
      setRunning(false);
      setStepMsg("");
    }
  };

  const directPass = summarizePassing(bridgeResult?.direct || null);
  const reversePass = summarizePassing(bridgeResult?.reverse || null);
  const localHpPass = getBestHpRows(bridgeResult?.localHp || null);
  const remoteHpPass = getBestHpRows(bridgeResult?.remoteHp || null);

  const combinedRows: Array<{ direction: string; targetIp: string; row: TunnelTestRow }> = [];
  if (bridgeResult?.direct?.mode === "two_way") {
    for (const row of bridgeResult.direct.results) {
      combinedRows.push({ direction: "Direct (L→R)", targetIp: bridgeResult.direct.target_ip, row });
    }
  }
  if (bridgeResult?.reverse?.mode === "two_way") {
    for (const row of bridgeResult.reverse.results) {
      combinedRows.push({ direction: "Reverse (R→L)", targetIp: bridgeResult.reverse.target_ip, row });
    }
  }

  const computeRecommendation = (): { label: string; reason: string; badge: string; prefill: TunnelPrefill | null } | null => {
    if (!bridgeResult) return null;
    if (directPass.length > 0 && bridgeResult.direct?.recommended) {
      const rec = bridgeResult.direct.recommended;
      return {
        badge: "DIRECT PASS",
        label: rec.label,
        reason: `Direct (Local → Remote) works! ${rec.reason}`,
        prefill: rec.prefill,
      };
    }
    if (reversePass.length > 0 && bridgeResult.reverse?.recommended) {
      const rec = bridgeResult.reverse.recommended;
      const spdHint =
        rec.rx_mbps != null || rec.tx_mbps != null
          ? ` · ↓ ${rec.rx_mbps ?? "-"} / ↑ ${rec.tx_mbps ?? "-"} Mbps`
          : "";
      return {
        badge: "REVERSE / LISTENER-ONLY",
        label: `EasyTier Listener-Only (${rec.protocol.toUpperCase()})`,
        reason: `Local → Remote is blocked, but Remote → Local succeeded via ${rec.label} (${rec.avg_ms ?? "-"} ms, ${rec.jitter_ms ?? "-"} ms jitter, ${rec.loss_pct ?? "-"}% loss${spdHint}). Leave Peer IP blank on Iran (Listener-Only) and connect inbound from Kharej.`,
        prefill: {
          mode: "easytier",
          remote_ip: "",
          et_protocol: rec.engine === "easytier" ? rec.protocol : "tcp",
        },
      };
    }
    const hpPass = localHpPass.length > 0 ? localHpPass : remoteHpPass;
    if (hpPass.length > 0) {
      const bestHp = hpPass[0];
      return {
        badge: "HOLE-PUNCH PASS",
        label: bestHp.label,
        reason: `Both one-way probes timed out, yet simultaneous hole-punch succeeded via ${bestHp.label} (${bestHp.avg_ms ?? "-"} ms, ${bestHp.jitter_ms ?? "-"} ms jitter, ${bestHp.loss_pct ?? 0}% loss)! Use ${bestHp.engine === "paqet" ? "Paqet" : "EasyTier P2P"} on port :${probePort}.`,
        prefill:
          bestHp.engine === "paqet"
            ? { mode: "paqet", remote_ip: remoteIpOverride.trim() }
            : { mode: "easytier", remote_ip: remoteIpOverride.trim(), et_protocol: bestHp.protocol },
      };
    }
    return {
      badge: "NO DIRECT PATH",
      label: "Switch Port or Use EasyTier Relay (-e)",
      reason: `Direct, Reverse, and Hole-Punch all failed on port :${probePort}. Try an open port (e.g., 443 or 80) or connect EasyTier through an external relay node (-e).`,
      prefill: { mode: "easytier", remote_ip: remoteIpOverride.trim(), et_protocol: "wss" },
    };
  };

  const overallRec = computeRecommendation();

  return (
    <section className="glass-card" style={{ display: "flex", flexDirection: "column", gap: 14 }}>
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 10, flexWrap: "wrap" }}>
        <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
        <Link2 size={17} />
        <div>
          <h2 style={{ margin: 0, fontSize: 15, fontWeight: 600 }}>Browser-Bridge Auto Tester &amp; Real Tunnel Benchmark</h2>
          <p style={{ margin: "2px 0 0", fontSize: 12, color: "var(--ink-muted)" }}>
            Coordinates both VortexL2 panels to test Direct, Reverse, Hole-Punch, and live end-to-end bandwidth/jitter directly inside your active Paqet, EasyTier, or L2TPv3 tunnels.
          </p>
        </div>
        </div>
        {conn && (
          <span className="pill pill-positive mono">
            <span className="dot" />
            Linked: {conn.host}
          </span>
        )}
      </div>

      {!conn ? (
        <form onSubmit={handleConnect} className="grid grid-form-4" style={{ alignItems: "end" }}>
          <div className="field">
            <label className="field-label">Remote Panel URL</label>
            <input
              className="input mono"
              value={remoteUrl}
              onChange={(e) => setRemoteUrl(e.target.value)}
              placeholder="http://203.0.113.10:8080"
              required
            />
          </div>
          <div className="field">
            <label className="field-label">Username</label>
            <input className="input" value={remoteUser} onChange={(e) => setRemoteUser(e.target.value)} required />
          </div>
          <div className="field">
            <label className="field-label">Password</label>
            <input
              className="input"
              type="password"
              value={remotePass}
              onChange={(e) => setRemotePass(e.target.value)}
              placeholder="••••••••"
              required
            />
          </div>
          <button type="submit" className="btn btn-primary" style={{ height: 38 }} disabled={connecting}>
            <Link2 size={14} />
            <span>{connecting ? "Connecting..." : "Connect Panel"}</span>
          </button>
        </form>
      ) : (
        <div style={{ display: "flex", flexDirection: "column", gap: 12 }}>
          <div className="grid grid-4">
            <div className="field">
              <label className="field-label">Local Public IP</label>
              <input className="input mono" value={localIpOverride} onChange={(e) => setLocalIpOverride(e.target.value)} />
            </div>
            <div className="field">
              <label className="field-label">Remote Public IP</label>
              <input className="input mono" value={remoteIpOverride} onChange={(e) => setRemoteIpOverride(e.target.value)} />
            </div>
            <div className="field">
              <label className="field-label">Probe Port</label>
              <input
                className="input mono"
                type="number"
                min={1}
                max={65535}
                value={probePort}
                onChange={(e) => setProbePort(Number(e.target.value))}
              />
            </div>
            <div className="field">
              <label className="field-label">Packets</label>
              <input
                className="input mono"
                type="number"
                min={2}
                max={1000}
                value={packetCount}
                onChange={(e) => setPacketCount(Number(e.target.value))}
              />
            </div>
          </div>

          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 10, flexWrap: "wrap" }}>
            <label style={{ display: "inline-flex", alignItems: "center", gap: 8, fontSize: 12.5, color: "var(--ink-secondary)", cursor: "pointer" }}>
              <input
                type="checkbox"
                checked={speedTest}
                onChange={(e) => setSpeedTest(e.target.checked)}
                style={{ accentColor: "var(--accent)", width: 15, height: 15 }}
              />
              <span>Include Speed Test (Upload &amp; Download Mbps)</span>
            </label>
            <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
              <button type="button" className="btn btn-sm" onClick={handleDisconnect} disabled={running}>
                <Unlink size={13} />
                <span>Disconnect</span>
              </button>
              <button type="button" className="btn btn-primary" onClick={runBridgeTest} disabled={running}>
                {running ? <Loader2 size={14} className="spin" /> : <Radar size={14} />}
                <span>{running ? "Running..." : "Run Full Bridge Test"}</span>
              </button>
            </div>
          </div>

          {benchmarkableTunnels.length > 0 && (
            <div
              className="accordion-card"
              style={{
                padding: 12,
                display: "flex",
                justifyContent: "space-between",
                alignItems: "center",
                gap: 10,
                flexWrap: "wrap",
              }}
            >
              <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                <Gauge size={16} color="var(--accent-bright)" />
                <div>
                  <strong style={{ fontSize: 13 }}>Benchmark Inside Running Tunnel</strong>
                  <div style={{ fontSize: 11.5, color: "var(--ink-muted)" }}>
                    Sends real Ping, Jitter &amp; Speed packets directly through your active tunnel (Paqet SOCKS5 / EasyTier / L2TPv3)
                  </div>
                </div>
              </div>
              <div style={{ display: "flex", gap: 8, alignItems: "center", flexWrap: "wrap" }}>
                <select
                  className="select mono"
                  style={{ minWidth: 210 }}
                  value={selectedTunnelKey}
                  onChange={(e) => setSelectedTunnelKey(e.target.value)}
                  disabled={running}
                >
                  {benchmarkableTunnels.map((tun) => (
                    <option key={`${tun.type}:${tun.name}`} value={`${tun.type}:${tun.name}`}>
                      {tun.name} ({tun.type.toUpperCase()})
                    </option>
                  ))}
                </select>
                <button
                  type="button"
                  className="btn btn-primary"
                  onClick={runActiveTunnelBridgeBenchmark}
                  disabled={running || !selectedTunnelKey}
                >
                  {running ? <Loader2 size={14} className="spin" /> : <Gauge size={14} />}
                  <span>Benchmark Real Tunnel</span>
                </button>
              </div>
            </div>
          )}

          {stepMsg && (
            <div className="pill pill-accent" style={{ height: "auto", padding: "8px 12px", borderRadius: 10, whiteSpace: "normal" }}>
              {stepMsg}
            </div>
          )}

          {benchResult && (
            <div className="accordion-card" style={{ padding: 12, display: "flex", flexDirection: "column", gap: 8 }}>
              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
                <strong style={{ fontSize: 13.5 }}>{benchResult.recommended.label}</strong>
                <span className={`pill ${benchResult.mode === "two_way" ? "pill-positive" : "pill-warning"}`}>
                  {benchResult.mode === "two_way" ? "REAL TUNNEL VERIFIED" : "INCOMPLETE"}
                </span>
              </div>
              <div style={{ fontSize: 12.5, color: "var(--ink-secondary)" }}>{benchResult.recommended.reason}</div>
              <div className="table-wrap">
                <table>
                  <thead>
                    <tr>
                      <th>Tunnel</th>
                      <th>Status</th>
                      <th className="num-col">Loss</th>
                      <th className="num-col">Avg Ping</th>
                      <th className="num-col">Jitter</th>
                      <th className="num-col">Speed (↓ / ↑)</th>
                      <th>Notes</th>
                    </tr>
                  </thead>
                  <tbody>
                    {benchResult.results.map((r) => (
                      <tr key={r.id}>
                        <td style={{ fontWeight: 600 }}>{r.label}</td>
                        <td>
                          <span className={`pill ${r.status === "pass" ? "pill-positive" : "pill-negative"}`}>
                            <span className="dot" />
                            {r.status.toUpperCase()}
                          </span>
                        </td>
                        <td className="num-col num">{r.loss_pct !== null ? `${r.loss_pct}%` : "-"}</td>
                        <td className="num-col num">{r.avg_ms !== null ? `${r.avg_ms} ms` : "-"}</td>
                        <td className="num-col num">{r.jitter_ms !== null ? `${r.jitter_ms} ms` : "-"}</td>
                        <td className="num-col num" style={{ color: "var(--accent-bright)" }}>
                          {r.rx_mbps != null || r.tx_mbps != null
                            ? `↓ ${r.rx_mbps ?? "-"} / ↑ ${r.tx_mbps ?? "-"} Mbps`
                            : r.throughput_mbps != null
                            ? `~${r.throughput_mbps} Mbps`
                            : "-"}
                        </td>
                        <td style={{ fontSize: 12, color: "var(--ink-muted)" }}>{r.note}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {bridgeResult && (
            <div style={{ display: "flex", flexDirection: "column", gap: 12 }}>
              <div className="grid grid-3">
                <div className="accordion-card" style={{ padding: 12, display: "flex", flexDirection: "column", gap: 6 }}>
                  <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                    <strong style={{ fontSize: 13 }}>1. Direct (Local → Remote)</strong>
                    {directPass.length > 0 ? <CheckCircle2 size={15} color="#34d399" /> : <XCircle size={15} color="#fb7185" />}
                  </div>
                  <div style={{ fontSize: 12, color: "var(--ink-muted)" }}>
                    {formatRecSummary(bridgeResult.direct, "Blocked / timed out")}
                  </div>
                </div>

                <div className="accordion-card" style={{ padding: 12, display: "flex", flexDirection: "column", gap: 6 }}>
                  <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                    <strong style={{ fontSize: 13 }}>2. Reverse (Remote → Local)</strong>
                    {reversePass.length > 0 ? <CheckCircle2 size={15} color="#34d399" /> : <XCircle size={15} color="#fb7185" />}
                  </div>
                  <div style={{ fontSize: 12, color: "var(--ink-muted)" }}>
                    {formatRecSummary(bridgeResult.reverse, "Blocked / timed out")}
                  </div>
                </div>

                <div className="accordion-card" style={{ padding: 12, display: "flex", flexDirection: "column", gap: 6 }}>
                  <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                    <strong style={{ fontSize: 13 }}>3. Hole-Punch (Simultaneous)</strong>
                    {localHpPass.length > 0 || remoteHpPass.length > 0 ? (
                      <CheckCircle2 size={15} color="#34d399" />
                    ) : (
                      <AlertTriangle size={15} color="#fbbf24" />
                    )}
                  </div>
                  <div style={{ fontSize: 12, color: "var(--ink-muted)" }}>
                    {(bridgeResult.localHp?.results || []).map((r) => (
                      <div key={r.id} style={{ display: "flex", justifyContent: "space-between", gap: 6 }}>
                        <span>{r.protocol.toUpperCase()}</span>
                        <span className="mono" style={{ color: r.status === "pass" ? "#34d399" : "var(--ink-muted)" }}>
                          {r.status === "pass"
                            ? `PASS (${r.avg_ms ?? "-"}ms · ${r.jitter_ms ?? "-"}ms jit · ${r.loss_pct ?? 0}% loss)`
                            : r.status.toUpperCase()}
                        </span>
                      </div>
                    ))}
                  </div>
                </div>
              </div>

              {combinedRows.length > 0 && (
                <div className="accordion-card" style={{ padding: 10 }}>
                  <div className="table-wrap">
                    <table>
                      <thead>
                        <tr>
                          <th>Direction</th>
                          <th>Transport</th>
                          <th>Status</th>
                          <th className="num-col">Loss</th>
                          <th className="num-col">Avg Ping</th>
                          <th className="num-col">Jitter</th>
                          <th className="num-col">Speed (↓ / ↑)</th>
                          <th className="num-col">Action</th>
                        </tr>
                      </thead>
                      <tbody>
                        {combinedRows.map(({ direction, targetIp, row }) => {
                          const speedText =
                            row.rx_mbps != null || row.tx_mbps != null
                              ? `↓ ${row.rx_mbps ?? "-"} / ↑ ${row.tx_mbps ?? "-"} Mbps`
                              : row.throughput_mbps != null
                              ? `~${row.throughput_mbps} Mbps`
                              : "-";
                          const pillCls =
                            row.status === "pass"
                              ? "pill-positive"
                              : row.status === "blocked"
                              ? "pill-negative"
                              : "pill-warning";
                          return (
                            <tr key={`${direction}:${row.id}`}>
                              <td className="mono" style={{ fontSize: 12 }}>{direction}</td>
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
                              <td className="num-col">
                                <button
                                  type="button"
                                  className="btn btn-sm"
                                  onClick={() =>
                                    onCreatePrefill({
                                      mode: row.engine,
                                      remote_ip: direction.startsWith("Reverse") ? "" : targetIp,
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
                </div>
              )}

              {bridgeResult.errors.length > 0 && (
                <div className="pill pill-warning" style={{ height: "auto", padding: "8px 12px", borderRadius: 10, whiteSpace: "normal" }}>
                  {bridgeResult.errors.join(" · ")}
                </div>
              )}

              {overallRec && (
                <div
                  className="accordion-card"
                  style={{
                    padding: 14,
                    display: "flex",
                    justifyContent: "space-between",
                    alignItems: "center",
                    gap: 12,
                    flexWrap: "wrap",
                  }}
                >
                  <div style={{ display: "flex", flexDirection: "column", gap: 4 }}>
                    <span className={`pill ${overallRec.badge === "NO DIRECT PATH" ? "pill-warning" : "pill-positive"}`} style={{ alignSelf: "flex-start" }}>
                      {overallRec.badge}
                    </span>
                    <div style={{ fontWeight: 700, fontSize: 15 }}>Recommended: {overallRec.label}</div>
                    <div style={{ fontSize: 12.5, color: "var(--ink-secondary)" }}>{overallRec.reason}</div>
                  </div>
                  {overallRec.prefill && (
                    <button type="button" className="btn btn-primary" onClick={() => onCreatePrefill(overallRec.prefill!)}>
                      <Plus size={14} />
                      <span>Create Recommended</span>
                    </button>
                  )}
                </div>
              )}
            </div>
          )}
        </div>
      )}
    </section>
  );
};
