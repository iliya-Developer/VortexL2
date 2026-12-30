import React, { useEffect, useState } from "react";
import { AlertTriangle, ChevronDown, Copy, Download, Eye, EyeOff, Plus, RefreshCw, SlidersHorizontal, Trash2, X } from "lucide-react";
import { apiFetch, copyToClipboard, TunnelEngine } from "../api";
import { t } from "../i18n";

export interface TunnelPrefill {
  mode: TunnelEngine;
  remote_ip: string;
  encap_type?: "ip" | "udp";
  et_protocol?: string;
}

interface PaqetForwardRuleItem {
  listen: string;
  target: string;
  protocol: "tcp" | "udp";
}

interface Props {
  open: boolean;
  mode: TunnelEngine;
  editTunnel: Record<string, any> | null;
  prefill?: TunnelPrefill | null;
  onClose: () => void;
  onSaved: (msg: string) => void;
  onError: (msg: string) => void;
}

export const TunnelModal: React.FC<Props> = ({
  open,
  mode,
  editTunnel,
  prefill,
  onClose,
  onSaved,
  onError,
}) => {
  const isEdit = Boolean(editTunnel);
  const [selectedMode, setSelectedMode] = useState<TunnelEngine>(mode);
  const activeMode = isEdit ? mode : selectedMode;

  const [side, setSide] = useState<"IRAN" | "KHAREJ">("IRAN");
  const [name, setName] = useState("tunnel1");
  const [localIp, setLocalIp] = useState("");
  const [remoteIp, setRemoteIp] = useState("");
  const [interfaceIp, setInterfaceIp] = useState("10.30.30.1/30");
  const [remoteForwardIp, setRemoteForwardIp] = useState("10.30.30.2");
  const [encapType, setEncapType] = useState<"ip" | "udp">("ip");
  const [udpPort, setUdpPort] = useState(55555);
  const [tunnelId, setTunnelId] = useState(1000);
  const [peerTunnelId, setPeerTunnelId] = useState(2000);
  const [sessionId, setSessionId] = useState(10);
  const [peerSessionId, setPeerSessionId] = useState(20);

  // EasyTier fields
  const [etPort, setEtPort] = useState(2070);
  const [etProtocol, setEtProtocol] = useState("tcp");
  const [etSecret, setEtSecret] = useState("vortexl2");
  const [etHostname, setEtHostname] = useState("tunnel1-iran");
  const [etDisableEnc, setEtDisableEnc] = useState(false);
  const [etLatencyFirst, setEtLatencyFirst] = useState(false);
  const [etMtu, setEtMtu] = useState("");
  const [etBackupPeers, setEtBackupPeers] = useState("");
  const [etExternalNode, setEtExternalNode] = useState("");

  // Paqet fields
  const [pqRole, setPqRole] = useState<"client" | "server">("client");
  const [pqInterface, setPqInterface] = useState("");
  const [pqLocalIp, setPqLocalIp] = useState("");
  const [pqRouterMac, setPqRouterMac] = useState("");
  const [pqServerAddr, setPqServerAddr] = useState("");
  const [pqPort, setPqPort] = useState(9999);
  const [pqKcpKey, setPqKcpKey] = useState("");
  const [pqKcpMode, setPqKcpMode] = useState("fast");
  const [pqKcpBlock, setPqKcpBlock] = useState("aes");
  const [pqConn, setPqConn] = useState(1);
  const [pqMtu, setPqMtu] = useState(1350);
  const [pqRcvwnd, setPqRcvwnd] = useState("");
  const [pqSndwnd, setPqSndwnd] = useState("");
  const [pqNodelay, setPqNodelay] = useState(1);
  const [pqInterval, setPqInterval] = useState(10);
  const [pqResend, setPqResend] = useState(2);
  const [pqNocongestion, setPqNocongestion] = useState(1);
  const [pqWdelay, setPqWdelay] = useState(false);
  const [pqAcknodelay, setPqAcknodelay] = useState(true);
  const [pqLocalFlag, setPqLocalFlag] = useState("PA");
  const [pqRemoteFlag, setPqRemoteFlag] = useState("PA");
  const [pqLogLevel, setPqLogLevel] = useState("info");
  const [pqSocks5Enabled, setPqSocks5Enabled] = useState(true);
  const [pqSocks5Listen, setPqSocks5Listen] = useState("127.0.0.1:1080");
  const [pqSocks5User, setPqSocks5User] = useState("");
  const [pqSocks5Pass, setPqSocks5Pass] = useState("");
  const [pqForwards, setPqForwards] = useState<PaqetForwardRuleItem[]>([]);
  const [pqAutoIptables, setPqAutoIptables] = useState(true);
  const [pqInstalled, setPqInstalled] = useState<boolean | null>(null);
  const [pqBusy, setPqBusy] = useState(false);

  const [advancedOpen, setAdvancedOpen] = useState(true);

  const [conflictMsg, setConflictMsg] = useState<string | null>(null);
  const [freeSubnets, setFreeSubnets] = useState<string[]>([]);
  const [submitting, setSubmitting] = useState(false);
  const [showSecret, setShowSecret] = useState(false);

  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [open, onClose]);

  useEffect(() => {
    if (!open) return;
    setConflictMsg(null);
    setFreeSubnets([]);
    setSelectedMode(mode);

    if (editTunnel) {
      setName(editTunnel.name || "");
      if (mode === "l2tpv3") {
        setLocalIp(editTunnel.local_ip || "");
        setRemoteIp(editTunnel.remote_ip || "");
        setInterfaceIp(editTunnel.interface_ip || "10.30.30.1/30");
        setRemoteForwardIp(editTunnel.remote_forward_ip || "10.30.30.2");
        setEncapType(editTunnel.encap_type === "udp" ? "udp" : "ip");
        setUdpPort(Number(editTunnel.udp_port || 55555));
        setTunnelId(Number(editTunnel.tunnel_id || 1000));
        setPeerTunnelId(Number(editTunnel.peer_tunnel_id || 2000));
        setSessionId(Number(editTunnel.session_id || 10));
        setPeerSessionId(Number(editTunnel.peer_session_id || 20));
      } else if (mode === "paqet") {
        setPqRole(editTunnel.role === "server" ? "server" : "client");
        setPqInterface(editTunnel.interface || "");
        setPqLocalIp(editTunnel.local_ip || "");
        setPqRouterMac(editTunnel.router_mac || "");
        setPqServerAddr(editTunnel.server_addr || "");
        setPqPort(Number(editTunnel.port || 9999));
        setPqKcpKey(editTunnel.kcp_key || "");
        setPqKcpMode(editTunnel.kcp_mode || "fast");
        setPqKcpBlock(editTunnel.kcp_block || "aes");
        setPqConn(Number(editTunnel.conn || 1));
        setPqMtu(Number(editTunnel.mtu || 1350));
        setPqRcvwnd(editTunnel.rcvwnd ? String(editTunnel.rcvwnd) : "");
        setPqSndwnd(editTunnel.sndwnd ? String(editTunnel.sndwnd) : "");
        setPqNodelay(Number(editTunnel.nodelay ?? 1));
        setPqInterval(Number(editTunnel.interval ?? 10));
        setPqResend(Number(editTunnel.resend ?? 2));
        setPqNocongestion(Number(editTunnel.nocongestion ?? 1));
        setPqWdelay(Boolean(editTunnel.wdelay ?? false));
        setPqAcknodelay(editTunnel.acknodelay !== false);
        setPqLocalFlag(Array.isArray(editTunnel.local_flag) ? editTunnel.local_flag.join(",") : (editTunnel.local_flag || "PA"));
        setPqRemoteFlag(Array.isArray(editTunnel.remote_flag) ? editTunnel.remote_flag.join(",") : (editTunnel.remote_flag || "PA"));
        setPqLogLevel(editTunnel.log_level || "info");
        setPqSocks5Enabled(editTunnel.socks5_enabled !== false);
        setPqSocks5Listen(editTunnel.socks5_listen || "127.0.0.1:1080");
        setPqSocks5User(editTunnel.socks5_username || "");
        setPqSocks5Pass(editTunnel.socks5_password || "");
        setPqForwards(Array.isArray(editTunnel.forward_rules) ? editTunnel.forward_rules : []);
        setPqAutoIptables(editTunnel.auto_iptables !== false);
        setPqInstalled(true);
        setAdvancedOpen(true);
      } else {
        setLocalIp(editTunnel.local_ip || "10.155.155.1");
        setRemoteIp(editTunnel.peer_ip || "");
        setRemoteForwardIp(editTunnel.remote_forward_ip || "10.155.155.2");
        setEtPort(Number(editTunnel.port || 2070));
        setEtProtocol(editTunnel.protocol || "tcp");
        setEtSecret(editTunnel.network_secret || "vortexl2");
        setEtHostname(editTunnel.hostname || editTunnel.name || "node1");
        setEtDisableEnc(Boolean(editTunnel.disable_encryption));
        setEtLatencyFirst(Boolean(editTunnel.latency_first));
        setEtMtu(editTunnel.mtu ? String(editTunnel.mtu) : "");
        setEtBackupPeers(Array.isArray(editTunnel.backup_peers) ? editTunnel.backup_peers.join(", ") : "");
        setEtExternalNode(editTunnel.external_node || "");
        setAdvancedOpen(true);
      }
      return;
    }

    setAdvancedOpen(true);
    loadDefaults(side, mode, prefill || undefined);
  }, [open, editTunnel, mode, prefill]);

  const loadDefaults = async (
    targetSide: "IRAN" | "KHAREJ",
    targetMode: TunnelEngine = activeMode,
    override?: TunnelPrefill
  ) => {
    try {
      const d = await apiFetch<Record<string, any>>(`/api/network/defaults?side=${targetSide}&mode=${targetMode}`);
      setName(d.suggested_name || "tunnel1");
      if (targetMode === "l2tpv3") {
        setLocalIp(d.local_ip || "");
        setRemoteIp(override?.remote_ip || "");
        setInterfaceIp(d.interface_ip || "10.30.30.1/30");
        setRemoteForwardIp(d.remote_forward_ip || "10.30.30.2");
        setEncapType(override?.encap_type === "udp" ? "udp" : "ip");
        setUdpPort(55555);
        setTunnelId(Number(d.tunnel_id || 1000));
        setPeerTunnelId(Number(d.peer_tunnel_id || 2000));
        setSessionId(Number(d.session_id || 10));
        setPeerSessionId(Number(d.peer_session_id || 20));
      } else if (targetMode === "paqet") {
        const nextRole = targetSide === "IRAN" ? "client" : "server";
        setPqRole(nextRole);
        setPqInterface(d.interface || "");
        setPqLocalIp(d.local_ip || "");
        setPqRouterMac(d.router_mac || "");
        const p = Number(d.port || 9999);
        setPqPort(p);
        setPqServerAddr(override?.remote_ip ? `${override.remote_ip}:${p}` : "");
        setPqKcpKey(d.kcp_key || "");
        setPqKcpMode(d.kcp_mode || "fast");
        setPqKcpBlock(d.kcp_block || "aes");
        setPqConn(Number(d.conn || 1));
        setPqMtu(Number(d.mtu || 1350));
        setPqRcvwnd("");
        setPqSndwnd("");
        setPqNodelay(1);
        setPqInterval(10);
        setPqResend(2);
        setPqNocongestion(1);
        setPqWdelay(false);
        setPqAcknodelay(true);
        setPqLocalFlag("PA");
        setPqRemoteFlag("PA");
        setPqLogLevel("info");
        setPqSocks5Enabled(true);
        setPqSocks5Listen(d.socks5_listen || "127.0.0.1:1080");
        setPqSocks5User("");
        setPqSocks5Pass("");
        setPqForwards([]);
        setPqAutoIptables(true);
        setPqInstalled(typeof d.paqet_installed === "boolean" ? d.paqet_installed : null);
      } else {
        setLocalIp(d.local_ip || "10.155.155.1");
        setRemoteIp(override?.remote_ip || "");
        setRemoteForwardIp(d.remote_forward_ip || "10.155.155.2");
        setEtPort(Number(d.port || 2070));
        setEtProtocol(override?.et_protocol || d.protocol || "tcp");
        setEtSecret(d.network_secret || "vortexl2");
        setEtHostname(d.hostname || "tunnel1-iran");
        setEtDisableEnc(false);
        setEtLatencyFirst(false);
        setEtMtu("");
        setEtBackupPeers("");
        setEtExternalNode("");
      }
    } catch {
      // ignore defaults fetch error
    }
  };

  const checkSubnet = async (cidrVal: string) => {
    if (!cidrVal.trim()) return;
    try {
      const exclude = editTunnel?.interface_name ? `&exclude_iface=${encodeURIComponent(editTunnel.interface_name)}` : "";
      const res = await apiFetch<{ conflict: string | null; free_subnets: string[] }>(
        `/api/network/check-subnet?cidr=${encodeURIComponent(cidrVal.trim())}${exclude}`
      );
      setConflictMsg(res.conflict);
      setFreeSubnets(res.free_subnets || []);
    } catch {
      setConflictMsg(null);
    }
  };

  const detectPaqetNetwork = async () => {
    setPqBusy(true);
    try {
      const q = pqInterface.trim() ? `?iface=${encodeURIComponent(pqInterface.trim())}` : "";
      const info = await apiFetch<{ interface?: string; local_ip?: string; router_mac?: string }>(
        `/api/paqet/network-info${q}`
      );
      if (info.interface) setPqInterface(info.interface);
      if (info.local_ip) setPqLocalIp(info.local_ip);
      if (info.router_mac) setPqRouterMac(info.router_mac);
      if (!info.router_mac) {
        onError("Gateway MAC could not be auto-detected; please enter it manually.");
      }
    } catch (err: any) {
      onError(err.message || "Network auto-detection failed");
    } finally {
      setPqBusy(false);
    }
  };

  const generatePaqetSecret = async () => {
    try {
      const res = await apiFetch<{ kcp_key: string }>("/api/paqet/generate-secret");
      if (res.kcp_key) setPqKcpKey(res.kcp_key);
    } catch (err: any) {
      onError(err.message || "Failed to generate secret");
    }
  };

  const installPaqetBinary = async () => {
    setPqBusy(true);
    try {
      const res = await apiFetch<{ ok: boolean; message: string }>("/api/paqet/install", { method: "POST" });
      if (res.ok) {
        setPqInstalled(true);
        onSaved(res.message || "Paqet binary installed");
      }
    } catch (err: any) {
      onError(err.message || "Failed to install Paqet binary");
    } finally {
      setPqBusy(false);
    }
  };

  const addPaqetForward = () => {
    setPqForwards((prev) => [...prev, { listen: "127.0.0.1:", target: "127.0.0.1:", protocol: "tcp" }]);
  };

  const updatePaqetForward = (idx: number, patch: Partial<PaqetForwardRuleItem>) => {
    setPqForwards((prev) => prev.map((row, i) => (i === idx ? { ...row, ...patch } : row)));
  };

  const removePaqetForward = (idx: number) => {
    setPqForwards((prev) => prev.filter((_, i) => i !== idx));
  };

  const riskyPaqetPorts = new Set([22, 53, 80, 443, 8080]);
  const isRiskyServerPort = pqRole === "server" && riskyPaqetPorts.has(Number(pqPort));

  if (!open) return null;

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setSubmitting(true);
    try {
      if (activeMode === "l2tpv3") {
        const payload = {
          name: name.trim(),
          side,
          local_ip: localIp.trim(),
          remote_ip: remoteIp.trim(),
          interface_ip: interfaceIp.trim(),
          remote_forward_ip: remoteForwardIp.trim(),
          encap_type: encapType,
          udp_port: Number(udpPort),
          tunnel_id: Number(tunnelId),
          peer_tunnel_id: Number(peerTunnelId),
          session_id: Number(sessionId),
          peer_session_id: Number(peerSessionId),
        };
        if (isEdit) {
          const res = await apiFetch<{ message: string }>(`/api/tunnels/l2tpv3/${encodeURIComponent(editTunnel!.name)}`, {
            method: "PUT",
            body: JSON.stringify(payload),
          });
          onSaved(res.message || "Tunnel updated");
        } else {
          const res = await apiFetch<{ message: string }>("/api/tunnels/l2tpv3", {
            method: "POST",
            body: JSON.stringify(payload),
          });
          onSaved(res.message || "Tunnel created");
        }
      } else if (activeMode === "paqet") {
        const flagSplit = (val: string) =>
          val
            .split(",")
            .map((s) => s.trim().toUpperCase())
            .filter(Boolean);
        const payload = {
          name: name.trim(),
          role: pqRole,
          interface: pqInterface.trim(),
          local_ip: pqLocalIp.trim(),
          router_mac: pqRouterMac.trim().toLowerCase(),
          port: Number(pqPort),
          server_addr: pqRole === "client" ? pqServerAddr.trim() : "",
          kcp_key: pqKcpKey.trim(),
          kcp_mode: pqKcpMode,
          kcp_block: pqKcpBlock,
          conn: Number(pqConn),
          mtu: Number(pqMtu),
          rcvwnd: pqRcvwnd.trim() ? Number(pqRcvwnd.trim()) : null,
          sndwnd: pqSndwnd.trim() ? Number(pqSndwnd.trim()) : null,
          nodelay: Number(pqNodelay),
          interval: Number(pqInterval),
          resend: Number(pqResend),
          nocongestion: Number(pqNocongestion),
          wdelay: Boolean(pqWdelay),
          acknodelay: Boolean(pqAcknodelay),
          local_flag: flagSplit(pqLocalFlag || "PA"),
          remote_flag: flagSplit(pqRemoteFlag || "PA"),
          log_level: pqLogLevel,
          socks5_enabled: pqSocks5Enabled,
          socks5_listen: pqSocks5Listen.trim() || "127.0.0.1:1080",
          socks5_username: pqSocks5User,
          socks5_password: pqSocks5Pass,
          forward_rules: pqForwards.filter((r) => r.listen.trim() && r.target.trim()),
          auto_iptables: pqAutoIptables,
        };
        if (isEdit) {
          const res = await apiFetch<{ message: string }>(`/api/tunnels/paqet/${encodeURIComponent(editTunnel!.name)}`, {
            method: "PUT",
            body: JSON.stringify(payload),
          });
          onSaved(res.message || "Paqet tunnel updated");
        } else {
          const res = await apiFetch<{ message: string }>("/api/tunnels/paqet", {
            method: "POST",
            body: JSON.stringify(payload),
          });
          onSaved(res.message || "Paqet tunnel created");
        }
      } else {
        const payload = {
          name: name.trim(),
          side,
          local_ip: localIp.trim(),
          peer_ip: remoteIp.trim(),
          port: Number(etPort),
          protocol: etProtocol,
          network_secret: etSecret,
          hostname: etHostname.trim() || name.trim(),
          remote_forward_ip: remoteForwardIp.trim(),
          disable_encryption: etDisableEnc,
          latency_first: etLatencyFirst,
          mtu: etMtu.trim() ? Number(etMtu.trim()) : null,
          backup_peers: etBackupPeers.split(",").map((s) => s.trim()).filter(Boolean),
          external_node: etExternalNode.trim() || null,
        };
        if (isEdit) {
          const res = await apiFetch<{ message: string }>(`/api/tunnels/easytier/${encodeURIComponent(editTunnel!.name)}`, {
            method: "PUT",
            body: JSON.stringify(payload),
          });
          onSaved(res.message || "EasyTier tunnel updated");
        } else {
          const res = await apiFetch<{ message: string }>("/api/tunnels/easytier", {
            method: "POST",
            body: JSON.stringify(payload),
          });
          onSaved(res.message || "EasyTier tunnel created");
        }
      }
      onClose();
    } catch (err: any) {
      onError(err.message || "Operation failed");
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="modal-backdrop" role="dialog" aria-modal="true" onClick={onClose}>
      <div className="glass-card-strong modal-panel" onClick={(e) => e.stopPropagation()}>
        <div className="modal-header">
          <div className="page-title-row">
            <span className="page-marker" aria-hidden="true" />
            <h2 className="page-title" style={{ fontSize: 18 }}>
              {isEdit ? `${t.edit}: ${editTunnel?.name}` : `${t.newTunnel} (${activeMode.toUpperCase()})`}
            </h2>
          </div>
          <button type="button" className="btn btn-icon" onClick={onClose} aria-label="Close">
            <X size={16} />
          </button>
        </div>

        <form onSubmit={handleSubmit} className="modal-body" style={{ display: "flex", flexDirection: "column", gap: 14 }}>
          {!isEdit && (
            <>
              <div
                className="seg-control seg-3"
                role="group"
                aria-label={t.engineLabel}
                style={{ "--seg-idx": selectedMode === "l2tpv3" ? 0 : selectedMode === "easytier" ? 1 : 2 } as React.CSSProperties}
              >
                <span className="seg-thumb" aria-hidden="true" />
                <button
                  type="button"
                  className={`seg-btn ${selectedMode === "l2tpv3" ? "active" : ""}`}
                  onClick={() => {
                    setSelectedMode("l2tpv3");
                    loadDefaults(side, "l2tpv3", prefill || undefined);
                  }}
                >
                  L2TPv3
                </button>
                <button
                  type="button"
                  className={`seg-btn ${selectedMode === "easytier" ? "active" : ""}`}
                  onClick={() => {
                    setSelectedMode("easytier");
                    loadDefaults(side, "easytier", prefill || undefined);
                  }}
                >
                  EasyTier
                </button>
                <button
                  type="button"
                  className={`seg-btn ${selectedMode === "paqet" ? "active" : ""}`}
                  onClick={() => {
                    setSelectedMode("paqet");
                    loadDefaults(side, "paqet", prefill || undefined);
                  }}
                >
                  Paqet
                </button>
              </div>
              <div className="grid grid-2">
                <div className="field">
                  <label className="field-label">Server Role</label>
                  <select
                    className="select"
                    value={side}
                    onChange={(e) => {
                      const next = e.target.value as "IRAN" | "KHAREJ";
                      setSide(next);
                      loadDefaults(next, selectedMode, prefill || undefined);
                    }}
                  >
                    <option value="IRAN">IRAN</option>
                    <option value="KHAREJ">KHAREJ</option>
                  </select>
                </div>
                <div className="field">
                  <label className="field-label">Tunnel Name</label>
                  <input
                    className="input mono"
                    value={name}
                    onChange={(e) => setName(e.target.value)}
                    required
                    placeholder="tunnel1"
                  />
                </div>
              </div>
            </>
          )}

          <div key={activeMode} className="mode-pane-enter" style={{ display: "flex", flexDirection: "column", gap: 14 }}>
            {activeMode === "l2tpv3" ? (
              <>
                <div className="grid grid-2">
                  <div className="field">
                    <label className="field-label">Local Public IP</label>
                    <input className="input mono" value={localIp} onChange={(e) => setLocalIp(e.target.value)} required />
                  </div>
                  <div className="field">
                    <label className="field-label">Remote Public IP</label>
                    <input className="input mono" value={remoteIp} onChange={(e) => setRemoteIp(e.target.value)} required placeholder="5.6.7.8" />
                  </div>
                </div>

                <div className="grid grid-2">
                  <div className="field">
                    <label className="field-label">Tunnel Interface IP (/30)</label>
                    <input
                      className="input mono"
                      value={interfaceIp}
                      onChange={(e) => setInterfaceIp(e.target.value)}
                      onBlur={() => checkSubnet(interfaceIp)}
                      required
                    />
                  </div>
                  <div className="field">
                    <label className="field-label">Remote Forward Target IP</label>
                    <input className="input mono" value={remoteForwardIp} onChange={(e) => setRemoteForwardIp(e.target.value)} required />
                  </div>
                </div>

                <div className="grid grid-2">
                  <div className="field">
                    <label className="field-label">Encapsulation</label>
                    <select className="select" value={encapType} onChange={(e) => setEncapType(e.target.value as "ip" | "udp")}>
                      <option value="ip">IP (Direct)</option>
                      <option value="udp">UDP</option>
                    </select>
                  </div>
                  <div className={`collapse-panel ${encapType === "udp" ? "open" : ""}`}>
                    <div className="collapse-inner">
                      <div className="field">
                        <label className="field-label">UDP Port</label>
                        <input
                          className="input mono"
                          type="number"
                          min={1}
                          max={65535}
                          value={udpPort}
                          onChange={(e) => setUdpPort(Number(e.target.value))}
                          required={encapType === "udp"}
                        />
                      </div>
                    </div>
                  </div>
                </div>

                <div className="grid grid-4">
                  <div className="field">
                    <label className="field-label">Tunnel ID</label>
                    <input className="input mono" type="number" min={1} value={tunnelId} onChange={(e) => setTunnelId(Number(e.target.value))} required />
                  </div>
                  <div className="field">
                    <label className="field-label">Peer Tunnel ID</label>
                    <input className="input mono" type="number" min={1} value={peerTunnelId} onChange={(e) => setPeerTunnelId(Number(e.target.value))} required />
                  </div>
                  <div className="field">
                    <label className="field-label">Session ID</label>
                    <input className="input mono" type="number" min={1} value={sessionId} onChange={(e) => setSessionId(Number(e.target.value))} required />
                  </div>
                  <div className="field">
                    <label className="field-label">Peer Session ID</label>
                    <input className="input mono" type="number" min={1} value={peerSessionId} onChange={(e) => setPeerSessionId(Number(e.target.value))} required />
                  </div>
                </div>
              </>
            ) : activeMode === "paqet" ? (
              <>
                {pqInstalled === false && (
                  <div
                    className="pill pill-warning"
                    style={{
                      height: "auto",
                      padding: "10px 12px",
                      borderRadius: 12,
                      whiteSpace: "normal",
                      justifyContent: "space-between",
                      gap: 10,
                      width: "100%",
                    }}
                  >
                    <div style={{ display: "flex", alignItems: "center", gap: 6 }}>
                      <AlertTriangle size={15} />
                      <span>Paqet binary is not installed at /usr/local/bin/paqet.</span>
                    </div>
                    <button
                      type="button"
                      className="btn btn-sm btn-primary"
                      disabled={pqBusy}
                      onClick={installPaqetBinary}
                    >
                      <Download size={13} />
                      <span>{pqBusy ? "Installing..." : "Install Paqet"}</span>
                    </button>
                  </div>
                )}

                <div className="grid grid-2">
                  <div className="field">
                    <label className="field-label">Paqet Role</label>
                    <select
                      className="select"
                      value={pqRole}
                      onChange={(e) => setPqRole(e.target.value as "client" | "server")}
                    >
                      <option value="client">Client (Iran / Entry)</option>
                      <option value="server">Server (Kharej / Exit)</option>
                    </select>
                  </div>
                  <div className="field">
                    <label className="field-label">{pqRole === "server" ? "Listen Port" : "Local Port (0 = auto)"}</label>
                    <input
                      className="input mono"
                      type="number"
                      min={pqRole === "server" ? 1 : 0}
                      max={65535}
                      value={pqPort}
                      onChange={(e) => setPqPort(Number(e.target.value))}
                      required
                    />
                  </div>
                </div>

                {isRiskyServerPort && (
                  <div className="pill pill-warning" style={{ height: "auto", padding: "8px 12px", borderRadius: 10, whiteSpace: "normal", gap: 6 }}>
                    <AlertTriangle size={14} />
                    <span>Avoid standard ports (22, 53, 80, 443, 8080) on Paqet Server because mangle RST DROP affects outgoing traffic on that sport.</span>
                  </div>
                )}

                {pqRole === "client" && (
                  <div className="field">
                    <label className="field-label">Remote Paqet Server Address (ip:port)</label>
                    <input
                      className="input mono"
                      value={pqServerAddr}
                      onChange={(e) => setPqServerAddr(e.target.value)}
                      placeholder="1.2.3.4:9999"
                      required
                    />
                  </div>
                )}

                <div className="grid grid-3">
                  <div className="field">
                    <label className="field-label">Network Interface</label>
                    <input
                      className="input mono"
                      value={pqInterface}
                      onChange={(e) => setPqInterface(e.target.value)}
                      placeholder="eth0"
                      required
                    />
                  </div>
                  <div className="field">
                    <label className="field-label">Local IPv4</label>
                    <input
                      className="input mono"
                      value={pqLocalIp}
                      onChange={(e) => setPqLocalIp(e.target.value)}
                      placeholder="203.0.113.10"
                      required
                    />
                  </div>
                  <div className="field">
                    <label className="field-label">Gateway Router MAC</label>
                    <div style={{ display: "flex", gap: 6 }}>
                      <input
                        className="input mono"
                        value={pqRouterMac}
                        onChange={(e) => setPqRouterMac(e.target.value)}
                        placeholder="aa:bb:cc:dd:ee:ff"
                        required
                      />
                      <button
                        type="button"
                        className="btn btn-icon"
                        onClick={detectPaqetNetwork}
                        disabled={pqBusy}
                        title="Auto-detect network interface, IP, and gateway MAC"
                        aria-label="Auto-detect network"
                      >
                        <RefreshCw size={14} />
                      </button>
                    </div>
                  </div>
                </div>

                <div className="grid grid-2">
                  <div className="field">
                    <label className="field-label">KCP Secret Key</label>
                    <div style={{ display: "flex", gap: 6 }}>
                      <div style={{ position: "relative", flex: 1 }}>
                        <input
                          className="input mono"
                          type={showSecret ? "text" : "password"}
                          style={{ paddingInlineEnd: 38 }}
                          value={pqKcpKey}
                          onChange={(e) => setPqKcpKey(e.target.value)}
                          placeholder="Auto-generated if blank"
                        />
                        <button
                          type="button"
                          className="btn btn-icon btn-sm"
                          onClick={() => setShowSecret(!showSecret)}
                          aria-label="Toggle secret visibility"
                          style={{ position: "absolute", insetInlineEnd: 4, top: 4, width: 30, height: 30, border: "none", background: "transparent" }}
                        >
                          {showSecret ? <EyeOff size={14} /> : <Eye size={14} />}
                        </button>
                      </div>
                      <button
                        type="button"
                        className="btn btn-icon"
                        onClick={generatePaqetSecret}
                        title="Generate random secret"
                        aria-label="Generate random secret"
                      >
                        <RefreshCw size={14} />
                      </button>
                      <button
                        type="button"
                        className="btn btn-icon"
                        onClick={() => {
                          if (pqKcpKey) copyToClipboard(pqKcpKey);
                        }}
                        title="Copy secret"
                        aria-label="Copy secret"
                      >
                        <Copy size={14} />
                      </button>
                    </div>
                  </div>
                  <div className="grid grid-2" style={{ gap: 10 }}>
                    <div className="field">
                      <label className="field-label">KCP Mode</label>
                      <select className="select" value={pqKcpMode} onChange={(e) => setPqKcpMode(e.target.value)}>
                        <option value="normal">normal</option>
                        <option value="fast">fast</option>
                        <option value="fast2">fast2</option>
                        <option value="fast3">fast3</option>
                        <option value="manual">manual</option>
                      </select>
                    </div>
                    <div className="field">
                      <label className="field-label">Cipher Block</label>
                      <select className="select" value={pqKcpBlock} onChange={(e) => setPqKcpBlock(e.target.value)}>
                        <option value="aes">aes</option>
                        <option value="aes-128">aes-128</option>
                        <option value="aes-128-gcm">aes-128-gcm</option>
                        <option value="aes-192">aes-192</option>
                        <option value="salsa20">salsa20</option>
                        <option value="blowfish">blowfish</option>
                        <option value="twofish">twofish</option>
                        <option value="cast5">cast5</option>
                        <option value="3des">3des</option>
                        <option value="tea">tea</option>
                        <option value="xtea">xtea</option>
                        <option value="xor">xor</option>
                        <option value="sm4">sm4</option>
                        <option value="none">none</option>
                      </select>
                    </div>
                  </div>
                </div>

                <div className="grid grid-3">
                  <div className="field">
                    <label className="field-label">Connections (conn)</label>
                    <input
                      className="input mono"
                      type="number"
                      min={1}
                      max={64}
                      value={pqConn}
                      onChange={(e) => setPqConn(Number(e.target.value))}
                      required
                    />
                  </div>
                  <div className="field">
                    <label className="field-label">MTU</label>
                    <input
                      className="input mono"
                      type="number"
                      min={576}
                      max={1500}
                      value={pqMtu}
                      onChange={(e) => setPqMtu(Number(e.target.value))}
                      required
                    />
                  </div>
                  <div className="field">
                    <label className="field-label">Log Level</label>
                    <select className="select" value={pqLogLevel} onChange={(e) => setPqLogLevel(e.target.value)}>
                      <option value="none">none</option>
                      <option value="debug">debug</option>
                      <option value="info">info</option>
                      <option value="warn">warn</option>
                      <option value="error">error</option>
                      <option value="fatal">fatal</option>
                    </select>
                  </div>
                </div>

                <div className="accordion-card">
                  <button
                    type="button"
                    className="accordion-trigger"
                    aria-expanded={advancedOpen}
                    onClick={() => setAdvancedOpen((v) => !v)}
                  >
                    <span style={{ display: "inline-flex", alignItems: "center", gap: 8 }}>
                      <SlidersHorizontal size={14} />
                      <span>{t.advancedOptions}</span>
                    </span>
                    <ChevronDown size={15} className={`accordion-chevron ${advancedOpen ? "open" : ""}`} />
                  </button>
                  <div className={`collapse-panel ${advancedOpen ? "open" : ""}`}>
                    <div className="collapse-inner">
                      <div style={{ display: "flex", flexDirection: "column", gap: 12, paddingTop: 10 }}>
                        <div className="grid grid-2">
                          <div className="field">
                            <label className="field-label">Receive Window (rcvwnd)</label>
                            <input
                              className="input mono"
                              type="number"
                              min={1}
                              max={32768}
                              value={pqRcvwnd}
                              onChange={(e) => setPqRcvwnd(e.target.value)}
                              placeholder={pqRole === "server" ? "Auto (1024) — try 2048+" : "Auto (512) — try 2048+"}
                            />
                          </div>
                          <div className="field">
                            <label className="field-label">Send Window (sndwnd)</label>
                            <input
                              className="input mono"
                              type="number"
                              min={1}
                              max={32768}
                              value={pqSndwnd}
                              onChange={(e) => setPqSndwnd(e.target.value)}
                              placeholder={pqRole === "server" ? "Auto (1024) — try 2048+" : "Auto (128) — try 2048+"}
                            />
                          </div>
                        </div>

                        {pqKcpMode === "manual" && (
                          <div style={{ display: "flex", flexDirection: "column", gap: 10, padding: "10px 12px", borderRadius: 10, background: "rgba(255,255,255,0.03)", border: "1px solid var(--border-subtle)" }}>
                            <div className="grid grid-4">
                              <div className="field">
                                <label className="field-label">NoDelay</label>
                                <select className="select mono" value={pqNodelay} onChange={(e) => setPqNodelay(Number(e.target.value))}>
                                  <option value={1}>1 (on)</option>
                                  <option value={0}>0 (off)</option>
                                </select>
                              </div>
                              <div className="field">
                                <label className="field-label">Interval (ms)</label>
                                <input className="input mono" type="number" min={10} max={5000} value={pqInterval} onChange={(e) => setPqInterval(Number(e.target.value))} />
                              </div>
                              <div className="field">
                                <label className="field-label">Resend (0–2)</label>
                                <input className="input mono" type="number" min={0} max={2} value={pqResend} onChange={(e) => setPqResend(Number(e.target.value))} />
                              </div>
                              <div className="field">
                                <label className="field-label">NoCongestion</label>
                                <select className="select mono" value={pqNocongestion} onChange={(e) => setPqNocongestion(Number(e.target.value))}>
                                  <option value={1}>1 (max speed)</option>
                                  <option value={0}>0 (fair)</option>
                                </select>
                              </div>
                            </div>
                            <div style={{ display: "flex", gap: 18, flexWrap: "wrap" }}>
                              <label className="checkbox-row">
                                <input type="checkbox" checked={pqWdelay} onChange={(e) => setPqWdelay(e.target.checked)} />
                                <span>Write Batching (wdelay)</span>
                              </label>
                              <label className="checkbox-row">
                                <input type="checkbox" checked={pqAcknodelay} onChange={(e) => setPqAcknodelay(e.target.checked)} />
                                <span>Immediate ACKs (acknodelay)</span>
                              </label>
                            </div>
                          </div>
                        )}

                        <div className="grid grid-2">
                          <div className="field">
                            <label className="field-label">Local TCP Flags</label>
                            <input className="input mono" value={pqLocalFlag} onChange={(e) => setPqLocalFlag(e.target.value)} placeholder="PA" />
                          </div>
                          <div className="field">
                            <label className="field-label">Remote TCP Flags</label>
                            <input className="input mono" value={pqRemoteFlag} onChange={(e) => setPqRemoteFlag(e.target.value)} placeholder="PA" />
                          </div>
                        </div>

                        {pqRole === "client" ? (
                          <>
                            <label className="checkbox-row">
                              <input type="checkbox" checked={pqSocks5Enabled} onChange={(e) => setPqSocks5Enabled(e.target.checked)} />
                              <span>Enable Built-in SOCKS5 Proxy</span>
                            </label>
                            {pqSocks5Enabled && (
                              <div className="grid grid-3">
                                <div className="field">
                                  <label className="field-label">SOCKS5 Listen</label>
                                  <input className="input mono" value={pqSocks5Listen} onChange={(e) => setPqSocks5Listen(e.target.value)} placeholder="127.0.0.1:1080" />
                                </div>
                                <div className="field">
                                  <label className="field-label">Username (optional)</label>
                                  <input className="input mono" value={pqSocks5User} onChange={(e) => setPqSocks5User(e.target.value)} />
                                </div>
                                <div className="field">
                                  <label className="field-label">Password (optional)</label>
                                  <input className="input mono" type="password" value={pqSocks5Pass} onChange={(e) => setPqSocks5Pass(e.target.value)} />
                                </div>
                              </div>
                            )}

                            <div className="field">
                              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                                <label className="field-label">Built-in Port Forwards</label>
                                <button type="button" className="btn btn-sm" onClick={addPaqetForward}>
                                  <Plus size={13} />
                                  <span>Add Rule</span>
                                </button>
                              </div>
                              {pqForwards.length === 0 ? (
                                <span className="field-hint">No forward rules yet. Paqet handles its own port forwarding instead of HAProxy/Socat/nftables.</span>
                              ) : (
                                <div style={{ display: "flex", flexDirection: "column", gap: 8, marginTop: 6 }}>
                                  {pqForwards.map((rule, idx) => (
                                    <div key={idx} style={{ display: "grid", gridTemplateColumns: "1fr 1fr 90px auto", gap: 6, alignItems: "center" }}>
                                      <input
                                        className="input mono"
                                        placeholder="listen (0.0.0.0:8443)"
                                        value={rule.listen}
                                        onChange={(e) => updatePaqetForward(idx, { listen: e.target.value })}
                                      />
                                      <input
                                        className="input mono"
                                        placeholder="target (127.0.0.1:443)"
                                        value={rule.target}
                                        onChange={(e) => updatePaqetForward(idx, { target: e.target.value })}
                                      />
                                      <select
                                        className="select"
                                        value={rule.protocol}
                                        onChange={(e) => updatePaqetForward(idx, { protocol: e.target.value as "tcp" | "udp" })}
                                      >
                                        <option value="tcp">TCP</option>
                                        <option value="udp">UDP</option>
                                      </select>
                                      <button type="button" className="btn btn-icon btn-sm btn-danger" onClick={() => removePaqetForward(idx)} aria-label="Remove rule">
                                        <Trash2 size={13} />
                                      </button>
                                    </div>
                                  ))}
                                </div>
                              )}
                            </div>
                          </>
                        ) : (
                          <>
                            <label className="checkbox-row">
                              <input type="checkbox" checked={pqAutoIptables} onChange={(e) => setPqAutoIptables(e.target.checked)} />
                              <span>Auto-manage iptables rules (raw NOTRACK + mangle RST DROP)</span>
                            </label>
                            <span className="field-hint mono">
                              PREROUTING/OUTPUT NOTRACK on port {pqPort || 9999} &amp; OUTPUT RST DROP on sport {pqPort || 9999}
                            </span>
                          </>
                        )}
                      </div>
                    </div>
                  </div>
                </div>
              </>
            ) : (
              <>
                <div className="grid grid-2">
                  <div className="field">
                    <label className="field-label">Tunnel Interface IP</label>
                    <input
                      className="input mono"
                      value={localIp}
                      onChange={(e) => setLocalIp(e.target.value)}
                      onBlur={() => checkSubnet(localIp)}
                      required
                    />
                  </div>
                  <div className="field">
                    <label className="field-label">Peer Public IP (optional)</label>
                    <input
                      className="input mono"
                      value={remoteIp}
                      onChange={(e) => setRemoteIp(e.target.value)}
                      placeholder="5.6.7.8 (blank = Listener-Only)"
                    />
                    <span className="field-hint">
                      Leave blank on Iran for Listener-Only mode (Kharej connects inbound) if outbound connections stall.
                    </span>
                  </div>
                </div>

                <div className="grid grid-3">
                  <div className="field">
                    <label className="field-label">Transport Protocol</label>
                    <select className="select" value={etProtocol} onChange={(e) => setEtProtocol(e.target.value)}>
                      <option value="tcp">TCP</option>
                      <option value="udp">UDP</option>
                      <option value="ws">WebSocket (WS)</option>
                      <option value="wss">WebSocket TLS (WSS)</option>
                      <option value="wg">WireGuard (WG)</option>
                    </select>
                  </div>
                  <div className="field">
                    <label className="field-label">Mesh Port</label>
                    <input className="input mono" type="number" min={1} max={65535} value={etPort} onChange={(e) => setEtPort(Number(e.target.value))} required />
                  </div>
                  <div className="field">
                    <label className="field-label">Remote Forward IP</label>
                    <input className="input mono" value={remoteForwardIp} onChange={(e) => setRemoteForwardIp(e.target.value)} required />
                  </div>
                </div>

                <div className="grid grid-3">
                  <div className="field">
                    <label className="field-label">Network Secret</label>
                    <div style={{ position: "relative" }}>
                      <input
                        className="input mono"
                        type={showSecret ? "text" : "password"}
                        style={{ paddingInlineEnd: 38 }}
                        value={etSecret}
                        onChange={(e) => setEtSecret(e.target.value)}
                        required
                      />
                      <button
                        type="button"
                        className="btn btn-icon btn-sm"
                        onClick={() => setShowSecret(!showSecret)}
                        aria-label="Toggle secret visibility"
                        style={{ position: "absolute", insetInlineEnd: 4, top: 4, width: 30, height: 30, border: "none", background: "transparent" }}
                      >
                        {showSecret ? <EyeOff size={14} /> : <Eye size={14} />}
                      </button>
                    </div>
                  </div>
                  <div className="field">
                    <label className="field-label">Hostname</label>
                    <input className="input mono" value={etHostname} onChange={(e) => setEtHostname(e.target.value)} required />
                  </div>
                  <div className="field">
                    <label className="field-label">Custom MTU (optional)</label>
                    <input className="input mono" type="number" min={576} max={9000} value={etMtu} onChange={(e) => setEtMtu(e.target.value)} placeholder="Auto" />
                  </div>
                </div>

                <div className="accordion-card">
                  <button
                    type="button"
                    className="accordion-trigger"
                    aria-expanded={advancedOpen}
                    onClick={() => setAdvancedOpen((v) => !v)}
                  >
                    <span style={{ display: "inline-flex", alignItems: "center", gap: 8 }}>
                      <SlidersHorizontal size={14} />
                      <span>{t.advancedOptions}</span>
                    </span>
                    <ChevronDown size={15} className={`accordion-chevron ${advancedOpen ? "open" : ""}`} />
                  </button>
                  <div className={`collapse-panel ${advancedOpen ? "open" : ""}`}>
                    <div className="collapse-inner">
                      <div style={{ display: "flex", flexDirection: "column", gap: 12, paddingTop: 10 }}>
                        <div className="grid grid-2">
                          <div className="field">
                            <label className="field-label">Backup Peers (comma-separated)</label>
                            <input className="input mono" value={etBackupPeers} onChange={(e) => setEtBackupPeers(e.target.value)} placeholder="1.2.3.4, wss://relay.site:2070" />
                          </div>
                          <div className="field">
                            <label className="field-label">Relay / External Node (-e)</label>
                            <input className="input mono" value={etExternalNode} onChange={(e) => setEtExternalNode(e.target.value)} placeholder="tcp://public.easytier.top:11010" />
                          </div>
                        </div>

                        <div className="grid grid-2">
                          <label className="checkbox-row">
                            <input type="checkbox" checked={etDisableEnc} onChange={(e) => setEtDisableEnc(e.target.checked)} />
                            <span>Disable Encryption (-u)</span>
                          </label>
                          <label className="checkbox-row">
                            <input type="checkbox" checked={etLatencyFirst} onChange={(e) => setEtLatencyFirst(e.target.checked)} />
                            <span>Latency-First Routing</span>
                          </label>
                        </div>
                      </div>
                    </div>
                  </div>
                </div>
              </>
            )}
          </div>

          <div className={`collapse-panel ${conflictMsg ? "open" : ""}`}>
            <div className="collapse-inner">
              {conflictMsg && (
                <div className="pill pill-warning" style={{ height: "auto", padding: "10px 12px", borderRadius: 12, whiteSpace: "normal", flexDirection: "column", alignItems: "flex-start", gap: 6 }}>
                  <div style={{ display: "flex", alignItems: "center", gap: 6 }}>
                    <AlertTriangle size={15} />
                    <span>{t.routeWarning}: {conflictMsg}</span>
                  </div>
                  {freeSubnets.length > 0 && activeMode !== "paqet" && (
                    <div style={{ display: "flex", flexWrap: "wrap", gap: 6, alignItems: "center" }}>
                      <span style={{ fontSize: 11.5 }}>{t.suggestedSubnets}</span>
                      {freeSubnets.map((sub) => (
                        <button
                          key={sub}
                          type="button"
                          className="btn btn-sm mono"
                          onClick={() => {
                            const base = sub.split("/")[0].split(".");
                            const ip1 = `${base[0]}.${base[1]}.${base[2]}.${Number(base[3]) + 1}`;
                            const ip2 = `${base[0]}.${base[1]}.${base[2]}.${Number(base[3]) + 2}`;
                            if (activeMode === "l2tpv3") {
                              setInterfaceIp(`${ip1}/30`);
                              setRemoteForwardIp(ip2);
                            } else {
                              setLocalIp(ip1);
                              setRemoteForwardIp(ip2);
                            }
                            setConflictMsg(null);
                          }}
                        >
                          {sub}
                        </button>
                      ))}
                    </div>
                  )}
                </div>
              )}
            </div>
          </div>

          <div style={{ display: "flex", justifyContent: "flex-end", gap: 10, marginTop: 6 }}>
            <button type="button" className="btn" onClick={onClose}>
              {t.cancel}
            </button>
            <button type="submit" className="btn btn-primary" disabled={submitting}>
              {submitting ? "..." : isEdit ? t.update : t.create}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
};
