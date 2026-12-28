import React, { useEffect, useState } from "react";
import { AlertTriangle, ChevronDown, Eye, EyeOff, SlidersHorizontal, X } from "lucide-react";
import { apiFetch } from "../api";
import { t } from "../i18n";

export interface TunnelPrefill {
  mode: "l2tpv3" | "easytier";
  remote_ip: string;
  encap_type?: "ip" | "udp";
  et_protocol?: string;
}

interface Props {
  open: boolean;
  mode: "l2tpv3" | "easytier";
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
  const [selectedMode, setSelectedMode] = useState<"l2tpv3" | "easytier">(mode);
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
    targetMode: "l2tpv3" | "easytier" = activeMode,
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
                className="seg-control seg-2"
                role="group"
                aria-label={t.engineLabel}
                style={{ "--seg-idx": selectedMode === "l2tpv3" ? 0 : 1 } as React.CSSProperties}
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
                  {freeSubnets.length > 0 && (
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
