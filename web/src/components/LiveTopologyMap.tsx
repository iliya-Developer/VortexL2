import React from "react";
import { TunnelEngine, TunnelTelemetry } from "../api";

interface Props {
  tunnels: TunnelTelemetry[];
  hostname: string;
  publicIp: string | null;
  thisServerLabel: string;
  noTunnelsLabel: string;
  onSelectTunnel?: (name: string, type: TunnelEngine) => void;
}

export const LiveTopologyMap: React.FC<Props> = ({
  tunnels,
  hostname,
  publicIp,
  thisServerLabel,
  noTunnelsLabel,
  onSelectTunnel,
}) => {
  const W = 760;
  const H = Math.max(210, tunnels.length > 3 ? 60 * tunnels.length : 216);
  const hubX = 150;
  const hubY = H / 2 - 6;

  const count = tunnels.length;
  const peerPositions = tunnels.map((tun, idx) => {
    const y =
      count === 1
        ? H / 2
        : 36 + (idx / Math.max(1, count - 1)) * (H - 72);
    const x = count <= 2 ? 560 : idx % 2 === 0 ? 535 : 605;
    return { tun, x, y };
  });

  return (
    <div className="topology-wrap ltr-isolate">
      <svg viewBox={`0 0 ${W} ${H}`} role="img" aria-label="Live tunnel topology map">
        <defs>
          <radialGradient id="hubHalo" cx="50%" cy="50%" r="50%">
            <stop offset="0%" stopColor="#a855f7" stopOpacity="0.45" />
            <stop offset="65%" stopColor="#7c3aed" stopOpacity="0.12" />
            <stop offset="100%" stopColor="#7c3aed" stopOpacity="0" />
          </radialGradient>
          <linearGradient id="linkHealthy" x1="0%" y1="0%" x2="100%" y2="0%">
            <stop offset="0%" stopColor="#a855f7" />
            <stop offset="55%" stopColor="#22d3ee" />
            <stop offset="100%" stopColor="#34d399" />
          </linearGradient>
          <linearGradient id="linkWarn" x1="0%" y1="0%" x2="100%" y2="0%">
            <stop offset="0%" stopColor="#a855f7" />
            <stop offset="100%" stopColor="#fbbf24" />
          </linearGradient>
          <linearGradient id="linkDown" x1="0%" y1="0%" x2="100%" y2="0%">
            <stop offset="0%" stopColor="#64748b" />
            <stop offset="100%" stopColor="#fb7185" />
          </linearGradient>
        </defs>

        {/* Subtle orbital rings around local hub */}
        <ellipse
          cx={hubX}
          cy={hubY}
          rx="92"
          ry="74"
          fill="none"
          stroke="rgba(168, 85, 247, 0.18)"
          strokeDasharray="4 5"
        />
        <circle cx={hubX} cy={hubY} r="56" fill="url(#hubHalo)" />

        {/* Links to peers */}
        {peerPositions.map(({ tun, x, y }, idx) => {
          const startY = hubY + (idx - (count - 1) / 2) * 10;
          const startX = hubX + 22;
          const ctrlX = (startX + x) / 2;
          const ctrlY = y < hubY ? y - 18 : y > hubY ? y + 18 : hubY - 24;
          const pathD = `M ${startX} ${startY} Q ${ctrlX} ${ctrlY} ${x - 20} ${y}`;
          const strokeUrl = tun.reachable
            ? "url(#linkHealthy)"
            : tun.running
            ? "url(#linkWarn)"
            : "url(#linkDown)";
          const dotColor = tun.reachable ? "#34d399" : tun.running ? "#fbbf24" : "#fb7185";
          const midX = 0.25 * startX + 0.5 * ctrlX + 0.25 * (x - 20);
          const midY = 0.25 * startY + 0.5 * ctrlY + 0.25 * y;
          const typeTag =
            tun.type === "easytier" ? "ET" : tun.type === "paqet" ? "PQ" : "L2TP";

          return (
            <g
              key={tun.name}
              className="topo-node-group"
              style={{ cursor: onSelectTunnel ? "pointer" : "default" }}
              onClick={() => onSelectTunnel?.(tun.name, tun.type || "l2tpv3")}
            >
              <path
                className="topo-link"
                d={pathD}
                fill="none"
                stroke={strokeUrl}
                strokeWidth={tun.reachable ? 2.4 : 1.8}
                strokeDasharray={tun.running ? undefined : "5 5"}
                strokeOpacity={tun.running ? 0.9 : 0.55}
              />
              {tun.running && (
                <circle r="3.5" fill={dotColor} style={{ filter: `drop-shadow(0 0 6px ${dotColor})` }}>
                  <animateMotion dur={`${2.2 + (idx % 3) * 0.5}s`} repeatCount="indefinite" path={pathD} />
                </circle>
              )}

              {/* Midpoint telemetry pill */}
              <g transform={`translate(${midX}, ${midY})`}>
                <rect
                  x="-64"
                  y="-12"
                  width="128"
                  height="24"
                  rx="12"
                  fill="rgba(13, 11, 24, 0.92)"
                  stroke="rgba(196, 181, 253, 0.24)"
                />
                <text
                  x="0"
                  y="4"
                  textAnchor="middle"
                  fill="#e2e8f0"
                  fontSize="10.5"
                  fontFamily="JetBrains Mono, monospace"
                >
                  {tun.latency_ms !== null
                    ? `${tun.latency_ms.toFixed(1)}ms · ↓${tun.rx_mbps.toFixed(1)}M`
                    : tun.running
                    ? `↓${tun.rx_mbps.toFixed(1)} Mbps`
                    : "offline"}
                </text>
              </g>

              {/* Peer node */}
              <circle
                className="topo-peer-ring"
                cx={x}
                cy={y}
                r="18"
                fill={tun.reachable ? "rgba(16, 185, 129, 0.16)" : tun.running ? "rgba(245, 158, 11, 0.16)" : "rgba(244, 63, 94, 0.16)"}
                stroke={dotColor}
                strokeWidth="1.8"
              />
              <polygon
                points={`${x},${y - 6} ${x + 6},${y} ${x},${y + 6} ${x - 6},${y}`}
                fill={dotColor}
              />
              <text
                x={x + 26}
                y={y - 2}
                fill="#f8fafc"
                fontSize="12.5"
                fontWeight="700"
                fontFamily="Inter, sans-serif"
              >
                {tun.name}
              </text>
              <text
                x={x + 26}
                y={y + 13}
                fill="#94a3b8"
                fontSize="10.5"
                fontFamily="JetBrains Mono, monospace"
              >
                {typeTag} · {tun.remote_ip}
              </text>
            </g>
          );
        })}

        {/* Empty state hint */}
        {count === 0 && (
          <text
            x="460"
            y={hubY + 4}
            textAnchor="middle"
            fill="#94a3b8"
            fontSize="13"
            fontFamily="Inter, Vazirmatn, sans-serif"
          >
            {noTunnelsLabel}
          </text>
        )}

        {/* Central Hub Node */}
        <g>
          <circle
            cx={hubX}
            cy={hubY}
            r="24"
            fill="rgba(139, 92, 246, 0.24)"
            stroke="#c084fc"
            strokeWidth="2"
          />
          <polygon
            points={`${hubX},${hubY - 8} ${hubX + 8},${hubY} ${hubX},${hubY + 8} ${hubX - 8},${hubY}`}
            fill="#e9d5ff"
          />
          <text
            x={hubX}
            y={hubY + 42}
            textAnchor="middle"
            fill="#f8fafc"
            fontSize="12.5"
            fontWeight="700"
            fontFamily="Inter, Vazirmatn, sans-serif"
          >
            {thisServerLabel}
          </text>
          <text
            x={hubX}
            y={hubY + 57}
            textAnchor="middle"
            fill="#a78bfa"
            fontSize="10.5"
            fontFamily="JetBrains Mono, monospace"
          >
            {publicIp || hostname} · L2TPv3 + ET
          </text>
        </g>
      </svg>
    </div>
  );
};
