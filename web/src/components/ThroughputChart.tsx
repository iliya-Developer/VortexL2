import React, { useState } from "react";

export interface TrafficPoint {
  time: string;
  rxMbps: number;
  txMbps: number;
}

interface Props {
  points: TrafficPoint[];
}

function buildSmoothPath(coords: Array<{ x: number; y: number }>): string {
  if (coords.length === 0) return "";
  if (coords.length === 1) return `M ${coords[0].x.toFixed(1)} ${coords[0].y.toFixed(1)}`;
  let d = `M ${coords[0].x.toFixed(1)} ${coords[0].y.toFixed(1)}`;
  for (let i = 0; i < coords.length - 1; i++) {
    const p0 = coords[i];
    const p1 = coords[i + 1];
    const cx = ((p0.x + p1.x) / 2).toFixed(1);
    d += ` C ${cx} ${p0.y.toFixed(1)}, ${cx} ${p1.y.toFixed(1)}, ${p1.x.toFixed(1)} ${p1.y.toFixed(1)}`;
  }
  return d;
}

export const ThroughputChart: React.FC<Props> = ({ points }) => {
  const [hoverIdx, setHoverIdx] = useState<number | null>(null);

  const W = 720;
  const H = 220;
  const padL = 52;
  const padR = 18;
  const padT = 18;
  const padB = 28;
  const plotW = W - padL - padR;
  const plotH = H - padT - padB;

  const rawMax = points.reduce((m, p) => Math.max(m, p.rxMbps, p.txMbps), 0);
  const yMax = rawMax <= 1 ? 1 : rawMax <= 4 ? 4 : Math.ceil((rawMax * 1.25) / 4) * 4;
  const ticks = [0, yMax * 0.25, yMax * 0.5, yMax * 0.75, yMax];

  const toY = (val: number) => padT + plotH - (Math.min(val, yMax) / yMax) * plotH;
  const toX = (idx: number, total: number) =>
    total <= 1 ? padL + plotW / 2 : padL + (idx / (total - 1)) * plotW;

  const rxCoords = points.map((p, i) => ({ x: toX(i, points.length), y: toY(p.rxMbps) }));
  const txCoords = points.map((p, i) => ({ x: toX(i, points.length), y: toY(p.txMbps) }));

  const rxLine = buildSmoothPath(rxCoords);
  const txLine = buildSmoothPath(txCoords);

  const buildArea = (coords: Array<{ x: number; y: number }>, line: string) => {
    if (coords.length < 2) return "";
    const baseY = (padT + plotH).toFixed(1);
    return `${line} L ${coords[coords.length - 1].x.toFixed(1)} ${baseY} L ${coords[0].x.toFixed(1)} ${baseY} Z`;
  };

  const xLabelIndices: number[] = [];
  const seenLabels = new Set<string>();
  if (points.length === 1) {
    xLabelIndices.push(0);
  } else if (points.length > 1) {
    const step = Math.max(1, Math.floor((points.length - 1) / 4));
    for (let i = 0; i < points.length; i += step) {
      if (!seenLabels.has(points[i].time)) {
        seenLabels.add(points[i].time);
        xLabelIndices.push(i);
      }
    }
    const lastIdx = points.length - 1;
    if (!seenLabels.has(points[lastIdx].time)) {
      xLabelIndices.push(lastIdx);
    }
  }

  const activePoint = hoverIdx !== null && points[hoverIdx] ? points[hoverIdx] : null;
  const activeX = hoverIdx !== null && points[hoverIdx] ? toX(hoverIdx, points.length) : 0;

  return (
    <div className="chart-box" onMouseLeave={() => setHoverIdx(null)}>
      <svg viewBox={`0 0 ${W} ${H}`} role="img" aria-label="Real-time RX and TX throughput chart">
        <defs>
          <linearGradient id="rxFade" x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stopColor="#34d399" stopOpacity="0.28" />
            <stop offset="100%" stopColor="#34d399" stopOpacity="0.0" />
          </linearGradient>
          <linearGradient id="txFade" x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stopColor="#22d3ee" stopOpacity="0.24" />
            <stop offset="100%" stopColor="#22d3ee" stopOpacity="0.0" />
          </linearGradient>
        </defs>

        {ticks.map((t, idx) => {
          const y = toY(t);
          const label = yMax <= 1 ? t.toFixed(2) : Number.isInteger(t) ? t.toString() : t.toFixed(1);
          return (
            <g key={idx}>
              <line
                x1={padL}
                y1={y}
                x2={W - padR}
                y2={y}
                stroke={idx === 0 ? "rgba(148, 163, 184, 0.28)" : "rgba(148, 163, 184, 0.10)"}
                strokeWidth={idx === 0 ? 1.4 : 1}
              />
              <text
                x={padL - 8}
                y={y + 4}
                textAnchor="end"
                fill="#94a3b8"
                fontSize="11"
                fontFamily="JetBrains Mono, monospace"
              >
                {label}
              </text>
            </g>
          );
        })}

        {points.length >= 2 && (
          <>
            <path d={buildArea(rxCoords, rxLine)} fill="url(#rxFade)" />
            <path d={buildArea(txCoords, txLine)} fill="url(#txFade)" />
            <path
              d={rxLine}
              fill="none"
              stroke="#34d399"
              strokeWidth="2.4"
              style={{ filter: "drop-shadow(0 0 6px rgba(52, 211, 153, 0.45))" }}
            />
            <path
              d={txLine}
              fill="none"
              stroke="#22d3ee"
              strokeWidth="2.4"
              style={{ filter: "drop-shadow(0 0 6px rgba(34, 211, 238, 0.45))" }}
            />
          </>
        )}

        {points.length === 1 && (
          <g>
            <circle cx={toX(0, 1)} cy={toY(points[0].txMbps)} r="6" fill="none" stroke="#22d3ee" strokeWidth="2" />
            <circle cx={toX(0, 1)} cy={toY(points[0].rxMbps)} r="3.5" fill="#34d399" />
          </g>
        )}

        {/* Hover crosshair & tooltip */}
        {activePoint && hoverIdx !== null && (
          <g>
            <line
              x1={activeX}
              y1={padT}
              x2={activeX}
              y2={padT + plotH}
              stroke="rgba(192, 132, 252, 0.45)"
              strokeDasharray="3 3"
            />
            <circle cx={activeX} cy={toY(activePoint.rxMbps)} r="4.5" fill="#34d399" stroke="#090812" strokeWidth="1.5" />
            <circle cx={activeX} cy={toY(activePoint.txMbps)} r="4.5" fill="#22d3ee" stroke="#090812" strokeWidth="1.5" />
            <g transform={`translate(${Math.min(W - 168, Math.max(padL + 6, activeX - 76))}, ${padT + 4})`}>
              <rect
                width="156"
                height="44"
                rx="10"
                fill="rgba(12, 10, 24, 0.92)"
                stroke="rgba(192, 132, 252, 0.35)"
              />
              <text x="10" y="16" fill="#cbd5e1" fontSize="10.5" fontFamily="JetBrains Mono, monospace">
                {activePoint.time}
              </text>
              <text x="10" y="33" fill="#34d399" fontSize="11" fontWeight="600" fontFamily="JetBrains Mono, monospace">
                ↓{activePoint.rxMbps.toFixed(1)}
              </text>
              <text x="82" y="33" fill="#22d3ee" fontSize="11" fontWeight="600" fontFamily="JetBrains Mono, monospace">
                ↑{activePoint.txMbps.toFixed(1)} Mbps
              </text>
            </g>
          </g>
        )}

        {/* Invisible hover hit columns */}
        {points.map((_, idx) => {
          const colW = points.length <= 1 ? plotW : plotW / points.length;
          const x = toX(idx, points.length) - colW / 2;
          return (
            <rect
              key={idx}
              x={Math.max(padL, x)}
              y={padT}
              width={colW}
              height={plotH}
              fill="transparent"
              onMouseEnter={() => setHoverIdx(idx)}
            />
          );
        })}

        {xLabelIndices.map((idx) => (
          <text
            key={idx}
            x={toX(idx, points.length)}
            y={H - 6}
            textAnchor={idx === 0 && xLabelIndices.length > 1 ? "start" : idx === points.length - 1 && xLabelIndices.length > 1 ? "end" : "middle"}
            fill="#94a3b8"
            fontSize="11"
            fontFamily="JetBrains Mono, monospace"
          >
            {points[idx].time}
          </text>
        ))}
      </svg>
    </div>
  );
};
