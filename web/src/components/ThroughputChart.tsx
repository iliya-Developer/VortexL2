import React from "react";

export interface TrafficPoint {
  time: string;
  rxMbps: number;
  txMbps: number;
}

interface Props {
  points: TrafficPoint[];
}

export const ThroughputChart: React.FC<Props> = ({ points }) => {
  const W = 720;
  const H = 210;
  const padL = 54;
  const padR = 16;
  const padT = 16;
  const padB = 28;
  const plotW = W - padL - padR;
  const plotH = H - padT - padB;

  const rawMax = points.reduce((m, p) => Math.max(m, p.rxMbps, p.txMbps), 0);
  const yMax = rawMax <= 1 ? 1 : rawMax <= 4 ? 4 : Math.ceil(rawMax * 1.25);
  const ticks = [0, yMax * 0.25, yMax * 0.5, yMax * 0.75, yMax];

  const toY = (val: number) => padT + plotH - (Math.min(val, yMax) / yMax) * plotH;
  const toX = (idx: number, total: number) =>
    total <= 1 ? padL + plotW / 2 : padL + (idx / (total - 1)) * plotW;

  const buildPath = (key: "rxMbps" | "txMbps") =>
    points
      .map((p, i) => `${i === 0 ? "M" : "L"} ${toX(i, points.length).toFixed(1)} ${toY(p[key]).toFixed(1)}`)
      .join(" ");

  const buildArea = (key: "rxMbps" | "txMbps") => {
    if (points.length < 2) return "";
    const line = buildPath(key);
    const lastX = toX(points.length - 1, points.length).toFixed(1);
    const firstX = toX(0, points.length).toFixed(1);
    const baseY = (padT + plotH).toFixed(1);
    return `${line} L ${lastX} ${baseY} L ${firstX} ${baseY} Z`;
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

  return (
    <div className="chart-box">
      <svg viewBox={`0 0 ${W} ${H}`} role="img" aria-label="Real-time RX and TX throughput chart">
        <defs>
          <linearGradient id="rxFade" x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stopColor="#34d399" stopOpacity="0.22" />
            <stop offset="100%" stopColor="#34d399" stopOpacity="0.0" />
          </linearGradient>
          <linearGradient id="txFade" x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stopColor="#a855f7" stopOpacity="0.22" />
            <stop offset="100%" stopColor="#a855f7" stopOpacity="0.0" />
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
                stroke={idx === 0 ? "rgba(216, 180, 254, 0.30)" : "rgba(216, 180, 254, 0.11)"}
                strokeWidth={idx === 0 ? 1.5 : 1}
              />
              <text
                x={padL - 8}
                y={y + 4}
                textAnchor="end"
                fill="#b4a9d6"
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
            <path d={buildArea("rxMbps")} fill="url(#rxFade)" />
            <path d={buildArea("txMbps")} fill="url(#txFade)" />
            <path d={buildPath("rxMbps")} fill="none" stroke="#34d399" strokeWidth="2.2" />
            <path d={buildPath("txMbps")} fill="none" stroke="#a855f7" strokeWidth="2.2" />
          </>
        )}

        {points.length === 1 && (
          <g>
            <circle cx={toX(0, 1)} cy={toY(points[0].txMbps)} r="6" fill="none" stroke="#a855f7" strokeWidth="2" />
            <circle cx={toX(0, 1)} cy={toY(points[0].rxMbps)} r="3.5" fill="#34d399" />
          </g>
        )}

        {xLabelIndices.map((idx) => (
          <text
            key={idx}
            x={toX(idx, points.length)}
            y={H - 6}
            textAnchor={idx === 0 && xLabelIndices.length > 1 ? "start" : idx === points.length - 1 && xLabelIndices.length > 1 ? "end" : "middle"}
            fill="#b4a9d6"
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
