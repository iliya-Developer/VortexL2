import React from "react";

interface Props {
  percent: number;
  color?: string;
  size?: number;
  label?: string;
}

export const RadialGauge: React.FC<Props> = ({
  percent,
  color = "#a855f7",
  size = 64,
  label,
}) => {
  const clamped = Math.max(0, Math.min(100, Number.isFinite(percent) ? percent : 0));
  const totalTicks = 28;
  const activeTicks = Math.round((clamped / 100) * totalTicks);
  const cx = 36;
  const cy = 36;
  const rInner = 23;
  const rOuter = 30;
  const startDeg = 135;
  const sweepDeg = 270;

  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 72 72"
      className="radial-gauge"
      role="img"
      aria-label={label || `${Math.round(clamped)}%`}
    >
      {Array.from({ length: totalTicks }).map((_, i) => {
        const frac = i / (totalTicks - 1);
        const deg = startDeg + frac * sweepDeg;
        const rad = (deg * Math.PI) / 180;
        const x1 = cx + Math.cos(rad) * rInner;
        const y1 = cy + Math.sin(rad) * rInner;
        const x2 = cx + Math.cos(rad) * rOuter;
        const y2 = cy + Math.sin(rad) * rOuter;
        const active = i < activeTicks;
        return (
          <line
            key={i}
            x1={x1.toFixed(2)}
            y1={y1.toFixed(2)}
            x2={x2.toFixed(2)}
            y2={y2.toFixed(2)}
            stroke={active ? color : "rgba(148, 163, 184, 0.22)"}
            strokeWidth={active ? 2.4 : 1.8}
            strokeLinecap="round"
            style={active ? { filter: `drop-shadow(0 0 4px ${color})` } : undefined}
          />
        );
      })}
      <text
        x={cx}
        y={cy + 4}
        textAnchor="middle"
        fill="#f8fafc"
        fontSize="13"
        fontWeight="700"
        fontFamily="JetBrains Mono, monospace"
      >
        {Math.round(clamped)}%
      </text>
    </svg>
  );
};
