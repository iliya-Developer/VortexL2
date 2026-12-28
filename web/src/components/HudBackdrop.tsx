import React from "react";

export const HudBackdrop: React.FC = () => {
  return (
    <div className="hud-backdrop" aria-hidden="true">
      <div className="hud-orb hud-orb-violet" />
      <div className="hud-orb hud-orb-orchid" />
      <div className="hud-orb hud-orb-cyan" />
      <svg className="hud-mesh" viewBox="0 0 1440 900" preserveAspectRatio="xMidYMid slice">
        <defs>
          <radialGradient id="nodeGlow" cx="50%" cy="50%" r="50%">
            <stop offset="0%" stopColor="#c084fc" stopOpacity="0.85" />
            <stop offset="100%" stopColor="#8b5cf6" stopOpacity="0" />
          </radialGradient>
        </defs>
        <g stroke="rgba(167, 139, 250, 0.11)" strokeWidth="1" fill="none">
          <path d="M80 140 L260 90 L430 210 L210 310 Z" />
          <path d="M260 90 L540 60 L690 180 L430 210" />
          <path d="M690 180 L960 110 L1180 220 L910 340 Z" />
          <path d="M1180 220 L1380 140 L1340 390 L1120 460" />
          <path d="M120 560 L340 470 L520 640 L280 760 Z" />
          <path d="M520 640 L780 540 L980 710 L710 830 Z" />
          <path d="M980 710 L1240 610 L1390 790 L1110 860 Z" />
          <path d="M430 210 L340 470" />
          <path d="M910 340 L780 540" />
          <path d="M1120 460 L1240 610" />
        </g>
        <g>
          {[
            [80, 140],
            [260, 90],
            [430, 210],
            [540, 60],
            [690, 180],
            [960, 110],
            [1180, 220],
            [1380, 140],
            [910, 340],
            [1120, 460],
            [120, 560],
            [340, 470],
            [520, 640],
            [780, 540],
            [980, 710],
            [1240, 610],
            [1390, 790],
          ].map(([cx, cy], idx) => (
            <g key={idx}>
              <circle cx={cx} cy={cy} r="7" fill="url(#nodeGlow)" />
              <circle cx={cx} cy={cy} r="2" fill="#e9d5ff" fillOpacity="0.55" />
            </g>
          ))}
        </g>
      </svg>
    </div>
  );
};
