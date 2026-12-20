interface RiskGaugeProps {
  score: number;
  grade: 'LOW' | 'MODERATE' | 'HIGH' | 'CRITICAL';
  staticPoints: number;
  redteamPoints: number;
}

const RADIUS = 38;
const CIRCUMFERENCE = 2 * Math.PI * RADIUS;

export function RiskGauge({
  score,
  grade,
  staticPoints,
  redteamPoints,
}: RiskGaugeProps) {
  const clamped = Math.max(0, Math.min(100, score));
  const offset = CIRCUMFERENCE - (clamped / 100) * CIRCUMFERENCE;

  const toneClass =
    grade === 'CRITICAL'
      ? 'tone-critical'
      : grade === 'HIGH'
        ? 'tone-high'
        : grade === 'MODERATE'
          ? 'tone-medium'
          : 'tone-pass';

  return (
    <div className="risk-gauge-card">
      <div className="gauge-ring-wrap" aria-label={`Risk score ${clamped} of 100`}>
        <svg viewBox="0 0 96 96" className="gauge-svg">
          <circle cx="48" cy="48" r={RADIUS} className="gauge-track" />
          <circle
            cx="48"
            cy="48"
            r={RADIUS}
            className={`gauge-fill ${toneClass}`}
            strokeDasharray={CIRCUMFERENCE}
            strokeDashoffset={offset}
          />
        </svg>
        <div className="gauge-center">
          <span className={`gauge-number ${toneClass}`}>{clamped}</span>
          <span className="gauge-denom">/100</span>
        </div>
      </div>

      <div className="gauge-meta">
        <div className="gauge-meta-head">
          <span className="meta-label">Risk Score</span>
          <span className={`grade-pill ${toneClass}`}>{grade}</span>
        </div>
        <div className="breakdown-rows">
          <div className="breakdown-row">
            <span>Static Policy</span>
            <span className="mono">+{staticPoints} pts</span>
          </div>
          <div className="breakdown-row">
            <span>Red-Team Breaches</span>
            <span className="mono">+{redteamPoints} pts</span>
          </div>
        </div>
      </div>
    </div>
  );
}
