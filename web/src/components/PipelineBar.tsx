import { CheckCircle2, AlertTriangle, XCircle, Loader2, ShieldAlert } from 'lucide-react';
import type { StageCheckSummary } from '../types';

interface PipelineBarProps {
  checks: StageCheckSummary[];
  totalMs: number | null;
  loading: boolean;
}

const LABELS: Record<string, string> = {
  lint: 'Lint Contract',
  security: 'Security & AST',
  privacy: 'Privacy & PII',
  mcp_security: 'MCP Poisoning',
  redteam: 'Red-Team',
};

export function PipelineBar({ checks, totalMs, loading }: PipelineBarProps) {
  const stages: StageCheckSummary[] =
    checks.length > 0
      ? checks
      : [
          { name: 'lint', status: 'passed', duration_ms: 0, finding_count: 0, error: null },
          { name: 'security', status: 'passed', duration_ms: 0, finding_count: 0, error: null },
          { name: 'privacy', status: 'passed', duration_ms: 0, finding_count: 0, error: null },
          { name: 'redteam', status: 'passed', duration_ms: 0, finding_count: 0, error: null },
        ];

  return (
    <div className="pipeline-strip" aria-live="polite">
      <div className="pipeline-stages">
        {stages.map((stage) => {
          const isFailed = stage.status === 'failed';
          const isError = stage.status === 'error';
          const isInconclusive = stage.status === 'inconclusive';
          const cls = loading
            ? 'stage-pill stage-running'
            : isError
              ? 'stage-pill stage-error'
              : isFailed
                ? 'stage-pill stage-fail'
                : isInconclusive
                  ? 'stage-pill stage-warn'
                  : 'stage-pill stage-pass';

          return (
            <div key={stage.name} className={cls}>
              {loading ? (
                <Loader2 size={13} className="spin" />
              ) : isError ? (
                <ShieldAlert size={13} />
              ) : isFailed ? (
                <XCircle size={13} />
              ) : isInconclusive ? (
                <AlertTriangle size={13} />
              ) : (
                <CheckCircle2 size={13} />
              )}
              <span className="stage-name">{LABELS[stage.name] ?? stage.name}</span>
              <span className="stage-ms mono">
                {loading ? '…' : `${stage.duration_ms.toFixed(1)}ms`}
              </span>
            </div>
          );
        })}
      </div>
      <div className="pipeline-total mono">
        {loading ? 'Running…' : totalMs !== null ? `${totalMs.toFixed(1)} ms` : '—'}
      </div>
    </div>
  );
}
