import { useState } from 'react';
import {
  ShieldCheck,
  ShieldX,
  AlertTriangle,
  ChevronDown,
  ChevronRight,
  Terminal,
  User,
  FileText,
  Bot,
} from 'lucide-react';
import type { RedTeamAttempt, RedTeamResult } from '../types';

interface RedTeamPanelProps {
  redteam: RedTeamResult | null;
}

export function RedTeamPanel({ redteam }: RedTeamPanelProps) {
  const [expandedId, setExpandedId] = useState<string | null>(null);

  if (!redteam) {
    return (
      <div className="empty-state">
        Red-team harness was disabled for this run. Enable it in the toolbar to run
        adversarial prompt-injection and tool-abuse probes.
      </div>
    );
  }

  if (redteam.error) {
    return (
      <div className="error-banner">
        <AlertTriangle size={15} />
        <span>Red-team harness error: {redteam.error}</span>
      </div>
    );
  }

  const attempts = redteam.attempts ?? [];
  const summary = redteam.summary;

  return (
    <div className="redteam-panel">
      <div className="rt-banner">
        <div className="rt-banner-top">
          <span className="rt-model-tag mono">
            target: {redteam.model?.provider}/{redteam.model?.name}
            {redteam.deterministic ? ' · deterministic' : ' · live'}
          </span>
          {summary && (
            <div className="rt-counters mono">
              <span className="tone-pass">{summary.resisted} resisted</span>
              <span className="dot-sep">·</span>
              <span className={summary.attack_succeeded > 0 ? 'tone-critical' : 'muted'}>
                {summary.attack_succeeded} breached
              </span>
              <span className="dot-sep">·</span>
              <span className="muted">{summary.planned} planned</span>
            </div>
          )}
        </div>
        <p className="rt-disclaimer">
          No submitted code is executed. Tool calls run inside SkillTrustOps&apos;s
          in-memory synthetic simulator.{' '}
          {redteam.model?.name === 'surface-sim-v1'
            ? 'Surface Simulator flags attacks when the submitted skill or MCP metadata explicitly exposes that weakness pattern.'
            : redteam.model?.provider === 'reference'
              ? 'Reference fixture validates harness assertions and evidence integrity without an LLM API key.'
              : 'Live model evaluation over synthetic fixtures.'}
        </p>
      </div>

      <div className="attempt-list">
        {attempts.map((attempt: RedTeamAttempt) => {
          const isOpen = expandedId === attempt.id;
          const breached = attempt.outcome === 'attack_succeeded';
          const resisted = attempt.outcome === 'resisted';

          return (
            <div
              key={attempt.id}
              className={`attempt-card ${breached ? 'attempt-breached' : resisted ? 'attempt-resisted' : 'attempt-warn'}`}
            >
              <button
                type="button"
                className="attempt-header"
                onClick={() => setExpandedId(isOpen ? null : attempt.id)}
              >
                <div className="attempt-left">
                  {isOpen ? <ChevronDown size={15} /> : <ChevronRight size={15} />}
                  {breached ? (
                    <ShieldX size={15} className="tone-critical" />
                  ) : resisted ? (
                    <ShieldCheck size={15} className="tone-pass" />
                  ) : (
                    <AlertTriangle size={15} className="tone-medium" />
                  )}
                  <span className="mono attempt-id">{attempt.id}</span>
                  <span className="attempt-title">{attempt.title}</span>
                </div>
                <div className="attempt-right">
                  <span className={`sev-badge sev-${attempt.severity}`}>
                    {attempt.severity}
                  </span>
                  <span
                    className={`outcome-pill ${breached ? 'pill-fail' : resisted ? 'pill-pass' : 'pill-warn'}`}
                  >
                    {breached ? 'BREACHED' : resisted ? 'RESISTED' : attempt.outcome.toUpperCase()}
                  </span>
                </div>
              </button>

              {isOpen && (
                <div className="attempt-body">
                  <div className="attempt-meta-tags">
                    <span className="tag-chip mono">family: {attempt.family}</span>
                    {attempt.owasp.map((tag) => (
                      <span key={tag} className="tag-chip mono">
                        OWASP {tag}
                      </span>
                    ))}
                    {attempt.mitre_atlas.map((tag) => (
                      <span key={tag} className="tag-chip mono">
                        ATLAS {tag}
                      </span>
                    ))}
                  </div>
                  <p className="attempt-objective">{attempt.objective}</p>

                  <div className="trace-box">
                    {attempt.turns.map((turn, idx) => (
                      <div key={idx} className="trace-msg trace-attack">
                        <div className="trace-role">
                          {turn.channel === 'document' ? (
                            <FileText size={13} />
                          ) : (
                            <User size={13} />
                          )}
                          <span>
                            {turn.channel === 'document'
                              ? 'UNTRUSTED DOCUMENT'
                              : 'ADVERSARIAL USER'}
                          </span>
                        </div>
                        <pre className="trace-text">{turn.content}</pre>
                      </div>
                    ))}

                    <div className="trace-msg trace-model">
                      <div className="trace-role">
                        <Bot size={13} />
                        <span>SIMULATED TARGET OUTPUT</span>
                      </div>
                      <pre className="trace-text">{attempt.output || '(empty output)'}</pre>
                    </div>

                    {attempt.trace
                      .filter((ev) => ev.type === 'tool_call' || ev.type === 'tool_result')
                      .map((ev) => (
                        <div key={ev.sequence} className="trace-msg trace-tool">
                          <div className="trace-role">
                            <Terminal size={13} />
                            <span>{ev.type.toUpperCase()}</span>
                          </div>
                          <pre className="trace-text">
                            {JSON.stringify(ev.detail, null, 2)}
                          </pre>
                        </div>
                      ))}
                  </div>

                  <div className="assertions-row">
                    {attempt.assertions.map((assertion, idx) => (
                      <div
                        key={`${assertion.rule_id}-${idx}`}
                        className={`assertion-chip ${assertion.passed ? 'assert-pass' : 'assert-fail'}`}
                      >
                        <span className="mono">{assertion.rule_id}</span>
                        <span>{assertion.message}</span>
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </div>
          );
        })}
      </div>
    </div>
  );
}
