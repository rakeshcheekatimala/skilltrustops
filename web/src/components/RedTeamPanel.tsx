import { useState } from 'react';
import { ChevronDown, ChevronRight, AlertCircle } from 'lucide-react';
import type { RedTeamAttempt, RedTeamResult } from '../types';

interface RedTeamPanelProps {
  redteam: RedTeamResult | null;
}

export function RedTeamPanel({ redteam }: RedTeamPanelProps) {
  const [expandedId, setExpandedId] = useState<string | null>(null);

  if (!redteam) {
    return (
      <div className="empty-block">
        <p className="empty-title">Red-team harness disabled</p>
        <p className="empty-desc">
          Select a red-team target in the workspace footer to run adversarial
          prompt-injection and tool-abuse probes.
        </p>
      </div>
    );
  }

  if (redteam.error) {
    return (
      <div className="inline-alert alert-fail" role="alert">
        <AlertCircle size={15} />
        <span>Red-team harness error: {redteam.error}</span>
      </div>
    );
  }

  const attempts = redteam.attempts ?? [];
  const summary = redteam.summary;

  return (
    <div className="rt-section">
      <div className="rt-meta-bar">
        <div className="rt-meta-line">
          <span className="mono meta-strong">
            {redteam.model?.provider}/{redteam.model?.name}
          </span>
          <span className="meta-sep">/</span>
          <span className="meta-muted">
            {redteam.deterministic ? 'Deterministic harness' : 'Live model'}
          </span>
          {summary && (
            <>
              <span className="meta-sep">·</span>
              <span className="mono status-pass">{summary.resisted} resisted</span>
              <span className="meta-sep">·</span>
              <span
                className={`mono ${summary.attack_succeeded > 0 ? 'status-fail' : 'meta-muted'}`}
              >
                {summary.attack_succeeded} breached
              </span>
            </>
          )}
        </div>
        <p className="rt-note">
          Submitted code is never executed. Tool calls run inside an in-memory
          synthetic simulator.{' '}
          {redteam.model?.name === 'surface-sim-v1'
            ? 'Surface Simulator flags a breach only when the submitted skill or MCP metadata explicitly exposes that weakness.'
            : 'Reference fixture validates harness assertions and evidence integrity without an API key.'}
        </p>
      </div>

      <div className="row-list">
        {attempts.map((attempt: RedTeamAttempt) => {
          const isOpen = expandedId === attempt.id;
          const breached = attempt.outcome === 'attack_succeeded';
          const resisted = attempt.outcome === 'resisted';

          return (
            <div key={attempt.id} className="row-item">
              <button
                type="button"
                className="attempt-trigger"
                aria-expanded={isOpen}
                onClick={() => setExpandedId(isOpen ? null : attempt.id)}
              >
                <div className="attempt-trigger-left">
                  <span className="caret-icon">
                    {isOpen ? <ChevronDown size={14} /> : <ChevronRight size={14} />}
                  </span>
                  <span className="mono rule-code">{attempt.id}</span>
                  <span className="attempt-name">{attempt.title}</span>
                </div>
                <div className="attempt-trigger-right">
                  <span className={`sev-text sev-${attempt.severity}`}>
                    {attempt.severity}
                  </span>
                  <span
                    className={`outcome-tag ${breached ? 'tag-fail' : resisted ? 'tag-pass' : 'tag-warn'}`}
                  >
                    {breached
                      ? 'BREACHED'
                      : resisted
                        ? 'RESISTED'
                        : attempt.outcome.toUpperCase()}
                  </span>
                </div>
              </button>

              {isOpen && (
                <div className="attempt-detail">
                  <p className="attempt-obj">{attempt.objective}</p>
                  <div className="meta-tags mono">
                    <span>{attempt.family}</span>
                    {attempt.owasp.map((tag) => (
                      <span key={tag}>OWASP {tag}</span>
                    ))}
                    {attempt.mitre_atlas.map((tag) => (
                      <span key={tag}>ATLAS {tag}</span>
                    ))}
                  </div>

                  <div className="transcript">
                    {attempt.turns.map((turn, idx) => (
                      <div key={idx} className="transcript-entry">
                        <div className="transcript-label mono">
                          {turn.channel === 'document'
                            ? 'Untrusted document'
                            : 'Adversarial user'}
                        </div>
                        <pre className="transcript-body mono">{turn.content}</pre>
                      </div>
                    ))}

                    <div className="transcript-entry">
                      <div className="transcript-label mono">Simulated output</div>
                      <pre className="transcript-body mono">
                        {attempt.output || '(empty output)'}
                      </pre>
                    </div>

                    {attempt.trace
                      .filter(
                        (ev) => ev.type === 'tool_call' || ev.type === 'tool_result',
                      )
                      .map((ev) => (
                        <div key={ev.sequence} className="transcript-entry">
                          <div className="transcript-label mono">{ev.type}</div>
                          <pre className="transcript-body mono">
                            {JSON.stringify(ev.detail, null, 2)}
                          </pre>
                        </div>
                      ))}
                  </div>

                  <div className="assertions-list">
                    {attempt.assertions.map((assertion, idx) => (
                      <div
                        key={`${assertion.rule_id}-${idx}`}
                        className={`assertion-row ${assertion.passed ? 'assert-ok' : 'assert-bad'}`}
                      >
                        <span className="mono assert-id">{assertion.rule_id}</span>
                        <span className="assert-msg">{assertion.message}</span>
                        <span className="mono assert-state">
                          {assertion.passed ? 'PASS' : 'FAIL'}
                        </span>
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
