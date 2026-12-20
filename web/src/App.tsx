import { useCallback, useEffect, useRef, useState } from 'react';
import {
  Check,
  Copy,
  Download,
  FileCode2,
  FolderUp,
  GitBranch,
  Play,
  Plus,
  RefreshCw,
  Share2,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Star,
  Terminal,
  Trash2,
  Wrench,
} from 'lucide-react';
import { PipelineBar } from './components/PipelineBar';
import { RedTeamPanel } from './components/RedTeamPanel';
import { RiskGauge } from './components/RiskGauge';
import { PRESETS } from './presets';
import type {
  PolicyProfile,
  RedTeamTarget,
  SandboxFinding,
  SandboxPreset,
  ScanMode,
  ScanResponse,
  VirtualFile,
} from './types';
import { readDroppedTransfer } from './utils/dropFolder';

type OutputTab = 'overview' | 'redteam' | 'sarif' | 'ci';

const GITHUB_URL = 'https://github.com/rakeshcheekatimala/skilltrustops';

function encodeShareState(payload: {
  mode: ScanMode;
  files: VirtualFile[];
  mcpJson: string;
}): string {
  const json = JSON.stringify(payload);
  const bytes = new TextEncoder().encode(json);
  let binary = '';
  for (const b of bytes) binary += String.fromCharCode(b);
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

const MAX_SHARE_HASH_CHARS = 16_384;
const MAX_SHARED_FILES = 20;
const MAX_SHARED_FILE_CHARS = 32_768;

function decodeShareState(hash: string): {
  mode: ScanMode;
  files: VirtualFile[];
  mcpJson: string;
} | null {
  if (!hash.startsWith('#s=') || hash.length > MAX_SHARE_HASH_CHARS) return null;
  try {
    const b64 = hash.slice(3).replace(/-/g, '+').replace(/_/g, '/');
    const binary = atob(b64);
    const bytes = Uint8Array.from(binary, (c) => c.charCodeAt(0));
    const parsed = JSON.parse(new TextDecoder().decode(bytes)) as unknown;
    if (!parsed || typeof parsed !== 'object') return null;
    const obj = parsed as Record<string, unknown>;
    const safeFiles: VirtualFile[] = Array.isArray(obj.files)
      ? obj.files
          .slice(0, MAX_SHARED_FILES)
          .filter(
            (item): item is VirtualFile =>
              Boolean(item) &&
              typeof item === 'object' &&
              typeof (item as Record<string, unknown>).path === 'string' &&
              typeof (item as Record<string, unknown>).content === 'string' &&
              ((item as Record<string, unknown>).path as string).length <= 200 &&
              ((item as Record<string, unknown>).content as string).length <=
                MAX_SHARED_FILE_CHARS,
          )
      : [];
    const safeMcp =
      typeof obj.mcpJson === 'string' && obj.mcpJson.length <= MAX_SHARED_FILE_CHARS
        ? obj.mcpJson
        : '';
    if (obj.mode === 'mcp_definition' && safeMcp) {
      return { mode: 'mcp_definition', files: safeFiles, mcpJson: safeMcp };
    }
    if (obj.mode === 'skill_folder' && safeFiles.length > 0) {
      return { mode: 'skill_folder', files: safeFiles, mcpJson: safeMcp };
    }
  } catch {
    return null;
  }
  return null;
}

export function App() {
  const initialShared = decodeShareState(window.location.hash);
  const defaultPreset = PRESETS[0];

  const [mode, setMode] = useState<ScanMode>(initialShared?.mode ?? defaultPreset.mode);
  const [activePresetId, setActivePresetId] = useState<string | null>(
    initialShared ? null : defaultPreset.id,
  );
  const [files, setFiles] = useState<VirtualFile[]>(
    initialShared?.files.length
      ? initialShared.files
      : (PRESETS[1].files ?? [{ path: 'SKILL.md', content: '' }]),
  );
  const [activeFilePath, setActiveFilePath] = useState<string>(
    initialShared?.files[0]?.path ?? 'SKILL.md',
  );
  const [mcpJson, setMcpJson] = useState<string>(
    initialShared?.mcpJson ?? defaultPreset.mcp_json ?? '',
  );
  const [profile, setProfile] = useState<PolicyProfile>('recommended-v2');
  const [redteamTarget, setRedteamTarget] = useState<RedTeamTarget>('surface-sim');
  const [runRedteam, setRunRedteam] = useState<boolean>(true);

  const [result, setResult] = useState<ScanResponse | null>(null);
  const [loading, setLoading] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);
  const [outputTab, setOutputTab] = useState<OutputTab>('overview');
  const [dragging, setDragging] = useState<boolean>(false);
  const [newFilePrompt, setNewFilePrompt] = useState<boolean>(false);
  const [newFileName, setNewFileName] = useState<string>('scripts/check.sh');

  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [determinismStatus, setDeterminismStatus] = useState<
    'idle' | 'checking' | 'verified' | 'mismatch'
  >('idle');

  const abortRef = useRef<AbortController | null>(null);

  const executeScan = useCallback(
    async (overrides?: {
      mode?: ScanMode;
      files?: VirtualFile[];
      mcpJson?: string;
      profile?: PolicyProfile;
      runRedteam?: boolean;
      redteamTarget?: RedTeamTarget;
    }): Promise<ScanResponse | null> => {
      abortRef.current?.abort();
      const controller = new AbortController();
      abortRef.current = controller;

      const scanMode = overrides?.mode ?? mode;
      const scanFiles = overrides?.files ?? files;
      const scanMcp = overrides?.mcpJson ?? mcpJson;
      const scanProfile = overrides?.profile ?? profile;
      const scanRt = overrides?.runRedteam ?? runRedteam;
      const scanTarget = overrides?.redteamTarget ?? redteamTarget;

      setLoading(true);
      setError(null);
      setDeterminismStatus('idle');

      try {
        const res = await fetch('/api/scan', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          signal: controller.signal,
          body: JSON.stringify({
            mode: scanMode,
            files: scanMode === 'skill_folder' ? scanFiles : [],
            mcp_json: scanMode === 'mcp_definition' ? scanMcp : null,
            profile: scanProfile,
            run_redteam: scanRt,
            redteam_target: scanTarget,
          }),
        });
        const data = (await res.json()) as ScanResponse & { error?: string };
        if (!res.ok) {
          throw new Error(data.error || `Scan failed (HTTP ${res.status})`);
        }
        setResult(data);
        return data;
      } catch (err) {
        if ((err as Error).name === 'AbortError') return null;
        setError((err as Error).message || 'Unexpected sandbox error');
        return null;
      } finally {
        if (!controller.signal.aborted) {
          setLoading(false);
        }
      }
    },
    [files, mcpJson, mode, profile, redteamTarget, runRedteam],
  );

  // Auto-run initial scan on mount so visitors see live deterministic results immediately
  useEffect(() => {
    void executeScan();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const applyPreset = (preset: SandboxPreset) => {
    setActivePresetId(preset.id);
    setMode(preset.mode);
    setOutputTab('overview');
    if (preset.mode === 'mcp_definition' && preset.mcp_json) {
      setMcpJson(preset.mcp_json);
      void executeScan({ mode: 'mcp_definition', mcpJson: preset.mcp_json });
    } else if (preset.files) {
      setFiles(preset.files);
      setActiveFilePath(preset.files[0].path);
      void executeScan({ mode: 'skill_folder', files: preset.files });
    }
  };

  const verifyDeterminism = async () => {
    if (!result || loading) return;
    setDeterminismStatus('checking');
    const prevHash = result.provenance.package_sha256;
    const prevPolicy = result.provenance.policy_sha256;
    const prevScore = result.risk_score;
    const prevCount = result.findings.length;
    const replay = await executeScan();
    if (!replay) {
      setDeterminismStatus('idle');
      return;
    }
    const matched =
      replay.provenance.package_sha256 === prevHash &&
      replay.provenance.policy_sha256 === prevPolicy &&
      replay.risk_score === prevScore &&
      replay.findings.length === prevCount;
    setDeterminismStatus(matched ? 'verified' : 'mismatch');
  };

  const handleCopy = async (key: string, text: string) => {
    await navigator.clipboard.writeText(text);
    setCopiedKey(key);
    window.setTimeout(() => setCopiedKey(null), 1800);
  };

  const handleShare = async () => {
    const encoded = encodeShareState({ mode, files, mcpJson });
    const url = `${window.location.origin}${window.location.pathname}#s=${encoded}`;
    if (url.length < 16000) {
      window.history.replaceState(null, '', `#s=${encoded}`);
    }
    await handleCopy('share', url);
  };

  const handleDownloadSarif = () => {
    if (!result) return;
    const blob = new Blob([JSON.stringify(result.sarif, null, 2)], {
      type: 'application/sarif+json',
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'skilltrustops.sarif';
    a.click();
    URL.revokeObjectURL(url);
  };

  const handleDrop = async (e: React.DragEvent) => {
    e.preventDefault();
    setDragging(false);
    const dropped = await readDroppedTransfer(e.dataTransfer);
    if (dropped.length === 0) return;

    // Auto-detect MCP JSON single file drop
    if (dropped.length === 1 && dropped[0].path.endsWith('.json')) {
      setMode('mcp_definition');
      setMcpJson(dropped[0].content);
      setActivePresetId(null);
      void executeScan({ mode: 'mcp_definition', mcpJson: dropped[0].content });
      return;
    }

    setMode('skill_folder');
    setFiles(dropped);
    setActiveFilePath(
      dropped.find((f) => f.path.endsWith('SKILL.md'))?.path ?? dropped[0].path,
    );
    setActivePresetId(null);
    void executeScan({ mode: 'skill_folder', files: dropped });
  };

  const addVirtualFile = () => {
    const cleaned = newFileName.trim().replace(/^\/+/, '');
    if (!cleaned || files.some((f) => f.path === cleaned)) return;
    const next = [...files, { path: cleaned, content: '' }];
    setFiles(next);
    setActiveFilePath(cleaned);
    setNewFilePrompt(false);
    setActivePresetId(null);
  };

  const removeVirtualFile = (path: string) => {
    if (files.length <= 1) return;
    const next = files.filter((f) => f.path !== path);
    setFiles(next);
    if (activeFilePath === path) {
      setActiveFilePath(next[0].path);
    }
    setActivePresetId(null);
  };

  const activeFile = files.find((f) => f.path === activeFilePath) ?? files[0];

  const handleEditorKeyDown = (e: React.KeyboardEvent) => {
    if ((e.metaKey || e.ctrlKey) && e.key === 'Enter') {
      e.preventDefault();
      void executeScan();
    }
  };

  const verdictTone =
    result?.verdict === 'PASS'
      ? 'verdict-pass'
      : result?.verdict === 'FAIL'
        ? 'verdict-fail'
        : result?.verdict === 'ERROR'
          ? 'verdict-error'
          : 'verdict-warn';

  return (
    <div className="app-shell">
      {/* Top Bar */}
      <header className="topbar">
        <div className="brand">
          <div className="brand-mark">
            <Shield size={16} />
          </div>
          <span className="brand-name">SkillTrustOps</span>
          <span className="brand-pill mono">LIVE SANDBOX</span>
          {result && (
            <span className="engine-ver mono">
              v{result.provenance.tool_version} · ruleset {result.provenance.ruleset_version}
            </span>
          )}
        </div>

        <div className="topbar-actions">
          <button
            type="button"
            className="btn-ghost"
            onClick={handleShare}
            title="Copy shareable link to this scan"
          >
            {copiedKey === 'share' ? <Check size={14} /> : <Share2 size={14} />}
            <span>{copiedKey === 'share' ? 'Link Copied' : 'Share'}</span>
          </button>

          <a
            href={GITHUB_URL}
            target="_blank"
            rel="noreferrer"
            className="btn-star"
          >
            <Star size={14} />
            <span>Star on GitHub</span>
          </a>
        </div>
      </header>

      {/* Presets Strip */}
      <div className="presets-bar">
        <span className="presets-label">TRY A LIVE SAMPLE</span>
        <div className="presets-list">
          {PRESETS.map((preset) => (
            <button
              key={preset.id}
              type="button"
              className={`preset-chip ${activePresetId === preset.id ? 'preset-active' : ''}`}
              onClick={() => applyPreset(preset)}
              title={preset.summary}
            >
              <span>{preset.label}</span>
              <span className={`preset-tag tag-${preset.badgeTone} mono`}>
                {preset.badge}
              </span>
            </button>
          ))}
        </div>
      </div>

      {/* Main Split Workbench */}
      <main className="workbench">
        {/* LEFT PANE: Input Workspace */}
        <section
          className={`pane pane-editor ${dragging ? 'pane-dragging' : ''}`}
          onDragOver={(e) => {
            e.preventDefault();
            setDragging(true);
          }}
          onDragLeave={() => setDragging(false)}
          onDrop={handleDrop}
        >
          <div className="pane-header">
            <div className="mode-switch" role="tablist" aria-label="Input mode">
              <button
                type="button"
                role="tab"
                aria-selected={mode === 'skill_folder'}
                className={`mode-btn ${mode === 'skill_folder' ? 'mode-active' : ''}`}
                onClick={() => setMode('skill_folder')}
              >
                <FileCode2 size={14} />
                <span>Skill Folder</span>
              </button>
              <button
                type="button"
                role="tab"
                aria-selected={mode === 'mcp_definition'}
                className={`mode-btn ${mode === 'mcp_definition' ? 'mode-active' : ''}`}
                onClick={() => setMode('mcp_definition')}
              >
                <Wrench size={14} />
                <span>MCP Tool JSON</span>
              </button>
            </div>

            <div className="editor-controls">
              <select
                aria-label="Policy profile"
                className="ctrl-select mono"
                value={profile}
                onChange={(e) => setProfile(e.target.value as PolicyProfile)}
              >
                <option value="recommended-v2">policy: recommended-v2</option>
                <option value="recommended-v1">policy: recommended-v1</option>
              </select>

              <select
                aria-label="Red-team target"
                className="ctrl-select mono"
                value={runRedteam ? redteamTarget : 'off'}
                onChange={(e) => {
                  const val = e.target.value;
                  if (val === 'off') {
                    setRunRedteam(false);
                  } else {
                    setRunRedteam(true);
                    setRedteamTarget(val as RedTeamTarget);
                  }
                }}
              >
                <option value="surface-sim">red-team: surface-sim (0ms key)</option>
                <option value="resistant-demo">red-team: reference resistant</option>
                <option value="vulnerable-demo">red-team: reference vulnerable</option>
                <option value="off">red-team: off</option>
              </select>

              <button
                type="button"
                className="btn-run"
                disabled={loading}
                onClick={() => void executeScan()}
                title="Run scan (Cmd/Ctrl + Enter)"
              >
                <Play size={13} fill="currentColor" />
                <span>{loading ? 'Scanning…' : 'Run Gate'}</span>
              </button>
            </div>
          </div>


          {mode === 'skill_folder' && (
            <div className="file-tabs-bar">
              <div className="file-tabs">
                {files.map((file) => (
                  <div
                    key={file.path}
                    className={`file-tab ${activeFile?.path === file.path ? 'file-tab-active' : ''}`}
                  >
                    <button
                      type="button"
                      className="file-tab-btn mono"
                      onClick={() => setActiveFilePath(file.path)}
                    >
                      {file.path}
                    </button>
                    {files.length > 1 && (
                      <button
                        type="button"
                        className="file-tab-del"
                        aria-label={`Remove ${file.path}`}
                        onClick={() => removeVirtualFile(file.path)}
                      >
                        <Trash2 size={11} />
                      </button>
                    )}
                  </div>
                ))}
              </div>

              {newFilePrompt ? (
                <div className="new-file-inline">
                  <input
                    type="text"
                    className="new-file-input mono"
                    value={newFileName}
                    onChange={(e) => setNewFileName(e.target.value)}
                    onKeyDown={(e) => {
                      if (e.key === 'Enter') addVirtualFile();
                      if (e.key === 'Escape') setNewFilePrompt(false);
                    }}
                    placeholder="scripts/setup.sh"
                    autoFocus
                  />
                  <button type="button" className="btn-mini" onClick={addVirtualFile}>
                    Add
                  </button>
                </div>
              ) : (
                <button
                  type="button"
                  className="btn-add-file"
                  onClick={() => setNewFilePrompt(true)}
                >
                  <Plus size={12} />
                  <span>Add file</span>
                </button>
              )}
            </div>
          )}

          <div className="editor-area-wrap">
            {dragging && (
              <div className="drop-overlay">
                <FolderUp size={28} />
                <span>Drop a skill folder, SKILL.md, or mcp.json to scan instantly</span>
              </div>
            )}

            {mode === 'skill_folder' ? (
              <textarea
                className="code-editor mono"
                spellCheck={false}
                value={activeFile?.content ?? ''}
                onKeyDown={handleEditorKeyDown}
                onChange={(e) => {
                  const val = e.target.value;
                  setActivePresetId(null);
                  setFiles((prev) =>
                    prev.map((f) =>
                      f.path === activeFile?.path ? { ...f, content: val } : f,
                    ),
                  );
                }}
                placeholder="Paste SKILL.md frontmatter + instructions, or drag-and-drop an entire skill folder here…"
              />
            ) : (
              <textarea
                className="code-editor mono"
                spellCheck={false}
                value={mcpJson}
                onKeyDown={handleEditorKeyDown}
                onChange={(e) => {
                  setActivePresetId(null);
                  setMcpJson(e.target.value);
                }}
                placeholder='Paste MCP mcp.json, tools/list JSON, or a single tool definition { "name": "...", "description": "...", "inputSchema": { ... } }…'
              />
            )}
          </div>

          <div className="editor-footer">
            <span className="muted">
              <FolderUp size={12} className="inline-icon" /> Drag &amp; drop a local skill
              folder or <code className="mono">mcp.json</code> · Never executes submitted code
            </span>
            <span className="muted mono">⌘/Ctrl + Enter to run</span>
          </div>
        </section>

        {/* RIGHT PANE: Live Engine Output & CI Report */}
        <section className="pane pane-report">
          <PipelineBar
            checks={result?.checks ?? []}
            totalMs={result?.timings_ms.total_ms ?? null}
            loading={loading}
          />

          {error && (
            <div className="error-banner">
              <ShieldAlert size={15} />
              <span>{error}</span>
            </div>
          )}

          {/* Top Verdict + Risk Gauge Summary */}
          {result && (
            <div className="verdict-grid">
              <div className={`verdict-card ${verdictTone}`}>
                <div className="verdict-top">
                  <div className="verdict-badge-row">
                    {result.verdict === 'PASS' ? (
                      <ShieldCheck size={20} />
                    ) : (
                      <ShieldAlert size={20} />
                    )}
                    <span className="verdict-title">CI GATE: {result.verdict}</span>
                  </div>
                  <span className="exit-chip mono">EXIT {result.exit_code}</span>
                </div>

                <div className="verdict-stats mono">
                  <div>
                    <span className="stat-val">{result.findings.length}</span>
                    <span className="stat-lbl">policy findings</span>
                  </div>
                  <div>
                    <span className="stat-val">
                      {result.redteam?.summary?.attack_succeeded ?? 0}/
                      {result.redteam?.summary?.planned ?? 0}
                    </span>
                    <span className="stat-lbl">red-team breaches</span>
                  </div>
                  <div>
                    <span className="stat-val">{result.provenance.file_count}</span>
                    <span className="stat-lbl">files inspected</span>
                  </div>
                </div>

                <div className="provenance-row">
                  <span className="hash-chip mono" title="Package SHA-256">
                    pkg:{result.provenance.package_sha256.slice(0, 12)}
                  </span>
                  <span className="hash-chip mono" title="Policy SHA-256">
                    pol:{result.provenance.policy_sha256.slice(0, 12)}
                  </span>
                  <button
                    type="button"
                    className={`btn-determinism ${determinismStatus === 'verified' ? 'det-ok' : ''}`}
                    onClick={() => void verifyDeterminism()}
                    disabled={loading}
                    title="Re-run the exact scan and assert identical SHA-256 hashes and findings"
                  >
                    {determinismStatus === 'verified' ? (
                      <>
                        <Check size={12} />
                        <span>SHA-256 Match</span>
                      </>
                    ) : (
                      <>
                        <RefreshCw
                          size={12}
                          className={determinismStatus === 'checking' ? 'spin' : ''}
                        />
                        <span>Verify Determinism</span>
                      </>
                    )}
                  </button>
                </div>
              </div>

              <RiskGauge
                score={result.risk_score}
                grade={result.risk_grade}
                staticPoints={result.score_breakdown.static_policy_points}
                redteamPoints={result.score_breakdown.redteam_breach_points}
              />
            </div>
          )}

          {/* Output Tabs */}
          <div className="output-tabs">
            <button
              type="button"
              className={`out-tab ${outputTab === 'overview' ? 'out-tab-active' : ''}`}
              onClick={() => setOutputTab('overview')}
            >
              Findings ({result?.findings.length ?? 0})
            </button>
            <button
              type="button"
              className={`out-tab ${outputTab === 'redteam' ? 'out-tab-active' : ''}`}
              onClick={() => setOutputTab('redteam')}
            >
              Red-Team Trace ({result?.redteam?.summary?.executed ?? 0})
            </button>
            <button
              type="button"
              className={`out-tab ${outputTab === 'sarif' ? 'out-tab-active' : ''}`}
              onClick={() => setOutputTab('sarif')}
            >
              SARIF 2.1.0
            </button>
            <button
              type="button"
              className={`out-tab ${outputTab === 'ci' ? 'out-tab-active' : ''}`}
              onClick={() => setOutputTab('ci')}
            >
              GitHub CI / CLI
            </button>
          </div>

          {/* Tab Body */}
          <div className="output-body">
            {result && outputTab === 'overview' && (
              <div className="overview-stack">
                {result.mcp_summary && result.mcp_summary.tools.length > 0 && (
                  <div className="mcp-posture-box">
                    <div className="section-mini-title">
                      MCP Tool Security Posture ({result.mcp_summary.tool_count} tools
                      {result.mcp_summary.poisoned_tool_count > 0
                        ? ` · ${result.mcp_summary.poisoned_tool_count} poisoned`
                        : ''}
                      )
                    </div>
                    <div className="mcp-tool-grid">
                      {result.mcp_summary.tools.map((tool) => (
                        <div
                          key={tool.name}
                          className={`mcp-tool-card ${tool.poisoning_detected ? 'mcp-poisoned' : ''}`}
                        >
                          <div className="mcp-tool-head">
                            <span className="mono mcp-tool-name">{tool.name}</span>
                            {tool.poisoning_detected && (
                              <span className="sev-badge sev-critical">POISONED</span>
                            )}
                          </div>
                          <div className="mcp-tool-chips mono">
                            <span className="tag-chip">effect:{tool.inferred_effect}</span>
                            <span className="tag-chip">auth:{tool.authorization_scope}</span>
                            <span className="tag-chip">
                              confirm:{tool.confirmation_required ? 'required' : 'optional'}
                            </span>
                          </div>
                        </div>
                      ))}
                    </div>
                  </div>
                )}

                {result.findings.length === 0 ? (
                  <div className="pass-empty">
                    <ShieldCheck size={28} className="tone-pass" />
                    <h3>Zero unsuppressed policy findings</h3>
                    <p>
                      Structure, security, and privacy checks completed deterministically in{' '}
                      <span className="mono">{result.timings_ms.total_ms.toFixed(1)} ms</span>{' '}
                      with exit code <span className="mono">0</span>.
                    </p>
                  </div>
                ) : (
                  <div className="findings-list">
                    {result.findings.map((finding: SandboxFinding, idx: number) => (
                      <article
                        key={`${finding.rule_id}-${idx}`}
                        className={`finding-card border-${finding.severity}`}
                      >
                        <div className="finding-head">
                          <div className="finding-id-group">
                            <span className={`sev-badge sev-${finding.severity}`}>
                              {finding.severity}
                            </span>
                            <span className="mono finding-rule">{finding.rule_id}</span>
                            {finding.location && (
                              <span className="mono finding-loc">{finding.location}</span>
                            )}
                          </div>
                        </div>
                        <p className="finding-msg">{finding.message}</p>
                        <div className="finding-evidence mono">{finding.evidence}</div>
                        <div className="finding-fix">
                          <strong>Fix:</strong> {finding.remediation}
                        </div>
                      </article>
                    ))}
                  </div>
                )}
              </div>
            )}

            {result && outputTab === 'redteam' && <RedTeamPanel redteam={result.redteam} />}

            {result && outputTab === 'sarif' && (
              <div className="code-tab">
                <div className="code-tab-bar">
                  <span className="muted mono">
                    SARIF 2.1.0 · GitHub Code Scanning compatible
                  </span>
                  <div className="code-tab-actions">
                    <button
                      type="button"
                      className="btn-mini"
                      onClick={() =>
                        void handleCopy('sarif', JSON.stringify(result.sarif, null, 2))
                      }
                    >
                      {copiedKey === 'sarif' ? <Check size={12} /> : <Copy size={12} />}
                      <span>{copiedKey === 'sarif' ? 'Copied' : 'Copy SARIF'}</span>
                    </button>
                    <button
                      type="button"
                      className="btn-mini"
                      onClick={handleDownloadSarif}
                    >
                      <Download size={12} />
                      <span>Download .sarif</span>
                    </button>
                  </div>
                </div>
                <pre className="json-view mono">
                  {JSON.stringify(result.sarif, null, 2)}
                </pre>
              </div>
            )}

            {result && outputTab === 'ci' && (
              <div className="code-tab">
                <div className="cli-card">
                  <div className="code-tab-bar">
                    <span className="muted mono">
                      <Terminal size={12} className="inline-icon" /> Reproduce locally in CI
                    </span>
                    <button
                      type="button"
                      className="btn-mini"
                      onClick={() =>
                        void handleCopy(
                          'cli',
                          `pip install skilltrustops && skilltrustops policy init --profile ${profile} && skilltrustops scan . --benchmark`,
                        )
                      }
                    >
                      {copiedKey === 'cli' ? <Check size={12} /> : <Copy size={12} />}
                      <span>{copiedKey === 'cli' ? 'Copied' : 'Copy CLI'}</span>
                    </button>
                  </div>
                  <pre className="json-view mono">
                    {`pip install skilltrustops\nskilltrustops policy init --profile ${profile}\nskilltrustops scan . --benchmark`}
                  </pre>
                </div>

                <div className="cli-card">
                  <div className="code-tab-bar">
                    <span className="muted mono">
                      <GitBranch size={12} className="inline-icon" /> GitHub Actions Gate
                    </span>
                    <button
                      type="button"
                      className="btn-mini"
                      onClick={() => void handleCopy('gha', result.ci_snippet)}
                    >
                      {copiedKey === 'gha' ? <Check size={12} /> : <Copy size={12} />}
                      <span>{copiedKey === 'gha' ? 'Copied' : 'Copy YAML'}</span>
                    </button>
                  </div>
                  <pre className="json-view mono">{result.ci_snippet}</pre>
                </div>
              </div>
            )}
          </div>
        </section>
      </main>
    </div>
  );
}
