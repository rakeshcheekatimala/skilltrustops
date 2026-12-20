import { useCallback, useEffect, useRef, useState } from 'react';
import {
  AlertCircle,
  Check,
  Copy,
  Download,
  FileText,
  Folder,
  FolderOpen,
  Play,
  Plus,
  RefreshCw,
  Share2,
  Shield,
  Star,
  X,
} from 'lucide-react';
import { RedTeamPanel } from './components/RedTeamPanel';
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
import {
  readDroppedTransfer,
  readFileInputList,
  type FolderImportResult,
} from './utils/dropFolder';

type OutputTab = 'overview' | 'redteam' | 'sarif' | 'ci';

const GITHUB_URL = 'https://github.com/rakeshcheekatimala/skilltrustops';
const MAX_SHARE_HASH_CHARS = 16_384;
const MAX_SHARED_FILES = 20;
const MAX_SHARED_FILE_CHARS = 32_768;

const STAGE_LABELS: Record<string, string> = {
  lint: 'Lint',
  security: 'Security',
  privacy: 'Privacy',
  mcp_security: 'MCP',
  redteam: 'Red-Team',
};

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

function formatBytes(files: VirtualFile[]): string {
  const total = files.reduce((acc, f) => acc + f.content.length, 0);
  return total >= 1024 ? `${(total / 1024).toFixed(1)} KB` : `${total} B`;
}

export function App() {
  const initialShared = decodeShareState(window.location.hash);
  const defaultPreset = PRESETS[0];

  const [mode, setMode] = useState<ScanMode>(initialShared?.mode ?? defaultPreset.mode);
  const [activePresetId, setActivePresetId] = useState<string>(
    initialShared ? '' : defaultPreset.id,
  );
  const [folderName, setFolderName] = useState<string | null>(null);
  const [importNotice, setImportNotice] = useState<string | null>(null);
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
  const dragDepthRef = useRef<number>(0);
  const folderInputRef = useRef<HTMLInputElement | null>(null);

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

  useEffect(() => {
    void executeScan();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const ingestImported = useCallback(
    (imported: FolderImportResult) => {
      if (imported.files.length === 0) {
        setError(
          'No scannable text files were found in the dropped folder. Ensure the folder contains SKILL.md, scripts, or mcp.json.',
        );
        return;
      }

      const notes: string[] = [];
      if (imported.skippedBinary > 0) {
        notes.push(`${imported.skippedBinary} binary skipped`);
      }
      if (imported.skippedLarge > 0) {
        notes.push(`${imported.skippedLarge} oversized skipped`);
      }
      if (imported.truncatedByLimit > 0) {
        notes.push(`${imported.truncatedByLimit} over payload cap`);
      }
      setImportNotice(notes.length > 0 ? notes.join(' · ') : null);
      setActivePresetId('');

      if (
        imported.files.length === 1 &&
        imported.files[0].path.toLowerCase().endsWith('.json')
      ) {
        setFolderName(null);
        setMode('mcp_definition');
        setMcpJson(imported.files[0].content);
        void executeScan({
          mode: 'mcp_definition',
          mcpJson: imported.files[0].content,
        });
        return;
      }

      setFolderName(imported.rootName);
      setMode('skill_folder');
      setFiles(imported.files);
      const preferred =
        imported.files.find((f) => f.path.endsWith('SKILL.md'))?.path ??
        imported.files[0].path;
      setActiveFilePath(preferred);
      void executeScan({ mode: 'skill_folder', files: imported.files });
    },
    [executeScan],
  );

  // Window-wide drag-and-drop so dropping anywhere imports the entire folder cleanly
  useEffect(() => {
    const onDragEnter = (e: DragEvent) => {
      if (!e.dataTransfer?.types.includes('Files')) return;
      e.preventDefault();
      dragDepthRef.current += 1;
      setDragging(true);
    };
    const onDragOver = (e: DragEvent) => {
      if (!e.dataTransfer?.types.includes('Files')) return;
      e.preventDefault();
      if (e.dataTransfer) e.dataTransfer.dropEffect = 'copy';
    };
    const onDragLeave = (e: DragEvent) => {
      if (!e.dataTransfer?.types.includes('Files')) return;
      dragDepthRef.current = Math.max(0, dragDepthRef.current - 1);
      if (dragDepthRef.current === 0) setDragging(false);
    };
    const onDrop = (e: DragEvent) => {
      if (!e.dataTransfer?.types.includes('Files')) return;
      e.preventDefault();
      dragDepthRef.current = 0;
      setDragging(false);
      // Extract synchronously via readDroppedTransfer before event yields
      void readDroppedTransfer(e.dataTransfer).then(ingestImported);
    };

    window.addEventListener('dragenter', onDragEnter);
    window.addEventListener('dragover', onDragOver);
    window.addEventListener('dragleave', onDragLeave);
    window.addEventListener('drop', onDrop);
    return () => {
      window.removeEventListener('dragenter', onDragEnter);
      window.removeEventListener('dragover', onDragOver);
      window.removeEventListener('dragleave', onDragLeave);
      window.removeEventListener('drop', onDrop);
    };
  }, [ingestImported]);

  const applyPreset = (preset: SandboxPreset) => {
    setActivePresetId(preset.id);
    setFolderName(null);
    setImportNotice(null);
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
    if (url.length < MAX_SHARE_HASH_CHARS) {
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

  const handleFolderPick = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const imported = await readFileInputList(e.target.files);
    e.target.value = '';
    ingestImported(imported);
  };

  const addVirtualFile = () => {
    const cleaned = newFileName.trim().replace(/^\/+/, '');
    if (!cleaned || files.some((f) => f.path === cleaned)) return;
    const next = [...files, { path: cleaned, content: '' }];
    setFiles(next);
    setActiveFilePath(cleaned);
    setNewFilePrompt(false);
    setActivePresetId('');
  };

  const removeVirtualFile = (path: string) => {
    if (files.length <= 1) return;
    const next = files.filter((f) => f.path !== path);
    setFiles(next);
    if (activeFilePath === path) {
      setActiveFilePath(next[0].path);
    }
    setActivePresetId('');
  };

  const activeFile = files.find((f) => f.path === activeFilePath) ?? files[0];

  const handleEditorKeyDown = (e: React.KeyboardEvent) => {
    if ((e.metaKey || e.ctrlKey) && e.key === 'Enter') {
      e.preventDefault();
      void executeScan();
    }
  };

  const riskTone =
    result?.risk_grade === 'CRITICAL' || result?.risk_grade === 'HIGH'
      ? 'status-fail'
      : result?.risk_grade === 'MODERATE'
        ? 'status-warn'
        : 'status-pass';

  return (
    <div className="shell">
      {/* Hidden native folder picker */}
      <input
        ref={folderInputRef}
        type="file"
        multiple
        webkitdirectory=""
        className="sr-only"
        onChange={(e) => void handleFolderPick(e)}
        aria-label="Select skill folder"
      />

      {/* Full-viewport drag-and-drop overlay */}
      {dragging && (
        <div className="global-drop-overlay" role="status" aria-live="polite">
          <div className="global-drop-box">
            <FolderOpen size={28} strokeWidth={1.6} />
            <p className="drop-title">Drop skill folder or mcp.json</p>
            <p className="drop-sub">
              Imports all text &amp; script files recursively · skips binaries · never executes code
            </p>
          </div>
        </div>
      )}

      {/* Top Navigation */}
      <header className="header">
        <div className="header-left">
          <div className="brand">
            <Shield size={16} strokeWidth={2} className="brand-icon" />
            <span className="brand-wordmark">SkillTrustOps</span>
          </div>
          {result && (
            <span className="version-tag mono">
              v{result.provenance.tool_version} · {result.provenance.ruleset_version}
            </span>
          )}
        </div>

        <div className="header-right">
          <label className="sample-select-wrap">
            <span className="sr-only">Load sample</span>
            <select
              aria-label="Load sample"
              className="header-select"
              value={activePresetId}
              onChange={(e) => {
                const found = PRESETS.find((p) => p.id === e.target.value);
                if (found) applyPreset(found);
              }}
            >
              <option value="" disabled>
                Load sample…
              </option>
              {PRESETS.map((p) => (
                <option key={p.id} value={p.id}>
                  {p.label}
                </option>
              ))}
            </select>
          </label>

          <button type="button" className="btn-secondary" onClick={handleShare}>
            {copiedKey === 'share' ? <Check size={14} /> : <Share2 size={14} />}
            <span>{copiedKey === 'share' ? 'Copied' : 'Share'}</span>
          </button>

          <a
            href={GITHUB_URL}
            target="_blank"
            rel="noreferrer"
            className="btn-secondary"
          >
            <Star size={14} />
            <span>GitHub</span>
          </a>
        </div>
      </header>

      {/* Main Two-Column Operate Workspace */}
      <main className="workspace">
        {/* LEFT COLUMN: Source Package */}
        <section className="col-source" aria-label="Source package workspace">
          <div className="toolbar">
            <div className="segmented" role="tablist" aria-label="Input mode">
              <button
                type="button"
                role="tab"
                aria-selected={mode === 'skill_folder'}
                className={`seg-btn ${mode === 'skill_folder' ? 'seg-active' : ''}`}
                onClick={() => setMode('skill_folder')}
              >
                Skill Folder
              </button>
              <button
                type="button"
                role="tab"
                aria-selected={mode === 'mcp_definition'}
                className={`seg-btn ${mode === 'mcp_definition' ? 'seg-active' : ''}`}
                onClick={() => setMode('mcp_definition')}
              >
                MCP JSON
              </button>
            </div>

            <div className="toolbar-actions">
              <button
                type="button"
                className="btn-secondary"
                onClick={() => folderInputRef.current?.click()}
                title="Import an entire local skill folder"
              >
                <FolderOpen size={14} />
                <span>Import folder</span>
              </button>

              <button
                type="button"
                className="btn-primary"
                disabled={loading}
                onClick={() => void executeScan()}
                title="Run security gate (Cmd/Ctrl + Enter)"
              >
                <Play size={12} fill="currentColor" />
                <span>{loading ? 'Scanning…' : 'Run scan'}</span>
              </button>
            </div>
          </div>

          <div className="source-body">
            {mode === 'skill_folder' && (
              <aside className="file-tree" aria-label="Package files">
                <div className="tree-head">
                  <span className="tree-folder">
                    <Folder size={13} />
                    <span className="tree-folder-name mono">
                      {folderName ?? 'package'}/
                    </span>
                  </span>
                  <button
                    type="button"
                    className="icon-btn"
                    onClick={() => setNewFilePrompt(true)}
                    title="Add file"
                    aria-label="Add file"
                  >
                    <Plus size={13} />
                  </button>
                </div>

                {newFilePrompt && (
                  <div className="tree-new-form">
                    <input
                      type="text"
                      className="tree-input mono"
                      value={newFileName}
                      onChange={(e) => setNewFileName(e.target.value)}
                      onKeyDown={(e) => {
                        if (e.key === 'Enter') addVirtualFile();
                        if (e.key === 'Escape') setNewFilePrompt(false);
                      }}
                      placeholder="scripts/setup.sh"
                      autoFocus
                    />
                    <button
                      type="button"
                      className="tree-add-confirm"
                      onClick={addVirtualFile}
                    >
                      Add
                    </button>
                  </div>
                )}

                <ul className="tree-list">
                  {files.map((file) => {
                    const isActive = activeFile?.path === file.path;
                    return (
                      <li
                        key={file.path}
                        className={`tree-row ${isActive ? 'tree-row-active' : ''}`}
                      >
                        <button
                          type="button"
                          className="tree-file-btn mono"
                          onClick={() => setActiveFilePath(file.path)}
                          title={file.path}
                        >
                          <FileText size={12} className="tree-file-icon" />
                          <span className="tree-file-label">{file.path}</span>
                        </button>
                        {files.length > 1 && (
                          <button
                            type="button"
                            className="tree-del-btn"
                            aria-label={`Remove ${file.path}`}
                            onClick={() => removeVirtualFile(file.path)}
                          >
                            <X size={11} />
                          </button>
                        )}
                      </li>
                    );
                  })}
                </ul>
              </aside>
            )}

            <div className="editor-pane">
              {mode === 'skill_folder' ? (
                <textarea
                  className="code-editor mono"
                  spellCheck={false}
                  value={activeFile?.content ?? ''}
                  onKeyDown={handleEditorKeyDown}
                  onChange={(e) => {
                    const val = e.target.value;
                    setActivePresetId('');
                    setFiles((prev) =>
                      prev.map((f) =>
                        f.path === activeFile?.path ? { ...f, content: val } : f,
                      ),
                    );
                  }}
                  placeholder="Paste SKILL.md here, click Import folder, or drag and drop any local skill directory onto this window…"
                />
              ) : (
                <textarea
                  className="code-editor mono"
                  spellCheck={false}
                  value={mcpJson}
                  onKeyDown={handleEditorKeyDown}
                  onChange={(e) => {
                    setActivePresetId('');
                    setMcpJson(e.target.value);
                  }}
                  placeholder='Paste mcp.json, MCP tools/list JSON, or drop a .json file onto this window…'
                />
              )}
            </div>
          </div>

          <footer className="source-footer">
            <div className="footer-left mono">
              <span>
                {mode === 'skill_folder'
                  ? `${files.length} file${files.length === 1 ? '' : 's'} · ${formatBytes(files)}`
                  : `${mcpJson.length} B JSON`}
              </span>
              {importNotice && (
                <>
                  <span className="meta-sep">·</span>
                  <span>{importNotice}</span>
                </>
              )}
            </div>

            <div className="footer-controls">
              <select
                aria-label="Policy profile"
                className="footer-select mono"
                value={profile}
                onChange={(e) => setProfile(e.target.value as PolicyProfile)}
              >
                <option value="recommended-v2">recommended-v2</option>
                <option value="recommended-v1">recommended-v1</option>
              </select>

              <select
                aria-label="Red-team target"
                className="footer-select mono"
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
                <option value="surface-sim">Red-team: Surface Sim</option>
                <option value="resistant-demo">Red-team: Resistant Ref</option>
                <option value="vulnerable-demo">Red-team: Vulnerable Ref</option>
                <option value="off">Red-team: Off</option>
              </select>
            </div>
          </footer>
        </section>

        {/* RIGHT COLUMN: Assessment Report */}
        <section className="col-report" aria-label="Assessment report">
          {error && (
            <div className="inline-alert alert-fail report-error" role="alert">
              <AlertCircle size={15} />
              <span>{error}</span>
            </div>
          )}

          {result && (
            <div className="summary-band">
              <div className="summary-top">
                <div className="verdict-block">
                  <span
                    className={`verdict-label ${result.verdict === 'PASS' ? 'status-pass' : 'status-fail'}`}
                  >
                    CI GATE: {result.verdict}
                  </span>
                  <span className="exit-code mono">EXIT {result.exit_code}</span>
                </div>

                <div
                  className="risk-block"
                  aria-label={`Risk score ${result.risk_score} of 100`}
                >
                  <div className="risk-header">
                    <span className="risk-caption">Risk score</span>
                    <span className={`mono risk-value ${riskTone}`}>
                      {result.risk_score}/100 · {result.risk_grade}
                    </span>
                  </div>
                  <div className="risk-track">
                    <div
                      className={`risk-fill ${riskTone}`}
                      style={{ width: `${Math.max(0, Math.min(100, result.risk_score))}%` }}
                    />
                  </div>
                </div>
              </div>

              <div className="telemetry-row mono">
                <div className="stage-list">
                  {result.checks.map((chk) => (
                    <span
                      key={chk.name}
                      className={`stage-item ${chk.status === 'failed' || chk.status === 'error' ? 'status-fail' : ''}`}
                    >
                      {STAGE_LABELS[chk.name] ?? chk.name} {chk.duration_ms.toFixed(1)}ms
                    </span>
                  ))}
                  <span className="stage-total">
                    Total {result.timings_ms.total_ms.toFixed(1)}ms
                  </span>
                </div>

                <div className="provenance-actions">
                  <span className="hash-text" title="Package SHA-256">
                    pkg:{result.provenance.package_sha256.slice(0, 10)}
                  </span>
                  <button
                    type="button"
                    className={`link-btn ${determinismStatus === 'verified' ? 'status-pass' : ''}`}
                    onClick={() => void verifyDeterminism()}
                    disabled={loading}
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
            </div>
          )}

          <nav className="report-tabs" aria-label="Report views">
            <button
              type="button"
              className={`tab-btn ${outputTab === 'overview' ? 'tab-active' : ''}`}
              onClick={() => setOutputTab('overview')}
            >
              Findings ({result?.findings.length ?? 0})
            </button>
            <button
              type="button"
              className={`tab-btn ${outputTab === 'redteam' ? 'tab-active' : ''}`}
              onClick={() => setOutputTab('redteam')}
            >
              Red-Team Trace ({result?.redteam?.summary?.executed ?? 0})
            </button>
            <button
              type="button"
              className={`tab-btn ${outputTab === 'sarif' ? 'tab-active' : ''}`}
              onClick={() => setOutputTab('sarif')}
            >
              SARIF 2.1.0
            </button>
            <button
              type="button"
              className={`tab-btn ${outputTab === 'ci' ? 'tab-active' : ''}`}
              onClick={() => setOutputTab('ci')}
            >
              GitHub CI / CLI
            </button>
          </nav>

          <div className="report-body">
            {result && outputTab === 'overview' && (
              <div>
                {result.mcp_summary && result.mcp_summary.tools.length > 0 && (
                  <div className="mcp-table-wrap">
                    <table className="data-table">
                      <thead>
                        <tr>
                          <th>MCP Tool</th>
                          <th>Effect</th>
                          <th>Auth Scope</th>
                          <th>Confirmation</th>
                          <th>Status</th>
                        </tr>
                      </thead>
                      <tbody>
                        {result.mcp_summary.tools.map((tool) => (
                          <tr key={tool.name}>
                            <td className="mono">{tool.name}</td>
                            <td className="mono">{tool.inferred_effect}</td>
                            <td className="mono">{tool.authorization_scope}</td>
                            <td className="mono">
                              {tool.confirmation_required ? 'required' : 'optional'}
                            </td>
                            <td className="mono">
                              {tool.poisoning_detected ? (
                                <span className="status-fail">POISONED</span>
                              ) : (
                                <span className="status-pass">CLEAN</span>
                              )}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}

                {result.findings.length === 0 ? (
                  <div className="empty-block">
                    <p className="empty-title status-pass">
                      No unsuppressed policy findings
                    </p>
                    <p className="empty-desc">
                      Structure, security, and privacy checks passed across{' '}
                      {result.provenance.file_count} file
                      {result.provenance.file_count === 1 ? '' : 's'} in{' '}
                      <span className="mono">
                        {result.timings_ms.total_ms.toFixed(1)} ms
                      </span>
                      .
                    </p>
                  </div>
                ) : (
                  <div className="row-list">
                    {result.findings.map((finding: SandboxFinding, idx: number) => (
                      <article
                        key={`${finding.rule_id}-${idx}`}
                        className="finding-row"
                      >
                        <div className="finding-meta">
                          <span className={`sev-text sev-${finding.severity}`}>
                            {finding.severity}
                          </span>
                          <span className="mono rule-code">{finding.rule_id}</span>
                          {finding.location && (
                            <span className="mono finding-loc">{finding.location}</span>
                          )}
                        </div>
                        <p className="finding-msg">{finding.message}</p>
                        <pre className="evidence-box mono">{finding.evidence}</pre>
                        <p className="finding-fix">
                          <span className="fix-label">Remediation:</span>{' '}
                          {finding.remediation}
                        </p>
                      </article>
                    ))}
                  </div>
                )}
              </div>
            )}

            {result && outputTab === 'redteam' && (
              <RedTeamPanel redteam={result.redteam} />
            )}

            {result && outputTab === 'sarif' && (
              <div className="code-panel">
                <div className="code-panel-bar">
                  <span className="meta-muted mono">
                    SARIF 2.1.0 · GitHub Code Scanning
                  </span>
                  <div className="code-panel-actions">
                    <button
                      type="button"
                      className="btn-secondary"
                      onClick={() =>
                        void handleCopy('sarif', JSON.stringify(result.sarif, null, 2))
                      }
                    >
                      {copiedKey === 'sarif' ? <Check size={13} /> : <Copy size={13} />}
                      <span>{copiedKey === 'sarif' ? 'Copied' : 'Copy'}</span>
                    </button>
                    <button
                      type="button"
                      className="btn-secondary"
                      onClick={handleDownloadSarif}
                    >
                      <Download size={13} />
                      <span>Download .sarif</span>
                    </button>
                  </div>
                </div>
                <pre className="code-block mono">
                  {JSON.stringify(result.sarif, null, 2)}
                </pre>
              </div>
            )}

            {result && outputTab === 'ci' && (
              <div className="code-panel">
                <div className="code-panel-bar">
                  <span className="meta-muted mono">Local CLI reproduction</span>
                  <button
                    type="button"
                    className="btn-secondary"
                    onClick={() =>
                      void handleCopy(
                        'cli',
                        `pip install skilltrustops && skilltrustops policy init --profile ${profile} && skilltrustops scan . --benchmark`,
                      )
                    }
                  >
                    {copiedKey === 'cli' ? <Check size={13} /> : <Copy size={13} />}
                    <span>{copiedKey === 'cli' ? 'Copied' : 'Copy'}</span>
                  </button>
                </div>
                <pre className="code-block mono">
                  {`pip install skilltrustops\nskilltrustops policy init --profile ${profile}\nskilltrustops scan . --benchmark`}
                </pre>

                <div className="code-panel-bar">
                  <span className="meta-muted mono">GitHub Actions workflow</span>
                  <button
                    type="button"
                    className="btn-secondary"
                    onClick={() => void handleCopy('gha', result.ci_snippet)}
                  >
                    {copiedKey === 'gha' ? <Check size={13} /> : <Copy size={13} />}
                    <span>{copiedKey === 'gha' ? 'Copied' : 'Copy'}</span>
                  </button>
                </div>
                <pre className="code-block mono">{result.ci_snippet}</pre>
              </div>
            )}
          </div>
        </section>
      </main>
    </div>
  );
}
