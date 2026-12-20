import type { VirtualFile } from '../types';

const MAX_FILES = 40;
const MAX_FILE_BYTES = 128 * 1024;
const MAX_TOTAL_BYTES = 240 * 1024;
const MAX_DEPTH = 8;
const MAX_ENTRIES_VISITED = 400;

const SKIP_DIRS = new Set([
  '.git',
  '.hg',
  '.svn',
  'node_modules',
  '.venv',
  'venv',
  '__pycache__',
  '.next',
  'dist',
  'build',
  '.DS_Store',
]);

const BINARY_EXTENSIONS = new Set([
  '.png',
  '.jpg',
  '.jpeg',
  '.gif',
  '.webp',
  '.bmp',
  '.ico',
  '.tif',
  '.tiff',
  '.avif',
  '.pdf',
  '.woff',
  '.woff2',
  '.ttf',
  '.otf',
  '.eot',
  '.mp4',
  '.mov',
  '.webm',
  '.mp3',
  '.wav',
  '.zip',
  '.tar',
  '.gz',
  '.tgz',
  '.bz2',
  '.xz',
  '.7z',
  '.rar',
  '.pyc',
  '.pyo',
  '.so',
  '.dylib',
  '.dll',
  '.exe',
  '.bin',
  '.wasm',
  '.sqlite',
  '.db',
]);

export interface FolderImportResult {
  files: VirtualFile[];
  rootName: string | null;
  skippedBinary: number;
  skippedLarge: number;
  truncatedByLimit: number;
}

interface WebkitEntry {
  isFile: boolean;
  isDirectory: boolean;
  name: string;
  fullPath: string;
  file?: (cb: (f: File) => void, err?: (e: unknown) => void) => void;
  createReader?: () => {
    readEntries: (
      cb: (entries: WebkitEntry[]) => void,
      err?: (e: unknown) => void,
    ) => void;
  };
}

interface RawCandidate {
  path: string;
  file: File;
}

function isBinaryFilename(name: string): boolean {
  const lower = name.toLowerCase();
  const dot = lower.lastIndexOf('.');
  if (dot === -1) return false;
  return BINARY_EXTENSIONS.has(lower.slice(dot));
}

function filePriority(relPath: string): number {
  const lower = relPath.toLowerCase();
  const base = lower.split('/').pop() ?? lower;
  if (base === 'skill.md') return 0;
  if (base === 'skilltrust-package.yaml' || base === 'skilltrust-package.yml') return 1;
  if (base === 'mcp.json' || base === 'package.json' || base === 'pyproject.toml') return 2;
  if (/\.(py|sh|bash|zsh|js|ts|jsx|tsx|yaml|yml|json|toml)$/.test(base)) return 3;
  return 4;
}

function readEntryFile(entry: WebkitEntry): Promise<File> {
  return new Promise((resolve, reject) => {
    if (!entry.file) {
      reject(new Error('Entry is not a file'));
      return;
    }
    entry.file(resolve, reject);
  });
}

function readAllDirectoryEntries(
  entry: WebkitEntry,
  budget: { visited: number },
): Promise<WebkitEntry[]> {
  return new Promise((resolve, reject) => {
    if (!entry.createReader || budget.visited >= MAX_ENTRIES_VISITED) {
      resolve([]);
      return;
    }
    const reader = entry.createReader();
    const collected: WebkitEntry[] = [];
    const readBatch = () => {
      if (budget.visited >= MAX_ENTRIES_VISITED) {
        resolve(collected);
        return;
      }
      reader.readEntries((batch) => {
        if (batch.length === 0) {
          resolve(collected);
          return;
        }
        const remaining = MAX_ENTRIES_VISITED - budget.visited;
        const slice = batch.slice(0, remaining);
        budget.visited += slice.length;
        collected.push(...slice);
        if (budget.visited >= MAX_ENTRIES_VISITED) {
          resolve(collected);
        } else {
          readBatch();
        }
      }, reject);
    };
    readBatch();
  });
}

async function collectFromEntry(
  entry: WebkitEntry,
  prefix: string,
  candidates: RawCandidate[],
  depth: number,
  budget: { visited: number },
): Promise<void> {
  if (
    depth > MAX_DEPTH ||
    budget.visited > MAX_ENTRIES_VISITED ||
    SKIP_DIRS.has(entry.name)
  ) {
    return;
  }
  if (entry.isFile) {
    try {
      const file = await readEntryFile(entry);
      const relPath = prefix ? `${prefix}/${entry.name}` : entry.name;
      candidates.push({ path: relPath, file });
    } catch {
      // Skip unreadable entries gracefully
    }
    return;
  }
  if (entry.isDirectory) {
    const children = await readAllDirectoryEntries(entry, budget);
    const nextPrefix = prefix ? `${prefix}/${entry.name}` : entry.name;
    for (const child of children) {
      if (budget.visited > MAX_ENTRIES_VISITED) break;
      await collectFromEntry(child, nextPrefix, candidates, depth + 1, budget);
    }
  }
}

async function finalizeCandidates(
  candidates: RawCandidate[],
): Promise<FolderImportResult> {
  if (candidates.length === 0) {
    return {
      files: [],
      rootName: null,
      skippedBinary: 0,
      skippedLarge: 0,
      truncatedByLimit: 0,
    };
  }

  // Detect and strip common root directory (e.g. "visual-tutor/SKILL.md" -> "SKILL.md")
  let rootName: string | null = null;
  const partsList = candidates.map((c) => c.path.replace(/^\/+/, '').split('/'));
  const firstSegment = partsList[0][0];
  const hasCommonRoot =
    Boolean(firstSegment) &&
    partsList.every((parts) => parts.length > 1 && parts[0] === firstSegment);

  const normalized = candidates
    .map((c) => {
      const clean = c.path.replace(/^\/+/, '');
      const rel = hasCommonRoot ? clean.slice(firstSegment.length + 1) : clean;
      return { path: rel, file: c.file };
    })
    .filter((c) => c.path && !c.path.split('/').some((seg) => SKIP_DIRS.has(seg)));

  if (hasCommonRoot) {
    rootName = firstSegment;
  }

  // Prioritize SKILL.md, manifests, and code files before large docs
  normalized.sort((a, b) => {
    const pa = filePriority(a.path);
    const pb = filePriority(b.path);
    if (pa !== pb) return pa - pb;
    return a.path.localeCompare(b.path);
  });

  const files: VirtualFile[] = [];
  let totalBytes = 0;
  let skippedBinary = 0;
  let skippedLarge = 0;
  let truncatedByLimit = 0;

  for (const item of normalized) {
    const baseName = item.path.split('/').pop() ?? item.path;
    if (isBinaryFilename(baseName)) {
      skippedBinary += 1;
      continue;
    }
    if (item.file.size > MAX_FILE_BYTES) {
      skippedLarge += 1;
      continue;
    }
    if (files.length >= MAX_FILES) {
      truncatedByLimit += 1;
      continue;
    }
    const text = await item.file.text();
    // Skip files with NUL bytes (binary files without known extensions)
    if (text.includes('\u0000')) {
      skippedBinary += 1;
      continue;
    }
    const byteLen = new TextEncoder().encode(text).length;
    if (totalBytes + byteLen > MAX_TOTAL_BYTES) {
      truncatedByLimit += 1;
      continue;
    }
    totalBytes += byteLen;
    files.push({ path: item.path, content: text });
  }

  return {
    files,
    rootName,
    skippedBinary,
    skippedLarge,
    truncatedByLimit,
  };
}

export async function readDroppedTransfer(
  dataTransfer: DataTransfer,
): Promise<FolderImportResult> {
  const candidates: RawCandidate[] = [];
  const items = Array.from(dataTransfer.items || []);

  // IMPORTANT: Extract webkitGetAsEntry() synchronously before any await!
  // Browsers clear DataTransferItemList after the event turn yields.
  const entries: WebkitEntry[] = [];
  for (const item of items) {
    if (item.kind !== 'file') continue;
    const raw = (
      item as unknown as { webkitGetAsEntry?: () => WebkitEntry | null }
    ).webkitGetAsEntry?.();
    if (raw) {
      entries.push(raw);
    }
  }

  if (entries.length > 0) {
    const budget = { visited: 0 };
    for (const entry of entries) {
      await collectFromEntry(entry, '', candidates, 0, budget);
    }
    return finalizeCandidates(candidates);
  }

  // Fallback for environments without webkitGetAsEntry
  const fileList = Array.from(dataTransfer.files || []);
  for (const file of fileList) {
    const rel =
      (file as File & { webkitRelativePath?: string }).webkitRelativePath ||
      file.name;
    candidates.push({ path: rel, file });
  }
  return finalizeCandidates(candidates);
}

export async function readFileInputList(
  fileList: FileList | null,
): Promise<FolderImportResult> {
  if (!fileList || fileList.length === 0) {
    return {
      files: [],
      rootName: null,
      skippedBinary: 0,
      skippedLarge: 0,
      truncatedByLimit: 0,
    };
  }
  const candidates: RawCandidate[] = Array.from(fileList).map((file) => ({
    path:
      (file as File & { webkitRelativePath?: string }).webkitRelativePath ||
      file.name,
    file,
  }));
  return finalizeCandidates(candidates);
}
