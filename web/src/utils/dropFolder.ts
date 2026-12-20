import type { VirtualFile } from '../types';

const MAX_FILES = 40;
const MAX_FILE_BYTES = 128 * 1024;
const MAX_DEPTH = 8;
const MAX_ENTRIES_VISITED = 250;
const SKIP_DIRS = new Set(['.git', 'node_modules', '.venv', '__pycache__', '.DS_Store']);

interface WebkitEntry {
  isFile: boolean;
  isDirectory: boolean;
  name: string;
  fullPath: string;
  file?: (cb: (f: File) => void, err?: (e: unknown) => void) => void;
  createReader?: () => {
    readEntries: (cb: (entries: WebkitEntry[]) => void, err?: (e: unknown) => void) => void;
  };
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
        } else {
          const remaining = MAX_ENTRIES_VISITED - budget.visited;
          const slice = batch.slice(0, remaining);
          budget.visited += slice.length;
          collected.push(...slice);
          if (budget.visited >= MAX_ENTRIES_VISITED) {
            resolve(collected);
          } else {
            readBatch();
          }
        }
      }, reject);
    };
    readBatch();
  });
}

async function traverseEntry(
  entry: WebkitEntry,
  prefix: string,
  out: VirtualFile[],
  depth: number,
  budget: { visited: number },
): Promise<void> {
  if (
    out.length >= MAX_FILES ||
    depth > MAX_DEPTH ||
    budget.visited > MAX_ENTRIES_VISITED ||
    SKIP_DIRS.has(entry.name)
  ) {
    return;
  }
  if (entry.isFile) {
    const file = await readEntryFile(entry);
    if (file.size > MAX_FILE_BYTES) {
      return;
    }
    const content = await file.text();
    const relPath = prefix ? `${prefix}/${entry.name}` : entry.name;
    out.push({ path: relPath, content });
    return;
  }
  if (entry.isDirectory) {
    const children = await readAllDirectoryEntries(entry, budget);
    const nextPrefix = prefix ? `${prefix}/${entry.name}` : entry.name;
    for (const child of children) {
      if (out.length >= MAX_FILES) break;
      await traverseEntry(child, nextPrefix, out, depth + 1, budget);
    }
  }
}

function stripCommonRoot(files: VirtualFile[]): VirtualFile[] {
  if (files.length === 0) return files;
  const segments = files.map((f) => f.path.split('/'));
  const firstRoot = segments[0][0];
  if (
    segments.every((parts) => parts.length > 1 && parts[0] === firstRoot)
  ) {
    return files.map((f) => ({
      path: f.path.slice(firstRoot.length + 1),
      content: f.content,
    }));
  }
  return files;
}

export async function readDroppedTransfer(
  dataTransfer: DataTransfer,
): Promise<VirtualFile[]> {
  const out: VirtualFile[] = [];
  const items = Array.from(dataTransfer.items || []);
  const entries: WebkitEntry[] = [];
  for (const item of items) {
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
      await traverseEntry(entry, '', out, 0, budget);
    }
    return stripCommonRoot(out);
  }

  const files = Array.from(dataTransfer.files || []).slice(0, MAX_FILES);
  for (const file of files) {
    if (file.size <= MAX_FILE_BYTES && !SKIP_DIRS.has(file.name)) {
      const rel = (file as File & { webkitRelativePath?: string }).webkitRelativePath || file.name;
      out.push({ path: rel, content: await file.text() });
    }
  }
  return stripCommonRoot(out);
}
