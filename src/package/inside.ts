import { spawnSync } from "node:child_process";
import os from "node:os";
import { basename } from "node:path/posix";
import zlib from "node:zlib";
import { findPython } from "../code/python.js";
import { PackageFile, PackageTree, UnreadFile } from "../types.js";
import { inflate, isHeader, LIMITS } from "./archive.js";
import { treeFromArchive } from "./load.js";

export interface Inside {
  /** The archive, relative to the package root. */
  path: string;
  tree?: PackageTree;
  unread?: UnreadFile["reason"];
}

/** Shared by all archives of one scan, however deep they sit. */
export interface Budget {
  bytes: number;
  archives: number;
}

export const newBudget = (): Budget => ({ bytes: LIMITS.total, archives: 20_000 });

type Kind = "zip" | "zip-behind" | "gzip" | "tar" | "brotli" | "bzip2" | "xz" | "zstd" | "other";

const COMPRESSED = /\.(gz|gzip|br|bz2|xz|zst)$/i;

const MAGIC: [Kind, string][] = [
  ["zip", "PK\x03\x04"],
  ["zip", "PK\x05\x06"],
  ["gzip", "\x1f\x8b"],
  ["bzip2", "BZh"],
  ["xz", "\xfd7zXZ\0"],
  ["zstd", "\x28\xb5\x2f\xfd"],
  ["other", "7z\xbc\xaf\x27\x1c"],
  ["other", "Rar!\x1a\x07"]
];

/** Goes by the content, since a name can say anything. */
function kindOf({ path, data }: PackageFile): Kind | undefined {
  const start = data.toString("latin1", 0, 8);
  const known = MAGIC.find(([, magic]) => start.startsWith(magic))?.[0];
  if (known) return known;
  if (isHeader(data.subarray(0, 512))) return "tar";
  if (/\.br$/i.test(path)) return "brotli";
  // Python runs a .pyz or .pex, which is a zip with a line in front.
  return data.subarray(-66_000).includes("PK\x05\x06") ? "zip-behind" : undefined;
}

/** Opens the archives among these files, one at a time and in memory. */
export function* inside(files: PackageFile[], budget: Budget): Generator<Inside> {
  const plain = new Map(files.map((f) => [f.path, f.data]));
  for (const file of files) {
    const kind = kindOf(file);
    if (kind === undefined) continue;
    if (budget.bytes <= 0 || budget.archives-- <= 0) {
      yield { path: file.path, unread: "too-large" };
      continue;
    }
    // These start a process each.
    if (kind === "bzip2" || kind === "xz") budget.archives -= 50;
    try {
      const tree = open(file, kind, budget.bytes);
      for (const { data } of tree.files.values()) budget.bytes -= data.length;
      // Web servers want `a.js.br` next to `a.js`. It is the same file.
      const same = plain.get(file.path.replace(COMPRESSED, ""));
      if (same && tree.files.size === 1 && [...tree.files.values()][0].data.equals(same)) continue;
      yield { path: file.path, tree };
    } catch (err) {
      if (kind === "zip-behind") continue;
      const large = /size limit|holds more than/.test((err as Error).message);
      // Trying took the time of unpacking that much.
      if (large) budget.bytes = Math.floor(budget.bytes / 2) - 1;
      yield { path: file.path, unread: large ? "too-large" : "unreadable" };
    }
  }
}

function open({ path, data }: PackageFile, kind: Kind, limit: number): PackageTree {
  const name = basename(path);
  if (kind === "tar") return treeFromArchive(name, data, undefined, limit);
  if (kind === "zip" || kind === "zip-behind") return treeFromArchive(/\.whl$/i.test(name) ? name : `${name}.zip`, data, undefined, limit);
  const content = inflate(() => decompress(kind, data, limit));
  if (isHeader(content.subarray(0, 512))) return treeFromArchive(name, content, undefined, limit);
  // A single file, such as `a.js.gz`.
  const inner = name.replace(COMPRESSED, "");
  return { source: name, ecosystem: "unknown", local: false, files: new Map([[inner, { path: inner, data: content }]]), tooLarge: [] };
}

function decompress(kind: Kind, data: Buffer, limit: number): Buffer {
  if (kind === "gzip") return zlib.gunzipSync(data, { maxOutputLength: limit });
  if (kind === "brotli") return zlib.brotliDecompressSync(data, { maxOutputLength: limit });
  if (kind === "bzip2" || kind === "xz") return withPython(kind, data, limit);
  // Node has this since 22.15.
  const zstd = (zlib as { zstdDecompressSync?: (data: Buffer, options: { maxOutputLength: number }) => Buffer }).zstdDecompressSync;
  if (kind === "zstd" && zstd) return zstd(data, { maxOutputLength: limit });
  throw new Error("the archive is of a kind that cannot be opened");
}

/** Node has neither of the two, and Python, which reads the Python files anyway, has both. */
const PYTHON_DECOMPRESS = `
import sys, bz2, lzma
kind, limit = sys.argv[1], int(sys.argv[2])
data, size = sys.stdin.buffer.read(), 0
while data:
    d = bz2.BZ2Decompressor() if kind == "bzip2" else lzma.LZMADecompressor(memlimit=1 << 29)
    part = d.decompress(data, 1 << 20)
    while True:
        size += len(part)
        if size > limit: sys.exit(3)
        sys.stdout.buffer.write(part)
        if d.eof: break
        if d.needs_input: sys.exit(1)
        part = d.decompress(b"", 1 << 20)
    data = d.unused_data.lstrip(b"\\0")
`;

function withPython(kind: Kind, data: Buffer, limit: number): Buffer {
  const bin = findPython();
  if (!bin) throw new Error("the archive needs Python to be opened");
  const run = spawnSync(bin, ["-I", "-c", PYTHON_DECOMPRESS, kind, String(limit)], { cwd: os.tmpdir(), input: data, maxBuffer: limit + 1024, timeout: 60_000 });
  if (run.status === 3) throw Object.assign(new Error("too large"), { code: "ERR_BUFFER_TOO_LARGE" });
  if (run.status !== 0) throw new Error("the archive is damaged");
  return run.stdout;
}
