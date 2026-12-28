import { spawnSync } from "node:child_process";
import os from "node:os";
import { basename, posix } from "node:path/posix";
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

type Kind = "zip" | "zip-behind" | "gzip" | "tar" | "brotli" | "bzip2" | "xz" | "zstd" | "asar" | "other";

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
  if (isAsar(data)) return "asar";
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
      const tree = open(file, kind, budget.bytes, plain);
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

function open({ path, data }: PackageFile, kind: Kind, limit: number, plain: Map<string, Buffer>): PackageTree {
  const name = basename(path);
  if (kind === "asar") return openAsar(name, path, data, limit, plain);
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

/**
 * An Electron `.asar` has no magic bytes: a Chromium pickle holding the size of
 * the next pickle, which holds a JSON directory tree, then the files end to
 * end. The sizes have to add up exactly, and the JSON has to start where the
 * pickles say it does.
 */
function isAsar(data: Buffer): boolean {
  if (data.length < 16 || data.readUInt32LE(0) !== 4) return false;
  const headerSize = data.readUInt32LE(4);
  const jsonLength = data.readUInt32LE(12);
  return (
    jsonLength >= 2 &&
    data.readUInt32LE(8) === headerSize - 4 &&
    headerSize === 8 + Math.ceil(jsonLength / 4) * 4 &&
    8 + headerSize <= data.length &&
    data[16] === 0x7b // {
  );
}

const isRecord = (value: unknown): value is Record<string, unknown> => typeof value === "object" && value !== null && !Array.isArray(value);

/** Opens an `.asar` in memory. Nothing is written to disk, so a hostile name or offset has nothing to act on. */
function openAsar(name: string, path: string, data: Buffer, limit: number, plain: Map<string, Buffer>): PackageTree {
  const headerSize = data.readUInt32LE(4);
  const jsonLength = data.readUInt32LE(12);
  let header: unknown;
  try {
    header = JSON.parse(data.toString("utf8", 16, 16 + jsonLength));
  } catch {
    throw new Error("the archive is damaged");
  }
  const root = isRecord(header) ? header.files : undefined;
  if (!isRecord(root)) throw new Error("the archive is damaged");
  const start = 8 + headerSize;
  const files = new Map<string, PackageFile>();
  const tooLarge: string[] = [];
  const unread: UnreadFile[] = [];
  const links: [string, string][] = [];
  let total = 0;
  let entries = 0;
  const walk = (node: Record<string, unknown>, prefix: string): void => {
    for (const [entryName, entry] of Object.entries(node)) {
      if (++entries > LIMITS.entries) throw new Error(`the archive holds more than ${LIMITS.entries} files`);
      const here = prefix ? `${prefix}/${entryName}` : entryName;
      // Electron refuses a name that is not one plain component, so such a file never runs from here.
      if (entryName === "" || entryName === "." || entryName === ".." || /[\\/\0]/.test(entryName) || !isRecord(entry)) {
        unread.push({ file: here, reason: "unreadable" });
        continue;
      }
      if (isRecord(entry.files)) {
        walk(entry.files, here);
        continue;
      }
      if (typeof entry.link === "string") {
        links.push([here, entry.link]);
        continue;
      }
      const size = entry.size;
      if (typeof size !== "number" || !Number.isSafeInteger(size) || size < 0) {
        unread.push({ file: here, reason: "unreadable" });
        continue;
      }
      if (entry.unpacked === true) {
        // Electron keeps such a file beside the archive, in a folder of the
        // same name. When the package ships that copy, the outer scan reads
        // it; when it does not, the file is simply not here to read.
        if (!plain.has(`${path.replace(/\.asar$/i, "")}.unpacked/${here}`)) unread.push({ file: here, reason: "unreadable" });
        continue;
      }
      const offset = typeof entry.offset === "string" && /^\d+$/.test(entry.offset) ? Number(entry.offset) : Number.NaN;
      if (!Number.isSafeInteger(offset) || start + offset + size > data.length) {
        unread.push({ file: here, reason: "unreadable" });
        continue;
      }
      if (size > LIMITS.file) {
        tooLarge.push(here);
        continue;
      }
      total += size;
      if (total > limit) throw new Error("the archive unpacks to more than the size limit");
      files.set(here, { path: here, data: data.subarray(start + offset, start + offset + size) });
    }
  };
  walk(root, "");
  // A link is read as the file it points at, the way Electron loads it. One
  // that leads out of the archive, or in a circle, is listed as not read.
  for (let round = 0; round <= links.length; round++) {
    let progress = false;
    for (const [here, target] of links) {
      if (files.has(here)) continue;
      const dir = here.includes("/") ? here.slice(0, here.lastIndexOf("/")) : "";
      const candidates = [posix.normalize(target), posix.normalize(dir ? `${dir}/${target}` : target)];
      const found = candidates.find((c) => !c.startsWith("../") && c !== ".." && !posix.isAbsolute(c) && files.has(c));
      if (found) {
        // A copy of its own: findings are told apart by the buffer they came
        // from, so sharing one would silence the second file.
        const data = files.get(found)!.data;
        total += data.length;
        if (total > limit) throw new Error("the archive unpacks to more than the size limit");
        files.set(here, { path: here, data: Buffer.from(data) });
        progress = true;
      }
    }
    if (!progress) break;
  }
  for (const [here, target] of links) {
    if (files.has(here)) continue;
    const resolved = posix.normalize(target);
    // A link to a file that is not there loads nothing. One that climbs out
    // of the archive can load whatever sits beside it.
    if (posix.isAbsolute(target) || resolved.startsWith("../") || resolved === "..") unread.push({ file: here, reason: "outside-link" });
    else if (links.some(([other]) => other === resolved)) unread.push({ file: here, reason: "unreadable" });
  }
  return { source: name, ecosystem: "unknown", local: false, files, tooLarge, unread };
}
