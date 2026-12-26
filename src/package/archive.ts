import zlib from "node:zlib";

export interface ArchiveEntry {
  path: string;
  data: Buffer;
}

export interface Unpacked {
  entries: ArchiveEntry[];
  /** Files left out because they are over the size limit. */
  tooLarge: string[];
  /** Bytes unpacked so far. */
  size: number;
}

export const LIMITS = {
  /** One file. Larger ones are reported as unread. */
  file: 40 * 1024 * 1024,
  /** Everything together, so that a decompression bomb stops early. */
  total: 600 * 1024 * 1024,
  entries: 60_000
};

/** Unpacks in memory. Nothing is written to disk, so hostile paths and links have nothing to act on. */
export function unpack(name: string, data: Buffer): Unpacked {
  if (data.subarray(0, 2).equals(Buffer.from([0x50, 0x4b]))) return unzip(data);
  if (data[0] === 0x1f && data[1] === 0x8b) return untar(inflate(() => zlib.gunzipSync(data, { maxOutputLength: LIMITS.total })));
  if (data.length > 262 && data.toString("latin1", 257, 262) === "ustar") return untar(data);
  throw new Error(`${name} is not a .tgz, .tar.gz, .whl or .zip archive`);
}

function inflate(run: () => Buffer): Buffer {
  try {
    return run();
  } catch (err) {
    if ((err as { code?: string }).code === "ERR_BUFFER_TOO_LARGE") throw new Error("the archive unpacks to more than the size limit");
    throw new Error("the archive is damaged");
  }
}

function untar(tar: Buffer): Unpacked {
  const out: Unpacked = { entries: [], tooLarge: [], size: 0 };
  let offset = 0;
  let longName: string | undefined;
  while (offset + 512 <= tar.length) {
    const header = tar.subarray(offset, offset + 512);
    if (header.every((b) => b === 0)) break;
    const size = tarNumber(header.subarray(124, 136));
    const type = String.fromCharCode(header[156] || 48);
    const body = tar.subarray(offset + 512, offset + 512 + size);
    if (body.length < size) throw new Error("the archive is cut short");
    offset += 512 + Math.ceil(size / 512) * 512;
    if (type === "x") {
      longName = paxPath(body) ?? longName;
      continue;
    }
    if (type === "L") {
      longName = cString(body);
      continue;
    }
    if (type === "g") continue;
    const prefix = header.toString("latin1", 257, 262) === "ustar" ? cString(header.subarray(345, 500)) : "";
    const short = cString(header.subarray(0, 100));
    const path = longName ?? (prefix ? `${prefix}/${short}` : short);
    longName = undefined;
    if (type !== "0" && type !== "7") continue;
    add(out, path, () => body, size);
  }
  return out;
}

function tarNumber(field: Buffer): number {
  // GNU tar stores sizes over 8 GB in binary, which is far over any limit here.
  if (field[0] & 0x80) throw new Error("the archive holds a file that is too large");
  const n = parseInt(cString(field).trim() || "0", 8);
  if (!Number.isFinite(n) || n < 0) throw new Error("the archive is damaged");
  return n;
}

function cString(field: Buffer): string {
  const end = field.indexOf(0);
  return field.toString("utf8", 0, end < 0 ? field.length : end);
}

function paxPath(body: Buffer): string | undefined {
  let at = 0;
  let found: string | undefined;
  while (at < body.length) {
    const space = body.indexOf(32, at);
    if (space < 0) break;
    const length = Number(body.toString("latin1", at, space));
    if (!Number.isInteger(length) || length <= 0) break;
    const record = body.toString("utf8", space + 1, at + length - 1);
    if (record.startsWith("path=")) found = record.slice(5);
    at += length;
  }
  return found;
}

function unzip(zip: Buffer): Unpacked {
  const out: Unpacked = { entries: [], tooLarge: [], size: 0 };
  let end = zip.length - 22;
  while (end >= 0 && end > zip.length - 66_000 && zip.readUInt32LE(end) !== 0x06054b50) end--;
  if (end < 0 || zip.readUInt32LE(end) !== 0x06054b50) throw new Error("the archive is damaged");
  const count = zip.readUInt16LE(end + 10);
  let at = zip.readUInt32LE(end + 16);
  for (let i = 0; i < count; i++) {
    if (at + 46 > zip.length || zip.readUInt32LE(at) !== 0x02014b50) throw new Error("the archive is damaged");
    const method = zip.readUInt16LE(at + 10);
    const packed = zip.readUInt32LE(at + 20);
    const size = zip.readUInt32LE(at + 24);
    const nameLength = zip.readUInt16LE(at + 28);
    const local = zip.readUInt32LE(at + 42);
    const path = zip.toString("utf8", at + 46, at + 46 + nameLength);
    at += 46 + nameLength + zip.readUInt16LE(at + 30) + zip.readUInt16LE(at + 32);
    if (path.endsWith("/")) continue;
    if (local + 30 > zip.length) throw new Error("the archive is damaged");
    const start = local + 30 + zip.readUInt16LE(local + 26) + zip.readUInt16LE(local + 28);
    const raw = zip.subarray(start, start + packed);
    if (method !== 0 && method !== 8) {
      out.tooLarge.push(clean(path));
      continue;
    }
    // The declared size is only a claim, so the real output is capped as well.
    add(out, path, () => (method === 0 ? raw : inflate(() => zlib.inflateRawSync(raw, { maxOutputLength: LIMITS.file }))), size);
  }
  return out;
}

function add(out: Unpacked, path: string, read: () => Buffer, size: number): void {
  if (out.entries.length >= LIMITS.entries) throw new Error(`the archive holds more than ${LIMITS.entries} files`);
  const name = clean(path);
  if (size > LIMITS.file) {
    out.tooLarge.push(name);
    return;
  }
  const data = read();
  out.size += data.length;
  if (out.size > LIMITS.total) throw new Error("the archive unpacks to more than the size limit");
  out.entries.push({ path: name, data });
}

function clean(path: string): string {
  return path.replaceAll("\\", "/").split("/").filter((p) => p !== "" && p !== "." && p !== "..").join("/");
}
