import { posix } from "node:path";
import zlib from "node:zlib";

export interface ArchiveEntry {
  path: string;
  data: Buffer;
  /** Comes from a link. pip follows those, npm leaves them out. */
  link?: boolean;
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

export function isZip(name: string, data: Buffer): boolean {
  return data.subarray(0, 2).equals(Buffer.from([0x50, 0x4b])) || /\.(whl|zip)$/i.test(name);
}

/** Unpacks in memory. Nothing is written to disk, so hostile paths and links have nothing to act on. */
export function unpack(name: string, data: Buffer): Unpacked {
  if (isZip(name, data)) return unzip(data);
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
  const links: { path: string; target: string }[] = [];
  let offset = 0;
  let blank = false;
  let longName: string | undefined;
  let longLink: string | undefined;
  let longSize: number | undefined;
  while (offset + 512 <= tar.length) {
    const header = tar.subarray(offset, offset + 512);
    if (header.every((b) => b === 0)) {
      // npm ends at two empty blocks and reads on after a single one, so files can hide behind it.
      if (blank) break;
      blank = true;
      offset += 512;
      continue;
    }
    blank = false;
    const type = String.fromCharCode(header[156] || 48);
    const extra = type === "x" || type === "L" || type === "K" || type === "g";
    const size = extra ? tarNumber(header.subarray(124, 136)) : (longSize ?? tarNumber(header.subarray(124, 136)));
    const body = tar.subarray(offset + 512, offset + 512 + size);
    if (body.length < size) throw new Error("the archive is cut short");
    offset += 512 + Math.ceil(size / 512) * 512;
    if (type === "x") {
      const pax = paxFields(body);
      longName = pax.get("path") ?? longName;
      longLink = pax.get("linkpath") ?? longLink;
      const declared = Number(pax.get("size") ?? NaN);
      if (Number.isSafeInteger(declared) && declared >= 0) longSize = declared;
      continue;
    }
    if (type === "L") {
      longName = cString(body);
      continue;
    }
    if (type === "K") {
      longLink = cString(body);
      continue;
    }
    if (type === "g") continue;
    const prefix = header.toString("latin1", 257, 262) === "ustar" ? cString(header.subarray(345, 500)) : "";
    const short = cString(header.subarray(0, 100));
    const path = longName ?? (prefix ? `${prefix}/${short}` : short);
    const target = longLink ?? cString(header.subarray(157, 257));
    longName = longLink = longSize = undefined;
    // A hard link names its target from the top of the archive, a symbolic one from where it stands.
    if (type === "1") links.push({ path, target });
    if (type === "2" && !target.startsWith("/")) links.push({ path, target: posix.join(posix.dirname(path), target) });
    if (type !== "0" && type !== "7") continue;
    add(out, path, () => body, size);
  }
  followLinks(out, links);
  return out;
}

/** pip follows links, so `setup.py` may be a link to a file with a harmless name. */
function followLinks(out: Unpacked, links: { path: string; target: string }[]): void {
  if (links.length === 0) return;
  const files = new Map(out.entries.map((e) => [e.path, e.data]));
  // A link to a link needs a second look. Longer chains do not occur in packages.
  for (let round = 0; round < 3; round++) {
    for (const { path, target } of links) {
      const data = files.get(clean(posix.normalize(target)));
      if (data === undefined || files.has(clean(path))) continue;
      add(out, path, () => data, data.length, true);
      files.set(clean(path), data);
    }
  }
}

function tarNumber(field: Buffer): number {
  // GNU tar can store a size in binary.
  if (field[0] & 0x80) {
    let big = field[0] & 0x7f;
    for (const b of field.subarray(1)) big = big * 256 + b;
    if (!Number.isSafeInteger(big)) throw new Error("the archive is damaged");
    return big;
  }
  const n = parseInt(cString(field).trim() || "0", 8);
  if (!Number.isFinite(n) || n < 0) throw new Error("the archive is damaged");
  return n;
}

function cString(field: Buffer): string {
  const end = field.indexOf(0);
  return field.toString("utf8", 0, end < 0 ? field.length : end);
}

function paxFields(body: Buffer): Map<string, string> {
  const fields = new Map<string, string>();
  let at = 0;
  while (at < body.length) {
    const space = body.indexOf(32, at);
    if (space < 0) break;
    const length = Number(body.toString("latin1", at, space));
    if (!Number.isInteger(length) || length <= 0) break;
    const record = body.toString("utf8", space + 1, at + length - 1);
    const equals = record.indexOf("=");
    if (equals > 0) fields.set(record.slice(0, equals), record.slice(equals + 1));
    at += length;
  }
  return fields;
}

function unzip(zip: Buffer): Unpacked {
  const out: Unpacked = { entries: [], tooLarge: [], size: 0 };
  if (zip.length < 22) throw new Error("the archive is damaged");
  let end = zip.length - 22;
  while (end >= 0 && end > zip.length - 66_000 && zip.readUInt32LE(end) !== 0x06054b50) end--;
  if (end < 0 || zip.readUInt32LE(end) !== 0x06054b50) throw new Error("the archive is damaged");
  // Python goes by the size of the directory and not by the number of files it claims, and allows bytes in front of the archive.
  const size = zip.readUInt32LE(end + 12);
  let at = end - size;
  const shift = at - zip.readUInt32LE(end + 16);
  if (size === 0xffffffff || at < 0 || shift < 0) throw new Error("the archive is damaged");
  while (at < end) {
    if (at + 46 > zip.length || zip.readUInt32LE(at) !== 0x02014b50) throw new Error("the archive is damaged");
    const method = zip.readUInt16LE(at + 10);
    const packed = zip.readUInt32LE(at + 20);
    const unpacked = zip.readUInt32LE(at + 24);
    const nameLength = zip.readUInt16LE(at + 28);
    const local = shift + zip.readUInt32LE(at + 42);
    // Python cuts a name at a zero byte, so "a.py\0.txt" installs as "a.py".
    const path = cString(zip.subarray(at + 46, at + 46 + nameLength));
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
    add(out, path, () => (method === 0 ? raw : inflate(() => zlib.inflateRawSync(raw, { maxOutputLength: LIMITS.file }))), unpacked);
  }
  return out;
}

function add(out: Unpacked, path: string, read: () => Buffer, size: number, link?: boolean): void {
  if (out.entries.length >= LIMITS.entries) throw new Error(`the archive holds more than ${LIMITS.entries} files`);
  const name = clean(path);
  if (size > LIMITS.file) {
    out.tooLarge.push(name);
    return;
  }
  const data = read();
  out.size += data.length;
  if (out.size > LIMITS.total) throw new Error("the archive unpacks to more than the size limit");
  out.entries.push(link ? { path: name, data, link } : { path: name, data });
}

function clean(path: string): string {
  return path.replaceAll("\\", "/").split("/").filter((p) => p !== "" && p !== "." && p !== "..").join("/");
}
