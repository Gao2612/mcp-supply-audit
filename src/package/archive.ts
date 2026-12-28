import { posix } from "node:path";
import zlib from "node:zlib";
import { UnreadFile } from "../types.js";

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
  /** Files that are there and cannot be read here, though an installer might. */
  unread: UnreadFile[];
  /** Every name in it, those of folders and links too. */
  names: string[];
  /** What pip gets, when it stops at a place in a tar where npm reads on, such as a single empty block. */
  short?: Unpacked;
  /** Bytes unpacked so far, and how many there may be. */
  size: number;
  limit: number;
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
export function unpack(name: string, data: Buffer, limit = LIMITS.total): Unpacked {
  if (isZip(name, data)) return unzip(data, limit);
  if (data[0] === 0x1f && data[1] === 0x8b) return untar(inflate(() => zlib.gunzipSync(data, { maxOutputLength: limit })), limit);
  if (isHeader(data.subarray(0, 512))) return untar(data, limit);
  throw new Error(`${name} is not a .tgz, .tar.gz, .whl or .zip archive`);
}

export function inflate(run: () => Buffer): Buffer {
  try {
    return run();
  } catch (err) {
    if ((err as { code?: string }).code === "ERR_BUFFER_TOO_LARGE") throw new Error("the archive unpacks to more than the size limit");
    throw new Error("the archive is damaged");
  }
}

function untar(tar: Buffer, limit: number, forPip = false): Unpacked {
  const out: Unpacked = { entries: [], tooLarge: [], unread: [], names: [], size: 0, limit };
  const links = new Map<string, Set<string>>();
  const link = (path: string, target: string) => void links.set(clean(path), (links.get(clean(path)) ?? new Set()).add(clean(target)));
  let offset = 0;
  let blank = false;
  let more = false;
  let longName: string | undefined;
  let longLink: string | undefined;
  let longSize: number | undefined;
  let sparse = false;
  while (offset + 512 <= tar.length) {
    const header = tar.subarray(offset, offset + 512);
    if (header.every((b) => b === 0)) {
      // npm ends at two empty blocks and reads on after a single one, so files can hide behind it.
      if (blank || forPip) break;
      blank = true;
      offset += 512;
      continue;
    }
    more ||= blank;
    blank = false;
    // npm skips a header that does not add up and takes what follows for the next one, so a text could hold files.
    if (!isHeader(header)) throw new Error("the archive is damaged");
    const type = String.fromCharCode(header[156] || 48);
    const extra = "xXgLK".includes(type);
    let size = extra ? tarNumber(header.subarray(124, 136)) : (longSize ?? tarNumber(header.subarray(124, 136)));
    // Whatever size a folder claims, it has no content.
    if (type === "5") size = 0;
    const body = tar.subarray(offset + 512, offset + 512 + size);
    if (body.length < size) throw new Error("the archive is cut short");
    const path = longName ?? nameOf(header);
    // The list of holes of a file that is stored without them can go on behind the header.
    for (let next = type === "S" && header[482] === 1; next; offset += 512) next = tar[offset + 512 + 504] === 1;
    // For npm a name that ends in a slash is a folder, whatever its kind, and the next file follows at once.
    // pip only does that for the oldest kind of file, and looks at the short name.
    const forNpm = path.endsWith("/");
    const slash = forPip ? header[156] === 0 && nameOf(header).endsWith("/") : forNpm;
    const bare = !extra && size > 0 && (slash || "12346".includes(type));
    const follows = bare && isHeader(body.subarray(0, 512));
    offset += follows ? 512 : 512 + Math.ceil(size / 512) * 512;
    if (!extra && size > 0 && forNpm !== (header[156] === 0 && nameOf(header).endsWith("/"))) more = true;
    if (bare && !follows) {
      // npm searches on for a header, and pip takes this for the end.
      for (let at = 512; slash && !forPip && at < size; at += 512) if (isHeader(body.subarray(at, at + 512))) throw new Error("the archive is damaged");
      if (forPip) offset = tar.length;
      more = true;
    }
    if (type === "x" || type === "X") {
      const pax = paxFields(body);
      longName = pax.get("GNU.sparse.name") ?? pax.get("path") ?? longName;
      longLink = pax.get("linkpath") ?? longLink;
      sparse ||= [...pax.keys()].some((k) => k.startsWith("GNU.sparse."));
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
    if (type === "g") {
      // git writes a comment here. For pip a name in it holds for every file that follows.
      const name = [...paxFields(body)].find(([k]) => k === "path" || k === "linkpath" || k === "size" || k.startsWith("GNU.sparse."));
      if (name) out.unread.push({ file: clean(name[1]), reason: "unreadable" });
      continue;
    }
    const target = longLink ?? cString(header.subarray(157, 257));
    out.names.push(path);
    // Files with holes are stored in a form of their own, and an old kind of header renames the next file for npm only.
    if (sparse || type === "S" || type === "N" || type === "M") out.unread.push({ file: clean(path), reason: "unreadable" });
    longName = longLink = longSize = undefined;
    const isFile = !"123456SNM".includes(type) && !sparse;
    sparse = false;
    // A hard link names its target from the top of the archive, a symbolic one from where it stands.
    if (type === "1") link(path, target);
    if (type === "2") {
      const from = posix.join(posix.dirname(clean(path)), target);
      if (target.startsWith("/") || from === ".." || from.startsWith("../")) out.unread.push({ file: clean(path), reason: "outside-link" });
      else link(path, from);
    }
    // pip takes a kind that it does not know for a file.
    if (isFile) add(out, path, () => body, size);
  }
  followLinks(out, links);
  if (more && !forPip) out.short = untar(tar, limit, true);
  return out;
}

function nameOf(header: Buffer): string {
  const prefix = header.toString("latin1", 257, 262) === "ustar" ? cString(header.subarray(345, 500)) : "";
  const short = cString(header.subarray(0, 100));
  return prefix ? `${prefix}/${short}` : short;
}

/** The sum over a header has to match the one that is written in it. */
export function isHeader(header: Buffer): boolean {
  if (header.length < 512) return false;
  let sum = 8 * 32;
  let signed = 8 * 32;
  for (let i = 0; i < 512; i++) {
    if (i >= 148 && i < 156) continue;
    sum += header[i];
    signed += (header[i] << 24) >> 24;
  }
  const written = parseInt(cString(header.subarray(148, 156)).trim(), 8);
  return written === sum || written === signed;
}

/** pip follows links, so `setup.py` may be a link to a file with a harmless name, also in the place of a file. */
function followLinks(out: Unpacked, links: Map<string, Set<string>>): void {
  if (links.size === 0) return;
  const files = new Map<string, Buffer[]>();
  for (const { path, data } of out.entries) files.set(path, [...(files.get(path) ?? []), data]);
  // Every place that a path leads to, through a linked folder too. A link can be there twice, and links can go in circles.
  const places = (path: string): Set<string> => {
    const found = new Set([path]);
    for (const at of found) {
      if (found.size > 40) break;
      const parts = at.split("/");
      for (let n = 1; n <= parts.length; n++) for (const target of links.get(parts.slice(0, n).join("/")) ?? []) found.add(clean([target, ...parts.slice(n)].join("/")));
    }
    found.delete(path);
    return found;
  };
  for (const path of links.keys()) {
    // A hard link keeps the content of its moment, so when the file is there twice, both count.
    for (const from of places(path)) for (const data of files.get(from) ?? []) add(out, path, () => data, data.length, true);
  }
  // What is written behind a linked folder, or over a link, lands where the link leads.
  for (const { path, data } of [...out.entries]) for (const place of places(path)) add(out, place, () => data, data.length, true);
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

function unzip(zip: Buffer, limit: number): Unpacked {
  const out: Unpacked = { entries: [], tooLarge: [], unread: [], names: [], size: 0, limit };
  if (zip.length < 22) throw new Error("the archive is damaged");
  let end = zip.length - 22;
  while (end >= 0 && end > zip.length - 66_000 && zip.readUInt32LE(end) !== 0x06054b50) end--;
  if (end < 0 || zip.readUInt32LE(end) !== 0x06054b50) throw new Error("the archive is damaged");
  // Python goes by the size of the directory and not by the number of files it claims, and allows bytes in front of the archive.
  const size = zip.readUInt32LE(end + 12);
  let at = end - size;
  const shift = at - zip.readUInt32LE(end + 16);
  if (size === 0xffffffff || at < 0 || shift < 0) throw new Error("the archive is damaged");
  const ranges: [number, number][] = [[at, zip.length]];
  while (at < end) {
    if (at + 46 > zip.length || zip.readUInt32LE(at) !== 0x02014b50) throw new Error("the archive is damaged");
    const encrypted = (zip.readUInt16LE(at + 8) & 1) !== 0;
    const method = zip.readUInt16LE(at + 10);
    const packed = zip.readUInt32LE(at + 20);
    const unpacked = zip.readUInt32LE(at + 24);
    const nameLength = zip.readUInt16LE(at + 28);
    const local = shift + zip.readUInt32LE(at + 42);
    // Python cuts a name at a zero byte, so "a.py\0.txt" installs as "a.py".
    const rawName = zip.subarray(at + 46, at + 46 + nameLength);
    const path = cString(rawName);
    const second = unicodeName(zip.subarray(at + 46 + nameLength, at + 46 + nameLength + zip.readUInt16LE(at + 30)));
    at += 46 + nameLength + zip.readUInt16LE(at + 30) + zip.readUInt16LE(at + 32);
    out.names.push(second ?? path);
    if (local + 30 > zip.length) throw new Error("the archive is damaged");
    const start = local + 30 + zip.readUInt16LE(local + 26) + zip.readUInt16LE(local + 28);
    ranges.push([local, start + packed]);
    if (path.endsWith("/") && !second) continue;
    const raw = zip.subarray(start, start + packed);
    // Python also unpacks bzip2 and LZMA. A tool that goes by the name in front of the content finds another file.
    if (encrypted || (method !== 0 && method !== 8) || !zip.subarray(local + 30, local + 30 + zip.readUInt16LE(local + 26)).equals(rawName)) {
      out.unread.push({ file: clean(path), reason: "unreadable" });
      continue;
    }
    // The declared size is only a claim, so the real output is capped as well.
    const read = () => (method === 0 ? raw : inflate(() => zlib.inflateRawSync(raw, { maxOutputLength: LIMITS.file })));
    add(out, path, read, unpacked);
    if (second !== undefined && second !== path && !second.endsWith("/")) add(out, second, read, unpacked);
  }
  out.unread.push(...unlisted(zip, ranges));
  return out;
}

/** Newer versions of Python prefer the name in this extra field. */
function unicodeName(extra: Buffer): string | undefined {
  for (let at = 0; at + 4 <= extra.length; at += 4 + extra.readUInt16LE(at + 2)) {
    if (extra.readUInt16LE(at) === 0x7075) return cString(extra.subarray(at + 9, at + 4 + extra.readUInt16LE(at + 2)));
  }
  return undefined;
}

/** Files that lie in the archive but not in its directory. Tools that read from front to back unpack them. */
function unlisted(zip: Buffer, ranges: [number, number][]): UnreadFile[] {
  const found: UnreadFile[] = [];
  let from = 0;
  for (const [start, stop] of ranges.sort((a, b) => a[0] - b[0])) {
    const gap = zip.subarray(from, start);
    for (let at = gap.indexOf("PK\x03\x04"); at >= 0 && at + 30 <= gap.length; at = gap.indexOf("PK\x03\x04", at + 4)) {
      found.push({ file: clean(cString(gap.subarray(at + 30, at + 30 + gap.readUInt16LE(at + 26)))), reason: "unreadable" });
      if (found.length >= 100) return found;
    }
    from = Math.max(from, stop);
  }
  return found;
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
  if (out.size > out.limit) throw new Error("the archive unpacks to more than the size limit");
  out.entries.push(link ? { path: name, data, link } : { path: name, data });
}

function clean(path: string): string {
  const parts: string[] = [];
  for (const part of path.replaceAll("\\", "/").split("/")) {
    // As on a disk, but never above the top.
    if (part === "..") parts.pop();
    else if (part !== "" && part !== ".") parts.push(part);
  }
  return parts.join("/");
}
