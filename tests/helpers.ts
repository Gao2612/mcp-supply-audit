import zlib from "node:zlib";
import { audit, AuditOptions } from "../src/audit.js";
import { AuditResult, Ecosystem, LEVEL_RANK, Level, PackageTree, RegistryFacts, RuleId } from "../src/types.js";

export interface Scan extends AuditOptions {
  source?: string;
  ecosystem?: Ecosystem;
  facts?: RegistryFacts;
  local?: boolean;
}

export function scan(files: Record<string, string | Buffer>, options: Scan = {}): Promise<AuditResult> {
  const tree: PackageTree = {
    source: options.source ?? "sample.tgz",
    ecosystem: options.ecosystem ?? "npm",
    local: options.local ?? false,
    files: new Map(Object.entries(files).map(([path, data]) => [path, { path, data: Buffer.from(data as string) }])),
    tooLarge: []
  };
  return audit({ target: "sample", trees: [tree], facts: options.facts, notes: [] }, options);
}

/** Scans one JavaScript file that nothing runs at install time. */
export const js = (code: string) => scan({ "index.js": code });
export const py = (code: string) => scan({ "sample/__init__.py": code }, { ecosystem: "pypi" });

/** The worst level a rule reached, or undefined. */
export function level(result: AuditResult, rule: RuleId): Level | undefined {
  return result.findings.filter((f) => f.rule === rule).sort((a, b) => LEVEL_RANK[b.level] - LEVEL_RANK[a.level])[0]?.level;
}

/** Findings that lower the score. */
export function scored(result: AuditResult): string[] {
  return result.findings.filter((f) => f.level !== "notice").map((f) => `${f.rule} ${f.level} ${f.title} (${f.file}:${f.line})`);
}

/** Writes the checksum into a tar header. */
export function seal(header: Buffer): Buffer {
  header.fill(32, 148, 156);
  header.write(`${header.subarray(0, 512).reduce((a, b) => a + b, 0).toString(8).padStart(6, "0")}\0`, 148);
  return header;
}

/** A list of pairs instead of an object can name a file twice. */
export function tarball(files: Record<string, string | Buffer> | [string, string][]): Buffer {
  const parts: Buffer[] = [];
  for (const [path, content] of Array.isArray(files) ? files : Object.entries(files)) {
    const data = Buffer.from(content as string);
    const header = Buffer.alloc(512);
    header.write(path, 0, 100);
    header.write("0000644\0", 100);
    header.write(data.length.toString(8).padStart(11, "0") + "\0", 124);
    header.write("0", 156);
    header.write("ustar\0" + "00", 257);
    seal(header);
    parts.push(header, data, Buffer.alloc((512 - (data.length % 512)) % 512));
  }
  return zlib.gzipSync(Buffer.concat([...parts, Buffer.alloc(1024)]));
}

export function zip(files: Record<string, string | Buffer> | [string, string][]): Buffer {
  const locals: Buffer[] = [];
  const central: Buffer[] = [];
  let offset = 0;
  const list = Array.isArray(files) ? files : Object.entries(files);
  for (const [path, content] of list) {
    const name = Buffer.from(path);
    const data = Buffer.from(content as string);
    const packed = zlib.deflateRawSync(data);
    const local = Buffer.alloc(30);
    local.writeUInt32LE(0x04034b50, 0);
    local.writeUInt16LE(8, 8);
    local.writeUInt16LE(name.length, 26);
    locals.push(local, name, packed);
    const entry = Buffer.alloc(46);
    entry.writeUInt32LE(0x02014b50, 0);
    entry.writeUInt16LE(8, 10);
    entry.writeUInt32LE(packed.length, 20);
    entry.writeUInt32LE(data.length, 24);
    entry.writeUInt16LE(name.length, 28);
    entry.writeUInt32LE(offset, 42);
    central.push(entry, name);
    offset += 30 + name.length + packed.length;
  }
  const directory = Buffer.concat(central);
  const end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50, 0);
  end.writeUInt16LE(list.length, 10);
  end.writeUInt32LE(directory.length, 12);
  end.writeUInt32LE(offset, 16);
  return Buffer.concat([...locals, directory, end]);
}
