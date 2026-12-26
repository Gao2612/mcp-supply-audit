import crypto from "node:crypto";
import { RegistryFacts } from "../types.js";

const MAX_DOWNLOAD = 150 * 1024 * 1024;

export interface Download {
  file: string;
  data: Buffer;
}

export interface Fetched {
  downloads: Download[];
  facts: RegistryFacts;
  notes: string[];
}

interface NpmVersion {
  version: string;
  deprecated?: string;
  scripts?: Record<string, string>;
  _npmUser?: { name?: string; trustedPublisher?: unknown };
  dist?: { tarball?: string; integrity?: string; shasum?: string; attestations?: unknown };
}

export async function fetchNpm(name: string, wanted: string | undefined, registry = "https://registry.npmjs.org"): Promise<Fetched> {
  if (!/^(@[a-z0-9~_.-]+\/)?[a-zA-Z0-9~_.-]+$/i.test(name)) throw new Error(`"${name}" is not an npm package name`);
  const doc = JSON.parse((await download(`${registry}/${name.replace("/", "%2f")}`)).toString("utf8")) as {
    "dist-tags"?: Record<string, string>;
    versions?: Record<string, NpmVersion>;
    time?: Record<string, string>;
  };
  const versions = doc.versions ?? {};
  const tag = wanted ?? "latest";
  const version = Object.hasOwn(versions, tag) ? tag : doc["dist-tags"]?.[tag];
  const meta = version === undefined ? undefined : versions[version];
  if (!version || !meta) throw new Error(`npm has no version "${tag}" of ${name}. Give an exact version or a tag, not a range.`);
  const tarball = meta.dist?.tarball;
  if (!tarball?.startsWith("https://")) throw new Error(`npm lists no https download for ${name}@${version}`);
  const data = await download(tarball);
  verifyNpm(data, meta.dist);
  const releases = Object.keys(versions)
    .map((v) => ({ version: v, time: doc.time?.[v] ? Date.parse(doc.time[v]) : undefined }))
    .sort((a, b) => (a.time ?? 0) - (b.time ?? 0));
  const facts: RegistryFacts = { ecosystem: "npm", name, version, releases, publishers: {}, installHooks: {}, provenance: {}, deprecated: meta.deprecated };
  for (const [v, m] of Object.entries(versions)) {
    if (m._npmUser?.name) (facts.publishers ??= {})[v] = { name: m._npmUser.name, trusted: Boolean(m._npmUser.trustedPublisher) };
    (facts.installHooks ??= {})[v] = ["preinstall", "install", "postinstall"].some((h) => m.scripts?.[h] !== undefined);
    (facts.provenance ??= {})[v] = Boolean(m.dist?.attestations);
  }
  return { downloads: [{ file: tarball.slice(tarball.lastIndexOf("/") + 1), data }], facts, notes: [] };
}

function verifyNpm(data: Buffer, dist: NpmVersion["dist"]): void {
  const sha512 = dist?.integrity?.split(/\s+/).find((i) => i.startsWith("sha512-"));
  const expected = sha512 ?? dist?.shasum;
  const actual = sha512 ? `sha512-${crypto.createHash("sha512").update(data).digest("base64")}` : crypto.createHash("sha1").update(data).digest("hex");
  if (expected !== actual) throw new Error("the download does not match the checksum that npm lists for it");
}

interface PypiFile {
  filename: string;
  url: string;
  packagetype: string;
  digests?: { sha256?: string };
  upload_time_iso_8601?: string;
}

export async function fetchPypi(name: string, wanted: string | undefined, index = "https://pypi.org"): Promise<Fetched> {
  if (!/^[a-z0-9]([a-z0-9._-]*[a-z0-9])?$/i.test(name)) throw new Error(`"${name}" is not a PyPI package name`);
  const project = JSON.parse((await download(`${index}/pypi/${name}/json`)).toString("utf8")) as {
    info: { version: string; name: string };
    releases?: Record<string, PypiFile[]>;
  };
  const version = wanted ?? project.info.version;
  const files = project.releases?.[version];
  if (!files || files.length === 0) throw new Error(`PyPI has no files for ${name}==${version}. Give an exact version, not a range.`);
  const picked: PypiFile[] = [];
  const wheels = files.filter((f) => f.packagetype === "bdist_wheel");
  const wheel = wheels.find((f) => /-any\.whl$/.test(f.filename)) ?? wheels.find((f) => /manylinux.*x86_64/.test(f.filename)) ?? wheels[0];
  if (wheel) picked.push(wheel);
  const sdist = files.find((f) => f.packagetype === "sdist" && /\.(tar\.gz|tgz|zip)$/.test(f.filename));
  if (sdist) picked.push(sdist);
  if (picked.length === 0) throw new Error(`PyPI has no wheel or source archive for ${name}==${version}`);
  const downloads: Download[] = [];
  for (const f of picked) {
    if (!f.url.startsWith("https://")) throw new Error(`PyPI lists no https download for ${f.filename}`);
    const data = await download(f.url);
    if (crypto.createHash("sha256").update(data).digest("hex") !== f.digests?.sha256) throw new Error(`${f.filename} does not match the checksum that PyPI lists for it`);
    downloads.push({ file: f.filename, data });
  }
  const notes: string[] = [];
  const others = wheels.length - (wheel ? 1 : 0);
  if (others > 0) notes.push(`${others} other wheel${others === 1 ? "" : "s"} of this version (for other systems) ${others === 1 ? "was" : "were"} not read.`);
  notes.push("PyPI does not publish who uploaded each version, so a change of maintainer was not checked.");
  const releases = Object.entries(project.releases ?? {})
    .map(([v, list]) => ({ version: v, time: list[0]?.upload_time_iso_8601 ? Date.parse(list[0].upload_time_iso_8601) : undefined }))
    .filter((r) => r.time !== undefined)
    .sort((a, b) => (a.time ?? 0) - (b.time ?? 0));
  return { downloads, facts: { ecosystem: "pypi", name: project.info.name, version, releases }, notes };
}

async function download(url: string): Promise<Buffer> {
  let response: Response;
  try {
    response = await fetch(url, { signal: AbortSignal.timeout(180_000), headers: { "user-agent": "mcp-supply-audit" } });
  } catch (err) {
    const cause = (err as { cause?: { message?: string } }).cause?.message;
    throw new Error(`could not reach ${new URL(url).host}${cause ? ` (${cause})` : ""}`);
  }
  if (response.status === 404) throw new Error(`${new URL(url).host} has no such package`);
  if (!response.ok || !response.body) throw new Error(`${new URL(url).host} answered ${response.status}`);
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunk of response.body) {
    const part = Buffer.from(chunk as Uint8Array);
    size += part.length;
    if (size > MAX_DOWNLOAD) throw new Error(`the download is over ${MAX_DOWNLOAD / 1024 / 1024} MB`);
    chunks.push(part);
  }
  return Buffer.concat(chunks);
}
