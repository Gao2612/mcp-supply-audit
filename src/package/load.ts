import fs from "node:fs";
import path from "node:path";
import { Ecosystem, OtherView, PackageFile, PackageTree, RegistryFacts, UnreadFile } from "../types.js";
import { ArchiveEntry, isZip, LIMITS, unpack } from "./archive.js";
import { fetchNpm, fetchPypi } from "./registry.js";

export interface Loaded {
  /** How the target was understood, e.g. `npm:chalk`. */
  target: string;
  trees: PackageTree[];
  facts?: RegistryFacts;
  notes: string[];
}

const SKIPPED_DIRS = new Set(["node_modules", ".git", ".hg", ".venv", "venv", "__pycache__", ".tox", ".mypy_cache"]);

/**
 * `npm:name`, `npm:name@1.2.3`, `pypi:name`, `pypi:name==1.2.3`, a directory, or
 * a downloaded archive. A bare name is looked up on npm unless `fallback` says otherwise.
 */
export async function loadTarget(target: string, fallback: Ecosystem = "npm"): Promise<Loaded> {
  const prefixed = /^(npm|pypi|pip):(.+)$/.exec(target);
  if (!prefixed && fs.existsSync(target)) return loadLocal(target);
  if (!prefixed && (/^[./~\\]/.test(target) || /\.(tgz|whl|zip|tar\.gz)$/.test(target))) throw new Error(`there is no file or directory at ${target}`);
  const ecosystem: Ecosystem = prefixed ? (prefixed[1] === "npm" ? "npm" : "pypi") : fallback;
  const spec = prefixed ? prefixed[2] : target;
  const m = ecosystem === "npm" ? /^(@?[^@]+)(?:@(.+))?$/.exec(spec) : /^([^=<>!~@\s[]+)(?:\[[^\]]*\])?(?:(?:==|@)(.+))?$/.exec(spec);
  if (!m) throw new Error(`"${spec}" is not a package name, optionally with an exact version`);
  const fetched = await (ecosystem === "npm" ? fetchNpm : fetchPypi)(m[1], m[2]);
  return {
    target: `${ecosystem}:${fetched.facts.name}${ecosystem === "npm" ? "@" : "=="}${fetched.facts.version}`,
    trees: fetched.downloads.map((d) => treeFromArchive(d.file, d.data, ecosystem)),
    facts: fetched.facts,
    notes: fetched.notes
  };
}

function loadLocal(target: string): Loaded {
  if (fs.statSync(target).isDirectory()) {
    const { tree, skipped } = treeFromDirectory(target);
    return { target, trees: [tree], notes: skipped.length > 0 ? [`Did not look into ${skipped.join(", ")}. ${skipped.length > 1 ? "They hold" : "It holds"} other packages or generated files.`] : [] };
  }
  return { target, trees: [treeFromArchive(path.basename(target), fs.readFileSync(target))], notes: [] };
}

/** `ecosystem` says which installer the archive is for, when that is known. */
export function treeFromArchive(name: string, data: Buffer, ecosystem?: Ecosystem): PackageTree {
  const { entries, tooLarge } = unpack(name, data);
  const wheel = /\.whl$/i.test(name);
  const npm = !isZip(name, data) && (ecosystem === "npm" || (ecosystem === undefined && entries.some((e) => /^[^/]+\/package\.json$/.test(e.path))));
  const top = topDirectory([...entries.map((e) => e.path), ...tooLarge]);
  // npm drops the first directory of every path, so two of them end up in one. pip and
  // everything that unpacks a .zip only drop a directory that holds the whole archive.
  const place = (path: string): string => (wheel ? path : npm ? path.slice(path.indexOf("/") + 1) : top ? path.slice(top.length + 1) : path);
  // npm leaves out links and whatever lies beside the first directory, so neither replaces a file.
  const order = npm ? [...entries.filter((e) => e.link || !e.path.includes("/")), ...entries.filter((e) => !e.link && e.path.includes("/"))] : entries;
  const { files, others, repeated } = arrange(order, place);
  const folded = foldNames(files);
  if (folded) others.push({ files: folded, when: "case" });
  if (!wheel && !top && !isZip(name, data) && ecosystem === undefined) others.push({ files: arrange(entries, (path) => (npm ? path : path.slice(path.indexOf("/") + 1))).files, when: "folders" });
  return {
    source: name,
    ecosystem: ecosystemOf(files, wheel),
    local: false,
    files,
    tooLarge: tooLarge.map(place),
    unread: repeated.map((file) => ({ file, reason: "repeated" })),
    ...(others.length > 0 ? { others } : {})
  };
}

/** The directory that holds everything, if there is one. */
function topDirectory(paths: string[]): string | undefined {
  const top = paths[0]?.split("/", 1)[0];
  return top !== undefined && paths.every((p) => p.startsWith(`${top}/`)) ? top : undefined;
}

/**
 * Puts every file where it is unpacked. When several share a place the last one
 * stays, with npm as with pip. A tool that keeps the first one ends up with
 * something else, and that is read too.
 */
function arrange(entries: ArchiveEntry[], place: (path: string) => string): { files: Map<string, PackageFile>; others: OtherView[]; repeated: string[] } {
  const copies = new Map<string, Buffer[]>();
  for (const { path, data } of entries) {
    const known = copies.get(place(path)) ?? [];
    if (known.length === 0 || !known[known.length - 1].equals(data)) known.push(data);
    // Back to the end, since it is written again now.
    copies.delete(place(path));
    copies.set(place(path), known);
  }
  const pick = (which: (all: Buffer[]) => Buffer) => new Map([...copies].map(([path, all]) => [path, { path, data: which(all) }]));
  const several = [...copies].filter(([, all]) => all.length > 1);
  return {
    files: pick((all) => all[all.length - 1]),
    others: several.some(([, all]) => !all[0].equals(all[all.length - 1])) ? [{ files: pick((all) => (all[0].equals(all[all.length - 1]) ? all[all.length - 1] : all[0])), when: "first-copy" }] : [],
    // No tool goes for one in the middle, but what was not read is not called clean.
    repeated: several.filter(([, all]) => all.some((d) => !d.equals(all[0]) && !d.equals(all[all.length - 1]))).map(([path]) => path)
  };
}

/**
 * macOS and Windows take `A.js` and `a.js` for one file, so the one unpacked
 * last is found under both names. Undefined when there is no such pair.
 */
function foldNames(files: Map<string, PackageFile>): Map<string, PackageFile> | undefined {
  const last = new Map<string, Buffer>();
  // Windows drops dots and blanks at the end of a name, and macOS stores accents in one form.
  const fold = (path: string) => path.normalize("NFC").toLowerCase().replace(/[. ]+(?=\/|$)/g, "");
  for (const { path, data } of files.values()) last.set(fold(path), data);
  if (last.size === files.size) return undefined;
  let differs = false;
  const seen = new Map<string, PackageFile>();
  for (const file of files.values()) {
    const data = last.get(fold(file.path)) ?? file.data;
    const same = data.equals(file.data);
    differs ||= !same;
    seen.set(file.path, same ? file : { path: file.path, data });
  }
  return differs ? seen : undefined;
}

function treeFromDirectory(root: string): { tree: PackageTree; skipped: string[] } {
  const files = new Map<string, PackageFile>();
  const tooLarge: string[] = [];
  const unread: UnreadFile[] = [];
  const skipped = new Set<string>();
  const top = fs.realpathSync(root);
  const read = (full: string, rel: string): void => {
    if (files.size >= LIMITS.entries) throw new Error(`the directory holds more than ${LIMITS.entries} files`);
    try {
      if (fs.statSync(full).size > LIMITS.file) tooLarge.push(rel);
      else files.set(rel, { path: rel, data: fs.readFileSync(full) });
    } catch {
      unread.push({ file: rel, reason: "unreadable" });
    }
  };
  const walk = (dir: string): void => {
    let entries: fs.Dirent[];
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch (err) {
      if (dir === root) throw err;
      unread.push({ file: path.relative(root, dir).split(path.sep).join("/"), reason: "unreadable" });
      return;
    }
    for (const entry of entries) {
      const full = path.join(dir, entry.name);
      const rel = path.relative(root, full).split(path.sep).join("/");
      if (entry.isDirectory()) {
        if (SKIPPED_DIRS.has(entry.name)) skipped.add(entry.name);
        else walk(full);
      } else if (entry.isFile()) {
        read(full, rel);
      } else if (entry.isSymbolicLink() && SKIPPED_DIRS.has(entry.name)) {
        skipped.add(entry.name);
      } else if (entry.isSymbolicLink()) {
        let real: string;
        try {
          real = fs.realpathSync(full);
        } catch {
          continue; // Leads nowhere, or in a circle.
        }
        // Nothing outside the directory is opened. A linked directory inside it is read where it really is.
        if (real !== top && !real.startsWith(top + path.sep)) unread.push({ file: rel, reason: "outside-link" });
        else if (fs.statSync(real).isFile()) read(real, rel);
      }
    }
  };
  walk(root);
  return { tree: { source: root, ecosystem: ecosystemOf(files, false), local: true, files, tooLarge, unread }, skipped: [...skipped].sort() };
}

function ecosystemOf(files: Map<string, PackageFile>, wheel: boolean): PackageTree["ecosystem"] {
  if (wheel || files.has("setup.py") || files.has("pyproject.toml") || files.has("PKG-INFO")) return files.has("package.json") && !wheel && !files.has("PKG-INFO") ? "npm" : "pypi";
  return files.has("package.json") ? "npm" : "unknown";
}
