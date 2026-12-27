import fs from "node:fs";
import path from "node:path";
import { Ecosystem, PackageFile, PackageTree, RegistryFacts, UnreadFile } from "../types.js";
import { LIMITS, unpack } from "./archive.js";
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
    trees: fetched.downloads.map((d) => treeFromArchive(d.file, d.data)),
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

export function treeFromArchive(name: string, data: Buffer): PackageTree {
  const { entries, tooLarge } = unpack(name, data);
  const wheel = /\.whl$/i.test(name);
  // npm and sdists wrap everything in one directory, whatever it is called.
  const strip = (p: string) => (wheel ? p : p.slice(p.indexOf("/") + 1));
  const files = new Map<string, PackageFile>();
  for (const e of entries) files.set(strip(e.path), { path: strip(e.path), data: e.data });
  return { source: name, ecosystem: ecosystemOf(files, wheel), local: false, files, tooLarge: tooLarge.map(strip) };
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
