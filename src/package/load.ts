import fs from "node:fs";
import path from "node:path";
import { Ecosystem, PackageFile, PackageTree, RegistryFacts } from "../types.js";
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
  if (fs.statSync(target).isDirectory()) return { target, trees: [treeFromDirectory(target)], notes: [] };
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

function treeFromDirectory(root: string): PackageTree {
  const files = new Map<string, PackageFile>();
  const tooLarge: string[] = [];
  const walk = (dir: string): void => {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, entry.name);
      const rel = path.relative(root, full).split(path.sep).join("/");
      if (entry.isDirectory()) {
        if (!SKIPPED_DIRS.has(entry.name)) walk(full);
      } else if (entry.isFile()) {
        if (files.size >= LIMITS.entries) throw new Error(`the directory holds more than ${LIMITS.entries} files`);
        if (fs.statSync(full).size > LIMITS.file) tooLarge.push(rel);
        else files.set(rel, { path: rel, data: fs.readFileSync(full) });
      }
    }
  };
  walk(root);
  return { source: root, ecosystem: ecosystemOf(files, false), local: true, files, tooLarge };
}

function ecosystemOf(files: Map<string, PackageFile>, wheel: boolean): PackageTree["ecosystem"] {
  if (wheel || files.has("setup.py") || files.has("pyproject.toml") || files.has("PKG-INFO")) return files.has("package.json") && !wheel && !files.has("PKG-INFO") ? "npm" : "pypi";
  return files.has("package.json") ? "npm" : "unknown";
}
