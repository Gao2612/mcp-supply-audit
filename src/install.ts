import path from "node:path/posix";
import { inlineCode } from "./code/flow.js";
import { PackageTree } from "./types.js";

export interface InstallCommand {
  /** `postinstall`, `binding.gyp`, ... */
  hook: string;
  command: string;
  file: string;
  /** Offset of the hook in `file`. */
  at: number;
  /** Runs when the published package is installed, not only when its source tree is. */
  published: boolean;
}

export interface InlineScript {
  lang: "js" | "py";
  source: string;
  /** Where the code is written, for the report. */
  file: string;
  at: number;
  startup: boolean;
}

export interface InstallSurface {
  commands: InstallCommand[];
  /** Files that run at install time, or that such files pull in. */
  reachable: Map<string, Reached>;
  inline: InlineScript[];
}

export interface Reached {
  why: string;
  /** Run by the hook itself, and not only used by a file that is. */
  direct: boolean;
}

const HOOKS = ["preinstall", "install", "postinstall"];

/** Works out which parts of a package run before anybody imports it. */
export function installSurface(tree: PackageTree): InstallSurface {
  const surface: InstallSurface = { commands: [], reachable: new Map(), inline: [] };
  npmHooks(tree, surface);
  pythonHooks(tree, surface);
  spread(tree, surface.reachable);
  return surface;
}

export function packageJson(tree: PackageTree): Record<string, unknown> | undefined {
  try {
    const parsed: unknown = JSON.parse(text(tree, "package.json") ?? "");
    return typeof parsed === "object" && parsed !== null ? (parsed as Record<string, unknown>) : undefined;
  } catch {
    return undefined;
  }
}

function text(tree: PackageTree, file: string): string | undefined {
  return tree.files.get(file)?.data.toString("utf8").replace(/^\uFEFF/, "");
}

function npmHooks(tree: PackageTree, surface: InstallSurface): void {
  const manifest = packageJson(tree);
  const source = text(tree, "package.json") ?? "";
  const scripts = manifest?.scripts;
  if (typeof scripts === "object" && scripts !== null) {
    const all = scripts as Record<string, unknown>;
    const seen = new Set<string>();
    const follow = (name: string, hook: string, published: boolean): void => {
      const command = all[name];
      if (typeof command !== "string" || seen.has(name) || command.trim() === "") return;
      seen.add(name);
      const at = Math.max(0, source.search(new RegExp(`"${name.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}"\\s*:\\s*"`)));
      surface.commands.push({ hook, command, file: "package.json", at, published });
      if (published) {
        const inline = inlineCode(command);
        if (inline) surface.inline.push({ ...inline, file: "package.json", at, startup: false });
        for (const f of filesIn(tree, command, "")) surface.reachable.set(f, { why: `the ${hook} script runs it`, direct: true });
      }
      for (const m of command.matchAll(/\b(?:npm|pnpm|yarn|bun)\s+(?:run(?:-script)?\s+)?([\w:.-]+)/g)) follow(m[1], hook, published);
    };
    for (const h of HOOKS) follow(h, h, true);
    // npm runs `prepare` for Git and local installs only, never for a published package.
    if (tree.local) follow("prepare", "prepare", false);
  }
  const gyp = text(tree, "binding.gyp");
  if (gyp !== undefined) {
    // npm runs `node-gyp rebuild` by itself when this file is there, and `<!(...)` in it is a shell command.
    for (const { command, at } of gypCommands(gyp)) {
      surface.commands.push({ hook: "binding.gyp", command, file: "binding.gyp", at, published: true });
      const inline = inlineCode(command);
      if (inline) surface.inline.push({ ...inline, file: "binding.gyp", at, startup: false });
      for (const f of filesIn(tree, command, "")) surface.reachable.set(f, { why: "binding.gyp runs it while building", direct: true });
    }
  }
}

function gypCommands(gyp: string): { command: string; at: number }[] {
  const out: { command: string; at: number }[] = [];
  for (const m of gyp.matchAll(/<!@?\(/g)) {
    // Real files hold a handful of short commands.
    if (out.length >= 100) break;
    const start = m.index + m[0].length;
    let depth = 1;
    let end = start;
    while (end < gyp.length && end - start < 4000 && depth > 0) {
      if (gyp[end] === "(") depth++;
      if (gyp[end] === ")") depth--;
      end++;
    }
    out.push({ command: gyp.slice(start, depth === 0 ? end - 1 : end), at: m.index });
  }
  return out;
}

function pythonHooks(tree: PackageTree, surface: InstallSurface): void {
  if (tree.files.has("setup.py")) surface.reachable.set("setup.py", { why: "pip runs setup.py when it installs from source", direct: true });
  const project = (text(tree, "pyproject.toml") ?? "").slice(0, 200_000);
  if (/^[ \t]*backend-path\s*=/m.test(project)) {
    const backend = /^[ \t]*build-backend\s*=\s*["']([\w.]+)/m.exec(project)?.[1];
    const dirs = [...(/^[ \t]*backend-path\s*=\s*\[([^\]]*)\]/m.exec(project)?.[1] ?? "").matchAll(/["']([^"']*)["']/g)].map((m) => m[1]);
    for (const d of dirs) {
      for (const candidate of [`${backend?.replaceAll(".", "/")}.py`, `${backend?.replaceAll(".", "/")}/__init__.py`]) {
        const file = path.normalize(path.join(d, candidate));
        if (tree.files.has(file)) surface.reachable.set(file, { why: "pyproject.toml names it as the build backend", direct: true });
      }
    }
  }
  const top = new Set(["sitecustomize.py", "usercustomize.py"]);
  for (const [file, { data }] of tree.files) {
    const installed = file.replace(/^[^/]+\.data\/(purelib|platlib|data)\//, "");
    if (/\.whl$/.test(tree.source) && top.has(installed)) surface.reachable.set(file, { why: "Python runs it every time it starts", direct: true });
    if (!/\.pth$/.test(file) || data.length > 5_000_000 || data.includes(0)) continue;
    let at = 0;
    for (const line of data.toString("utf8").split("\n")) {
      // Python executes any line of a .pth file that starts with "import".
      if (/^import[ \t]/.test(line)) surface.inline.push({ lang: "py", source: line.trimEnd(), file, at, startup: true });
      at += line.length + 1;
    }
  }
}

/** Files of the package that a piece of text names. */
function filesIn(tree: PackageTree, words: string, from: string): string[] {
  const out: string[] = [];
  for (const m of words.matchAll(/[\w@$.+/\\-]+/g)) {
    const file = resolve(tree, from, m[0].replaceAll("\\", "/"));
    if (file) out.push(file);
  }
  return out;
}

function resolve(tree: PackageTree, from: string, name: string): string | undefined {
  const base = path.normalize(path.join(from, name)).replace(/^(\.\.\/)+|\/$/g, "");
  for (const suffix of ["", ".js", ".cjs", ".mjs", ".ts", ".json", "/index.js", "/index.cjs", "/index.mjs"]) {
    if (tree.files.has(base + suffix) && !/\.json$/.test(base + suffix)) return base + suffix;
  }
  return undefined;
}

/** Adds everything that install-time files import, start or name. */
function spread(tree: PackageTree, reachable: Map<string, Reached>): void {
  const queue = [...reachable.keys()];
  while (queue.length > 0 && reachable.size < 3000) {
    const file = queue.pop() as string;
    const entry = tree.files.get(file);
    if (!entry || entry.data.length > 5_000_000) continue;
    const source = entry.data.toString("utf8");
    const dir = path.dirname(file);
    const found: string[] = [];
    if (/\.pyw?$/.test(file)) {
      for (const m of source.matchAll(/^[ \t]*(?:from[ \t]+(\.*[\w.]+)[ \t]+import|import[ \t]+([\w., ]+))/gm)) {
        for (const mod of (m[1] ?? m[2]).split(",")) {
          const rel = mod.trim().split(/\s+as\s+/)[0].replace(/^\.+/, "").replaceAll(".", "/");
          for (const c of [`${rel}.py`, `${rel}/__init__.py`]) for (const d of [dir, "."]) found.push(path.normalize(path.join(d, c)));
        }
      }
    } else {
      for (const m of source.matchAll(/(?:\brequire\s*\(|\bimport\s*\(|\bfrom\s|\bimport\s)\s*["'`](\.{1,2}\/[^"'`\n]+)["'`]/g)) {
        const f = resolve(tree, dir, m[1]);
        if (f) found.push(f);
      }
    }
    // A script can also start another one by path, as in `exec("/bin/bash setup.sh")`.
    for (const m of source.slice(0, 500_000).matchAll(/(["'`])((?:(?!\1)[^\n\\]){3,400})\1/g)) {
      if (!/\.(?:[cm]?js|py|sh|ps1|bat|cmd)\b/.test(m[2])) continue;
      for (const word of m[2].matchAll(/[\w@./\\-]{2,120}\.(?:[cm]?js|py|sh|ps1|bat|cmd)\b/g)) {
        const f = resolve(tree, dir, word[0]) ?? resolve(tree, "", word[0]);
        if (f) found.push(f);
      }
    }
    for (const f of found) {
      if (!tree.files.has(f) || reachable.has(f)) continue;
      reachable.set(f, { why: `${file} uses it, and that runs at install time`, direct: false });
      queue.push(f);
    }
  }
}
