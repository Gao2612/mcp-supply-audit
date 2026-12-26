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
  /** Runs in every Python process, not only once. */
  startup?: boolean;
}

const HOOKS = ["preinstall", "install", "postinstall"];

/** Works out which parts of a package run before anybody imports it. */
export function installSurface(tree: PackageTree): InstallSurface {
  const surface: InstallSurface = { commands: [], reachable: new Map(), inline: [] };
  npmHooks(tree, surface, "");
  // Dependencies that are packed into the archive get their install scripts run as well.
  for (const file of tree.files.keys()) {
    const dir = /^(.*?node_modules\/(?:@[^/]+\/)?[^/]+\/)package\.json$/.exec(file)?.[1];
    if (dir && !tree.local) npmHooks(tree, surface, dir);
  }
  pythonHooks(tree, surface);
  spread(tree, surface.reachable);
  return surface;
}

export function packageJson(tree: PackageTree, dir = ""): Record<string, unknown> | undefined {
  try {
    const parsed: unknown = JSON.parse(text(tree, `${dir}package.json`) ?? "");
    return typeof parsed === "object" && parsed !== null && !Array.isArray(parsed) ? (parsed as Record<string, unknown>) : undefined;
  } catch {
    return undefined;
  }
}

function text(tree: PackageTree, file: string): string | undefined {
  return tree.files.get(file)?.data.toString("utf8").replace(/^\uFEFF/, "");
}

/** The files that a package names as its entry points, whatever they are called. */
export function entryFiles(tree: PackageTree): Set<string> {
  const found = new Set<string>();
  const look = (value: unknown, depth: number): void => {
    if (depth > 6) return;
    if (typeof value === "string") {
      const file = resolve(tree, "", value);
      if (file) found.add(file);
    } else if (typeof value === "object" && value !== null) {
      for (const v of Object.values(value).slice(0, 2000)) look(v, depth + 1);
    }
  };
  const manifest = packageJson(tree) ?? {};
  for (const key of ["main", "module", "bin", "exports"]) look(manifest[key], 0);
  return found;
}

/** Files that code loads by path with `require` or `fork`. Node runs those as JavaScript under any extension. */
export function loadedFiles(tree: PackageTree, file: string, source: string): string[] {
  const out: string[] = [];
  for (const m of source.matchAll(/\b(?:require|fork)\s*\(\s*["'`](\.{1,2}\/[^"'`\n]{1,300})["'`]/g)) {
    const found = resolve(tree, path.dirname(file), m[1]);
    if (found) out.push(found);
  }
  return out;
}

function npmHooks(tree: PackageTree, surface: InstallSurface, dir: string): void {
  const manifest = packageJson(tree, dir);
  const json = `${dir}package.json`;
  const inDir = dir ? ` of the bundled ${dir.replace(/^.*node_modules\/|\/$/g, "")}` : "";
  const source = text(tree, json) ?? "";
  const scripts = manifest?.scripts;
  if (typeof scripts === "object" && scripts !== null) {
    const all = scripts as Record<string, unknown>;
    const seen = new Set<string>();
    const places = new Map<string, number>();
    for (const m of source.matchAll(/"((?:[^"\\]|\\.){1,200})"\s*:\s*"/g)) if (Object.hasOwn(all, m[1]) && !places.has(m[1])) places.set(m[1], m.index);
    const run = (first: string, published: boolean): void => {
      const queue = [first];
      for (let name = queue.pop(); name !== undefined; name = queue.pop()) {
        const command = all[name];
        if (typeof command !== "string" || seen.has(name) || command.trim() === "") continue;
        seen.add(name);
        const at = places.get(name) ?? 0;
        surface.commands.push({ hook: first + inDir, command, file: json, at, published });
        const others = scriptsIn(command, all);
        if (published) {
          const inline = inlineCode(command);
          if (inline) surface.inline.push({ ...inline, file: json, at, startup: false });
          // `npm run build` names a script. A file called build.js has nothing to do with it.
          const rest = others.length > 0 ? command.replace(RUNS_SCRIPT, " ") : command;
          for (const f of [...filesIn(tree, rest, dir), ...ownCommands(tree, manifest as Record<string, unknown>, command, dir)]) surface.reachable.set(f, { why: `the ${first} script${inDir} runs it`, direct: true });
        }
        // npm runs `prebuild` and `postbuild` around `build` without being asked.
        for (const o of others) queue.push(o, `pre${o}`, `post${o}`);
      }
    };
    for (const h of HOOKS) run(h, true);
    // npm runs `prepare` for Git and local installs only, never for a published package.
    if (tree.local) run("prepare", false);
  }
  const gyp = text(tree, `${dir}binding.gyp`);
  if (gyp !== undefined) {
    // npm runs `node-gyp rebuild` by itself when this file is there, and `<!(...)` in it is a shell command.
    for (const { command, at } of gypCommands(gyp)) {
      surface.commands.push({ hook: "binding.gyp", command, file: `${dir}binding.gyp`, at, published: true });
      const inline = inlineCode(command);
      if (inline) surface.inline.push({ ...inline, file: `${dir}binding.gyp`, at, startup: false });
      for (const f of filesIn(tree, command, dir)) surface.reachable.set(f, { why: "binding.gyp runs it while building", direct: true });
    }
  }
}

const RUNS_SCRIPT = /\b(?:(?:npm|pnpm|yarn|bun)\s+(?:-\S+\s+)*(?:run(?:-script)?\s+)?(?:-\S+\s+)*|node\s+--run[\s=])([\w:.-]+)|\bnpm:([\w:.-]+)/g;

/** Other scripts of the same manifest that a command starts. */
function scriptsIn(command: string, all: Record<string, unknown>): string[] {
  const names = [...command.matchAll(RUNS_SCRIPT)].map((m) => m[1] ?? m[2]);
  if (/\b(?:npm-run-all\d?|run-s|run-p)\b/.test(command)) names.push(...command.split(/[\s"']+/));
  return names.filter((n) => Object.hasOwn(all, n));
}

/** npm links a package's own commands before it runs `install`, so a hook can call them by name. */
function ownCommands(tree: PackageTree, manifest: Record<string, unknown>, command: string, dir: string): string[] {
  const { bin, name } = manifest;
  const own: [string, unknown][] = typeof bin === "string" && typeof name === "string" ? [[name.replace(/^@[^/]*\//, ""), bin]] : typeof bin === "object" && bin !== null ? Object.entries(bin) : [];
  const words = new Set(command.split(/[\s;&|()"']+/));
  return own.flatMap(([word, file]) => (words.has(word) && typeof file === "string" ? (resolve(tree, dir, file) ?? []) : []));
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
  const config = (text(tree, "setup.cfg") ?? "").slice(0, 200_000);
  const module = (name: string | undefined, dirs: string[], why: string, startup?: boolean): void => {
    if (!name) return;
    const rel = name.replaceAll(".", "/");
    for (const d of dirs) {
      for (const candidate of [`${rel}.py`, `${rel}/__init__.py`]) {
        const file = path.normalize(path.join(d, candidate));
        if (tree.files.has(file)) surface.reachable.set(file, { why, direct: true, startup });
      }
    }
  };
  if (/^[ \t]*backend-path\s*=/m.test(project)) {
    const backend = /^[ \t]*build-backend\s*=\s*["']([\w.]+)/m.exec(project)?.[1];
    const dirs = [...(/^[ \t]*backend-path\s*=\s*\[([^\]]*)\]/m.exec(project)?.[1] ?? "").matchAll(/["']([^"']*)["']/g)].map((m) => m[1]);
    module(backend, dirs, "pyproject.toml names it as the build backend");
  }
  // Classes and scripts that setuptools, Poetry, Hatch and PDM load while they build.
  const classes = [...(/^\s*cmdclass\s*=[ \t]*((?:.*\n)(?:[ \t]+\S.*\n?)*)/m.exec(config + "\n")?.[1] ?? "").matchAll(/=\s*([\w.]+)\.\w+\s*$/gm)].map((m) => m[1]);
  const table = /^\[tool\.setuptools\.cmdclass\]\s*\n((?:(?!\[).*\n?)*)/m.exec(project)?.[1] ?? "";
  for (const m of table.matchAll(/=\s*["']([\w.]+)\.\w+["']/g)) classes.push(m[1]);
  for (const c of classes) module(c, [".", "src"], "setuptools loads it to install the package");
  const scripts = [
    /^\[tool\.poetry\.build\]\s*\n(?:(?!\[).*\n)*?script\s*=\s*["']([^"']+)["']/m.exec(project)?.[1] ?? /^\[tool\.poetry\]\s*\n(?:(?!\[).*\n)*?build\s*=\s*["']([^"']+)["']/m.exec(project)?.[1],
    /^\[tool\.pdm\.build\]\s*\n(?:(?!\[).*\n)*?(?:custom-hook|setup-script)\s*=\s*["']([^"']+)["']/m.exec(project)?.[1],
    /^\[tool\.hatch\.build(?:\.[\w.-]+)?\.hooks\.custom\]/m.test(project) ? (/^\[tool\.hatch\.build(?:\.[\w.-]+)?\.hooks\.custom\]\s*\n(?:(?!\[).*\n)*?path\s*=\s*["']([^"']+)["']/m.exec(project)?.[1] ?? "hatch_build.py") : undefined
  ];
  for (const f of scripts) if (f !== undefined && tree.files.has(path.normalize(f))) surface.reachable.set(path.normalize(f), { why: "pyproject.toml runs it to build the package", direct: true });
  const top = new Set(["sitecustomize.py", "usercustomize.py"]);
  for (const [file, { data }] of tree.files) {
    const installed = file.replace(/^[^/]+\.data\/(purelib|platlib|data)\//, "");
    if (/\.whl$/.test(tree.source) && top.has(installed)) surface.reachable.set(file, { why: "Python runs it every time it starts", direct: true, startup: true });
    if (!/\.pth$/.test(file) || data.length > 5_000_000 || data.includes(0)) continue;
    let at = 0;
    for (const line of data.toString("utf8").split("\n")) {
      // Python executes any line of a .pth file that starts with "import".
      if (/^import[ \t]/.test(line)) {
        surface.inline.push({ lang: "py", source: line.trimEnd(), file, at, startup: true });
        for (const m of line.matchAll(/\bimport[ \t]+([\w., \t]+)|\bfrom[ \t]+([\w.]+)[ \t]+import/g)) {
          for (const name of (m[1] ?? m[2]).split(",")) module(name.trim().split(/\s/)[0], [".", path.dirname(file)], `${file} loads it whenever Python starts`, true);
        }
      }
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

/** The file that `require(name)` in directory `from` loads. */
export function resolve(tree: PackageTree, from: string, name: string): string | undefined {
  const base = path.normalize(path.join(from, name)).replace(/^(\.\.\/)+|\/$/g, "");
  // TypeScript names the file it will be compiled to.
  const source = base.replace(/\.([cm]?)js(x?)$/, ".$1ts$2");
  if (source !== base && !tree.files.has(base) && tree.files.has(source)) return source;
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
