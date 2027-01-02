import path from "node:path/posix";
import { byName, FlowResult, L, Links } from "./code/flow.js";
import { Names } from "./code/find.js";
import { badDestination } from "./code/shell.js";
import { resolve } from "./install.js";
import { PackageTree } from "./types.js";

export interface LinkedFile {
  lang: "js" | "py";
  flow: FlowResult;
  source: string;
}

/** Enough to follow a helper of a helper. */
const MAX_HOPS = 6;

/**
 * Splits `./send.post` or `pkg.net.send.post` into the file of this package it
 * points at and the name inside that file.
 */
export function targetOf(tree: PackageTree, from: string, file: LinkedFile, name: string): { file: string; member: string } | undefined {
  const dir = path.dirname(from);
  if (file.lang === "js") {
    // The longest module name wins, so that `./a.b` is not read as `b` of `./a`.
    let best = "";
    for (const m of file.flow.modules) if (m.startsWith(".") && m.length > best.length && (name === m || name.startsWith(`${m}.`) || name.startsWith(`${m}(`))) best = m;
    if (!best) return undefined;
    const target = resolve(tree, dir, best);
    return target === undefined ? undefined : { file: target, member: name.slice(best.length).replace(/^\./, "") };
  }
  const dots = /^\.*/.exec(name)?.[0].length ?? 0;
  let places = pythonPlaces.get(tree.files);
  if (!places) pythonPlaces.set(tree.files, (places = { roots: rootsOf(tree), found: new Map() }));
  // Most names belong to other packages.
  const first = /^[^.(]*/.exec(name)?.[0] ?? "";
  if (dots === 0 && !first.includes("/") && !places.roots.has(first)) return undefined;
  const near = dots > 0 ? dir : "";
  let found = places.found.get(near);
  if (!found) places.found.set(near, (found = new Map()));
  if (!found.has(name)) found.set(name, pythonTarget(tree, dir, name, dots));
  return found.get(name);
}

/** Where the names of Python lead to, for each package. The same ones come up thousands of times. */
const pythonPlaces = new WeakMap<PackageTree["files"], { roots: Set<string>; found: Map<string, Map<string, Place | undefined>> }>();

/** What can stand first in the name of a module of this package. */
function rootsOf(tree: PackageTree): Set<string> {
  const roots = new Set<string>();
  for (const file of tree.files.keys()) {
    const [first, second] = path.normalize(file).split("/", 2);
    roots.add(first.replace(/\.py$/, ""));
    if (first === "src" && second !== undefined) roots.add(second.replace(/\.py$/, ""));
  }
  return roots;
}

function pythonTarget(tree: PackageTree, dir: string, name: string, dots: number): Place | undefined {
  const plain = name.slice(dots);
  const called = plain.indexOf("(");
  const parts = (called < 0 ? plain : plain.slice(0, called)).split(".").filter((p) => p !== "");
  const bases = dots > 0 ? [path.join(dir, "../".repeat(dots - 1))] : [".", "src"];
  for (const base of bases) {
    for (let n = parts.length; n >= (dots > 0 ? 0 : 1); n--) {
      const stem = path.join(base, ...parts.slice(0, n));
      for (const candidate of n > 0 ? [`${stem}.py`, `${stem}/__init__.py`] : [`${stem}/__init__.py`]) {
        const target = path.normalize(candidate);
        if (!tree.files.has(target)) continue;
        const member = parts.slice(n).join(".") + (called < 0 ? "" : plain.slice(called));
        return { file: target, member };
      }
    }
  }
  return undefined;
}

type Place = { file: string; member: string };

/** Answers where a name comes from and what it holds. The same few questions come up thousands of times. */
class Exports {
  private readonly targets = new Map<string, Map<string, Place | undefined>>();
  private readonly masks = new Map<string, number>();

  constructor(
    private readonly tree: PackageTree,
    private readonly files: Map<string, LinkedFile>
  ) {}

  target(from: string, name: string): Place | undefined {
    let known = this.targets.get(from);
    if (!known) this.targets.set(from, (known = new Map()));
    if (!known.has(name)) known.set(name, targetOf(this.tree, from, this.files.get(from) as LinkedFile, name));
    return known.get(name);
  }

  /** Labels of a member, through files that only pass it on. */
  mask(at: Place, hops = 0): number {
    const file = this.files.get(at.file);
    if (!file || hops > MAX_HOPS) return 0;
    const key = `${at.file}\0${at.member}`;
    const known = this.masks.get(key);
    if (known !== undefined) return known;
    // Files can pass a name on in a circle.
    this.masks.set(key, 0);
    let mask = Object.hasOwn(file.flow.exports, at.member) ? file.flow.exports[at.member] : 0;
    for (const next of this.passedOn(at)) mask |= this.mask(next, hops + 1);
    this.masks.set(key, mask);
    return mask;
  }

  passedOn({ file, member }: Place): Place[] {
    const aliases = this.files.get(file)?.flow.aliases ?? {};
    const out: Place[] = [];
    const follow = (name: string, rest: string) => {
      if (!Object.hasOwn(aliases, name)) return;
      for (const to of aliases[name]) {
        // Python writes `from .x import *` as a name in `.x`.
        const next = this.target(file, to.endsWith(".*") ? `${to.slice(0, -2) || "."}${to === ".*" ? rest.slice(1) : rest}` : to + rest);
        if (next) out.push(next);
      }
    };
    follow(member, "");
    // `a.b()` may be `b()` of something that this file calls `a`.
    for (let i = member.length - 1; i > 0; i--) if (member[i] === "." || member[i] === "(") follow(member.slice(0, i), member.slice(i));
    // `module.exports = require("./x")` passes everything on.
    if (member !== "" && this.files.get(file)?.lang === "js") follow("", member.startsWith("(") ? member : `.${member}`);
    // `export * from "./x"` passes everything on under its own name.
    if (member !== "") follow("*", `.${member}`);
    return out;
  }
}

/** What a test passes in says nothing about what the package does by itself. */
const TESTS = /(^|\/)(tests?|__tests__|specs?|testing|examples?|benchmarks?|fixtures)\/|(^|\/)(test_[^/]*|[^/]*_test|conftest)\.py$|[.-](test|spec)\.[cm]?[jt]sx?$/i;
export const LEAKS = L.ENV | L.DUMP | L.CRED | L.LOGIN;

/**
 * What each file should know about the others, for the files where that changes
 * something. `codeOnly` follows hidden programs and leaves secrets out.
 */
export function linksBetween(tree: PackageTree, files: Map<string, LinkedFile>, codeOnly: boolean): Map<string, Links> {
  const CODE = L.PAYLOAD | L.REMOTE | L.BODY | L.DROPPED | L.PLANTED;
  const counts = codeOnly ? CODE : LEAKS | CODE;
  const links = new Map<string, Links>();
  const of = (file: string): Links => {
    let l = links.get(file);
    if (!l) links.set(file, (l = { imports: byName(), seeds: byName() }));
    return l;
  };
  const all = new Exports(tree, files);
  // Most names stand for nothing of interest, so only the others are looked at for each file that imports them.
  const members = new Map<string, string[]>();
  const telling = (name: string): string[] => {
    const known = members.get(name);
    if (known) return known;
    members.set(name, []);
    const f = files.get(name);
    if (!f) return [];
    const names = new Set([...Object.keys(f.flow.exports), ...Object.keys(f.flow.aliases).filter((a) => a !== "*").flatMap((a) => [a, `${a}()`])]);
    for (const to of [...(f.flow.aliases["*"] ?? []), ...(f.lang === "js" ? (f.flow.aliases[""] ?? []) : [])]) for (const x of telling(all.target(name, to.replace(/\.\*$/, "") || ".")?.file ?? "")) names.add(x);
    // `from . import net` makes `net.fetch` available here too.
    for (const [as, list] of Object.entries(f.flow.aliases)) {
      if (as === "*" || as === "") continue;
      for (const to of list) {
        const module = all.target(name, to);
        if (module?.member === "" && module.file !== name) for (const x of telling(module.file)) if (names.size < 5000) names.add(/^[.(]/.test(x) ? as + x : `${as}.${x}`);
      }
    }
    const list = [...names].filter((member) => all.mask({ file: name, member }) & (counts | L.BLOB | L.NUMBERS | L.SECRET));
    members.set(name, list);
    return list;
  };
  // A hidden program only matters to a file that evaluates text, or that works with one that does.
  const evaluates = new Map<string, boolean>();
  const runs = (name: string): boolean => {
    let yes = evaluates.get(name);
    if (yes === undefined) {
      const f = files.get(name)?.flow;
      yes = f !== undefined && (f.runsText || (f.writes > 0 && f.opensProcess.length > 0) || f.modules.some((m) => files.get(all.target(name, m)?.file ?? "")?.flow.runsText));
      evaluates.set(name, yes);
    }
    return yes;
  };
  // What comes from the network matters to a file that runs things, and to the files that it gets its values from.
  const acts = ({ flow }: LinkedFile) => flow.runsText || flow.loadsByName || flow.opensProcess.length > 0;
  /** An address that was looked up is no code, and following it everywhere mixes up more than it finds. */
  const told = (mask: number, runsIt: boolean) => (runsIt || mask & L.BODY ? mask : mask & ~L.REMOTE);
  const near = new Set([...files].filter(([, f]) => acts(f)).map(([name]) => name));
  for (let hop = 0, edge = [...near]; hop < 2 && edge.length > 0; hop++) {
    edge = edge.flatMap((name) => (files.get(name)?.flow.modules ?? []).map((m) => all.target(name, m)?.file).filter((f): f is string => f !== undefined && files.has(f) && !near.has(f) && near.add(f) !== undefined));
  }
  /** Runs what it is handed, or hands it on to a file that does. */
  const takers = [new Map<string, boolean>(), new Map<string, boolean>(), new Map<string, boolean>()];
  const takesCode = (name: string, hops = 2): boolean => {
    let yes = takers[hops].get(name);
    if (yes === undefined) {
      const f = files.get(name)?.flow;
      yes = f !== undefined && (f.runsText || f.takesCommands || f.loadsByName || (hops > 0 && f.modules.some((m) => takesCode(all.target(name, m)?.file ?? "", hops - 1))));
      takers[hops].set(name, yes);
    }
    return yes;
  };
  /** Starts programs or loads files by name, or hands on to a file that does. */
  const starters = [new Map<string, boolean>(), new Map<string, boolean>(), new Map<string, boolean>()];
  const startsPrograms = (name: string, hops = 2): boolean => {
    let yes = starters[hops].get(name);
    if (yes === undefined) {
      const f = files.get(name)?.flow;
      yes = f !== undefined && (f.opensProcess.length > 0 || f.loadsByName || (hops > 0 && f.modules.some((m) => startsPrograms(all.target(name, m)?.file ?? "", hops - 1))));
      starters[hops].set(name, yes);
    }
    return yes;
  };
  // `run(fetch())` in a file of its own, between the one that fetches and the one that runs.
  for (const [name, { flow }] of files) if (flow.modules.some((m) => all.target(name, m)?.file !== name && takesCode(all.target(name, m)?.file ?? "", 0))) near.add(name);
  // `save(path, text)` in a file of its own: what it gets to save matters once something here can run it.
  const fetches = [...files.values()].some(({ flow }) => flow.networkCalls > 0) && near.size > 0;
  const savesText = (name: string | undefined) => Object.values(files.get(name ?? "")?.flow.saves ?? {}).some((list) => list.some((s) => s.text));
  if (fetches) for (const [name, { flow }] of files) if (flow.modules.some((m) => savesText(all.target(name, m)?.file))) near.add(name);
  const dropped = byName<number>();
  for (const [name, { flow }] of files) if (!TESTS.test(name)) for (const [to, mask] of Object.entries(flow.drops)) dropped[to] = (dropped[to] ?? 0) | mask;
  const badFiles = new Map<LinkedFile, boolean>();
  const talksToBad = (file: LinkedFile): boolean => {
    let yes = badFiles.get(file);
    if (yes === undefined) badFiles.set(file, (yes = file.flow.networkCalls > 0 && badDestination(file.flow.urls.map((u) => u.url)) !== undefined));
    return yes;
  };
  const droppedFiles = Object.entries(dropped).map(([to, mask]) => ({ to, mask, stem: stemOf(to) }));
  const stems = new Names();
  for (const { stem } of droppedFiles) stems.add(stem);
  const serves = [...files.values()].some(({ flow }) => Object.keys(flow.fills).length > 0 || Object.keys(flow.saves).length > 0 || Object.keys(flow.gives).length > 0 || Object.keys(flow.runs).length > 0);
  /** The file that holds a function, past those that only pass it on. */
  const settle = (from: string, name: string): Place | undefined => {
    let target = all.target(from, name);
    for (let hop = 0; target && hop < MAX_HOPS; hop++) {
      const next = files.has(target.file) ? all.passedOn(target)[0] : undefined;
      if (!next) break;
      target = next;
    }
    return target;
  };
  const leaks = [...files.values()].some((f) => f.flow.networkCalls > 0 || f.flow.opensProcess.length > 0) ? counts & LEAKS : 0;
  for (const [name, file] of files) {
    const { flow } = file;
    const bad = talksToBad(file);
    const wanted = leaks | (runs(name) ? L.PAYLOAD | (flow.decodes || flow.runsText ? L.BLOB | L.NUMBERS : 0) : 0) | (bad ? L.SECRET : 0) | (near.has(name) ? L.REMOTE | L.BODY | L.DROPPED | L.PLANTED : startsPrograms(name) ? L.DROPPED : 0);
    const named = droppedFiles.length > 0 ? new Set(stems.in(file.source)) : undefined;
    if (named && named.size > 0) for (const { to, mask, stem } of droppedFiles) {
      if (!named.has(stem)) continue;
      const known = mask & ~(flow.drops[to] ?? 0);
      if (known) (of(name).drops ??= byName())[to] = known;
    }
    if (wanted === 0 && Object.keys(flow.handsOver).length === 0 && !serves) continue;
    for (const m of flow.modules) {
      const target = all.target(name, m);
      if (!target || target.file === name) continue;
      for (const member of telling(target.file)) {
        // In Python the import may already name the member.
        const rest = target.member === "" ? member : member.startsWith(target.member) && /^([.(]|$)/.test(member.slice(target.member.length)) ? member.slice(target.member.length) : undefined;
        if (rest === undefined) continue;
        const mask = told(all.mask({ file: target.file, member }), flow.runsText || flow.opensProcess.length > 0) & (wanted | L.DECODED | L.KEYED);
        // A parsed config file from elsewhere is read one entry at a time, and most entries are no secret.
        if (mask & wanted) of(name).imports[m + (/^([.(]|$)/.test(rest) ? rest : `.${rest}`)] = mask & L.CRED ? mask | L.KEYED : mask;
      }
    }
    if (TESTS.test(name)) continue;
    let tells: boolean | undefined;
    if (serves) for (const callee of flow.callsOut) {
      const at = settle(name, callee);
      const by = at && files.get(at.file)?.flow;
      if (!by || at.file === name) continue;
      const pick = (from: Record<string, Record<string, number>>, keep: (m: number) => number) => {
        const list = Object.hasOwn(from, at.member) ? Object.entries(from[at.member]).map(([key, m]): [string, number] => [key, keep(m)]) : [];
        const kept = list.filter(([, m]) => m !== 0);
        return kept.length > 0 ? Object.fromEntries(kept) : undefined;
      };
      const fills = pick(by.fills, (m) => m);
      if (fills) (of(name).fills ??= byName())[callee] = fills;
      // Which files are moved only matters where some come from elsewhere.
      const downloads = flow.networkCalls > 0 || Object.keys(flow.drops).length > 0 || links.get(name)?.drops !== undefined;
      const saves = Object.hasOwn(by.saves, at.member) ? by.saves[at.member].filter(({ from, text }) => (!from && !text) || downloads || (text && fetches && flow.passesOn.includes(callee)) || (text && Object.values(links.get(name)?.imports ?? {}).some((m) => m & (L.REMOTE | L.PAYLOAD)))) : [];
      if (saves.length > 0) (of(name).saves ??= byName())[callee] = saves;
      const gives = pick(by.gives, (m) => {
        if (m & L.FETCHED) return startsPrograms(name) ? m : 0;
        const mask = told(m, flow.runsText || flow.opensProcess.length > 0);
        return mask & wanted ? mask & (wanted | L.DECODED | L.KEYED) : 0;
      });
      if (gives) (of(name).gives ??= byName())[callee] = gives;
      // `run("curl -o a.sh ...")` and `run("sh a.sh")`. Most commands have nothing to do with a file from elsewhere.
      const runs = pick(by.runs, (m) => m);
      if (runs && (links.get(name)?.drops || (flow.networkCalls > 0 && flow.writes > 0) || flow.passesOn.includes(callee) || (tells ??= TELLS.test(file.source)))) (of(name).runs ??= byName())[callee] = runs;
    }
    for (const [callee, masks] of Object.entries(flow.handsOver)) {
      let target = all.target(name, callee);
      for (let hop = 0; target && hop < MAX_HOPS; hop++) {
        const receiver = files.get(target.file);
        if (!receiver || target.file === name) break;
        const next = all.passedOn(target)[0];
        if (next) {
          target = next;
          continue;
        }
        // What a constructor stores is mixed with everything else in the object, which is too vague to follow code into.
        const hidden = (runs(target.file) || runs(name) ? L.PAYLOAD | (receiver.flow.decodes ? L.BLOB | L.NUMBERS : 0) : 0) | (takesCode(target.file) ? L.PAYLOAD | L.REMOTE | L.BODY | L.DECODED | L.DROPPED | L.PLANTED : 0);
        const collected = talksToBad(receiver) ? L.SECRET : 0;
        // `run("a.sh")` around `spawn("sh", [file])`, for a file that was saved from the network.
        const script = startsPrograms(target.file) ? L.FETCHED : 0;
        const takes = receiver.flow.constructors.includes(target.member) ? leaks : leaks | hidden | collected | script;
        const passed = masks.map((m) => told(m, receiver.flow.runsText || receiver.flow.takesCommands)).map((m) => (m & takes ? (m & (takes | L.KEYED)) | (m & L.CRED ? L.KEYED : 0) : 0));
        if (passed.some((m) => m !== 0)) {
          const seeds = of(target.file).seeds;
          const before = seeds[target.member] ?? [];
          seeds[target.member] = Array.from({ length: Math.max(before.length, passed.length) }, (_, i) => (before[i] ?? 0) | (passed[i] ?? 0));
        }
        break;
      }
    }
  }
  return links;
}

/** Words that a command needs before it can say anything by itself. */
const TELLS = /\b(curl|wget|iwr|irm|invoke-\w+|start-bitstransfer|bitsadmin|certutil|mshta|regsvr32|rundll32|powershell|pwsh|base64|xxd|nc|ncat|socat|telnet|nslookup|dig|publish|upload|registry)\b|\/dev\/(tcp|udp)|https?:/i;

/** `stage2` for `/tmp/stage2.py` and `/tmp/stage2/__init__.py`. One letter stands in every file, so `/tmp/x` keeps its place. */
function stemOf(file: string): string {
  if (/[/\x01\x02][\w-]$/.test(file)) return file.replace(/^.*(?=[/\x01\x02].$)/, "").replace(/^[\x01\x02]/, "/");
  return file.replace(/(\/__init__)?\.\w+$/, "").replace(/^.*[/\x01\x02]/, "");
}

const IMPORTS = /^[ \t]*(?:from[ \t]+(\.*[\w.]*)[ \t]+import[ \t]+(?:\(([^)]*)\)|([^\n#;]+))|import[ \t]+([\w., \t]+))/gm;

const MOVES_FILES = /\bos\.(rename|renames|replace|link|symlink)\b|\bshutil\.(copy\w*|move)\b|\.rename\(|\bfrom[ \t]+(os|shutil)[ \t]+import\b/;

/** Python that fills a file, as `open(path, "w").write(text)` does. */
export const WRITES_FILES = /\.write(lines|_text|_bytes)?\(|\bcopyfileobj\b|\bprint\([^\n]*\bfile[ \t]*=/;

/**
 * Python files that do nothing by themselves are not analyzed. Some of them hand
 * on what they get from a file that does: `from .net import fetch`.
 */
export function goBetweens(tree: PackageTree, files: Map<string, LinkedFile>, idle: Map<string, string>): string[] {
  const matters = L.PAYLOAD | L.REMOTE | L.DROPPED | L.PLANTED | LEAKS;
  const telling = new Set<string>();
  // `def go(f): run(f)` is of use once something is saved for it to run.
  const saves = [...files.values()].some(({ flow }) => Object.keys(flow.drops).length > 0);
  for (const [name, { lang, flow }] of files) if (lang === "py" && ((saves && flow.opensProcess.length > 0) || flow.runsText || flow.takesCommands || flow.loadsByName || flow.networkCalls > 0 || Object.values(flow.exports).some((m) => m & matters))) telling.add(name);
  if (telling.size === 0) return [];
  const saved = new Names();
  for (const { flow } of files.values()) for (const f of Object.keys(flow.drops)) if (f.endsWith(".py")) saved.add(stemOf(f));
  // `def put(a, b): os.replace(a, b)` is of use to a file that downloads.
  const downloads = [...files.values()].some(({ lang, flow }) => lang === "py" && flow.networkCalls > 0) && [...files.values()].some(({ flow }) => flow.opensProcess.length > 0 || flow.loadsByName);
  const movers = downloads ? [...idle].filter(([, source]) => MOVES_FILES.test(source)).map(([name]) => name) : [];
  const targets = new Map<string, Set<string>>();
  for (const [name, source] of idle) {
    const to = new Set<string>();
    for (const [, from, listed, plain, modules] of source.matchAll(IMPORTS)) {
      const names = (modules ?? listed ?? plain).split(",").map((n) => n.trim().split(/\s+/)[0]);
      for (const n of names) {
        const full = modules !== undefined ? n : /\.$/.test(from) ? from + n : `${from}.${n}`;
        const found = targetOf(tree, name, { lang: "py", source } as LinkedFile, full)?.file;
        if (found !== undefined && found !== name) to.add(found);
      }
    }
    if (to.size > 0) targets.set(name, to);
  }
  // `import stage2`, after another file saved a stage2.py from the network.
  const out = [...idle].filter(([, source]) => saved.in(source).length > 0).map(([name]) => name);
  for (const name of out) telling.add(name);
  for (let hop = 0; hop < MAX_HOPS; hop++) {
    const more = [...targets].filter(([name, to]) => !telling.has(name) && [...to].some((t) => telling.has(t))).map(([name]) => name);
    if (more.length === 0) break;
    for (const name of more) telling.add(name);
    out.push(...more);
  }
  // Last, because the number of files that are read this way is limited.
  const users = [...targets].filter(([, to]) => movers.some((name) => to.has(name))).map(([name]) => name);
  // `def save(path, text)` is of use to a file that is read anyway.
  const writers = new Set(downloads ? [...idle].filter(([, source]) => WRITES_FILES.test(source)).map(([name]) => name) : []);
  const filled = writers.size === 0 ? [] : [...[...files].filter(([, { lang }]) => lang === "py").flatMap(([name, file]) => file.flow.modules.map((m) => targetOf(tree, name, file, m)?.file)), ...[...out, ...users].flatMap((name) => [...(targets.get(name) ?? [])])].filter((name) => name !== undefined && writers.has(name));
  for (const name of new Set([...movers, ...users, ...(filled as string[])])) if (!telling.has(name)) out.push(name);
  return out;
}
