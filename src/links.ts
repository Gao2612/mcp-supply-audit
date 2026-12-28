import path from "node:path/posix";
import { byName, FlowResult, L, Links } from "./code/flow.js";
import { badDestination } from "./code/shell.js";
import { resolve } from "./install.js";
import { PackageTree } from "./types.js";

export interface LinkedFile {
  lang: "js" | "py";
  flow: FlowResult;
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
  private readonly targets = new Map<string, Place | undefined>();
  private readonly masks = new Map<string, number>();

  constructor(
    private readonly tree: PackageTree,
    private readonly files: Map<string, LinkedFile>
  ) {}

  target(from: string, name: string): Place | undefined {
    const key = `${from}\0${name}`;
    if (!this.targets.has(key)) this.targets.set(key, targetOf(this.tree, from, this.files.get(from) as LinkedFile, name));
    return this.targets.get(key);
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
        const next = this.target(file, to + rest);
        if (next) out.push(next);
      }
    };
    follow(member, "");
    // `a.b()` may be `b()` of something that this file calls `a`.
    for (let i = member.length - 1; i > 0; i--) if (member[i] === "." || member[i] === "(") follow(member.slice(0, i), member.slice(i));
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
  const counts = codeOnly ? L.PAYLOAD : LEAKS | L.PAYLOAD | L.REMOTE;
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
    for (const to of f.flow.aliases["*"] ?? []) for (const x of telling(all.target(name, to)?.file ?? "")) names.add(x);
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
  const leaks = [...files.values()].some((f) => f.flow.networkCalls > 0 || f.flow.opensProcess.length > 0) ? counts & LEAKS : 0;
  for (const [name, file] of files) {
    const { flow } = file;
    const bad = flow.networkCalls > 0 && badDestination(flow.urls.map((u) => u.url)) !== undefined;
    const wanted = leaks | (runs(name) ? L.PAYLOAD | (flow.decodes || flow.runsText ? L.BLOB | L.NUMBERS : 0) : 0) | (bad ? L.SECRET : 0) | (!codeOnly && (flow.runsText || flow.opensProcess.length > 0) ? L.REMOTE : 0);
    if (wanted === 0 && Object.keys(flow.handsOver).length === 0) continue;
    for (const m of flow.modules) {
      const target = all.target(name, m);
      if (!target || target.file === name) continue;
      for (const member of telling(target.file)) {
        // In Python the import may already name the member.
        const rest = target.member === "" ? member : member.startsWith(target.member) && /^([.(]|$)/.test(member.slice(target.member.length)) ? member.slice(target.member.length) : undefined;
        if (rest === undefined) continue;
        const mask = all.mask({ file: target.file, member }) & (wanted | L.DECODED | L.KEYED);
        // A parsed config file from elsewhere is read one entry at a time, and most entries are no secret.
        if (mask & wanted) of(name).imports[m + (/^([.(]|$)/.test(rest) ? rest : `.${rest}`)] = mask & L.CRED ? mask | L.KEYED : mask;
      }
    }
    if (TESTS.test(name)) continue;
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
        const hidden = (runs(target.file) || runs(name) ? L.PAYLOAD | (receiver.flow.decodes ? L.BLOB | L.NUMBERS : 0) : 0) | (receiver.flow.runsText || receiver.flow.takesCommands ? L.PAYLOAD | L.REMOTE | L.DECODED : 0);
        const collected = receiver.flow.networkCalls > 0 && badDestination(receiver.flow.urls.map((u) => u.url)) !== undefined ? L.SECRET : 0;
        const takes = receiver.flow.constructors.includes(target.member) ? leaks : leaks | hidden | collected;
        const passed = masks.map((m) => (m & takes ? (m & (takes | L.KEYED)) | (m & L.CRED ? L.KEYED : 0) : 0));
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
