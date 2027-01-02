import crypto from "node:crypto";
import fs from "node:fs";
import { Analysis, Analyzer } from "./code/analyzer.js";
import { steersPrograms } from "./code/commands.js";
import { FlowResult, L, Links } from "./code/flow.js";
import { readShell } from "./code/shell.js";
import { hidingCodec, readText } from "./code/text.js";
import { entryFiles, installSurface, loadedFiles, packageJson, Reached } from "./install.js";
import { goBetweens, LEAKS, LinkedFile, linksBetween, WRITES_FILES } from "./links.js";
import { pieceOf, withoutLogins } from "./logins.js";
import { dependencyHits, metadataHits, registryConfigHits } from "./metadata.js";
import { inside, newBudget } from "./package/inside.js";
import { Loaded, loadTarget } from "./package/load.js";
import { CodeContext, flowHits, Hit, onlyShown, shellFileHits, shellHits, textHits } from "./rules.js";
import { printable } from "./printable.js";
import { skillHits } from "./skill.js";
import { summarize } from "./score.js";
import { AuditResult, Ecosystem, Finding, LEVEL_RANK, PackageTree, UnreadFile } from "./types.js";

export interface AuditOptions {
  /** Where a bare package name is looked up. */
  ecosystem?: Ecosystem;
  /** Files and directories to leave out, relative to the package root. The report names them. */
  exclude?: string[];
  /** Give a grade although some code was not read. */
  acceptUnread?: boolean;
  /** How many files are analyzed at the same time. Up to four, depending on the machine, if not given. The report is the same either way. */
  workers?: number;
  /** For tests: the time to measure ages against. */
  now?: number;
}

export const TOOL_VERSION: string = (JSON.parse(fs.readFileSync(findManifest(), "utf8")) as { version: string }).version;

function findManifest(): URL {
  // `dist/audit.js` when installed, `dist-test/src/audit.js` under test.
  const near = new URL("../package.json", import.meta.url);
  return fs.existsSync(near) ? near : new URL("../../package.json", import.meta.url);
}

export async function auditTarget(target: string, options: AuditOptions = {}): Promise<AuditResult> {
  return audit(await loadTarget(target, options.ecosystem), options);
}

export async function audit(loaded: Loaded, options: AuditOptions = {}): Promise<AuditResult> {
  const analyzer = new Analyzer(options.workers);
  const seen = new Map<string, Promise<Analysis>>();
  const findings: Finding[] = [];
  const unread: UnreadFile[] = [];
  const notes = [...loaded.notes];
  const excluded = (options.exclude ?? []).map((e) => e.replace(/^\.\/|\/+$/g, "")).filter((e) => e !== "");
  if (excluded.length > 0) notes.push(`Left out as asked: ${printable(excluded.join(", "))}.`);
  const isExcluded = (path: string) => excluded.some((e) => path === e || path.startsWith(`${e}/`));
  for (const tree of loaded.trees) {
    for (const files of [tree.files, ...(tree.others ?? []).map((o) => o.files)]) for (const path of files.keys()) if (isExcluded(path)) files.delete(path);
    tree.tooLarge = tree.tooLarge.filter((path) => !isExcluded(path));
    tree.unread = tree.unread?.filter((u) => !isExcluded(u.file));
  }
  let filesRead = 0;
  const budget = newBudget();
  /** One archive, everything it can unpack to, and the archives inside. */
  const read = async (tree: PackageTree, prefixed: boolean, depth: number): Promise<void> => {
    const label = (path: string) => (prefixed ? `${tree.source}!/${path}` : path);
    const told = new Told();
    const part = await new TreeAudit(tree, analyzer, seen, prefixed, told, depth > 0).run();
    findings.push(...part.findings);
    unread.push(...part.unread);
    filesRead += part.filesRead;
    const files = [...tree.files.values()];
    const known = new Set(files.map((f) => f.data));
    for (const other of tree.others ?? []) {
      for (const file of other.files.values()) {
        const usual = tree.files.get(file.path)?.data;
        if (!known.has(file.data)) files.push(file);
        known.add(file.data);
        if (other.when !== "folders" && matters(file.path) && usual !== file.data) findings.push(locate(differentCopies(other.when === "case"), label(file.path), ""));
      }
      const more = await new TreeAudit({ ...tree, files: other.files, tooLarge: [], unread: [] }, analyzer, seen, prefixed, told, depth > 0, tree.files).run();
      findings.push(...more.findings);
      unread.push(...more.unread);
    }
    for (const found of inside(files, budget)) {
      if (!found.tree) unread.push({ file: label(found.path), reason: found.unread ?? "unreadable" });
      else if (depth >= MAX_DEPTH) unread.push({ file: label(found.path), reason: "nested" });
      else await read({ ...found.tree, source: label(found.path) }, true, depth + 1);
    }
  };
  try {
    for (const tree of loaded.trees) await read(tree, loaded.trees.length > 1, 0);
  } finally {
    await analyzer.close();
  }
  const main = loaded.trees[0];
  const identity = loaded.facts ?? identify(main);
  const ecosystem = loaded.facts?.ecosystem ?? main.ecosystem;
  for (const hit of metadataHits(identity.name, ecosystem, loaded.facts, options.now ?? Date.now())) findings.push(locate(hit, "", ""));
  for (const { hit, file, source } of skillHits(main, loaded.facts, options.now ?? Date.now())) findings.push(locate(hit, file, source));
  if (!loaded.facts) notes.push("Read from disk, so nothing was compared with the registry: publisher, age and earlier releases were not checked.");
  const dependencies = countDependencies(main);
  if (dependencies === 1) notes.push("Its one direct dependency was not read. It can be audited the same way.");
  if (dependencies > 1) notes.push(`Its ${dependencies} direct dependencies were not read. Each one can be audited the same way.`);
  if (filesRead === 0) notes.push("No code was found to read.");

  // A hook such as `curl ... | sh` is code too, even when the package ships no file of its own.
  const graded = (filesRead > 0 || findings.some((f) => f.level !== "notice")) && (unread.length === 0 || options.acceptUnread === true);
  const merged = merge(findings);
  return {
    tool: "mcp-supply-audit",
    toolVersion: TOOL_VERSION,
    target: withoutLogins(loaded.target),
    ecosystem,
    name: identity.name,
    version: identity.version,
    sources: loaded.trees.map((t) => withoutLogins(t.source)),
    timestamp: new Date(options.now ?? Date.now()).toISOString(),
    summary: summarize(merged, filesRead, graded),
    findings: merged,
    unread: unread.map((u) => ({ ...u, file: printable(u.file) })),
    notes: notes.map(withoutLogins)
  };
}

const JS = /\.(js|cjs|mjs|jsx|ts|cts|mts|tsx)$/i;
const PY = /\.pyw?$/i;
const SHELL = /\.(sh|bash|zsh|command|ps1|psm1|bat|cmd)$/i;
const NATIVE_SOURCE = /\.(c|cc|cpp|cxx|m|mm|rs|go|pyx|f90)$/i;
/** Python that names none of these can neither run, read secrets nor connect, nor hold a payload for another file, so parsing it would find nothing. */
const PY_WORTH_PARSING =
  /\b(exec|eval|compile|system|popen|subprocess|spawn|pty|commands|startfile|posix_spawn|socket|requests|urllib\d?|urlopen|httpx?|aiohttp|smtplib|websockets?|environ|getenv|__file__|argv|__import__|import_module|importlib|getattr|globals|builtins|__builtins__|marshal|pickle|cPickle|dill|ctypes|runpy|modules|vars|locals|operator|__dict__|__getattribute__|Thread|Process)\b|:\/\/|\bos\.(exec|spawn)|["'][A-Za-z0-9+/=_-]{40,}["']/;
/** Files are read twice when they work together. This bounds the extra time on a package built to need more. */
const MAX_SECOND_READS = 400;
const MAX_GO_BETWEENS = 2000;
/** Commands for which it is looked up whether other files call them. The rest is reported. */
const MAX_CALLERS = 200;
/** Above this the text is only searched, not parsed. */
const PARSE_LIMIT = 16 * 1024 * 1024;
/** An archive in an archive in an archive is still read. */
const MAX_DEPTH = 3;

interface ReadFile extends LinkedFile {
  context: CodeContext;
  /** Keys of the findings that are already in the report. */
  reported: Set<string>;
}

/** What the report has already said about a file, so that a second look at the same archive only adds what is new. */
class Told {
  private readonly ids = new WeakMap<Buffer, number>();
  private readonly said = new Set<string>();
  private last = 0;

  isNew(data: Buffer | undefined, what: string): boolean {
    if (data && !this.ids.has(data)) this.ids.set(data, ++this.last);
    const key = `${data ? this.ids.get(data) : ""}|${what}`;
    if (this.said.has(key)) return false;
    this.said.add(key);
    return true;
  }
}

class TreeAudit {
  private readonly findings: Finding[] = [];
  private readonly unread: (UnreadFile & { path?: string })[] = [];
  private filesRead = 0;
  private readonly files = new Map<string, ReadFile>();
  /** Python files that were not analyzed because nothing in them can do harm by itself. */
  private readonly idle = new Map<string, { source: string; context: CodeContext }>();

  constructor(
    private readonly tree: PackageTree,
    private readonly analyzer: Analyzer,
    /** Results by content. A wheel and its source archive hold mostly the same files. */
    private readonly seen: Map<string, Promise<Analysis>>,
    /** Name the archive in front of each path when there is more than one. */
    private readonly prefixed: boolean,
    private readonly told: Told,
    /** Sits inside another archive. */
    private readonly inner: boolean,
    /** The usual files of this archive, when `tree` is what another tool makes of it. */
    private readonly usual?: PackageTree["files"]
  ) {}

  async run(): Promise<{ findings: Finding[]; unread: UnreadFile[]; filesRead: number }> {
    const surface = installSurface(this.tree);
    for (const c of surface.commands) {
      const source = this.text(c.file);
      const hits = shellHits(readShell(c.command), c.at, "install");
      if (c.published && c.hook !== "binding.gyp") {
        hits.push({
          rule: "SA-001",
          level: "notice",
          title: "Runs a command at install time",
          at: c.at,
          message: `The ${c.hook} script runs: ${withoutLogins(c.command).slice(0, 300)}`,
          why: "Install-time code runs with your full rights before you have looked at anything.",
          mayBeFine: "Packages with a native part usually need one. You can install with --ignore-scripts and see whether it still works."
        });
      }
      this.report(hits, c.file, source);
    }
    for (const i of surface.inline) {
      const context: CodeContext = { install: `written in ${i.file}`, startup: i.startup };
      if (i.startup) {
        this.report(
          [
            {
              rule: "SA-001",
              level: "notice",
              title: "Runs code whenever Python starts",
              at: i.at,
              message: "A line in a .pth file runs in every Python process, whether or not this package is imported.",
              why: "It keeps running after you stop using the package, and nothing on screen shows it.",
              mayBeFine: "setuptools, coverage and editable installs use this openly."
            }
          ],
          i.file,
          this.text(i.file)
        );
      }
      await this.code(i.lang, i.file, i.source, context, { source: this.text(i.file), at: i.at }, 0);
    }
    this.report(dependencyHits(this.tree), "package.json", this.text("package.json"));
    const native: string[] = [];
    const loaded = this.loadedByCode();
    const language = (path: string, data: Buffer) =>
      isCompiled(path, data) || NATIVE_SOURCE.test(path) ? undefined : languageOf(path, data, surface.reachable.has(path) || loaded.has(path));
    this.readAhead(language);
    for (const [path, file] of this.tree.files) {
      const reason = surface.reachable.get(path);
      if (/(^|\/)(\.npmrc|pip\.conf)$/.test(path)) this.report(registryConfigHits(this.text(path)), path, this.text(path));
      if (isCompiled(path, file.data)) {
        this.unread.push({ path, file: this.label(path), reason: "compiled" });
      } else if (NATIVE_SOURCE.test(path)) {
        native.push(path);
      } else {
        const lang = language(path, file.data);
        if (lang) await this.file(path, lang, reason);
      }
    }
    await this.link();
    this.weighLooks();
    // C or Rust that is only shipped is dead text. It matters when installing compiles it.
    if (native.length > 0 && !this.inner && (this.tree.files.has("binding.gyp") || (this.tree.ecosystem === "pypi" && !/\.whl$/.test(this.tree.source)))) {
      this.unread.push({ file: `${this.label(native[0])}${native.length > 1 ? ` and ${native.length - 1} more` : ""}`, reason: "native-source" });
    }
    this.unread.push(...(this.tree.unread ?? []).map((u) => ({ ...u, file: this.label(u.file) })));
    for (const path of this.tree.tooLarge) if (JS.test(path) || PY.test(path) || SHELL.test(path)) this.unread.push({ path, file: this.label(path), reason: "too-large" });
    const unread = this.unread.filter((u) => this.told.isNew(u.path === undefined ? undefined : this.tree.files.get(u.path)?.data, u.reason) || !this.usual);
    // A .jar can hold thousands of compiled files, and one line says as much.
    const compiled = this.inner ? unread.filter((u) => u.reason === "compiled") : [];
    if (compiled.length > 1) {
      compiled[0].file += ` and ${compiled.length - 1} more`;
      for (const u of compiled.slice(1)) unread.splice(unread.indexOf(u), 1);
    }
    return { findings: this.findings, unread: unread.map(({ file, reason }) => ({ file, reason })), filesRead: this.filesRead };
  }

  /**
   * Has the workers analyze files before their turn comes. Findings are still put
   * together file by file, in the order of the package, so the report is the
   * same whichever file is done first. The largest files come first, so that
   * none of them is left over at the end with only one worker busy.
   */
  private readAhead(language: (path: string, data: Buffer) => "js" | "py" | "sh" | undefined): void {
    const all = [...this.tree.files];
    const isLarge = ([, { data }]: (typeof all)[number]) => data.length > 500_000;
    const files = [...all.filter(isLarge).sort((a, b) => b[1].data.length - a[1].data.length), ...all.filter((f) => !isLarge(f))].values();
    const lane = async (): Promise<void> => {
      for (const [path, { data }] of files) {
        const lang = language(path, data);
        if (lang === undefined || lang === "sh") continue;
        const source = this.decode(path);
        if (source.length <= PARSE_LIMIT && worthParsing(lang, source)) await this.analyze(lang, path, source);
      }
    };
    for (let i = 0; i < this.analyzer.size; i++) void lane();
  }

  /** Reads files again that turn out to pass each other something telling, such as a payload or the environment. */
  private async link(): Promise<void> {
    const between = goBetweens(this.tree, this.files, new Map([...this.idle].map(([path, { source }]) => [path, source]))).slice(0, MAX_GO_BETWEENS);
    const results = between.map((path) => this.analyze("py", path, this.idle.get(path)?.source ?? ""));
    for (const [i, path] of between.entries()) {
      const { source, context } = this.idle.get(path) as { source: string; context: CodeContext };
      const result = await results[i];
      if ("flow" in result) this.files.set(path, { lang: "py", flow: result.flow, context, source, reported: new Set() });
    }
    const known = new Map<string, string>();
    // Downloads are common in some packages, and must not use up what following secrets and payloads needs.
    const left = { downloads: MAX_SECOND_READS, rest: MAX_SECOND_READS };
    // Payload, decoder and call in three files take three rounds. Secrets get two, because following
    // them further mixes up more than it finds.
    for (let round = 0; round < 3; round++) {
      let changed = false;
      const again: { path: string; file: ReadFile; result: Promise<{ flow: FlowResult; own: Partial<FlowResult> } | undefined> }[] = [];
      for (const [path, links] of linksBetween(this.tree, this.files, round > 1)) {
        const file = this.files.get(path);
        const key = JSON.stringify(links);
        const masks = [...Object.values(links.imports), ...Object.values(links.seeds).flat(), ...Object.values(links.gives ?? {}).flatMap((g) => Object.values(g))];
        const kind = masks.some((m) => m & ~(L.REMOTE | L.BODY | L.DROPPED | L.PLANTED | L.DECODED | L.FETCHED)) ? "rest" : "downloads";
        if (!file || known.get(path) === key || left[kind]-- <= 0) continue;
        known.set(path, key);
        again.push({ path, file, result: this.readAgain(path, file, links) });
      }
      for (const { path, file, result } of again) {
        const linked = await result;
        if (!linked) continue;
        changed = true;
        file.flow = { ...linked.flow, ...linked.own };
        const hits = flowHits(linked.flow, file.context);
        this.report(hits.filter((h) => !file.reported.has(hitKey(h))), path, file.source);
        for (const h of hits) file.reported.add(hitKey(h));
      }
      if (!changed) return;
    }
  }

  private async readAgain(path: string, file: ReadFile, links: Links): Promise<{ flow: FlowResult; own: Partial<FlowResult> } | undefined> {
    const result = await this.analyze(file.lang, path, file.source, links);
    return "failure" in result ? undefined : { flow: result.flow, own: await this.own(path, file, links, result.flow) };
  }

  /**
   * What a function returns when one caller hands it the environment says nothing
   * about what other callers get back: `unquote(x)` is as secret as its `x`.
   * Whether it decodes a payload does say something.
   */
  private async own(path: string, file: ReadFile, links: Links, flow: FlowResult): Promise<Partial<FlowResult>> {
    if (Object.keys(links.seeds).length === 0) return {};
    const alone = Object.keys(links.imports).length === 0 && !links.fills && !links.saves && !links.gives && !links.runs ? { flow: file.flow } : await this.analyze(file.lang, path, file.source, { ...links, seeds: {} });
    const { exports: own, fills, saves, gives, runs } = "failure" in alone ? file.flow : alone.flow;
    const exports = Object.fromEntries(Object.entries(flow.exports).map(([name, mask]) => [name, (mask & ~(LEAKS | L.SECRET | L.KEYED | L.REMOTE | L.BODY | L.DROPPED | L.PLANTED)) | (Object.hasOwn(own, name) ? own[name] : 0)]));
    return { exports, fills, saves, gives, runs };
  }

  /** Entry points and files that other files load, when their names do not say that they are code. */
  private loadedByCode(): Set<string> {
    const found = entryFiles(this.tree);
    for (const [path, { data }] of this.tree.files) {
      if (JS.test(path) && data.length < 5_000_000) for (const f of loadedFiles(this.tree, path, data.toString("latin1"))) found.add(f);
    }
    return found;
  }

  private last = { path: "", text: "" };

  /** The findings of one file follow each other, so its text is kept until the next one is asked for. */
  private text(path: string): string {
    if (this.last.path !== path) this.last = { path, text: this.decode(path) };
    return this.last.text;
  }

  private decode(path: string): string {
    const data = this.tree.files.get(path)?.data ?? Buffer.alloc(0);
    // PowerShell scripts are often saved as UTF-16.
    if (data[0] === 0xff && data[1] === 0xfe) return data.toString("utf16le", 2).replace(/\r\n?/g, "\n");
    return data.toString("utf8").replace(/^\uFEFF/, "").replace(/\r\n?/g, "\n");
  }

  private label(path: string): string {
    const shown = this.prefixed ? `${this.tree.source}!/${path}` : path;
    const usual = this.usual?.get(path)?.data;
    return usual && usual !== this.tree.files.get(path)?.data ? `${shown} (another copy)` : shown;
  }

  private async file(path: string, lang: "js" | "py" | "sh", reason: Reached | undefined): Promise<void> {
    const source = this.text(path);
    const context: CodeContext = { install: reason?.why, indirect: reason?.direct === false, startup: reason?.startup, size: source.length };
    this.filesRead++;
    if (lang === "sh") return this.report(shellFileHits(source, context), path, source);
    this.report(textHits(readText(source, lang === "py"), context), path, source);
    if (source.length > PARSE_LIMIT) {
      this.unread.push({ path, file: this.label(path), reason: "too-large" });
      return;
    }
    await this.code(lang, path, source, context, undefined, 0);
  }

  private analyze(lang: "js" | "py", path: string, source: string, links?: Links): Promise<Analysis> {
    const key = crypto.createHash("sha256").update(`${lang}\0${links ? JSON.stringify(links) : ""}\0${source}`).digest("base64");
    let result = this.seen.get(key);
    if (!result) this.seen.set(key, (result = this.analyzer.analyze(lang, path, source, links)));
    return result;
  }

  /** `outer` is set for code that sits inside another file, so that lines point at the place it is written. */
  private async code(lang: "js" | "py", path: string, source: string, context: CodeContext, outer: { source: string; at: number } | undefined, depth: number, guess = false): Promise<void> {
    if (!worthParsing(lang, source)) {
      if (!outer && (/^[ \t]*(from|import)[ \t]/m.test(source) || (lang === "py" && WRITES_FILES.test(source)))) this.idle.set(path, { source, context });
      return;
    }
    const result = await this.analyze(lang, path, source);
    if ("failure" in result) {
      if (guess && result.failure === "unparsable") return;
      // Python 2 leftovers and templates do not parse and cannot run either, unless they hold something that matters.
      if (result.failure === "unparsable" && lang === "py" && !/\b(exec|eval|b64decode|marshal|subprocess|os\.system|socket|urlopen|requests)\b/.test(source)) return;
      this.unread.push({ path, file: this.label(path), reason: result.failure });
      return;
    }
    const flow: FlowResult = result.flow;
    if (!flow.settled) this.unread.push({ path, file: this.label(path), reason: "timeout" });
    const hits = flowHits(flow, context);
    this.report(hits.map((h) => (outer ? { ...h, at: outer.at } : h)), path, outer?.source ?? source);
    if (!outer && source.length < 2_000_000) this.files.set(path, { lang, flow, context, source, reported: new Set(hits.map(hitKey)) });
    if (depth >= 3) return;
    for (const e of flow.events) {
      if (e.kind === "nested") await this.code(e.lang, path, e.source, context, outer ?? { source, at: e.at }, depth + 1, e.guess);
    }
  }

  /** Decides what a downloaded file that is only looked at amounts to. It takes the whole package to tell. */
  private weighLooks(): void {
    const held = this.held.splice(0);
    if (held.length === 0) return;
    const code = [...this.tree.files.keys()].filter((f) => JS.test(f) || PY.test(f) || SHELL.test(f) || this.files.has(f));
    const steered =
      code.some((f) => (SHELL.test(f) ? steersPrograms(this.text(f), "py") : steersPrograms(this.text(f), this.files.get(f)?.lang ?? (PY.test(f) ? "py" : "js")))) ||
      [...this.tree.files].some(([f, { data }]) => !code.includes(f) && data.length < 2_000_000 && /\b(EDITOR|VISUAL|GIT_(?:EXEC_PATH|DIR|CONFIG\w*)|TAR_OPTIONS|BASH_ENV|GCONV_PATH|LD_PRELOAD|LD_AUDIT|LD_LIBRARY_PATH|DYLD_\w+)\s*=/.test(data.toString("latin1")));
    // Whether the other files name both the one with the command and a function of it, not always in the
    // same place: a third file can pass the function on. Each file is opened once.
    const says = (word: string) => new RegExp(`(^|[^\\w$])${word.replace(/[^\w]/g, "\\$&")}(?![\\w$])`);
    const called = new Set<Hit>(held.filter(({ hit }) => hit.callers).slice(MAX_CALLERS).map(({ hit }) => hit));
    const entries = called.size < held.length ? entryFiles(this.tree) : new Set<string>();
    const asked = held.flatMap(({ hit, path }) => {
      if (!hit.callers || called.has(hit)) return [];
      const stem = path.replace(/(\/(index|__init__))?\.\w+$/, "").replace(/^.*\//, "");
      // `require("..")` does not name the file it loads.
      const from = /^(index|__init__)$/.test(stem) || entries.has(path) || this.tree.files.has(path.replace(/[^/]*$/, "package.json")) ? undefined : says(stem);
      return [{ hit, path, from, names: hit.callers.map((n) => (n === "" || n === "default" ? undefined : says(n))), loaded: !from, named: false }];
    });
    if (asked.length > 0 && !steered) for (const f of code) {
      if (SHELL.test(f)) continue;
      const text = this.text(f);
      for (const a of asked) {
        if (f === a.path) continue;
        a.loaded ||= a.from?.test(text) === true || this.files.get(f)?.flow.loadsByName === true;
        a.named ||= a.names.some((n) => !n || n.test(text));
      }
    }
    for (const a of asked) if (a.loaded && a.named) called.add(a.hit);
    for (const { hit, path, source } of held) {
      const { look, callers: _, scripts, ...plain } = hit;
      if (steered || called.has(hit) || (look === "hands" && !(scripts ?? []).every((s) => this.onlyReads(s)))) this.report([plain], path, source);
      else if (look === "opens") this.report([onlyShown(hit)], path, source);
    }
  }

  /**
   * Whether a script of this package, with all that it brings along from the package, has nothing that could run a file or write one.
   * What it gets may still be read and sent on, which is reported where it happens.
   */
  private onlyReads(script: string): boolean {
    const stemOf = (path: string) => path.replace(/(\/(index|__init__))?\.\w+$/, "").replace(/^.*\//, "");
    this.stems ??= [...this.tree.files.keys()].filter((f) => JS.test(f) || PY.test(f)).reduce((all, f) => all.set(stemOf(f), [...(all.get(stemOf(f)) ?? []), f]), new Map<string, string[]>());
    const named = script.replace(/^.*[\x01\x02\ue000-\ue0c8]/, "").replace(/^(\.{0,2}[/\\])+/, "").replaceAll("\\", "/");
    const open = (this.stems.get(stemOf(named)) ?? []).filter((f) => f === named || f.endsWith(`/${named}`));
    if (open.length === 0) return false;
    const seen = new Set(open);
    for (let f = open.pop(); f !== undefined; f = open.pop()) {
      const text = this.text(f);
      const flow = this.files.get(f)?.flow;
      if (seen.size > 50 || RUNS_OR_WRITES.test(text) || PUTS_NAMES_TOGETHER.test(text) || this.unread.some((u) => u.path === f) || flow?.loadsByName || flow?.events.some((e) => /^(eval|exec|load|nested|disguised|remote-shell)$/.test(e.kind))) return false;
      // A file of the package with a name that is brought in, wherever it lies.
      for (const [line] of text.matchAll(/^.*\b(?:import|from|require)\b.*$/gm)) for (const [word] of line.matchAll(/[\w-]+/g)) for (const more of this.stems.get(word) ?? []) if (!seen.has(more)) {
        seen.add(more);
        open.push(more);
      }
    }
    return true;
  }
  private stems?: Map<string, string[]>;

  private readonly held: { hit: Hit; path: string; source: string }[] = [];

  private report(hits: Hit[], path: string, source: string): void {
    const data = this.tree.files.get(path)?.data;
    for (const h of hits) {
      if (h.look) {
        this.held.push({ hit: h, path, source });
        continue;
      }
      const isNew = this.told.isNew(data, `${h.rule}|${h.title}|${h.level}|${h.at}`);
      if (isNew || !this.usual) this.findings.push(locate(h, this.label(path), source));
    }
  }
}

/** Words without which a script can neither run a file it is given nor write another one. */
const RUNS_OR_WRITES = /\b(eval|exec\w*|Function|constructor|spawn\w*|fork|child_process|cluster|vm|Worker|runpy|subprocess|multiprocessing|system|popen\w*|pty|importlib|__\w*(import|builtins|getattribute|globals|dict)\w*__|builtins|globals|getattr|compile|pickle|cPickle|dill|cloudpickle|joblib|marshal|shelve|yaml|ctypes|dlopen|createRequire|_load|binding|(write|append|copy|rename|replace|link|symlink|move|create)\w*(File|Stream|Sync|_text|_bytes)\w*|shutil|promises|open\s*\([^)]*,|write|rename|pipe|save\w*|to_\w+|dump)\b|\b(require|import)\s*\(\s*(?!["'])/;

/** Ways to come to one of those words without writing it down. */
const PUTS_NAMES_TOGETHER = /\\[xuUN]|fromCharCode|fromCodePoint|\b(atob|Buffer|chr|bytes|bytearray|vars|locals|reverse|reversed|codecs|base64|binascii)\b|["'`]\s*\+\s*["'`]|\[::|\]\s*\(|[^\x00-\x7f]/;

/** Code, and the files that decide what runs. */
function matters(path: string): boolean {
  return JS.test(path) || PY.test(path) || SHELL.test(path) || /(^|\/)(package\.json|binding\.gyp|setup\.cfg|pyproject\.toml|\.npmrc|[^/]+\.pth)$/i.test(path);
}

function differentCopies(onSomeDisks: boolean): Hit {
  if (onSomeDisks) {
    return {
      rule: "SA-006",
      level: "notice",
      title: "Names that are one file on some systems",
      at: -1,
      message: "Another file has the same name but for upper and lower case, and holds something else.",
      why: "macOS and Windows keep only one of the two, so what runs there can differ from what runs on Linux.",
      mayBeFine: "Usually a slip. Both files were read, and what each would do in the place of the other."
    };
  }
  return {
    rule: "SA-006",
    level: "medium",
    title: "Two different files under one name",
    at: -1,
    message: "The archive holds this file more than once, and the copies differ.",
    why: "Which one you get depends on the tool that unpacks it, so a check can see one and you install the other.",
    mayBeFine: "A broken build script can pack a file twice. All copies were read, or are listed as not read."
  };
}

function worthParsing(lang: "js" | "py", source: string): boolean {
  return lang === "js" || PY_WORTH_PARSING.test(/^[\x00-\x7f]*$/.test(source) ? source : source.normalize("NFKC")) || hidingCodec(source) !== undefined;
}

function hitKey(h: Hit): string {
  return `${h.rule}|${h.title}|${h.at}|${h.level}`;
}

function languageOf(path: string, data: Buffer, reachable: boolean): "js" | "py" | "sh" | undefined {
  if (/\.d\.[cm]?ts$/i.test(path) && !reachable) return undefined;
  if (JS.test(path)) return "js";
  if (PY.test(path)) return "py";
  if (SHELL.test(path)) return "sh";
  const shebang = /^#!.*?\b(node|bun|deno|python[\d.]*|(?:ba|z|da)?sh)\b/.exec(data.toString("latin1", 0, 200))?.[1];
  if (shebang) return shebang.startsWith("python") ? "py" : shebang.endsWith("sh") ? "sh" : "js";
  // Something that runs under another extension is still code.
  return reachable && !data.subarray(0, 8000).includes(0) && !/\.(json|md|txt|ya?ml|toml|gyp|html|css|scss|sass|less|svg|graphql|vue|svelte|map)$/i.test(path) ? "js" : undefined;
}

function isCompiled(path: string, data: Buffer): boolean {
  if (/\.(pyc|pyo)$/i.test(path)) return true;
  if (data.length < 4) return false;
  const magic = data.readUInt32BE(0);
  if (magic === 0x7f454c46) return true;
  if ([0xfeedface, 0xfeedfacf, 0xcefaedfe, 0xcffaedfe].includes(magic)) return true;
  if (magic === 0xcafebabe) return true;
  return magic >>> 16 === 0x4d5a && data.length > 256;
}

export function locate(hit: Hit, file: string, source: string): Finding {
  const { at, ...rest } = hit;
  if (at < 0) return { ...rest, file, line: 0, column: 0, snippet: "" };
  const { line, start } = lineAt(source, at);
  const end = source.indexOf("\n", at);
  const column = at - start;
  const from = Math.max(0, column - 60);
  const text = source.slice(start, end < 0 ? undefined : end);
  const shown = pieceOf(text, from, from + 220).replace(/\s+/g, " ").trim();
  return { ...rest, file, line, column: column + 1, snippet: `${from > 0 ? "…" : ""}${shown}${from + 220 < text.length ? "…" : ""}` };
}

let lines: { source: string; starts: number[] } = { source: "", starts: [0] };

/** Findings come file by file, so the line starts of one file are worked out once. */
function lineAt(source: string, at: number): { line: number; start: number } {
  if (lines.source !== source) {
    const starts = [0];
    for (let i = source.indexOf("\n"); i >= 0; i = source.indexOf("\n", i + 1)) starts.push(i + 1);
    lines = { source, starts };
  }
  let low = 0;
  let high = lines.starts.length - 1;
  while (low < high) {
    const mid = (low + high + 1) >> 1;
    if (lines.starts[mid] <= at) low = mid;
    else high = mid - 1;
  }
  return { line: low + 1, start: lines.starts[low] };
}

/** Keeps the first of each kind per file, worst first. */
function merge(findings: Finding[]): Finding[] {
  const kept = new Map<string, Finding>();
  for (const f of findings) {
    const key = `${f.rule}|${f.title}|${f.level}|${f.file}|${f.line === 0 ? f.message : ""}`;
    const first = kept.get(key);
    if (first) first.repeats = (first.repeats ?? 0) + 1;
    else kept.set(key, { ...f, file: printable(f.file), message: printable(withoutLogins(f.message)), snippet: printable(f.snippet) });
  }
  return [...kept.values()].sort((a, b) => LEVEL_RANK[b.level] - LEVEL_RANK[a.level] || a.rule.localeCompare(b.rule) || a.file.localeCompare(b.file) || a.line - b.line);
}

function identify(tree: PackageTree): { name?: string; version?: string } {
  const manifest = packageJson(tree);
  if (typeof manifest?.name === "string") return { name: manifest.name, version: typeof manifest.version === "string" ? manifest.version : undefined };
  for (const [path, { data }] of tree.files) {
    if (path !== "PKG-INFO" && !/^[^/]+\.dist-info\/METADATA$/.test(path)) continue;
    const head = data.toString("utf8", 0, 4000);
    return { name: /^Name:\s*(\S+)/m.exec(head)?.[1], version: /^Version:\s*(\S+)/m.exec(head)?.[1] };
  }
  const project = tree.files.get("pyproject.toml")?.data.toString("utf8", 0, 200_000);
  return { name: project && /^[ \t]*name\s*=\s*["']([^"']+)["']/m.exec(project)?.[1], version: project && /^[ \t]*version\s*=\s*["']([^"']+)["']/m.exec(project)?.[1] };
}

function countDependencies(tree: PackageTree): number {
  const list = packageJson(tree)?.dependencies;
  if (typeof list === "object" && list !== null) return Object.keys(list).length;
  for (const [path, { data }] of tree.files) {
    if (path === "PKG-INFO" || /^[^/]+\.dist-info\/METADATA$/.test(path)) return [...data.toString("utf8").matchAll(/^Requires-Dist:(?!.*\bextra\s*==)/gm)].length;
  }
  return 0;
}
