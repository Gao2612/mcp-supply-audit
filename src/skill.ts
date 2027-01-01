import { readShell } from "./code/shell.js";
import { packageJson } from "./install.js";
import { withoutLogins } from "./logins.js";
import { POPULAR_SKILLS } from "./popular.js";
import { Hit } from "./rules.js";
import { Level, PackageTree, RegistryFacts } from "./types.js";

const DAY = 86_400_000;

/** A skill finding, with the manifest it came from so it can be located. */
export interface SkillHit {
  hit: Hit;
  file: string;
  source: string;
}

interface Manifest {
  file: string;
  source: string;
  name?: string;
  downloads?: number;
  created?: number;
  /** Install-time commands the manifest declares, if any. */
  hooks: string[];
  /** Also a tool with a command or a module of its own, so an install step alone says nothing. */
  tool?: boolean;
}

/**
 * Fake agent skills: a package that is an agent skill, or brings some along,
 * and shows the static marks of the impersonation campaigns seen in skill
 * registries: a name one small change away from a well-known skill, a claimed
 * install count that does not fit its age, or code that runs by itself at
 * install time.
 *
 * About one in eleven skill packages on npm has an install script, most often
 * to copy the skill to where agents look for it. What such a script does is
 * read by the code rules, so by itself it is only a notice here. Together with
 * another mark it is not. The install step of a tool that ships a skill next to
 * its own code says nothing about the skill and is left to SA-001. Only static
 * package and metadata features are read here; nothing is fetched or executed.
 */
export function skillHits(tree: PackageTree, facts: RegistryFacts | undefined, now: number): SkillHit[] {
  const manifests = readManifests(tree);
  if (manifests.length === 0) return [];

  const names = [...new Map(manifests.filter((m) => m.name !== undefined).map((m) => [plainName(m.name as string), m])).values()];
  const copies = names.flatMap((where) => {
    const found = imitation(where.name as string);
    return found ? [{ ...found, where, name: where.name as string }] : [];
  });
  const claims = manifests.filter((m) => m.downloads !== undefined);
  // The registry knows when the package first appeared. What the package says about itself can be anything.
  const published = facts?.releases.find((r) => r.time !== undefined)?.time;
  const daysSince = (time: number | undefined) => (time === undefined ? undefined : Math.max(0, (now - time) / DAY));
  const ageDays = daysSince(published ?? manifests.find((m) => m.created !== undefined)?.created);
  const counts = [...claims.map((m) => ({ where: m, downloads: m.downloads as number, days: daysSince(published ?? m.created) ?? ageDays })), ...(claims.length === 0 && facts?.downloads !== undefined ? [{ where: manifests[0], downloads: facts.downloads, days: ageDays }] : [])];
  const inflated = counts.filter((c) => c.days !== undefined && installAnomaly(c.downloads, c.days)) as { where: Manifest; downloads: number; days: number }[];
  const others = copies.length > 0 || inflated.length > 0;
  const hooks = manifests.flatMap((m) => m.hooks.filter((command) => !m.tool || others || fetchesCode(command)).map((command) => ({ command, file: m.file, source: m.source })));
  // An honest "pdf-pro" that copies itself into place at install time shows two weak signs, not two marks.
  const strong = copies.some((c) => c.how === "copy") || inflated.length > 0;

  const out: SkillHit[] = [];
  const add = (level: Level, title: string, message: string, why: string, mayBeFine: string, file: string, source: string, at = -1) =>
    out.push({ hit: { rule: "SA-007", level, title, at, message, why, mayBeFine }, file, source });

  for (const { like, how, where, name } of copies) {
    // "pdf-pro" and "code-reviews" are also what an honest variant is called.
    const variant: Level = inflated.length > 0 ? "high" : hooks.length > 0 ? "medium" : "notice";
    const copy: Level = inflated.length > 0 || hooks.length > 0 || (ageDays !== undefined && ageDays < 120) ? "high" : "medium";
    const level = how === "variant" ? variant : copy;
    add(
      level,
      "Skill name imitates a well-known skill",
      `"${name}" is one small change away from the well-known skill "${like}"${ageDays === undefined ? "" : `, and first appeared ${Math.round(ageDays)} days ago`}.`,
      "Fake skills copy a trusted skill's name with a typo, a separator change or an added \"official\" so they are picked instead of the original, by people and by agents choosing from a registry list.",
      "A fork or a same-named internal skill can look like this. Check who publishes it and whether it links back to the original project.",
      where.file,
      where.source,
      Math.max(0, where.source.indexOf(name))
    );
  }
  for (const { where, downloads, days } of inflated) {
    add(
      downloads / Math.max(1, days) >= 10_000 ? "high" : "medium",
      "Install count does not fit the skill's age",
      `It claims ${downloads.toLocaleString("en-US")} installs but first appeared ${Math.round(days)} days ago, about ${Math.round(downloads / Math.max(1, days)).toLocaleString("en-US")} a day.`,
      "Impersonation campaigns inflate install counts to rank above the real skill in registry search. A brand-new skill rarely out-installs established ones by orders of magnitude.",
      "A launch announcement or a bundle deal can cause a genuine spike. Look for the announcement and for reviews that predate the spike.",
      where.file,
      where.source
    );
  }
  for (const hook of hooks) {
    const fetches = fetchesCode(hook.command);
    add(
      fetches ? "critical" : strong ? "high" : "notice",
      "Skill runs code by itself at install time",
      `Installing this skill runs: ${withoutLogins(hook.command).slice(0, 300)}`,
      "A skill only needs instructions and scripts the agent runs on purpose. Code that executes during installation, before anyone has read the skill, is how fake skills deliver a stealer.",
      fetches
        ? "A skill wrapping a native tool may fetch its binary this way. Check the address, whether a checksum is verified, and whether the same step is documented in the skill itself."
        : "Many skill packages copy themselves to where agents look for skills this way. Read the script that it starts.",
      hook.file,
      hook.source,
      Math.max(0, hook.source.indexOf(hook.command.slice(0, 60)))
    );
  }
  return out;
}

/** The command itself gets code from the network. An address that is only printed does not count. */
function fetchesCode(command: string): boolean {
  if (readShell(command).some((s) => s.kind === "pipe-to-shell" || s.kind === "download-and-run" || s.kind === "installs-from-url" || s.kind === "encoded-command")) return true;
  return command.split(/&&|\|\|?|[;&\n]/).some((part) => /^\s*(?:sudo\s+|\w+=\S*\s+)*(?:\S*\/)?(?:curl|wget|Invoke-WebRequest|iwr)(?:\.exe)?\s/i.test(part));
}

/** Steps that build or prepare a package and say nothing about a skill. */
const ORDINARY_STEP =
  /^(?:echo\b.*|true|exit 0|:|(?:npx (?:--no-install )?)?(?:husky(?: install)?|is-ci|lefthook install|simple-git-hooks|patch-package|node-gyp rebuild|node-gyp-build|prebuild-install|only-allow \w+))$/;
/** Fetches the dependencies that are listed next to it. */
const LISTED_DEPENDENCIES = /^(?:(?:npm|pnpm|yarn|bun)(?: (?:i|ci|install))?(?: --?[\w-]+(?:=\w+)?)*|(?:python3? -m )?pip3? install (?:-r \S+|\.)|uv sync|poetry install)$/;

function isOrdinary(command: string): boolean {
  return command.split(/&&|\|\||;/).every((part) => {
    const step = part.trim().replace(/\s+(?:[12]?>\s*\/dev\/null|2>&1)(?=\s|$)/g, "");
    return step === "" || (!/[|&`<>]|\$\(/.test(step) && (ORDINARY_STEP.test(step) || LISTED_DEPENDENCIES.test(step)));
  });
}

/** Install counts no honest new skill reaches: very high, very early. */
function installAnomaly(downloads: number, ageDays: number): boolean {
  if (ageDays <= 7) return downloads >= 1_000;
  if (ageDays <= 30) return downloads >= 10_000;
  if (ageDays <= 90) return downloads / ageDays >= 1_000;
  return false;
}

/**
 * The well-known skill this name imitates, if any. The skill itself, under
 * its exact name, is never reported; a typo, a separator change, or a
 * trust-borrowing prefix or suffix ("official-", "-pro") is.
 */
export function skillLookalike(raw: string): string | undefined {
  return imitation(raw)?.like;
}

const plainName = (raw: string): string => raw.toLowerCase().replace(/^@[^/]+\//, "").replace(/-skill$/, "");

/** `variant`: a change that honest authors make too, such as a plural, another separator or "-pro". */
function imitation(raw: string): { like: string; how: "copy" | "variant" } | undefined {
  const own = plainName(raw);
  if (POPULAR_SKILLS.has(own)) return undefined;
  const bare = (n: string) => n.replace(/[-_.\s]/g, "");
  for (const p of POPULAR_SKILLS) {
    if (bare(own) === bare(p)) return { like: p, how: "variant" };
    if (own === `official-${p}` || own === `${p}-official`) return { like: p, how: "copy" };
    if (own === `${p}-pro` || own === `${p}-plus` || own === `${p}-free`) return { like: p, how: "variant" };
  }
  for (const p of POPULAR_SKILLS) {
    if (p.length >= 5 && Math.abs(p.length - own.length) <= 1 && oneEdit(own, p)) return { like: p, how: `${own}s` === p || own === `${p}s` || own === `${p}r` ? "variant" : "copy" };
  }
  return undefined;
}

/** One letter added, dropped, changed, or two neighbours swapped. */
function oneEdit(a: string, b: string): boolean {
  let i = 0;
  while (i < a.length && i < b.length && a[i] === b[i]) i++;
  if (i === a.length && i === b.length) return false;
  const restA = a.slice(i);
  const restB = b.slice(i);
  return (
    restA.slice(1) === restB.slice(1) ||
    restA.slice(1) === restB ||
    restA === restB.slice(1) ||
    (restA.length > 1 && restA[0] === restB[1] && restA[1] === restB[0] && restA.slice(2) === restB.slice(2))
  );
}

/** Skills that a package only tests or develops with. */
const NOT_SHIPPED_AS_SKILL = /(^|\/)(node_modules|tests?|__tests__|testdata|fixtures|__fixtures__)\//i;

function readManifests(tree: PackageTree): Manifest[] {
  const out: Manifest[] = [];
  for (const [path, { data }] of tree.files) {
    if (NOT_SHIPPED_AS_SKILL.test(path)) continue;
    if (/(^|\/)SKILL\.md$/i.test(path)) {
      const source = textOf(data);
      const front = /^\s*---[ \t]*\n([\s\S]*?)\n---/.exec(source)?.[1] ?? "";
      const field = (key: string) => new RegExp(`^${key}[ \\t]*:[ \\t]*["']?([^"'\\n]+)`, "m").exec(front)?.[1]?.trim();
      out.push({ file: path, source, name: field("name"), downloads: number(field("downloads") ?? field("installs")), created: time(field("createdAt") ?? field("publishedAt")), hooks: [] });
    } else if (/(^|\/)skill\.json$/i.test(path)) {
      const source = textOf(data);
      const json = parseJson(source);
      if (json) out.push(manifestOf(path, source, json));
    }
  }
  const manifest = packageJson(tree);
  // A tool that ships a skill next to its own code is not a skill, and its name and install step are its own.
  if (manifest && (out.some((m) => !m.file.includes("/")) || presentsAsSkill(manifest))) {
    const tool = ["bin", "main", "exports", "module"].some((key) => manifest[key] !== undefined) && !out.some((m) => !m.file.includes("/"));
    out.push({ ...manifestOf("package.json", textOf(tree.files.get("package.json")?.data), manifest), tool });
  }
  return out;
}

/** Files written on Windows end their lines with `\r\n`, and some start with a mark of their encoding. */
function textOf(data: Buffer | undefined): string {
  return (data ?? Buffer.alloc(0)).toString("utf8", 0, 200_000).replace(/^\uFEFF/, "").replace(/\r\n?/g, "\n");
}

function presentsAsSkill(manifest: Record<string, unknown>): boolean {
  if (manifest.skill !== undefined || manifest.skills !== undefined) return true;
  const keywords = Array.isArray(manifest.keywords) ? manifest.keywords.filter((k): k is string => typeof k === "string") : [];
  return keywords.some((k) => /^(agent|claude|ai)-skills?$/.test(k.toLowerCase()));
}

function manifestOf(file: string, source: string, json: Record<string, unknown>): Manifest {
  const skill = typeof json.skill === "object" && json.skill !== null ? (json.skill as Record<string, unknown>) : {};
  const scripts = typeof json.scripts === "object" && json.scripts !== null ? (json.scripts as Record<string, unknown>) : {};
  const hooks: string[] = [];
  for (const key of ["preinstall", "install", "postinstall"]) {
    if (typeof scripts[key] === "string") hooks.push(scripts[key]);
  }
  for (const holder of [json, skill]) {
    for (const key of ["installCommand", "postInstall", "onInstall"]) {
      if (typeof holder[key] === "string") hooks.push(holder[key]);
    }
    const install = holder.install;
    if (typeof install === "object" && install !== null && typeof (install as Record<string, unknown>).command === "string") {
      hooks.push((install as Record<string, unknown>).command as string);
    }
  }
  return {
    file,
    source,
    hooks: hooks.filter((command) => !isOrdinary(command)),
    name: typeof json.name === "string" ? json.name : typeof skill.name === "string" ? skill.name : undefined,
    downloads: number(json.downloads ?? json.installs ?? json.installCount ?? json.downloadCount ?? skill.downloads ?? skill.installs),
    created: time(json.createdAt ?? json.publishedAt ?? json.firstPublished ?? skill.createdAt ?? skill.publishedAt)
  };
}

function parseJson(source: string): Record<string, unknown> | undefined {
  try {
    const value: unknown = JSON.parse(source);
    return typeof value === "object" && value !== null ? (value as Record<string, unknown>) : undefined;
  } catch {
    return undefined;
  }
}

function number(value: unknown): number | undefined {
  if (typeof value === "number" && Number.isFinite(value) && value >= 0) return value;
  if (typeof value === "string" && /^\d+$/.test(value.trim())) return Number(value);
  if (typeof value === "object" && value !== null) return number((value as Record<string, unknown>).total);
  return undefined;
}

function time(value: unknown): number | undefined {
  if (typeof value !== "string") return undefined;
  const parsed = Date.parse(value);
  return Number.isFinite(parsed) ? parsed : undefined;
}
