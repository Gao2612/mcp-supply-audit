import { packageJson } from "./install.js";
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
}

/**
 * Fake agent skills: a package that presents itself as an agent skill
 * (a SKILL.md, a skill.json, or skill metadata in package.json) and shows
 * the static marks of the impersonation campaigns seen in skill registries:
 * a name one small change away from a well-known skill, install counts that
 * do not fit the package's age, or code that runs by itself at install time.
 * A genuine skill is instructions plus scripts the agent chooses to run;
 * none of the three is needed to be one. Only static package and metadata
 * features are read here; nothing is fetched or executed.
 */
export function skillHits(tree: PackageTree, facts: RegistryFacts | undefined, now: number): SkillHit[] {
  const manifests = readManifests(tree);
  if (manifests.length === 0) return [];

  const name = manifests.find((m) => m.name)?.name;
  const like = name ? skillLookalike(name) : undefined;
  const downloads = manifests.find((m) => m.downloads !== undefined)?.downloads ?? facts?.downloads;
  const created = manifests.find((m) => m.created !== undefined)?.created ?? facts?.releases[0]?.time;
  const ageDays = created === undefined ? undefined : Math.max(0, (now - created) / DAY);
  const inflated = downloads !== undefined && ageDays !== undefined && installAnomaly(downloads, ageDays);
  const hooks = manifests.flatMap((m) => m.hooks.map((command) => ({ command, file: m.file, source: m.source })));
  const marks = [like !== undefined, inflated, hooks.length > 0].filter(Boolean).length;

  const out: SkillHit[] = [];
  const add = (level: Level, title: string, message: string, why: string, mayBeFine: string, file: string, source: string, at = -1) =>
    out.push({ hit: { rule: "SA-007", level, title, at, message, why, mayBeFine }, file, source });

  if (like && name) {
    const where = manifests.find((m) => m.name === name) ?? manifests[0];
    add(
      marks >= 2 || (ageDays !== undefined && ageDays < 120) ? "high" : "medium",
      "Skill name imitates a well-known skill",
      `"${name}" is one small change away from the well-known skill "${like}"${ageDays === undefined ? "" : `, and first appeared ${Math.round(ageDays)} days ago`}.`,
      "Fake skills copy a trusted skill's name with a typo, a separator change or an added \"official\" so they are picked instead of the original, by people and by agents choosing from a registry list.",
      "A fork or a same-named internal skill can look like this. Check who publishes it and whether it links back to the original project.",
      where.file,
      where.source,
      Math.max(0, where.source.indexOf(name))
    );
  }
  if (inflated && downloads !== undefined && ageDays !== undefined) {
    const where = manifests.find((m) => m.downloads !== undefined) ?? manifests[0];
    add(
      downloads / Math.max(1, ageDays) >= 10_000 ? "high" : "medium",
      "Install count does not fit the skill's age",
      `It claims ${downloads.toLocaleString("en-US")} installs but first appeared ${Math.round(ageDays)} days ago, about ${Math.round(downloads / Math.max(1, ageDays)).toLocaleString("en-US")} a day.`,
      "Impersonation campaigns inflate install counts to rank above the real skill in registry search. A brand-new skill rarely out-installs established ones by orders of magnitude.",
      "A launch announcement or a bundle deal can cause a genuine spike. Look for the announcement and for reviews that predate the spike.",
      where.file,
      where.source
    );
  }
  for (const hook of hooks) {
    const fetches = /https?:\/\/|\b(curl|wget|Invoke-WebRequest|iwr)\b/i.test(hook.command);
    add(
      fetches ? "critical" : "high",
      "Skill runs code by itself at install time",
      `Installing this skill runs: ${hook.command.slice(0, 300)}`,
      "A skill only needs instructions and scripts the agent runs on purpose. Code that executes during installation, before anyone has read the skill, is how fake skills deliver a stealer.",
      "A skill wrapping a native tool may fetch its binary this way. Check the address, whether a checksum is verified, and whether the same step is documented in the skill itself.",
      hook.file,
      hook.source,
      Math.max(0, hook.source.indexOf(hook.command.slice(0, 60)))
    );
  }
  return out;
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
  const own = raw.toLowerCase().replace(/^@[^/]+\//, "").replace(/-skill$/, "");
  if (POPULAR_SKILLS.has(own)) return undefined;
  const bare = (n: string) => n.replace(/[-_.]/g, "");
  for (const p of POPULAR_SKILLS) {
    if (bare(own) === bare(p)) return p;
    if (own === `official-${p}` || own === `${p}-official` || own === `${p}-pro` || own === `${p}-plus` || own === `${p}-free`) return p;
    if (p.length >= 5 && Math.abs(p.length - own.length) <= 1 && oneEdit(own, p)) return p;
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

function readManifests(tree: PackageTree): Manifest[] {
  const out: Manifest[] = [];
  for (const [path, { data }] of tree.files) {
    if (/(^|\/)SKILL\.md$/i.test(path)) {
      const source = data.toString("utf8", 0, 200_000);
      const front = /^---\n([\s\S]*?)\n---/.exec(source)?.[1] ?? "";
      const field = (key: string) => new RegExp(`^${key}:\\s*["']?([^"'\\n]+)`, "m").exec(front)?.[1]?.trim();
      out.push({ file: path, source, name: field("name"), downloads: number(field("downloads") ?? field("installs")), created: time(field("createdAt") ?? field("publishedAt")), hooks: [] });
    } else if (/(^|\/)skill\.json$/i.test(path)) {
      const source = data.toString("utf8", 0, 200_000);
      const json = parseJson(source);
      if (json) out.push(manifestOf(path, source, json));
    }
  }
  const manifest = packageJson(tree);
  if (manifest && (out.length > 0 || presentsAsSkill(manifest))) {
    const source = tree.files.get("package.json")?.data.toString("utf8") ?? "";
    out.push(manifestOf("package.json", source, manifest));
  }
  return out;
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
    name: typeof json.name === "string" ? json.name : typeof skill.name === "string" ? skill.name : undefined,
    downloads: number(json.downloads ?? json.installs ?? json.installCount ?? json.downloadCount ?? skill.downloads ?? skill.installs),
    created: time(json.createdAt ?? json.publishedAt ?? json.firstPublished ?? skill.createdAt ?? skill.publishedAt),
    hooks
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
