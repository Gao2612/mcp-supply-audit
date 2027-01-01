import { readShell } from "./code/shell.js";
import { hostOf, isCollector, isPublicIp } from "./code/places.js";
import { packageJson } from "./install.js";
import { withoutLogins } from "./logins.js";
import { POPULAR_NPM, POPULAR_PYPI } from "./popular.js";
import { Hit } from "./rules.js";
import { Ecosystem, Level, PackageTree, RegistryFacts } from "./types.js";

const DAY = 86_400_000;

/** Package-level facts: the name, who published it, and how this release differs from the ones before. */
export function metadataHits(name: string | undefined, ecosystem: Ecosystem | "unknown", facts: RegistryFacts | undefined, now: number): Hit[] {
  const hits: Hit[] = [];
  const add = (level: Level, title: string, message: string, why: string, mayBeFine: string) => hits.push({ rule: "SA-006", level, title, at: -1, message, why, mayBeFine });
  if (name && ecosystem !== "unknown") {
    const like = lookalike(name, ecosystem);
    const first = facts?.releases[0]?.time;
    const age = first === undefined ? undefined : (now - first) / DAY;
    // A name that has been in use for years was not registered to catch typos last week.
    if (like && (age === undefined || age < 730)) {
      const fresh = age !== undefined && age < 120;
      add(
        fresh ? "high" : age === undefined ? "notice" : "medium",
        "Name looks like a well-known package",
        `"${name}" is one small change away from "${like}"${age === undefined ? "" : `, and was first published ${Math.max(0, Math.round(age))} days ago`}.`,
        "Attackers register near-misses of popular names and wait for a typing mistake, or for an AI assistant to make one.",
        "Short names collide by chance, and forks and plugins often keep part of the original name."
      );
    }
  }
  if (facts) releaseHits(facts, now, add);
  return hits;
}

function releaseHits(facts: RegistryFacts, now: number, add: (level: Level, title: string, message: string, why: string, mayBeFine: string) => void): void {
  const at = facts.releases.findIndex((r) => r.version === facts.version);
  const release = facts.releases[at];
  const earlier = facts.releases.slice(0, Math.max(0, at)).map((r) => r.version);
  const stable = earlier.filter((v) => !/-|[a-z]/i.test(v));
  if (release?.time !== undefined && now - release.time < 3 * DAY) {
    add("notice", "Published in the last three days", `${facts.version} is ${Math.max(0, Math.round((now - release.time) / 3_600_000))} hours old.`, "Most malicious releases are found and removed within a few days, so waiting is a cheap defence.", "Every release is new once.");
  }
  const major = (v: string) => Number(/^\d+/.exec(v)?.[0] ?? NaN);
  const now_ = major(facts.version);
  const before = Math.max(...stable.map(major).filter(Number.isFinite), 0);
  if (stable.length === 0 ? now_ >= 90 && now_ < 1900 : now_ - before >= 10 && now_ < 1900) {
    add(
      "medium",
      "Version number jumps",
      stable.length === 0 ? `The first release is already ${facts.version}.` : `The version went from ${stable[stable.length - 1]} to ${facts.version}.`,
      "A very high version makes a public package win over a private one with the same name, which is how dependency confusion works.",
      "Projects sometimes line their version up with another product."
    );
  }
  const publisher = facts.publishers?.[facts.version];
  if (publisher && !publisher.trusted && earlier.length >= 5) {
    const known = new Set(earlier.map((v) => facts.publishers?.[v]?.name).filter((n) => n !== undefined));
    if (known.size > 0 && !known.has(publisher.name)) {
      add(
        "notice",
        "Published by someone new",
        `${publisher.name} had not published this package in any of the ${earlier.length} earlier releases.`,
        "Taking over a trusted package is easier than building trust, so a change of hands deserves a look.",
        "Teams grow, and maintainers hand projects over."
      );
    }
  }
  const last = earlier.slice(-5);
  if (facts.installHooks?.[facts.version] && last.length >= 3 && last.every((v) => facts.installHooks?.[v] === false)) {
    add(
      "medium",
      "Install hook is new in this release",
      `None of the ${last.length} releases before ${facts.version} ran anything at install time. This one does.`,
      "A hijacked package typically gains an install hook from one release to the next.",
      "A package that starts to ship a native part needs one."
    );
  }
  if (facts.provenance && !facts.provenance[facts.version] && last.length >= 3 && last.every((v) => facts.provenance?.[v])) {
    add(
      "medium",
      "Lost its build provenance",
      `The ${last.length} releases before ${facts.version} were signed by their build system. This one was not.`,
      "Someone with a stolen login can publish from their own machine, but cannot produce that signature.",
      "Maintainers sometimes publish a fix by hand when their build system is down."
    );
  }
}

/**
 * Whether the name of a dependency lets a reader know what its alias installs.
 * The usual honest reason for an alias is two versions side by side, named after
 * the real package: `react17` for `react`, `pglite-2` for `@electric-sql/pglite`.
 */
function tellsTarget(name: string, target: string): boolean {
  const bare = (n: string) => n.replace(/[^a-z0-9]/gi, "").toLowerCase();
  const [, scope, own] = /^(?:@([^/]+)\/)?(.+)$/.exec(target.toLowerCase()) as RegExpExecArray;
  // Whoever reads `express` expects that very package, and not somebody's `@other/express`.
  if (POPULAR_NPM.has(name)) return false;
  if (scope !== undefined && POPULAR_NPM.has(own) && !bare(name).includes(bare(scope))) return false;
  // `sdk` for `@modelcontextprotocol/sdk` only leaves the scope out.
  return name === own || bare(name) === bare(target) || (bare(own).length > 2 && bare(name).includes(bare(own)));
}

/** Dependencies named in package.json that do not come from the registry, or look like something else. */
export function dependencyHits(tree: PackageTree): Hit[] {
  const manifest = packageJson(tree);
  if (!manifest) return [];
  const source = tree.files.get("package.json")?.data.toString("utf8") ?? "";
  const hits: Hit[] = [];
  for (const group of ["dependencies", "optionalDependencies"]) {
    const list = manifest[group];
    if (typeof list !== "object" || list === null) continue;
    const places = new Map<string, number>();
    const from = Math.max(0, source.indexOf(`"${group}"`));
    for (const m of source.slice(from).matchAll(/"([^"\\]{1,214})"\s*:/g)) if (!places.has(m[1])) places.set(m[1], from + m.index);
    for (const [name, spec] of Object.entries(list as Record<string, unknown>)) {
      if (typeof spec !== "string") continue;
      const at = places.get(name) ?? 0;
      const like = lookalike(name, "npm");
      if (like && !Object.hasOwn(list, like)) {
        hits.push({
          rule: "SA-006",
          level: "notice",
          title: "Dependency name looks like a well-known package",
          at,
          message: `Depends on "${name}", one small change away from "${like}".`,
          why: "Attackers register near-misses of popular names. A hijacked package can also pull its payload in as a dependency.",
          mayBeFine: "Short names collide by chance."
        });
      }
      // `npm:` installs a different package under this name.
      const alias = /^npm:((?:@[\w.~-]+\/)?[\w.~-]+)(?:@|$)/i.exec(spec)?.[1];
      if (alias && alias !== name) {
        const likeAlias = lookalike(alias, "npm");
        if (likeAlias && !Object.hasOwn(list, alias)) {
          hits.push({
            rule: "SA-006",
            level: "notice",
            title: "Dependency alias installs a look-alike package",
            at,
            message: `"${name}" is an alias for "${alias}", one small change away from "${likeAlias}".`,
            why: "The name a reviewer reads is not the package that gets installed, and the real one imitates a well-known name.",
            mayBeFine: "Aliases also pin a second version of a package next to the first."
          });
        } else if (!tellsTarget(name, alias)) {
          hits.push({
            rule: "SA-006",
            level: "notice",
            title: "Dependency name hides another package",
            at,
            message: `"${name}" is an alias for "${alias}", which is what actually gets installed.`,
            why: "Anyone reviewing the dependency list sees the trusted name, not the package that arrives.",
            mayBeFine: "Aliases pin a second version next to the first, usually named after it, like react17 for react."
          });
        }
      } else if (/^https?:\/\//i.test(spec)) {
        const host = hostOf(spec) ?? spec;
        const code = /(^|\.)(github\.com|githubusercontent\.com|gitlab\.com|bitbucket\.org|npmjs\.org|npmjs\.com)$/.test(host);
        const bad = isCollector(spec) || isPublicIp(host) || /^http:/i.test(spec);
        hits.push({
          rule: "SA-005",
          level: bad ? "high" : code ? "notice" : "medium",
          title: "Dependency comes from a plain web address",
          at,
          message: `"${name}" is downloaded from ${host} and not from the npm registry.`,
          why: "The file at that address can change at any time, can differ per visitor, and no registry check ever sees it.",
          mayBeFine: "Teams sometimes pin a patched build of a dependency this way."
        });
      } else if (/^(git(\+\w+)?:|github:|gitlab:|bitbucket:|[\w.-]+\/[\w.-]+(#|$))/i.test(spec)) {
        hits.push({
          rule: "SA-005",
          level: "notice",
          title: "Dependency comes from a Git repository",
          at,
          message: `"${name}" is installed from ${withoutLogins(spec.slice(0, 5000)).slice(0, 120)}.`,
          why: "It skips the registry, and unless a full commit id is given, what you get can change.",
          mayBeFine: "Common for forks that wait for an upstream fix."
        });
      }
    }
  }
  return hits;
}

/** `.npmrc` or `pip.conf` in the package that points installs somewhere else. */
export function registryConfigHits(source: string): Hit[] {
  const hits: Hit[] = [];
  let at = 0;
  for (const line of source.split("\n")) {
    const url = /^\s*(?:@[\w.-]+:)?(?:registry|index-url|extra-index-url)\s*=\s*(https?:\/\/\S+)/i.exec(line)?.[1];
    if (url && readShell(`npm install --registry=${url}`).some((s) => s.kind === "other-registry")) {
      hits.push({
        rule: "SA-005",
        level: "notice",
        title: "Uses another package registry",
        at,
        message: `Points installs at ${hostOf(url)}.`,
        why: "Packages from another registry have not passed the checks of the usual one.",
        mayBeFine: "Companies run their own registries and mirrors."
      });
    }
    at += line.length + 1;
  }
  return hits;
}

export function lookalike(name: string, ecosystem: Ecosystem): string | undefined {
  const popular = ecosystem === "npm" ? POPULAR_NPM : POPULAR_PYPI;
  const fold = (n: string) => (ecosystem === "pypi" ? n.toLowerCase().replace(/[-_.]+/g, "-") : n);
  const own = fold(name);
  if (popular.has(own) || own.startsWith("@types/")) return undefined;
  const bare = (n: string) => n.replace(/[-_.]/g, "");
  for (const p of popular) {
    if (p.length < 5 || own[0] !== p[0]) continue;
    if (bare(own) === bare(p) && bare(p).length >= 6) return p;
    // One edit on a short word reaches too many real words.
    if (p.length >= 6 && Math.abs(p.length - own.length) <= 1 && oneEdit(own, p)) return p;
  }
  return undefined;
}

/** One letter added, dropped, changed, or two neighbours swapped. Digits at the end are usually a version. */
function oneEdit(a: string, b: string): boolean {
  let i = 0;
  while (i < a.length && i < b.length && a[i] === b[i]) i++;
  if (i === a.length && i === b.length) return false;
  const restA = a.slice(i);
  const restB = b.slice(i);
  if (/^\d?$/.test(restA) && /^\d?$/.test(restB)) return false;
  return (
    restA.slice(1) === restB.slice(1) ||
    restA.slice(1) === restB ||
    restA === restB.slice(1) ||
    (restA.length > 1 && restA[0] === restB[1] && restA[1] === restB[0] && restA.slice(2) === restB.slice(2))
  );
}
