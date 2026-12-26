import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { auditTarget } from "./audit.js";
import { Level, LEVEL_RANK, RuleId } from "./types.js";

interface Expected {
  /** Rules that must fire, with the level they must reach. Empty for a sample that must stay clean. */
  expect: Partial<Record<RuleId, Level>>;
  about: string;
}

export interface SampleOutcome {
  name: string;
  about: string;
  passed: boolean;
  problems: string[];
}

/** Audits every sample and compares the result with `samples/expected.json`. */
export async function runSelfTest(dir: string = samplesDir()): Promise<SampleOutcome[]> {
  const expected = JSON.parse(fs.readFileSync(path.join(dir, "expected.json"), "utf8")) as Record<string, Expected>;
  const outcomes: SampleOutcome[] = [];
  for (const [name, { expect, about }] of Object.entries(expected)) {
    const result = await auditTarget(path.join(dir, name));
    const reached = new Map<RuleId, Level>();
    for (const f of result.findings) if (LEVEL_RANK[f.level] > (reached.has(f.rule) ? LEVEL_RANK[reached.get(f.rule) as Level] : 0)) reached.set(f.rule, f.level);
    const problems: string[] = [];
    for (const [rule, level] of Object.entries(expect) as [RuleId, Level][]) {
      if (reached.get(rule) !== level) problems.push(`expected ${rule} at ${level}, got ${reached.get(rule) ?? "nothing"}`);
    }
    for (const [rule, level] of reached) {
      if (level !== "notice" && expect[rule] === undefined) problems.push(`${rule} fired at ${level} and should not have`);
    }
    if (result.summary.filesRead === 0) problems.push("no code was read");
    if (result.unread.length > 0) problems.push(`left ${result.unread.length} file(s) unread`);
    outcomes.push({ name, about, passed: problems.length === 0, problems });
  }
  return outcomes;
}

function samplesDir(): string {
  const dir = fileURLToPath(new URL("../samples", import.meta.url));
  if (!fs.existsSync(dir)) throw new Error("The samples are only in the source repository, not in the published package. Clone it to run the self-test.");
  return dir;
}
