import { AuditSummary, Finding, Grade, Level, RuleId } from "./types.js";

const PENALTY: Record<Level, number> = { critical: 80, high: 45, medium: 15, notice: 0 };

/**
 * One rule costs points once, at its worst level. Ten hits of one rule are
 * usually one behaviour seen ten times, while two rules are two signals.
 */
export function summarize(findings: Finding[], filesRead: number, graded: boolean): AuditSummary {
  const byLevel: Record<Level, number> = { critical: 0, high: 0, medium: 0, notice: 0 };
  const worst = new Map<RuleId, number>();
  for (const f of findings) {
    byLevel[f.level]++;
    worst.set(f.rule, Math.max(worst.get(f.rule) ?? 0, PENALTY[f.level]));
  }
  const score = Math.max(0, 100 - [...worst.values()].reduce((a, b) => a + b, 0));
  return {
    filesRead,
    byLevel,
    score: graded ? score : null,
    grade: graded ? gradeOf(score) : "N/A",
    verdict: verdictOf(byLevel, graded)
  };
}

function gradeOf(score: number): Grade {
  if (score >= 90) return "A";
  if (score >= 75) return "B";
  if (score >= 60) return "C";
  if (score >= 40) return "D";
  return "F";
}

function verdictOf(byLevel: Record<Level, number>, graded: boolean): string {
  if (byLevel.critical > 0) return "Do not install this before someone has read the lines below.";
  if (byLevel.high > 0) return "Read the lines below before you install this.";
  if (byLevel.medium > 0) return "Probably fine, with something worth a look first.";
  if (!graded) return "Nothing found in the code that was read, but part of the package was not read.";
  return "None of the known signs were found. That lowers the risk; it does not prove the package is safe.";
}
