import { AuditResult, Finding, Level, UnreadFile } from "./types.js";

const UNREAD_REASON: Record<UnreadFile["reason"], string> = {
  compiled: "compiled, cannot be read as source",
  "native-source": "C, C++, Rust or Go source, compiled while installing",
  "too-large": "too large",
  unreadable: "could not be opened",
  "outside-link": "a link that leads out of the package",
  nested: "an archive inside several others",
  repeated: "one of many different files with this name",
  unparsable: "could not be parsed",
  timeout: "took too long",
  "no-python": "needs Python 3.8 or newer on this machine"
};

const HEADINGS: Record<Level, string> = { critical: "CRITICAL", high: "HIGH", medium: "MEDIUM", notice: "NOTICE" };
/** The same thing in many files is one thing to know. The JSON report lists every place. */
const SHOWN_PER_KIND = 3;

export function formatJson(result: AuditResult): string {
  return JSON.stringify(result, null, 2);
}

export function formatConsole(result: AuditResult): string {
  const { summary } = result;
  const lines: string[] = [];
  const what = result.name ? `${result.name}${result.version ? ` ${result.version}` : ""}` : result.target;
  lines.push(`mcp-supply-audit v${result.toolVersion}`);
  lines.push(`${what} (${result.ecosystem === "unknown" ? "no package manifest found" : result.ecosystem}), read from ${result.sources.join(" and ")}`);
  lines.push("");
  lines.push(`${summary.score === null ? "Not graded" : `Score ${summary.score}/100, grade ${summary.grade}`}: ${summary.verdict}`);
  const counts = (["critical", "high", "medium", "notice"] as const).filter((l) => summary.byLevel[l] > 0).map((l) => `${summary.byLevel[l]} ${l}`);
  lines.push(`${summary.filesRead} code file${summary.filesRead === 1 ? "" : "s"} read. ${counts.length > 0 ? `Found: ${counts.join(", ")}.` : "Nothing found."}`);

  for (const level of ["critical", "high", "medium", "notice"] as const) {
    const found = result.findings.filter((f) => f.level === level);
    if (found.length === 0) continue;
    lines.push("", level === "notice" ? "NOTICE (does not lower the score)" : HEADINGS[level]);
    const kinds = new Map<string, Finding[]>();
    for (const f of found) kinds.set(`${f.rule}|${f.title}`, [...(kinds.get(`${f.rule}|${f.title}`) ?? []), f]);
    for (const group of kinds.values()) {
      const [first] = group;
      lines.push(`  ${first.rule} ${first.title}`);
      for (const f of group.slice(0, SHOWN_PER_KIND)) {
        if (f.file) lines.push(`    ${f.file}${f.line > 0 ? `:${f.line}:${f.column}` : ""}${f.repeats ? ` (and ${f.repeats} more in this file)` : ""}`);
        if (f.snippet) lines.push(`      > ${f.snippet}`);
        lines.push(`      ${f.message}`);
      }
      if (group.length > SHOWN_PER_KIND) lines.push(`    ... and in ${group.length - SHOWN_PER_KIND} more file${group.length - SHOWN_PER_KIND === 1 ? "" : "s"} (all listed with --format json)`);
      lines.push(`    Why it matters: ${first.why}`);
      lines.push(`    May be fine: ${first.mayBeFine}`);
    }
  }

  if (result.unread.length > 0) {
    lines.push("", "NOT READ");
    for (const u of result.unread.slice(0, 8)) lines.push(`  ${u.file} (${UNREAD_REASON[u.reason]})`);
    if (result.unread.length > 8) lines.push(`  ... and ${result.unread.length - 8} more`);
    if (summary.score === null) lines.push("  A package with unread code gets no grade. Add --accept-unread once you have checked those files another way.");
  }
  if (result.notes.length > 0) {
    lines.push("", "KEEP IN MIND");
    for (const n of result.notes) lines.push(`  ${n}`);
  }
  return lines.join("\n");
}
