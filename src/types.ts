/** How much a finding matters. A `notice` is shown but never lowers the score. */
export type Level = "critical" | "high" | "medium" | "notice";

export const LEVEL_RANK: Record<Level, number> = { notice: 1, medium: 2, high: 3, critical: 4 };

export type RuleId = "SA-001" | "SA-002" | "SA-003" | "SA-004" | "SA-005" | "SA-006" | "SA-007";

export type Ecosystem = "npm" | "pypi";

/** "N/A" when code in the package was left unread, so there is nothing honest to grade. */
export type Grade = "A" | "B" | "C" | "D" | "F" | "N/A";

export interface Finding {
  rule: RuleId;
  title: string;
  level: Level;
  file: string;
  /** 1-based; 0 when the finding is about the package and not about a line. */
  line: number;
  column: number;
  snippet: string;
  /** What was found. */
  message: string;
  /** Why that is suspicious. */
  why: string;
  /** When the same thing is harmless. */
  mayBeFine: string;
  /** How many more times the same thing was found in this file. */
  repeats?: number;
}

export interface UnreadFile {
  file: string;
  reason: "compiled" | "too-large" | "unparsable" | "timeout" | "no-python" | "native-source" | "unreadable" | "outside-link" | "repeated" | "nested";
}

export interface AuditSummary {
  filesRead: number;
  byLevel: Record<Level, number>;
  /** 100 is best. null exactly when `grade` is "N/A". */
  score: number | null;
  grade: Grade;
  verdict: string;
}

export interface AuditResult {
  tool: "mcp-supply-audit";
  toolVersion: string;
  /** What was asked for, e.g. `npm:chalk` or a path. */
  target: string;
  ecosystem: Ecosystem | "unknown";
  name?: string;
  version?: string;
  /** The archives or directory that were read. */
  sources: string[];
  timestamp: string;
  summary: AuditSummary;
  findings: Finding[];
  unread: UnreadFile[];
  /** Checks that could not run, and limits worth knowing for this result. */
  notes: string[];
}

export interface PackageFile {
  /** Relative to the package root, with forward slashes. */
  path: string;
  data: Buffer;
}

/** One unpacked archive or directory. Nothing here has been executed or written to disk. */
export interface PackageTree {
  source: string;
  ecosystem: Ecosystem | "unknown";
  /** A local source tree, as opposed to a published archive. */
  local: boolean;
  files: Map<string, PackageFile>;
  tooLarge: string[];
  /** Files that could not be opened, and links that lead out of the directory. */
  unread?: UnreadFile[];
  /**
   * What the same archive unpacks to elsewhere, when it holds different files
   * under one name. `files` is what the usual installer ends up with.
   */
  others?: OtherView[];
}

export interface OtherView {
  files: Map<string, PackageFile>;
  /** With a tool that keeps the first of several copies, with one that drops folders in another way, or on a disk that takes `A.js` and `a.js` for one file. */
  when: "first-copy" | "folders" | "case";
}

/** What a registry says about a package, reduced to what the metadata rule needs. */
export interface RegistryFacts {
  ecosystem: Ecosystem;
  name: string;
  version: string;
  /** Publish times by version, oldest first. */
  releases: { version: string; time?: number }[];
  publishers?: Record<string, { name: string; trusted: boolean }>;
  installHooks?: Record<string, boolean>;
  provenance?: Record<string, boolean>;
  deprecated?: string;
  /** Total installs or downloads the registry reports, when it reports any. */
  downloads?: number;
}
