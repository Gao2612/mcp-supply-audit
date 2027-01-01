#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
import { parseArgs } from "node:util";
import { auditTarget, TOOL_VERSION } from "./audit.js";
import { withoutLogins } from "./logins.js";
import { formatConsole, formatJson } from "./report.js";
import { RULES } from "./rules.js";
import { runSelfTest } from "./selftest.js";
import { Level, LEVEL_RANK } from "./types.js";

const HELP = `mcp-supply-audit v${TOOL_VERSION}
Look inside an npm or PyPI package, or an MCP server, before you install it.
Nothing in the package is ever executed, and nothing is installed.

Usage:
  mcp-supply-audit <target> [options]
  mcp-supply-audit --self-test

Target:
  npm:<name>[@version]        a package on npm (a bare name means npm)
  pypi:<name>[==version]      a package on PyPI
  <directory>                 a source tree, such as a cloned MCP server
  <file>                      a .tgz, .tar.gz, .whl or .zip you already have

Options:
  --ecosystem <npm|pypi>      Where to look up a bare name (default: npm)
  --format <console|json>     Report format (default: console)
  --output <file>             Write the report to a file
  --fail-on <medium|high|critical>
                              Exit with code 1 if a finding reaches this level, or if code was left unread
  --exclude <path>            Leave out a file or directory of the package (repeatable)
  --accept-unread             Give a grade although compiled or other unreadable files were found
  --list-rules                Print the rules and exit
  --self-test                 Audit the bundled samples and check the results
  -h, --help                  Show this help
  -v, --version               Show the version

Exit codes: 0 finished, 1 --fail-on was reached or the self-test failed, 2 could not run`;

function choice<T extends string>(name: string, value: string | undefined, allowed: readonly T[]): T | undefined {
  if (value === undefined) return undefined;
  if (!(allowed as readonly string[]).includes(value)) throw new Error(`--${name} takes ${allowed.join(", ")}, not "${value}"`);
  return value as T;
}

async function main(): Promise<number> {
  const { values, positionals } = parseArgs({
    allowPositionals: true,
    options: {
      ecosystem: { type: "string" },
      format: { type: "string" },
      output: { type: "string" },
      "fail-on": { type: "string" },
      exclude: { type: "string", multiple: true },
      "accept-unread": { type: "boolean" },
      "list-rules": { type: "boolean" },
      "self-test": { type: "boolean" },
      help: { type: "boolean", short: "h" },
      version: { type: "boolean", short: "v" }
    }
  });
  if (values.version) return print(TOOL_VERSION);
  if (values["list-rules"]) return print(RULES.map((r) => `${r.id} ${r.title}: ${r.looksFor}`).join("\n"));
  if (values["self-test"]) return selfTest();
  if (values.help || positionals.length === 0) return print(HELP);
  if (positionals.length > 1) throw new Error("give one target at a time");
  const format = choice("format", values.format, ["console", "json"]) ?? "console";
  const failOn = choice<Level>("fail-on", values["fail-on"], ["medium", "high", "critical"]);
  const ecosystem = choice("ecosystem", values.ecosystem, ["npm", "pypi"]);

  const result = await auditTarget(positionals[0], { ecosystem, exclude: values.exclude, acceptUnread: values["accept-unread"] });
  const report = format === "json" ? formatJson(result) : formatConsole(result);
  if (values.output) {
    fs.mkdirSync(path.dirname(path.resolve(values.output)), { recursive: true });
    fs.writeFileSync(values.output, report + "\n");
    console.error(`Report written to ${values.output}`);
  } else {
    print(report);
  }
  if (!failOn) return 0;
  if (result.summary.grade === "N/A") {
    console.error("[fail-on] Failing because part of the package was not read.");
    return 1;
  }
  return result.findings.some((f) => LEVEL_RANK[f.level] >= LEVEL_RANK[failOn]) ? 1 : 0;
}

async function selfTest(): Promise<number> {
  const outcomes = await runSelfTest();
  for (const o of outcomes) print(`${o.passed ? "pass" : "FAIL"}  ${o.name}: ${o.passed ? o.about : o.problems.join("; ")}`);
  const passed = outcomes.filter((o) => o.passed).length;
  print(`\n${passed}/${outcomes.length} samples as expected`);
  return passed === outcomes.length ? 0 : 1;
}

function print(text: string): number {
  process.stdout.write(text + "\n");
  return 0;
}

main().then(
  (code) => {
    process.exitCode = code;
  },
  (err: unknown) => {
    console.error(`mcp-supply-audit: ${withoutLogins(err instanceof Error ? err.message : String(err))}`);
    process.exitCode = 2;
  }
);
