import assert from "node:assert/strict";
import test from "node:test";
import { Analysis, Analyzer } from "../src/code/analyzer.js";
import { scan } from "./helpers.js";
import { clean } from "./shapes/clean.js";
import { javascript } from "./shapes/javascript.js";
import { python } from "./shapes/python.js";
import { split } from "./shapes/split.js";

const FILLER = Array.from({ length: 3000 }, (_, i) => `function pad${i}(a, b) { const c = a + b * ${i}; return c > ${i} ? String(c) : a; }`).join("\n");
const EVAL = 'eval(atob("Y29uc29sZS5sb2coImluZXJ0IHNhbXBsZSIp"));';
const outcome = (a: Analysis) => ("flow" in a ? (a.flow.events.some((e) => e.kind === "eval") ? "eval" : "") : a.failure);

test("the report is the same however many files are analyzed at once", async () => {
  // Attacks, everyday code, copies, a file that does not parse and a slow one, in one package.
  const js: [string, string | Buffer][] = [...javascript, ...clean, ...split].flatMap(([, code, , ecosystem], i) =>
    ecosystem === "pypi" ? [] : typeof code === "string" ? [[`f${i}.js`, code] as [string, string]] : Object.entries(code).map(([name, text]) => [`d${i}/${name}`, text] as [string, string | Buffer])
  );
  const files = Object.fromEntries([["slow.js", `${FILLER.repeat(4)}\n${EVAL}`], ...js, ["copy.js", EVAL], ["copy2.js", EVAL], ["broken.py", "def ("], ...python.flatMap(([, code], i) => (typeof code === "string" ? [[`p${i}.py`, code]] : []))]) as Record<string, string>;
  const [one, four] = await Promise.all([1, 4].map((workers) => scan(files, { workers, now: 0 })));
  assert.ok(one.findings.length > 100);
  assert.deepEqual(four, one);
});

test("a file that breaks its worker costs no other file", async () => {
  const analyzer = new Analyzer(4);
  try {
    const deep = `x = ${"[".repeat(400_000)}`;
    const results = await Promise.all([EVAL, deep, EVAL + " ", FILLER, deep + " ", EVAL + "  "].map((source, i) => analyzer.analyze("js", `f${i}.js`, source)));
    assert.deepEqual(results.map(outcome), ["eval", "unparsable", "eval", "", "unparsable", "eval"]);
  } finally {
    await analyzer.close();
  }
});

test("a file that takes too long is given up, and the ones behind it are read", async () => {
  const analyzer = new Analyzer(1, 4000);
  try {
    const endless = analyzer.analyze("js", "slow.js", FILLER.repeat(40));
    const next = analyzer.analyze("js", "next.js", EVAL);
    assert.deepEqual([outcome(await endless), outcome(await next)], ["timeout", "eval"]);
  } finally {
    await analyzer.close();
  }
});

test("files larger than the room for them are read one by one", async () => {
  const analyzer = new Analyzer(4, 90_000, 10);
  try {
    const results = await Promise.all(Array.from({ length: 6 }, (_, i) => analyzer.analyze("js", `f${i}.js`, EVAL + " ".repeat(i))));
    assert.deepEqual(results.map(outcome), Array(6).fill("eval"));
  } finally {
    await analyzer.close();
  }
});

test("closing ends all waiting work", async () => {
  const analyzer = new Analyzer(2);
  const waiting = Array.from({ length: 5 }, (_, i) => analyzer.analyze("js", `f${i}.js`, `${FILLER}//${i}`));
  await analyzer.close();
  assert.deepEqual((await Promise.all(waiting)).map(outcome), Array(5).fill("timeout"));
  assert.equal(outcome(await analyzer.analyze("js", "late.js", EVAL)), "timeout");
});
