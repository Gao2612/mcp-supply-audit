import { parentPort } from "node:worker_threads";
import type { Analysis, AnalysisReply, AnalysisRequest } from "./analyzer.js";
import { analyzeFlow } from "./flow.js";
import { lowerJavaScript } from "./javascript.js";
import { PythonParser } from "./python.js";

const python = new PythonParser();

async function analyze(job: AnalysisRequest): Promise<Analysis> {
  if (job.lang === "js") return { flow: analyzeFlow(lowerJavaScript(job.source, job.name), "js", job.source, job.links) };
  const parsed = await python.parse(job.source);
  if ("error" in parsed) return { failure: parsed.error === "syntax" ? "unparsable" : parsed.error };
  return { flow: analyzeFlow(parsed.ir, "py", job.source, job.links) };
}

parentPort?.on("message", async (job: AnalysisRequest) => {
  let result: Analysis;
  try {
    result = await analyze(job);
  } catch {
    // Stack overflow or a syntax tree in a shape nobody writes by hand.
    result = { failure: "unparsable" };
  }
  parentPort?.postMessage({ id: job.id, ...result } satisfies AnalysisReply);
});
