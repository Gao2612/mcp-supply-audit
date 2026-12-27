import { Worker } from "node:worker_threads";
import type { FlowResult, Links } from "./flow.js";

export type CodeLanguage = "js" | "py";
export type AnalysisFailure = "unparsable" | "timeout" | "no-python";
export type Analysis = { flow: FlowResult } | { failure: AnalysisFailure };

export interface AnalysisRequest {
  id: number;
  lang: CodeLanguage;
  name: string;
  source: string;
  links?: Links;
}
export type AnalysisReply = { id: number } & Analysis;

/**
 * Parses in a worker thread. A package under audit may be written to hang or
 * overflow a parser, so each file gets a deadline and a deep stack, and losing
 * the worker only costs that one file.
 */
export class Analyzer {
  private worker?: Worker;
  private nextId = 0;
  private waiting?: { id: number; finish: (result: Analysis) => void };

  constructor(private readonly timeoutMs = 90_000) {}

  /** One file at a time: wait for the result before asking for the next. */
  analyze(lang: CodeLanguage, name: string, source: string, links?: Links): Promise<Analysis> {
    const worker = this.worker ?? this.start();
    const id = this.nextId++;
    return new Promise((resolve) => {
      const timer = setTimeout(() => this.lose(worker, "timeout"), this.timeoutMs);
      this.waiting = {
        id,
        finish: (result) => {
          clearTimeout(timer);
          this.waiting = undefined;
          resolve(result);
        }
      };
      worker.postMessage({ id, lang, name, source, links } satisfies AnalysisRequest);
    });
  }

  async close(): Promise<void> {
    const worker = this.worker;
    this.worker = undefined;
    await worker?.terminate();
  }

  private start(): Worker {
    const worker = new Worker(new URL("./worker.js", import.meta.url), { resourceLimits: { stackSizeMb: 48, maxOldGenerationSizeMb: 4096 } });
    this.worker = worker;
    worker.on("message", (reply: AnalysisReply) => {
      if (reply.id === this.waiting?.id) this.waiting.finish("flow" in reply ? { flow: reply.flow } : { failure: reply.failure });
    });
    worker.on("error", () => this.lose(worker, "unparsable"));
    worker.on("exit", () => this.lose(worker, "unparsable"));
    return worker;
  }

  private lose(worker: Worker, failure: AnalysisFailure): void {
    if (this.worker !== worker) return;
    this.worker = undefined;
    void worker.terminate();
    this.waiting?.finish({ failure });
  }
}
