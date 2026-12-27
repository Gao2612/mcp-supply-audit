import os from "node:os";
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

interface Job {
  request: AnalysisRequest;
  finish: (result: Analysis) => void;
}

/** One worker and the file it is busy with. */
interface Slot {
  worker: Worker;
  job?: Job;
  timer?: NodeJS.Timeout;
}

/** Starting a worker takes as long as reading this much code. */
const WORTH_A_WORKER = 300_000;
/** A syntax tree and its labels take about 150 bytes for each character. All files in work together may use half of the memory. */
const ROOM = Math.floor(os.totalmem() / 2 / 150);

/**
 * Parses in worker threads. A package under audit may be written to hang or
 * overflow a parser, so each file gets a deadline and a deep stack, and losing
 * the worker only costs that one file.
 */
export class Analyzer {
  private readonly slots = new Set<Slot>();
  private readonly queue: Job[] = [];
  private nextId = 0;
  /** Characters handed out so far. */
  private read = 0;
  private closed = false;

  constructor(
    /** How many files are worked on at the same time. */
    readonly size = Math.min(4, os.availableParallelism()),
    private readonly timeoutMs = 90_000,
    private readonly room = ROOM
  ) {}

  /** Any number of files can be handed in at once. They are taken in that order. */
  analyze(lang: CodeLanguage, name: string, source: string, links?: Links): Promise<Analysis> {
    if (this.closed) return Promise.resolve({ failure: "timeout" });
    return new Promise((finish) => {
      this.queue.push({ request: { id: this.nextId++, lang, name, source, links }, finish });
      this.next();
    });
  }

  async close(): Promise<void> {
    this.closed = true;
    for (const job of this.queue.splice(0)) job.finish({ failure: "timeout" });
    const workers = [...this.slots].map((s) => s.worker);
    for (const slot of [...this.slots]) this.lose(slot, "timeout");
    await Promise.all(workers.map((w) => w.terminate()));
  }

  /** Hands out waiting files as long as there is a worker and room for them. */
  private next(): void {
    while (this.queue.length > 0) {
      const inWork = [...this.slots].reduce((n, s) => n + (s.job?.request.source.length ?? 0), 0);
      if (inWork > 0 && inWork + this.queue[0].request.source.length > this.room) return;
      const slot = [...this.slots].find((s) => !s.job) ?? (this.slots.size < this.size && this.read >= this.slots.size * WORTH_A_WORKER ? this.start() : undefined);
      if (!slot) return;
      const job = (slot.job = this.queue.shift() as Job);
      this.read += job.request.source.length;
      slot.timer = setTimeout(() => this.lose(slot, "timeout"), this.timeoutMs);
      slot.worker.postMessage(job.request);
    }
  }

  private start(): Slot {
    const worker = new Worker(new URL("./worker.js", import.meta.url), { resourceLimits: { stackSizeMb: 48, maxOldGenerationSizeMb: 4096 } });
    const slot: Slot = { worker };
    this.slots.add(slot);
    worker.on("message", (reply: AnalysisReply) => {
      if (reply.id === slot.job?.request.id) this.finish(slot, "flow" in reply ? { flow: reply.flow } : { failure: reply.failure });
    });
    worker.on("error", () => this.lose(slot, "unparsable"));
    worker.on("exit", () => this.lose(slot, "unparsable"));
    return slot;
  }

  private finish(slot: Slot, result: Analysis): void {
    const job = slot.job;
    clearTimeout(slot.timer);
    slot.job = undefined;
    job?.finish(result);
    this.next();
  }

  private lose(slot: Slot, failure: AnalysisFailure): void {
    if (!this.slots.delete(slot)) return;
    void slot.worker.terminate();
    this.finish(slot, { failure });
  }
}
