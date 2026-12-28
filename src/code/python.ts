import { ChildProcessWithoutNullStreams, spawn, spawnSync } from "node:child_process";
import os from "node:os";
import readline from "node:readline";
import { FuncExpr } from "./ir.js";
import { PYTHON_LOWERING } from "./pythonSource.js";
import { hidingCodec } from "./text.js";

export type PythonResult = { ir: FuncExpr } | { error: "syntax" | "timeout" | "no-python" };

let detected: string | null | undefined;

/** `-I` ignores the environment and the working directory, so nothing in a package can be imported by accident. */
export function findPython(): string | null {
  if (detected !== undefined) return detected;
  detected = null;
  for (const bin of ["python3", "python"]) {
    const probe = spawnSync(bin, ["-I", "-c", "import sys; sys.exit(sys.version_info < (3, 8))"], { cwd: os.tmpdir(), timeout: 10_000 });
    if (probe.status === 0) {
      detected = bin;
      break;
    }
  }
  return detected;
}

/** One long-lived parser process, replaced when a file makes it hang or crash. */
export class PythonParser {
  private child?: ChildProcessWithoutNullStreams;
  private waiting?: { id: number; done: (r: PythonResult) => void };
  private nextId = 0;

  async parse(source: string, timeoutMs = 60_000): Promise<PythonResult> {
    const bin = findPython();
    if (!bin) return { error: "no-python" };
    const child = this.child ?? this.start(bin);
    const id = this.nextId++;
    return new Promise((resolve) => {
      const timer = setTimeout(() => {
        this.close();
        done({ error: "timeout" });
      }, timeoutMs);
      const done = (r: PythonResult) => {
        clearTimeout(timer);
        this.waiting = undefined;
        resolve(r);
      };
      this.waiting = { id, done };
      child.stdin.write(JSON.stringify({ id, src: source, codec: hidingCodec(source) }) + "\n");
    });
  }

  close(): void {
    this.child?.kill("SIGKILL");
    this.child = undefined;
  }

  private start(bin: string): ChildProcessWithoutNullStreams {
    const child = spawn(bin, ["-I", "-X", "utf8", "-c", PYTHON_LOWERING], { cwd: os.tmpdir() });
    this.child = child;
    child.stderr.resume();
    child.stdin.on("error", () => undefined);
    readline.createInterface({ input: child.stdout }).on("line", (line) => {
      const reply = JSON.parse(line) as { id: number; ir?: FuncExpr };
      if (reply.id !== this.waiting?.id) return;
      this.waiting.done(reply.ir ? { ir: reply.ir } : { error: "syntax" });
    });
    child.on("close", () => {
      if (this.child === child) {
        this.child = undefined;
        this.waiting?.done({ error: "syntax" });
      }
    });
    return child;
  }
}
