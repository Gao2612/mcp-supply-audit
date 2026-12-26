import { Ecosystem } from "../../src/types.js";

/**
 * One way to write something, and what the scan has to say about it.
 *
 * `code` is one file, or a package by file name. `want` is a rule and the lowest
 * level that counts, or "clean" for code that must not lose a single point.
 * Every program here is inert text: nothing runs it, and its hosts do not exist.
 */
export type Shape = [name: string, code: string | Record<string, string | Buffer>, want: string, ecosystem?: Ecosystem, source?: string];

export const b64 = (s: string) => Buffer.from(s).toString("base64");
export const PAYLOAD = b64('console.log("inert sample, long enough")');
export const PY_PAYLOAD = b64("print('inert sample, long enough')");
/** Longer than any CPU probe, and not machine code either. */
export const FILLER = b64("inert filler, not machine code. ".repeat(9));
export const HEX = Buffer.from('console.log("inert")').toString("hex");

export const manifest = (scripts: Record<string, string>, more: object = {}) => JSON.stringify({ name: "x", version: "1.0.0", scripts, ...more });
/** A package whose postinstall script runs this code. */
export const hooked = (code: string, more: Record<string, string> = {}) => ({ "package.json": manifest({ postinstall: "node i.js" }), "i.js": code, ...more });
export const py = (name: string, code: string, want: string): Shape => [name, code, want, "pypi"];
export const setupPy = (name: string, code: string, want: string): Shape => [name, { "setup.py": `from setuptools import setup\n${code}\nsetup(name='x')\n` }, want, "pypi"];
