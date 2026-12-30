/** Stands for a part of a command that is not known. */
const HOLE = "\u0001";
/** Stand for values that are not known but can be told apart. */
export const FIRST_MARK = 0xe000;
export const MARKS = 200;
const MAX_COMMAND = 20_000;

export interface FileUse {
  /** Files that a download is saved as. */
  saves: string[];
  /** Files that are run. */
  runs: string[];
  /** The same content under another name afterwards. */
  moves: [string, string][];
}

interface Step {
  words: string[];
  /** `> file` and `< file`. */
  out?: string;
  in?: string;
  /** Reads what the step before it prints. */
  piped: boolean;
}

const RUNNER = /^((ba|z|da|k|a)?sh|node|nodejs|bun|deno|tsx|ts-node|python[\d.]*|pypy[\d.]*|perl|ruby|php|powershell|pwsh|osascript|wscript|cscript|source|\.)$/;
/** What stands in front of a command and changes nothing about which file it runs. */
const PREFIX = /^(sudo|doas|env|nohup|setsid|exec|command|time|nice|start|call|then|do|else|if|!|&|\{|\()$/i;
const FETCH = /^(curl|wget|iwr|invoke-webrequest|start-bitstransfer)$/;
/** Options that take the next word with them. */
const TAKES_VALUE = /^(-X|-W|-Q|-O|-o|-I|-ExecutionPolicy|-ep|-ex|-WindowStyle|-w|--import-map|--config|--loader|-l)$/i;

/** Splits a command line into the programs it starts. It knows the common quotes and operators, not the whole language of a shell. */
function steps(command: string): Step[] {
  const text = command.slice(0, MAX_COMMAND).replace(/\\\r?\n/g, " ");
  const all: Step[] = [];
  let step: Step = { words: [], piped: false };
  let word: string | undefined;
  let quote = "";
  let redirect: "out" | "in" | undefined;
  const endWord = (): void => {
    if (word === undefined) return;
    if (redirect) step[redirect] = word;
    else step.words.push(word);
    redirect = undefined;
    word = undefined;
  };
  const endStep = (piped: boolean): void => {
    endWord();
    redirect = undefined;
    if (step.words.length > 0 || step.out !== undefined) all.push(step);
    step = { words: [], piped };
  };
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (quote) {
      if (ch === quote) quote = "";
      else if (ch === "\\" && quote === '"' && /["\\$`]/.test(text[i + 1] ?? "")) word += text[++i];
      else word += ch;
    } else if (ch === '"' || ch === "'") {
      quote = ch;
      word ??= "";
    } else if (ch === "\\" && /[\s"'\\$`;&|()<>]/.test(text[i + 1] ?? "")) {
      word = (word ?? "") + text[++i];
    } else if (ch === "\n" || ch === ";" || ch === "(" || ch === ")") {
      if (word?.endsWith("$") && ch === "(") word += ch;
      else endStep(false);
    } else if (ch === "&") {
      if (text[i + 1] === ">") continue;
      if (text[i + 1] === "&") i++;
      endStep(false);
    } else if (ch === "|") {
      const either = text[i + 1] === "|";
      if (either || text[i + 1] === "&") i++;
      endStep(!either);
    } else if (ch === ">" || ch === "<") {
      const stream = /^[012]$/.test(word ?? "") ? word : undefined;
      if (stream !== undefined) word = undefined;
      endWord();
      if (text[i + 1] === ch) i++;
      if (text[i + 1] === "&") {
        i++;
        while (/[\d-]/.test(text[i + 1] ?? "")) i++;
      } else {
        redirect = ch === ">" ? "out" : "in";
        // Error messages that go to a file of their own are not the output.
        if (stream === "2") {
          while (/\s/.test(text[i + 1] ?? "")) i++;
          while (/[^\s;&|]/.test(text[i + 1] ?? "")) i++;
          redirect = undefined;
        }
      }
    } else if (/\s/.test(ch)) {
      endWord();
    } else {
      word = (word ?? "") + ch;
    }
  }
  endStep(false);
  return all;
}

const baseOf = (path: string): string => path.replace(/^.*[/\\]/, "");
const programOf = (word: string): string => baseOf(word).replace(/\.exe$/i, "").toLowerCase();

/** A path as every way of writing it comes out: `~/x`, `$HOME/x` and `./x` in a known directory. */
export function resolvePath(path: string, dir: string | undefined): string {
  let p = path.replaceAll("\\", "/").replace(/^~(?=\/|$)/, HOLE).replace(/\$\{\w+\}|\$(?:env:)?\w+|%\w+%/gi, HOLE);
  if (dir !== undefined && !/^(\/|[a-z]:|\x01|[\ue000-\ue0c8])/i.test(p)) p = `${dir}/${p}`;
  const out: string[] = [];
  for (const part of p.replace(/\/{2,}/g, "/").split("/")) {
    if (part === "." && (out.length > 0 || p !== ".")) continue;
    if (part === ".." && out.length > 0 && !/^(|\.\.|\x01|[\ue000-\ue0c8])$/.test(out[out.length - 1])) out.pop();
    else out.push(part);
  }
  return out.join("/");
}

/** The value of an option: `-o x`, `-ox`, `-sLo x`, `--output x` and `--output=x`. */
function option(words: string[], short: string, long: RegExp): string | undefined {
  for (let i = 1; i < words.length; i++) {
    const w = words[i];
    const parts = /^(--?[\w-]+)[=:](.*)$/s.exec(w);
    const name = parts?.[1] ?? w;
    const value = parts?.[2];
    if (long.test(name)) return value ?? words[i + 1];
    const at = short !== "" && /^-[a-z]/i.test(w) && !w.startsWith("--") ? w.indexOf(short) : -1;
    if (at > 0 && /^-[a-zA-Z#\d]*$/.test(w.slice(0, at))) return w.length > at + 1 ? w.slice(at + 1) : words[i + 1];
  }
  return undefined;
}

function savedBy(words: string[], program: string): { file?: string; dir?: string; printed: boolean } {
  const url = words.slice(1).map((w) => /^https?:\/\/[^/]+\/(?:[^?#]*\/)?([^/?#]+)/i.exec(w)?.[1]).find((n) => n !== undefined);
  if (program === "curl") {
    const file = option(words, "o", /^--output$/);
    const dir = option(words, "", /^--output-dir$/);
    if (file !== undefined) return { file: file === "-" ? undefined : file, dir, printed: file === "-" };
    if (words.some((w) => /^-[a-zA-Z#]*O/.test(w) || /^--remote-name(-all)?$/.test(w))) return { file: url, dir, printed: false };
    return { printed: true };
  }
  if (program === "wget") {
    const file = option(words, "O", /^--output-document$/);
    if (file !== undefined) return { file: file === "-" ? undefined : file, printed: file === "-" };
    return { file: url, dir: option(words, "P", /^--directory-prefix$/), printed: false };
  }
  return { file: option(words, "", /^-(o|outfile|destination)$/i), printed: true };
}

/** The script that `sh x`, `python -u x` or `powershell -File x` runs. */
function scriptOf(words: string[], program: string): string[] {
  const found: string[] = [];
  // `node -e` takes a program. `sh -e` stops at the first error and then takes a script like any other.
  const isShell = /^(ba|z|da|k|a)?sh$/.test(program);
  for (let i = 1; i < words.length; i++) {
    const w = words[i];
    if (isShell && /^-[ep]$/.test(w)) continue;
    if (/^(-r|--require|--import|--loader|-File)$/i.test(w)) {
      if (words[i + 1] !== undefined) found.push(words[++i]);
      if (/^-File$/i.test(w)) return found;
    } else if (/^(-m|--module|-c|-lc|-ec|-e|--eval|-p|--print|-Command|-EncodedCommand|-enc)$/i.test(w)) {
      return found;
    } else if (TAKES_VALUE.test(w) && !/^(source|\.)$/.test(program) && !(/sh$/.test(program) && !/^p/.test(program) && !/^-o$/i.test(w))) {
      i++;
    } else if (/^run$/.test(w) && /^(deno|bun)$/.test(program)) {
      continue;
    } else if (!/^-./.test(w)) {
      return [...found, w];
    }
  }
  return found;
}

/** Which files a command saves from the network, runs and renames. */
export function filesIn(command: string, dir?: string, depth = 0): FileUse {
  const use: FileUse = { saves: [], runs: [], moves: [] };
  const at = (list: string[], path: string | undefined): void => {
    if (path !== undefined && path !== "" && path !== "-") list.push(resolvePath(path, dir));
  };
  let remote = false;
  let printed: string | undefined;
  for (const step of steps(command)) {
    let words = step.words;
    for (let i = 0; i < 6 && words.length > 1; i++) {
      if (/^\w+=/.test(words[0])) words = words.slice(1);
      else if (PREFIX.test(words[0])) {
        words = words.slice(1);
        while (words.length > 1 && (/^-./.test(words[0]) || (words[0] === "" && step.words[0].toLowerCase() === "start") || /^\/(b|wait|min)$/i.test(words[0]))) words = words.slice(/^(-u|-g|-FilePath)$/.test(words[0]) && !/^-FilePath$/.test(words[0]) ? 2 : 1);
      } else break;
    }
    const program = programOf(words[0] ?? "");
    if (!step.piped) {
      remote = false;
      printed = undefined;
    }
    if (/^(cd|pushd|set-location)$/.test(program)) {
      const to = words.slice(1).find((w) => !/^(\/d|-\w*)$/i.test(w));
      if (to !== undefined) dir = resolvePath(to, dir);
      continue;
    }
    // `sh -c "..."` and `cmd /c ...` hold a command of their own.
    const inner = /^((ba|z|da|k|a)?sh|powershell|pwsh|cmd)$/.test(program) ? words.findIndex((w, i) => i > 0 && /^(-[a-z]*c|\/c|\/s|-Command)$/i.test(w)) : -1;
    if (inner > 0 && depth < 4 && words[inner + 1] !== undefined) {
      const nested = filesIn(/^(cmd|powershell|pwsh)$/.test(program) ? words.slice(inner + 1).join(" ") : words[inner + 1], dir, depth + 1);
      use.saves.push(...nested.saves);
      use.runs.push(...nested.runs);
      use.moves.push(...nested.moves);
      continue;
    }
    if (FETCH.test(program)) {
      const saved = savedBy(words, program);
      if (saved.file !== undefined) at(use.saves, saved.dir !== undefined ? `${saved.dir}/${saved.file}` : saved.file);
      remote = saved.printed;
    }
    if (remote) {
      at(use.saves, step.out);
      if (program === "tee") for (const w of words.slice(1)) if (!w.startsWith("-")) at(use.saves, w);
    }
    if (/^(mv|cp|ln|install|move|copy|ren|rename|move-item|copy-item)$/.test(program)) {
      const paths = words.slice(1).filter((w) => !/^(-|\/[a-z]$)/i.test(w));
      const to = paths[paths.length - 1];
      for (const from of paths.slice(0, -1)) {
        const from_ = resolvePath(from, dir);
        use.moves.push([from_, resolvePath(to, dir).replace(/\/$/, "")], [from_, resolvePath(`${to}/${baseOf(from)}`, dir)]);
      }
    } else if (program === "cat" && words.length > 1) {
      printed = words[words.length - 1];
      if (step.out !== undefined) for (const w of words.slice(1)) use.moves.push([resolvePath(w, dir), resolvePath(step.out, dir)]);
    } else if (program === "chmod") {
      const mode = words.slice(1).find((w) => !w.startsWith("-") || /^-[rwx]+$/.test(w)) ?? "";
      if (/x/i.test(mode) && !/-\w*x/.test(mode) ? true : /^[0-7]*[1357][0-7]*$/.test(mode)) for (const w of words.slice(words.indexOf(mode) + 1)) at(use.runs, w);
    } else if (RUNNER.test(program)) {
      const scripts = scriptOf(words, program);
      for (const s of scripts) at(use.runs, s);
      if (scripts.length === 0) {
        at(use.runs, step.in);
        at(use.runs, printed);
      }
    } else if (/^(open|msiexec|installer|dpkg|rpm|apt|apt-get|dnf|yum)$/.test(program) || (/^(pip[\d.]*|npm|pnpm|yarn|uv)$/.test(program) && words.some((w) => /^(i|install|add)$/.test(w)))) {
      for (const w of words.slice(1)) if (/[/\\.\ue000-\ue0c8]/.test(w) && !/^(-|https?:)/.test(w)) at(use.runs, w);
    }
    // A program that is started by its path. A bare name is looked up elsewhere, except on Windows.
    if (words[0] !== undefined && (/[/\\\ue000-\ue0c8]/.test(words[0]) || /\.(exe|bat|cmd|ps1)$/i.test(words[0]))) at(use.runs, words[0]);
  }
  return use;
}

// ---- Commands that only look ----------------------------------------------

/**
 * Programs that run none of the files they are given and print nothing of what
 * is in them. `cat` and the like stay out: what they print can go anywhere.
 */
const READS = /^(ls|stat|du|rm|wc|file|sha\d+sum|shasum|md5sum|cksum|pdfinfo|mkdir|touch|echo|true|sleep|cd|uname|which)$/;
const EDITORS = /^(vi|vim|nvim|nano|pico|emacs|micro|code|subl|gedit|notepad)$/;
/** Inputs and filters with which `ffmpeg` loads a library or a script. */
const LOADS = /frei0r|ladspa|lv2|script|plugin|\.(avs|vpy|so|dll|dylib)\b|^-$|pipe:|\bfd:|\/dev\//i;
/** `reads`: runs none of its files. `opens`: shows them in an editor. */
export type Look = "reads" | "opens";

/** What a program does with the files it is given, when that is known for certain. `isDownload` tells which arguments name a downloaded file. */
export function lookOf(words: string[], isDownload: (word: string, i: number) => boolean): Look | undefined {
  if (!/^((\/usr)?(\/local)?\/bin\/)?[\w.+-]+$/.test(words[0] ?? "")) return undefined;
  const program = programOf(words[0]);
  const rest = words.slice(1);
  if (READS.test(program)) return "reads";
  if (/^(curl|wget)$/.test(program)) return rest.some((w) => /^(-K|--config|-e|--execute|--use-askpass.*)$/.test(w)) ? undefined : "reads";
  if (/^(ffmpeg|ffprobe)$/.test(program)) {
    const known = rest.every((w, i) => !LOADS.test(w) && (!isDownload(w, i + 1) || rest[i - 1] === "-i" || i === rest.length - 1));
    return known ? "reads" : undefined;
  }
  if (EDITORS.test(program)) return rest.filter((w) => !/^(-w|-n|--wait|--new-window|--)$/.test(w)).every((w, _, all) => all.length === 1 && !/^[-+]/.test(w)) ? "opens" : undefined;
  // Unpacking is another matter: what comes out can be run in more ways than can be ruled out.
  if (/^(tar|bsdtar)$/.test(program)) return /^-?[zjJv]*t[zjJvf]*$/.test(rest[0] ?? "") && rest.length === 2 ? "reads" : undefined;
  if (program === "unzip") return /^-[lt]$/.test(rest[0] ?? "") && rest.length === 2 ? "reads" : undefined;
  return undefined;
}

/** The same for a whole command line. */
export function lookOfLine(command: string, isDownload: (word: string) => boolean): Look | undefined {
  // A part that is not known can hold a second command.
  if (/[`]|\$\(|[<>]\(|(^|[\s"'=])\x01(?=$|[\s"';&|])/.test(command) || command.length > MAX_COMMAND) return undefined;
  const all = steps(command);
  let worst: Look | undefined = all.length > 0 ? "reads" : undefined;
  for (const { words, out } of all) {
    const fetches = /^(curl|wget)$/.test(programOf(words[0] ?? ""));
    if (out !== undefined && out !== "/dev/null" && !fetches) return undefined;
    const look = lookOf(words, isDownload);
    if (look === undefined) return undefined;
    if (look !== "reads") worst = look;
  }
  return worst;
}

// ---- The environment ------------------------------------------------------

/** Variables that decide which program a plain name starts, or what it loads. */
const STEERS = "(?:EDITOR|VISUAL|PATH|TAR_OPTIONS|UNZIP\\w*|BASH_ENV|ENV|GCONV_PATH|IFS|LD_\\w+|DYLD_\\w+)";
const ASSIGNS = String.raw`\s*(?:=(?!=)|\?\?=|\|\|=|\+=)`;
const FINE_USE = [
  new RegExp(String.raw`^\s*\??\.\s*get\s*\(\s*["']\w+["']`),
  new RegExp(String.raw`^\s*\.\s*(?:pop|setdefault)\s*\(\s*["'](?!${STEERS}["'])\w+["']`),
  new RegExp(String.raw`^\s*\[\s*["'](?!${STEERS}["'])\w+["']\s*\]`),
  new RegExp(String.raw`^\s*\[\s*["']\w+["']\s*\](?!${ASSIGNS})`),
  /^\s*\.\s*(?:copy|items|keys|values)\s*\(\s*\)/
];
const FINE_PROPERTY = [new RegExp(String.raw`^\s*\??\.\s*(?!${STEERS}\b)[A-Za-z_]\w*`), new RegExp(String.raw`^\s*\??\.\s*\w+\b(?!${ASSIGNS})`)];
const NAMED = new RegExp(String.raw`(?:^|[^\w])(?:EDITOR|VISUAL|TAR_OPTIONS|BASH_ENV|GCONV_PATH|LD_PRELOAD|LD_LIBRARY_PATH|LD_AUDIT|DYLD_\w+)(?![\w])`, "g");
const READ_HERE = /(?:process\s*\??\.\s*env\s*\??\.\s*|(?:environ\s*\??\.\s*get|getenv)\s*\(\s*["']|(?:environ|process\s*\??\.\s*env)\s*\[\s*["'])$/;

/**
 * Whether code may change which program `$EDITOR` or a plain name stands for.
 * The environment can be reached in many ways, so every use that is not plainly
 * a harmless one counts.
 */
export function steersPrograms(source: string, lang: "js" | "py"): boolean {
  if (/\b(?:putenv|dotenv|load_dotenv)\b/.test(source)) return true;
  if (lang === "py" && /\b(?:getattr|setattr|vars)\s*\(\s*(?:os|posix)\b|\bos\s*\.\s*__dict__/.test(source)) return true;
  // `process["env"]` and `const { env } = process`
  if (lang === "js" && /(?:=|\bin|\(|,|\[)\s*(?:globalThis\s*\.\s*|global\s*\.\s*)?process\s*(?:[;,)\]\n[]|$)/.test(source)) return true;
  for (const m of source.matchAll(lang === "js" ? /\bprocess\s*\??\.\s*env\b/g : /\benviron\b/g)) {
    const before = source.slice(Math.max(0, m.index - 30), m.index);
    const after = source.slice(m.index + m[0].length, m.index + m[0].length + 80);
    if (FINE_USE.some((r) => r.test(after)) || (lang === "js" && FINE_PROPERTY.some((r) => r.test(after)))) continue;
    if (/(?:\bin\s+(?:os\.)?|\*\*\s*(?:os\.)?|\.\.\.\s*|\bdict\(\s*(?:os\.)?|[{,]\s*env:\s*)$/.test(before)) continue;
    return true;
  }
  for (const m of source.matchAll(NAMED)) {
    const at = m.index + (/^\w/.test(m[0]) ? 0 : 1);
    // "ALL VISUAL OUTPUTS": a word in a sentence.
    if (/\w\s+$/.test(source.slice(Math.max(0, at - 10), at)) && /^\s+\w/.test(source.slice(m.index + m[0].length, m.index + m[0].length + 10))) continue;
    if (!READ_HERE.test(source.slice(Math.max(0, at - 60), at)) || new RegExp(`^["']?\\s*\\]?${ASSIGNS}`).test(source.slice(at + m[0].trim().length, at + m[0].length + 20))) return true;
  }
  return false;
}
