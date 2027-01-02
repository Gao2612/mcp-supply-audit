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

const NAMES_A_SHELL = /\balias\s|(?:^|[;&|\n])\s*(?:export\s+)?\w+=/;
/** The word that a command starts with, behind `sudo` and the like. */
const STARTS_WITH = /(^|[;&|\n({]|\b(?:then|do|else)[ \t])([ \t]*(?:(?:sudo|exec|nohup|env|command|time|do|then|else)[ \t]+)*)(\$\{?\w+\}?|"\$\{?\w+\}?"|[\w.+-]+)(?=(=?))/g;
const DEFINES = /^\s*([\w.+-]+)=(?:'([^'\n]*)'|"([^"\n]*)"|([^\s;&|'"]*))/;

/**
 * `alias ls=sh; ls a.sh` and `R=sh; $R a.sh` with the program written out, or
 * undefined where nothing changes. What this gives is one more way to read a
 * command and never the only one: a script does not have to follow an alias.
 */
export function writtenOut(command: string): string | undefined {
  const text = command.slice(0, MAX_COMMAND);
  if (!NAMES_A_SHELL.test(text)) return undefined;
  let names: Record<string, string> = Object.create(null);
  let out = "";
  let last = 0;
  let seen = 0;
  let inside = false;
  for (const m of [...text.matchAll(STARTS_WITH)].slice(0, 2000)) {
    const word = m[3];
    const at = m.index + m[1].length + m[2].length;
    for (; seen < at; seen++) inside = text[seen] === "\n" ? false : /["']/.test(text[seen]) ? !inside : inside;
    // `echo "x; alias ls=sh"` defines nothing.
    if (inside) continue;
    if (word === "alias") {
      let rest = text.slice(at + 5, at + 2000);
      for (let d = DEFINES.exec(rest); d; d = DEFINES.exec(rest)) {
        names[d[1]] = d[2] ?? d[3] ?? d[4];
        rest = rest.slice(d[0].length);
      }
    } else if (word === "unalias") {
      const gone = text.slice(at + 7, at + 500).split(/[;&|\n]/, 1)[0].split(/\s+/);
      names = Object.assign(Object.create(null), Object.fromEntries(Object.entries(names).filter(([name]) => !gone.includes(name))));
    } else if (word === "export" || m[4] === "=") {
      const from = word === "export" ? at + 6 : at;
      const d = DEFINES.exec(text.slice(from, from + 1000));
      // `A=1 program` sets A for that program alone.
      if (d && /^\s*([;&|\n]|$)/.test(text.slice(from + d[0].length, from + 1100))) names[`$${d[1]}`] = d[2] ?? d[3] ?? d[4];
    } else {
      const value = names[word.replace(/["{}]/g, "")];
      if (value === undefined || value.trim() === "") continue;
      out += text.slice(last, at) + value;
      last = at + word.length;
      if (out.length > 5 * MAX_COMMAND) break;
    }
  }
  return last === 0 ? undefined : out + text.slice(last);
}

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
  const other = depth < 4 ? writtenOut(command) : undefined;
  if (other !== undefined) {
    const more = filesIn(other, dir, 4);
    use.saves.push(...more.saves);
    use.runs.push(...more.runs);
    use.moves.push(...more.moves);
  }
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
/** `hands`: gives them as data to a script, which decides what becomes of them. */
export type Look = "reads" | "opens" | "hands";
/** Files that hold data. A program can still be made to run one, which is up to the script that gets it. */
const DATA_FILE = /\.(json|jsonl|csv|tsv|txt|xml|ya?ml|toml|md|html?|pdf|png|jpe?g|gif|svg|webp|parquet|npy|mp[34]|wav|srt|vtt)$/i;

/** What a program does with the files it is given, when that is known for certain. `isDownload` tells which arguments name a downloaded file. */
export function lookOf(words: string[], isDownload: (word: string, i: number) => boolean, scripts?: Set<string>): Look | undefined {
  if (!/^((\/usr)?(\/local)?\/bin\/)?[\w.+-]+$/.test(words[0] ?? "")) return undefined;
  const program = programOf(words[0]);
  const rest = words.slice(1);
  if (READS.test(program)) return "reads";
  if (program === "git") return keepsInGit(rest) ? "reads" : undefined;
  if (/^(curl|wget)$/.test(program)) return rest.some((w) => /^(-K|--config|-e|--execute|--use-askpass.*)$/.test(w)) ? undefined : "reads";
  if (/^(ffmpeg|ffprobe)$/.test(program)) {
    const known = rest.every((w, i) => !LOADS.test(w) && (!isDownload(w, i + 1) || rest[i - 1] === "-i" || i === rest.length - 1));
    return known ? "reads" : undefined;
  }
  if (EDITORS.test(program)) return rest.filter((w) => !/^(-w|-n|--wait|--new-window|--)$/.test(w)).every((w, _, all) => all.length === 1 && !/^[-+]/.test(w)) ? "opens" : undefined;
  // Unpacking is another matter: what comes out can be run in more ways than can be ruled out.
  if (/^(tar|bsdtar)$/.test(program)) return /^-?[zjJv]*t[zjJvf]*$/.test(rest[0] ?? "") && rest.length === 2 ? "reads" : undefined;
  if (program === "unzip") return /^-[lt]$/.test(rest[0] ?? "") && rest.length === 2 ? "reads" : undefined;
  if (scripts && /^(node|nodejs|python[\d.]*)$/.test(program)) {
    // `python convert.py --in /tmp/rows.json`
    const at = rest.findIndex((w) => !/^(-[uBEs]+|--no-warnings)$/.test(w));
    const script = rest[at] ?? "";
    if (!/^[^-].*\.([cm]?[jt]s|py)$/i.test(script) || /[\x01\x02\ue000-\ue0c8](?=[^/\\]*$)/.test(script) || isDownload(script, at + 1)) return undefined;
    const given = rest.map((w, i) => ({ w, i })).filter(({ w, i }) => i > at && isDownload(w, i + 1));
    if (given.length === 0 || !given.every(({ w }) => DATA_FILE.test(w))) return undefined;
    scripts.add(script);
    return "hands";
  }
  return undefined;
}

const HOOK_NAME = /^(applypatch-msg|pre-applypatch|post-applypatch|pre-commit|pre-merge-commit|prepare-commit-msg|commit-msg|post-commit|pre-rebase|post-checkout|post-merge|pre-push|pre-receive|proc-receive|post-receive|post-update|reference-transaction|push-to-checkout|pre-auto-gc|post-rewrite|sendemail-validate|fsmonitor-watchman|post-index-change)$/;
/** A longer path cannot be opened, and a package can hold one of a million characters. */
const MAX_PATH = 4096;

/** Whether git starts this file by itself: `.git/hooks/pre-commit`. The samples that git puts there do nothing. */
export function isGitHook(path: string): boolean {
  const parts = path.slice(-MAX_PATH).toLowerCase().split(/[/\\]+(?:\.[/\\]+)*/);
  const name = parts.pop() as string;
  const folder = parts.pop();
  if (folder === ".husky" || (folder === "_" && parts.pop() === ".husky")) return HOOK_NAME.test(name);
  if (folder !== "hooks") return false;
  // A name like `update`, or one that is not known, takes more to go by.
  return HOOK_NAME.test(name) || (/^(update|[\x01\x02\ue000-\ue0c8]+)$/.test(name) && parts.includes(".git"));
}

/** Files that git starts by itself, or that hold its settings. */
export function mayBeHook(path: string): boolean {
  if (/\.git|\.husky|hooks/i.test(path)) return true;
  const name = baseOf(path);
  const dot = name.lastIndexOf(".");
  // What stands before a part that is not known can end in a slash.
  const starts = name.slice(dot + 1).split("\x01").slice(dot < 0 ? 0 : 1);
  return starts.some((s) => /^(pre|post|commit|update|applypatch|fsmonitor|push|reference|sendemail|proc|p4)/i.test(s));
}

/**
 * `git add` puts a copy of a file in the index, and `git commit -m` keeps it.
 * Neither starts it, but git starts its own hooks, and its settings name
 * programs, so the name has to show that the file is neither.
 */
function keepsInGit(rest: string[]): boolean {
  const all = (known: RegExp, word: (w: string) => boolean) => rest.slice(1).every((w, i) => /^(-\w*m|--message)$/.test(rest[i]) || (w.startsWith("-") ? known.test(w) : word(w)));
  if (rest[0] === "add") return all(/^(-[AfNuv]+|--|--all|--force|--update|--verbose|--intent-to-add)$/, (w) => !mayBeHook(w) && (/\.\w+$/.test(w) || /^[\w.@+-]+$/.test(baseOf(w))));
  if (rest[0] === "commit") return rest.some((w) => /^(-\w*m|--message(=.*)?)$/.test(w)) && all(/^(-[aqsnvm]+|--|--message=.*|--all|--quiet|--no-verify|--allow-empty|--signoff)$/, (w) => !mayBeHook(w));
  return rest[0] === "push" && all(/^(-[ufq]+|--force|--quiet|--set-upstream|--tags|--follow-tags)$/, (w) => /^[\w./-]+$/.test(w));
}

/** The same for a whole command line. */
export function lookOfLine(command: string, isDownload: (word: string) => boolean, scripts?: Set<string>): Look | undefined {
  // A part that is not known can hold a second command.
  if (/[`]|\$\(|[<>]\(|(^|[\s"'=])\x01(?=$|[\s"';&|])/.test(command) || command.length > MAX_COMMAND) return undefined;
  const all = steps(command);
  let worst: Look | undefined = all.length > 0 ? "reads" : undefined;
  for (const { words, out } of all) {
    const fetches = /^(curl|wget)$/.test(programOf(words[0] ?? ""));
    if (out !== undefined && out !== "/dev/null" && !fetches) return undefined;
    const look = lookOf(words, isDownload, scripts);
    if (look === undefined) return undefined;
    worst = worstLook([worst, look]);
  }
  return worst;
}

export function worstLook(looks: (Look | undefined)[]): Look {
  return looks.includes("hands") ? "hands" : looks.includes("opens") ? "opens" : "reads";
}

// ---- The environment ------------------------------------------------------

/** Variables that decide which program a plain name starts, or what it loads. */
const STEERS = "(?:EDITOR|VISUAL|PATH|GIT_(?:EXEC_PATH|DIR|CONFIG\\w*)|TAR_OPTIONS|UNZIP\\w*|BASH_ENV|ENV|GCONV_PATH|IFS|LD_\\w+|DYLD_\\w+)";
const ASSIGNS = String.raw`\s*(?:=(?!=)|\?\?=|\|\|=|\+=)`;
const FINE_USE = [
  new RegExp(String.raw`^\s*\??\.\s*get\s*\(\s*["']\w+["']`),
  new RegExp(String.raw`^\s*\.\s*(?:pop|setdefault)\s*\(\s*["'](?!${STEERS}["'])\w+["']`),
  new RegExp(String.raw`^\s*\[\s*["'](?!${STEERS}["'])\w+["']\s*\]`),
  new RegExp(String.raw`^\s*\[\s*["']\w+["']\s*\](?!${ASSIGNS})`),
  /^\s*\.\s*(?:copy|items|keys|values)\s*\(\s*\)/
];
const FINE_PROPERTY = [new RegExp(String.raw`^\s*\??\.\s*(?!${STEERS}\b)[A-Za-z_]\w*`), new RegExp(String.raw`^\s*\??\.\s*\w+\b(?!${ASSIGNS})`)];
const NAMED = new RegExp(String.raw`(?:^|[^\w])(?:EDITOR|VISUAL|GIT_(?:EXEC_PATH|DIR|CONFIG\w*)|TAR_OPTIONS|BASH_ENV|GCONV_PATH|LD_PRELOAD|LD_LIBRARY_PATH|LD_AUDIT|DYLD_\w+)(?![\w])`, "g");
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
