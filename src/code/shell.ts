import { filesIn, isGitHook, writtenOut } from "./commands.js";
import { credentialKind, hostOf, isCollector, isKnownInstaller, isPublicIp, SECRET_ENV, urlsIn } from "./places.js";

export type ShellSign =
  | { kind: "pipe-to-shell"; known: boolean }
  | { kind: "download-and-run" }
  /** Saves a download where git starts it. */
  | { kind: "download-as-hook" }
  | { kind: "encoded-command" }
  | { kind: "reverse-shell" }
  | { kind: "sends-secrets"; what: string }
  /** One named secret. `bad` when it goes to a place no service would use. */
  | { kind: "sends-one-secret"; name: string; bad: boolean }
  | { kind: "names-machine"; dns: boolean; bad: boolean }
  | { kind: "installs-from-url"; url: string }
  | { kind: "publishes" }
  | { kind: "other-registry"; url: string };

const FETCH = String.raw`(?:curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod)`;
const SHELL = String.raw`(?:sudo\s+)?(?:/(?:usr/)?bin/)?(?:env\s+)?(?:ba|z|da|k)?sh`;
const RUNNER = String.raw`(?:${SHELL}|(?:sudo\s+)?(?:node|bun|deno|python[\d.]*|perl|ruby|php|powershell|pwsh|iex|invoke-expression))`;

const PIPE = new RegExp(String.raw`\b${FETCH}\b[^|\n]{0,2000}\|\s*(?:tee\s+\S+\s*\|\s*)?${RUNNER}\b`, "i");
const SUBSTITUTED = new RegExp(
  String.raw`(?:\b${RUNNER}\s+(?:-\w+\s+)*["']?\$\(\s*${FETCH}\b)|(?:\b(?:ba|z)?sh\s+(?:-\w+\s+)*<\(\s*${FETCH}\b)|(?:\b(?:eval|source|\.)\s+["']?(?:\$|<)\(\s*${FETCH}\b)`,
  "i"
);
const POWERSHELL = /\b(iex|invoke-expression)\b[^\n]{0,500}(downloadstring|\biwr\b|\birm\b|invoke-webrequest|invoke-restmethod)|(downloadstring|\biwr\b|\birm\b|invoke-webrequest|invoke-restmethod)[^\n]{0,500}\|\s*(iex|invoke-expression)\b/i;
const LIVING_OFF_THE_LAND = /\b(mshta|regsvr32|rundll32)(\.exe)?\s+[^\n]{0,200}https?:|\bbitsadmin(\.exe)?\s[^\n]{0,200}\/transfer|\bcertutil(\.exe)?\s[^\n]{0,200}-urlcache/i;
/** Options that name the saved file: `-o x`, `-sLo x`, `-O x`, `--output=x`, `-OutFile x`, `> x`. */
const SAVED = new RegExp(String.raw`\b${FETCH}\b[^\n;&|]{0,1000}?\s(?:-outfile|--output-document|--output|-[a-zA-Z]*[oO]|>)[\s=]*["']?(?!https?:)([^\s"';&|]+)`, "i");
/** `wget URL` and `curl -O URL` save under the last part of the address. */
const SAVED_AS_NAMED = /\b(?:wget\b|curl\b[^\n;&|]{0,1000}?\s(?:-[a-zA-Z]*O\b|--remote-name\b))[^\n;&|]{0,1000}?https?:\/\/[^\s"'?#;&|]*\/([^\s"'?#;&|/]+)/i;
const STARTS = String.raw`(?:nohup|setsid|exec|sudo|start|open|call|Start-Process(?:\s+-FilePath)?|&)`;

const REMOTE_SHELL = [
  /\bnc(at)?\b[^\n|;]{0,200}\s-\w*[ec]\s+\S*(sh|cmd(\.exe)?)\b/i,
  // A named pipe turns two one-way pipes into a two-way channel.
  /\bmk(?:fifo|nod)\b[^\n]{0,300}\b(?:ba|z|k)?sh\b[^\n]{0,100}\|\s*(?:nc|ncat|netcat|telnet|openssl\s+s_client)\b/i,
  /\bmkfifo\b[^\n]{0,300}\b(?:nc|ncat|netcat|telnet)\b[^\n]{0,200}\|\s*\S*(?:ba|z|k)?sh\b/i,
  /\bsocat\b[^\n]{0,300}\bexec:["']?\S*(?:ba|z|k)?sh\b/i,
  /\b(?:perl|ruby|php)\b[^\n]{0,40}\s-\w*[er]\w*\s[^\n]{0,400}(?:socket|fsockopen|TCPSocket)[^\n]{0,600}\/bin\/(?:ba)?sh\b/i
];

/** What stands before the name of a file that is made executable or run. */
const BEFORE_IT = String.raw`(?:chmod\s+(?!0?[0246]{3}\s)\S+\s+\S*|(?:${RUNNER}|${STARTS})\s+(?:-\w+\s+)*["']?\S*|[;&|\n]\s*(?:\S*[/\\])?)`;
const STARTS_NEXT = new RegExp(`${BEFORE_IT}$`, "i");

/** Commands that run none of the files behind them. */
const LISTS = /^\s*(?:sudo\s+)?(?:\/(?:usr\/)?bin\/)?(?:ls|stat|du|rm|wc|file|sha\d+sum|shasum|md5sum|cksum|cat|head|tail|diff|cmp|cp|mv|grep|git\s+add)(?:\s+[\w./~+:@%,=*-]+)*\s+[\w./~-]*$/;
const A_RUNNER = new RegExp(String.raw`\s(?:${RUNNER}|${STARTS})(?=\s)`, "i");
const RENAMES = /\balias\b|\bfunction\b|\(\)|\bPATH=/;

/** What a pipe leads to when the content goes nowhere but the screen or a count. */
const ENDS_THERE = /^\s*(?:wc|head|tail|grep|sort|uniq|cut)\s[^<>()`$]*$|^\s*(?:wc|head|tail|sort|uniq)\s*$/;

/** In `ls b.sh a.sh` the end of `b.sh` reads like a shell in front of `a.sh`, which begins at `at`. */
function onlyListed(text: string, at: number): boolean {
  const before = text.slice(0, at);
  const command = before.slice(Math.max(...[";", "&", "|", "\n"].map((end) => before.lastIndexOf(end))) + 1);
  if (!LISTS.test(command) || A_RUNNER.test(command.replace(/^\s*sudo(?=\s)/, ""))) return false;
  const [rest, ...pipes] = text.slice(at, at + 2000).split(/[;&\n]/, 1)[0].split("|");
  return !/[<>]\(/.test(rest) && pipes.every((p) => ENDS_THERE.test(p));
}

function runsWhatItSaved(text: string, how: RegExp): boolean {
  const saved = how.exec(text);
  const plain = saved?.[1].replace(/^.*[/\\]/, "");
  if (!saved || !plain) return false;
  const after = text.slice(saved.index + saved[0].length);
  const renames = RENAMES.test(text);
  // Building a pattern for each name takes much longer than looking at the places where the name comes up again.
  if (/^[\x20-\x7e]*$/.test(plain)) {
    const low = after.toLowerCase();
    const wanted = plain.toLowerCase();
    if (!low.includes(wanted)) return false;
    if (after.length < 2000 && low.length === after.length) {
      const places: number[] = [];
      for (let at = low.indexOf(wanted); at >= 0 && places.length <= 20; at = low.indexOf(wanted, at + 1)) places.push(at);
      if (places.length <= 20) {
        return places.some((at) => /^[\x20-\x7e]*$/.test(after.slice(at, at + plain.length)) && !/^[\w.]/.test(after.slice(at + plain.length, at + plain.length + 1)) && STARTS_NEXT.test(after.slice(0, at)) && (renames || !onlyListed(after, at)));
      }
    }
  }
  const runs = new RegExp(`${BEFORE_IT}(${escape(plain)})(?![\\w.])`, "gi");
  for (let i = 0; i < 100; i++) {
    const found = runs.exec(after);
    if (!found) return false;
    if (renames || !onlyListed(after, runs.lastIndex - found[1].length)) return true;
  }
  return true;
}

const CALLS_OUT = /\b(?:curl|wget|nslookup|dig|host|ping|nc|ncat|iwr|irm|invoke-webrequest|invoke-restmethod)\b/i;
/** `$(uname -s)` in a download address picks the right build. The user and host names have no such use. */
const MACHINE_NAMES = /(?:\$\(|`)\s*(?:whoami|hostname|id(?!\s+-)|uname\s+-[an]\b|cat\s+\/etc\/(?:hostname|passwd))|\$\{?(?:HOSTNAME|env:(?:USERNAME|COMPUTERNAME))\b|%(?:USERNAME|COMPUTERNAME)%/i;

/** What single commands send, beyond whole files and the whole environment. */
function sentBy(text: string): ShellSign[] {
  const signs: ShellSign[] = [];
  for (const line of text.split(/\n|&&|\|\||;/)) {
    if (!CALLS_OUT.test(line)) continue;
    const bad = badDestination([line]) !== undefined;
    if (MACHINE_NAMES.test(line)) signs.push({ kind: "names-machine", dns: /\b(?:nslookup|dig|host|ping)\b/i.test(line), bad });
    // A key in a header or as the login is how a service is called. In the address or the body it is cargo.
    const cargo = line.replace(/\s(?:-H|--header|-u|--user|--oauth2-bearer|--proxy-user)[\s=]*(?:"[^"]*"|'[^']*'|\S+)/g, " ").replace(/:\/\/[^/\s"'@]*@/g, "://");
    for (const m of cargo.matchAll(/\$\{?(?:env:)?([A-Za-z_]\w*)|%([A-Za-z_]\w*)%/g)) {
      const name = m[1] ?? m[2];
      if (!SECRET_ENV.test(name) || /TELEGRAM|DISCORD|SLACK|WEBHOOK|(^|_)BOT(_|$)/i.test(name)) continue;
      signs.push({ kind: "sends-one-secret", name, bad });
      break;
    }
  }
  return signs;
}

const FROM_URL = [
  /\b(?:npm|pnpm|yarn|bun)\s+(?:-\S+\s+){0,5}(?:i|install|add|exec|x|dlx)\s+(?:-\S+\s+){0,10}["']?(https?:\/\/[^\s"'&|;]+)/i,
  /\b(?:npx|bunx|pnpx|uvx)\s+(?:-\S+\s+){0,10}["']?(https?:\/\/[^\s"'&|;]+)/i,
  /\bpip[\d.]*\s+install\s+(?:-\S+\s+){0,10}["']?(https?:\/\/[^\s"'&|;]+)/i
];

const WINDOW = 20_000;

/** Reads a shell command as text. Where it runs decides how much each sign weighs. */
export function readShell(command: string): ShellSign[] {
  // Filler must not push the rest out of sight, so very long words are cut and long texts are read in overlapping pieces.
  const text = (command.length > WINDOW ? command.replace(/[^\s;&|]{2000,}/g, (w) => w.slice(0, 500) + w.slice(-500)) : command).replace(/\\\r?\n/g, " ");
  const other = writtenOut(text);
  if (text.length <= WINDOW && other === undefined) return readPiece(text);
  const signs = new Map<string, ShellSign>();
  if (other !== undefined) for (const s of readPiece(other.slice(0, WINDOW))) signs.set(JSON.stringify(s), s);
  for (let at = 0; at < Math.min(text.length, 2_000_000); at += WINDOW - 5000) for (const s of readPiece(text.slice(at, at + WINDOW))) signs.set(JSON.stringify(s), s);
  return [...signs.values()];
}

function readPiece(text: string): ShellSign[] {
  const signs: ShellSign[] = [];
  if (PIPE.test(text) || SUBSTITUTED.test(text) || POWERSHELL.test(text)) {
    const urls = urlsIn(text);
    signs.push({ kind: "pipe-to-shell", known: urls.length > 0 && urls.every(isKnownInstaller) });
  } else if (LIVING_OFF_THE_LAND.test(text)) {
    signs.push({ kind: "download-and-run" });
  } else if (runsWhatItSaved(text, SAVED) || runsWhatItSaved(text, SAVED_AS_NAMED)) {
    signs.push({ kind: "download-and-run" });
  } else if (/hooks|\.husky/.test(text) && savesHook(text)) {
    signs.push({ kind: "download-as-hook" });
  }
  if (
    /\bbase64\s+(?:-d|-D|--decode)\b[^|\n]{0,500}\|\s*(?:\w+\s*\|\s*)?(?:sudo\s+)?(?:ba|z|da)?sh\b/i.test(text) ||
    /\bpowershell(\.exe)?\b[^\n]{0,300}\s-e(nc|ncodedcommand|c)?\s+[A-Za-z0-9+/=]{16,}/i.test(text) ||
    /\bpwsh\b[^\n]{0,300}\s-e(nc|ncodedcommand|c)?\s+[A-Za-z0-9+/=]{16,}/i.test(text) ||
    /\bxxd\s+-r\b[^|\n]{0,300}\|\s*(?:ba|z|da)?sh\b/i.test(text)
  ) {
    signs.push({ kind: "encoded-command" });
  }
  // Scripts also probe a port of their own with /dev/tcp, so a shell or a two-way channel has to be tied to it.
  if (/(?:\b(?:ba|z|k)?sh\b[^\n|;]{0,100}[<>]&?\s*|\bexec\s+\d*<>\s*)["']?\/dev\/(tcp|udp)\/(?!localhost|127\.)[^\s/]+\/\S+/.test(text) || REMOTE_SHELL.some((r) => r.test(text))) signs.push({ kind: "reverse-shell" });

  const sends = new RegExp(String.raw`\b(?:curl|wget|nc|ncat|scp|rsync|invoke-webrequest|iwr)\b`, "i").test(text);
  if (sends) {
    const uploads = /\s(-d|--data\S*|-F|--form|-T|--upload-file|--post-(data|file)|-Body|-InFile)[\s=]/i.test(text) || /\|\s*(curl|nc|ncat)\b/i.test(text) || /\$\(/.test(text);
    const paths = text.split(/[\s"'=@<>|;&()]+/).map(credentialKind).filter((k) => k !== undefined);
    if (uploads && paths.length > 0) signs.push({ kind: "sends-secrets", what: paths[0] as string });
    else if (/(^|[;&|(]\s*|\$\()(env|printenv|export -p)\s*(\||\))[^\n]*/.test(text) && uploads) signs.push({ kind: "sends-secrets", what: "every environment variable" });
  }
  if (!signs.some((s) => s.kind === "sends-secrets")) signs.push(...sentBy(text));
  const fromUrl = FROM_URL.map((r) => r.exec(text)?.[1]).find((u) => u !== undefined);
  if (fromUrl) signs.push({ kind: "installs-from-url", url: fromUrl });
  if (/\b(npm|pnpm|yarn|bun)\s+(?:--?\S+\s+)*publish\b|\btwine\s+upload\b|\b(uv|poetry|flit|hatch)\s+publish\b/i.test(text)) signs.push({ kind: "publishes" });
  const registry = /(?:--registry|--index-url|--extra-index-url|-i|registry\s+set|set\s+registry)[\s=]+["']?(https?:\/\/[^\s"']+)/i.exec(text);
  if (registry && !isUsualRegistry(registry[1])) signs.push({ kind: "other-registry", url: registry[1] });
  return signs;
}

function savesHook(text: string): boolean {
  const { saves, moves } = filesIn(text);
  return saves.some(isGitHook) || moves.some(([from, to]) => isGitHook(to) && saves.includes(from));
}

const USUAL_REGISTRIES = /(^|\.)(npmjs\.org|npmjs\.com|yarnpkg\.com|npmmirror\.com|npm\.taobao\.org|pkg\.github\.com|jsr\.io|pypi\.org|pythonhosted\.org|pytorch\.org|tuna\.tsinghua\.edu\.cn|aliyun\.com|huaweicloud\.com|tencent\.com|ustc\.edu\.cn|douban\.com)$/i;

export function isUsualRegistry(url: string): boolean {
  const host = hostOf(url);
  if (!host) return true;
  return USUAL_REGISTRIES.test(host) || host === "localhost" || host === "127.0.0.1" || host === "0.0.0.0";
}

/** The worst thing about where some text talks to, if anything. */
export function badDestination(texts: string[]): string | undefined {
  for (const t of texts) {
    for (const u of urlsIn(t)) {
      if (isCollector(u)) return `${hostOf(u)}, a service people use to collect data anonymously`;
      const host = hostOf(u);
      if (host && isPublicIp(host)) return `the bare IP address ${host}`;
    }
  }
  return undefined;
}

function escape(text: string): string {
  return text.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}
