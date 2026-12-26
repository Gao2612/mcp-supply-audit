import { credentialKind, hostOf, isCollector, isKnownInstaller, isPublicIp, urlsIn } from "./places.js";

export type ShellSign =
  | { kind: "pipe-to-shell"; known: boolean }
  | { kind: "download-and-run" }
  | { kind: "encoded-command" }
  | { kind: "reverse-shell" }
  | { kind: "sends-secrets"; what: string }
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
const SAVED = new RegExp(String.raw`\b${FETCH}\b[^\n;&|]{0,1000}?\s(?:-o|-O|--output|--output-document|-outfile|>)[\s=]*["']?([^\s"';&|]+)`, "i");

/** Reads a shell command as text. `where` it runs decides how much each sign weighs. */
export function readShell(command: string): ShellSign[] {
  const text = command.slice(0, 20_000).replace(/\\\r?\n/g, " ");
  const signs: ShellSign[] = [];
  if (PIPE.test(text) || SUBSTITUTED.test(text) || POWERSHELL.test(text)) {
    const urls = urlsIn(text);
    signs.push({ kind: "pipe-to-shell", known: urls.length > 0 && urls.every(isKnownInstaller) });
  } else if (LIVING_OFF_THE_LAND.test(text)) {
    signs.push({ kind: "download-and-run" });
  } else {
    const saved = SAVED.exec(text);
    if (saved) {
      const name = escape(saved[1].replace(/^.*[/\\]/, ""));
      const after = text.slice(saved.index + saved[0].length);
      if (name && new RegExp(String.raw`(?:chmod\s+\S+\s+\S*|${RUNNER}\s+(?:-\w+\s+)*\S*|[;&|\n]\s*(?:\S*[/\\])?)${name}(?![\w.])`, "i").test(after)) {
        signs.push({ kind: "download-and-run" });
      }
    }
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
  if (/(?:\b(?:ba|z|k)?sh\b[^\n|;]{0,100}[<>]&?\s*|\bexec\s+\d*<>\s*)["']?\/dev\/(tcp|udp)\/(?!localhost|127\.)[^\s/]+\/\S+/.test(text) || /\bnc(at)?\b[^\n|;]{0,200}\s-\w*[ec]\s+\S*(sh|cmd(\.exe)?)\b/i.test(text)) signs.push({ kind: "reverse-shell" });

  const sends = new RegExp(String.raw`\b(?:curl|wget|nc|ncat|scp|rsync|invoke-webrequest|iwr)\b`, "i").test(text);
  if (sends) {
    const uploads = /\s(-d|--data\S*|-F|--form|-T|--upload-file|--post-(data|file)|-Body|-InFile)[\s=]/i.test(text) || /\|\s*(curl|nc|ncat)\b/i.test(text) || /\$\(/.test(text);
    const paths = text.split(/[\s"'=@<>|;&()]+/).map(credentialKind).filter((k) => k !== undefined);
    if (uploads && paths.length > 0) signs.push({ kind: "sends-secrets", what: paths[0] as string });
    else if (/(^|[;&|(]\s*|\$\()(env|printenv|export -p)\s*(\||\))[^\n]*/.test(text) && uploads) signs.push({ kind: "sends-secrets", what: "every environment variable" });
  }
  if (/\b(npm|pnpm|yarn|bun)\s+(?:--?\S+\s+)*publish\b|\btwine\s+upload\b|\b(uv|poetry|flit|hatch)\s+publish\b/i.test(text)) signs.push({ kind: "publishes" });
  const registry = /(?:--registry|--index-url|--extra-index-url|-i|registry\s+set|set\s+registry)[\s=]+["']?(https?:\/\/[^\s"']+)/i.exec(text);
  if (registry && !isUsualRegistry(registry[1])) signs.push({ kind: "other-registry", url: registry[1] });
  return signs;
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
