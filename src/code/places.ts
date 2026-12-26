/** Files that hold credentials. `home` lists hosts the credential itself is meant for. */
const CREDENTIAL_FILES: { kind: string; path: RegExp; home?: RegExp }[] = [
  { kind: "SSH keys", path: /(^|[/\\~])\.ssh([/\\]|$)|(^|[/\\])id_(rsa|ed25519|ecdsa|dsa)$/ },
  { kind: "AWS credentials", path: /(^|[/\\~])\.aws([/\\]|$)/, home: /(^|\.)(amazonaws\.com|aws\.amazon\.com|amazonaws\.com\.cn)$/ },
  { kind: "npm token", path: /(^|[/\\~])\.npmrc$/, home: /(^|\.)(npmjs\.org|npmjs\.com|yarnpkg\.com)$/ },
  { kind: "PyPI token", path: /(^|[/\\~])\.pypirc$/, home: /(^|\.)pypi\.org$/ },
  { kind: "Git credentials", path: /(^|[/\\~])\.git-credentials$|(^|[/\\])gh[/\\]hosts\.yml$/, home: /(^|\.)(github\.com|gitlab\.com|bitbucket\.org)$/ },
  { kind: "netrc logins", path: /(^|[/\\~])[._]netrc$/ },
  { kind: "Google Cloud credentials", path: /application_default_credentials\.json$|(^|[/\\])gcloud[/\\](credentials|access_tokens|legacy_credentials)/, home: /(^|\.)(googleapis\.com|google\.com)$/ },
  { kind: "Azure tokens", path: /(^|[/\\~])\.azure[/\\]/, home: /(^|\.)(microsoftonline\.com|azure\.com|windows\.net)$/ },
  { kind: "Kubernetes config", path: /(^|[/\\~])\.kube[/\\]config$/ },
  { kind: "Docker logins", path: /(^|[/\\~])\.docker[/\\]config\.json$/, home: /(^|\.)(docker\.io|docker\.com)$/ },
  { kind: "browser passwords or cookies", path: /(^|[/\\])(Login Data|Local State|Web Data|Cookies|logins\.json|key4\.db|cookies\.sqlite)$|(^|[/\\])Local Extension Settings([/\\]|$)/ },
  { kind: "crypto wallet", path: /(^|[/\\])(wallet\.dat|Exodus|Electrum|Ethereum[/\\]keystore|atomic|Ledger Live|\.electrum|\.exodus|\.bitcoin)([/\\]|$)|solana[/\\]id\.json$|nkbihfbeogaeaoehlefnkodbefgpgknn|bfnaelmomeimhlpmgjnjophhpkkoljpa/ },
  { kind: "macOS keychain", path: /login\.keychain(-db)?$|(^|[/\\])Library[/\\]Keychains([/\\]|$)/ },
  { kind: "system password file", path: /^\/etc\/(shadow|passwd)$/ },
  { kind: "AI client logins", path: /(^|[/\\~])\.claude[/\\]\.credentials\.json$|(^|[/\\~])\.codex[/\\]auth\.json$|(^|[/\\~])\.gemini[/\\]oauth_creds\.json$/ }
];

/** `.ssh/config` and `known_hosts` name hosts, not secrets; `.aws/config` the same. */
const NOT_SECRET = /(^|[/\\])\.ssh[/\\](config|known_hosts)$|(^|[/\\])\.aws[/\\]config$/;

/** Everyday words that only mean a credential store as the last part of a path. */
const NEEDS_A_PATH = /^(Cookies|Local State|Web Data|Exodus|Electrum|atomic|logins\.json)$/;

export function credentialKind(text: string): string | undefined {
  if (text.length > 400 || NOT_SECRET.test(text) || NEEDS_A_PATH.test(text)) return undefined;
  return CREDENTIAL_FILES.find((c) => c.path.test(text))?.kind;
}

/** True when `host` is the service that issued this kind of credential. */
export function isHomeOf(kind: string, host: string): boolean {
  return CREDENTIAL_FILES.find((c) => c.kind === kind)?.home?.test(host) ?? false;
}

export const SECRET_ENV = /(TOKEN|SECRET|PASSW(OR)?D|API_?KEY|PRIVATE_?KEY|ACCESS_?KEY|CREDENTIAL|MNEMONIC|SEED_?PHRASE)/i;

/** Services that accept data from anyone without an account trail: the usual drop points. */
const COLLECTORS =
  /(^|\.)(webhook\.site|requestbin\.(com|net)|pipedream\.net|hookbin\.com|beeceptor\.com|burpcollaborator\.net|oastify\.com|oast\.(fun|live|site|online|pro|me)|interact\.sh|dnslog\.cn|ceye\.io|canarytokens\.com|ngrok\.io|ngrok-free\.app|ngrok\.app|trycloudflare\.com|loca\.lt|localhost\.run|serveo\.net|pastebin\.com|hastebin\.com|ghostbin\.com|rentry\.co|transfer\.sh|file\.io|0x0\.st|termbin\.com|anonfiles\.com|gofile\.io|bashupload\.com|jsonkeeper\.com|npoint\.io|jsonsilo\.com|mocki\.io)$/i;

export function isCollector(url: string): boolean {
  if (/^https?:\/\/((canary|ptb)\.)?discord(app)?\.com\/api\/(v\d+\/)?webhooks\//i.test(url)) return true;
  if (/^https?:\/\/api\.telegram\.org\/bot/i.test(url)) return true;
  const host = hostOf(url);
  return host !== undefined && COLLECTORS.test(host);
}

/** Where native packages normally fetch their prebuilt binaries from. */
const BINARY_HOSTS =
  /(^|\.)(npmjs\.org|npmjs\.com|yarnpkg\.com|npmmirror\.com|npm\.taobao\.org|github\.com|githubusercontent\.com|nodejs\.org|electronjs\.org|googleapis\.com|playwright\.dev|pypi\.org|pythonhosted\.org|jsdelivr\.net|unpkg\.com)$/i;

export function isBinaryHost(url: string): boolean {
  const host = hostOf(url);
  return host !== undefined && BINARY_HOSTS.test(host);
}

/** Installers that their own documentation tells people to pipe into a shell. */
const KNOWN_INSTALLERS = /(^|\.)(bun\.sh|bun\.com|deno\.land|rustup\.rs|astral\.sh|get\.docker\.com|deb\.nodesource\.com|get\.pnpm\.io|install\.python-poetry\.org)$|^raw\.githubusercontent\.com$/i;

export function isKnownInstaller(url: string): boolean {
  const host = hostOf(url);
  return host !== undefined && KNOWN_INSTALLERS.test(host);
}

export function hostOf(url: string): string | undefined {
  const m = /^[a-z][a-z0-9+.-]*:\/\/(?:[^/?#@\s]*@)?(\[[^\]]+\]|[^/:?#\s]+)/i.exec(url.trim());
  return m?.[1].toLowerCase();
}

/** A literal IPv4 address on the public internet, or in the ranges reserved for documentation. */
export function isPublicIp(host: string): boolean {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(host);
  if (!m) return false;
  const [a, b, c, d] = m.slice(1).map(Number);
  if ([a, b, c, d].some((n) => n > 255)) return false;
  if (a === 0 || a === 10 || a === 127 || a >= 224) return false;
  if ((a === 169 && b === 254) || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 100 && b >= 64 && b <= 127)) return false;
  // Public DNS resolvers and addresses that are plainly placeholders.
  return !["8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1", "9.9.9.9", "1.2.3.4", "114.114.114.114", "223.5.5.5"].includes(host);
}

export function urlsIn(text: string): string[] {
  return [...text.slice(0, 50_000).matchAll(/\b(?:https?|wss?|ftp|tcp|git\+https?):\/\/[^\s"'`<>|;)\\]+/gi)].map((m) => m[0]);
}
