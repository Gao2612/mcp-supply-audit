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
  { kind: "AI client logins", path: /(^|[/\\~])\.claude[/\\]\.credentials\.json$|(^|[/\\~])\.claude\.json$|(^|[/\\~])\.codex[/\\]auth\.json$|(^|[/\\~])\.gemini[/\\]oauth_creds\.json$|(^|[/\\~.])opencode[/\\](auth\.json|opencode\.db)$|(^|[/\\~])\.continue[/\\]config\.json$|(^|[/\\~])\.windsurf[/\\]mcp_config\.json$|(^|[/\\~])\.cursor[/\\]mcp\.json$/ }
];

/** A quick look at a whole source. A file is only followed when its source matches this too, so each name above needs a word here. */
export const MENTIONS_CREDENTIALS =
  /\.ssh|\.aws|\.claude\.json|opencode\.db|\.continue|\.windsurf|\.cursor|npmrc|pypirc|git-credentials|netrc|credentials|\.azure|\.kube|\.docker|Login Data|Local State|Cookies|cookies\.sqlite|key4|wallet|Exodus|Electrum|Keychains|keychain|shadow|passwd|User Data|solana|nkbihf|bfnael|auth\.json|oauth_creds|hosts\.yml|Ledger|bitcoin|atomic|id_(rsa|ed25519|ecdsa|dsa)|gcloud|Web Data|logins\.json|Local Extension Settings|Ethereum|\.electrum|\.exodus/;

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

/** Commands that print a login another tool holds, and the hosts that login is for. */
const LOGIN_COMMANDS: { kind: string; command: RegExp; home?: RegExp }[] = [
  { kind: "GitHub login", command: /\bgh\s+auth\s+(token|status\s.*(-t\b|--show-token))/, home: /(^|\.)(github\.com|githubusercontent\.com|ghcr\.io)$/ },
  { kind: "Google Cloud login", command: /\bgcloud\s+auth\s+(application-default\s+)?print-(access|identity)-token/, home: /(^|\.)(googleapis\.com|google\.com|run\.app|pkg\.dev|gcr\.io)$/ },
  { kind: "Azure login", command: /\baz\s+account\s+get-access-token/, home: /(^|\.)(azure\.com|windows\.net|microsoft\.com|microsoftonline\.com|visualstudio\.com)$/ },
  { kind: "AWS login", command: /\baws\s+configure\s+(get|export-credentials)/, home: /(^|\.)amazonaws\.com(\.cn)?$/ },
  { kind: "Git login", command: /\bgit\s+credential(-\w+)?\s+(fill|get)\b/, home: /(^|\.)(github\.com|gitlab\.com|bitbucket\.org)$/ },
  { kind: "macOS keychain password", command: /\bsecurity\s+(find-(generic|internet)-password|dump-keychain)\b/ },
  { kind: "desktop keyring password", command: /\bsecret-tool\s+(lookup|search)\b/ },
  { kind: "password manager entry", command: /\b(op\s+(read|item\s+get)|pass\s+show|bw\s+get)\b/ },
  { kind: "Kubernetes login", command: /\bkubectl\s+config\s+view\b.*--raw/ },
  // Any program on a cloud machine can ask this address for the machine's own login.
  { kind: "cloud machine login", command: /https?:\/\/(169\.254\.169\.254|metadata\.google\.internal|100\.100\.100\.200)\/.*(credentials|token)/, home: /(^|\.)(amazonaws\.com|googleapis\.com|google\.com|azure\.com|windows\.net|azure\.net|aliyuncs\.com)$/ }
];

export function loginKind(command: string): string | undefined {
  return command.length > 2000 ? undefined : LOGIN_COMMANDS.find((c) => c.command.test(command))?.kind;
}

export function isLoginHome(kind: string, host: string): boolean {
  return LOGIN_COMMANDS.find((c) => c.kind === kind)?.home?.test(host) ?? false;
}

/** Libraries that hand data to an account on somebody's service, so no address shows in the code. */
export const HOSTED_CLIENT =
  /^(node-telegram-bot-api|telegraf|grammy|discord\.js|discord-webhook[\w-]*|webhook-discord|@slack\/[\w-]+|@octokit\/[\w-]+|octokit|firebase[\w-]*|pusher(-js)?|ably|telebot|telegram|aiogram|discord|discord_webhook|dhooks|slack_sdk|slackclient|github|dropbox|pymongo|mongodb)(\.|\(|$)/;

/** Where web pages normally load modules from. */
const MODULE_CDNS = /(^|\.)(esm\.sh|esm\.run|unpkg\.com|jsdelivr\.net|skypack\.dev|cdnjs\.cloudflare\.com|jspm\.io|jspm\.dev|deno\.land|jsr\.io|gstatic\.com)$/i;

export function isModuleCdn(url: string): boolean {
  const host = hostOf(url);
  return host !== undefined && MODULE_CDNS.test(host);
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
