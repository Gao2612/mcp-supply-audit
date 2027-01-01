const WORDS = new Set("token secret password passwd pwd pass key apikey auth authorization sig signature credential credentials session sessionid jwt accesskey accesstoken authtoken".split(" "));
/** Names that say how to log in and not as whom. */
const NO_SECRET = /^(git|oauth2?|x-access-token|x-oauth-basic|x-token-auth|gitlab-ci-token|token|user|username|password)?$/i;
const FILLED_IN = /\$\{[^{}]*\}|\$\w+|\{\{?[\w.]*\}?\}|%[sd]|%\(\w+\)s/g;
const KNOWN_TOKENS = /(\b(?:Bearer|Basic)\s+)([\w.~+/=-]{16,2000})|\b(?:gh[pousr]_[A-Za-z0-9]{20,300}|github_pat_\w{20,300}|glpat-[\w-]{16,300}|npm_[A-Za-z0-9]{30,300}|pypi-[\w-]{40,2000}|xox[abprs]-[\w-]{16,300}|sk-(?=[\w-]{0,60}\d)[\w-]{20,300}|AKIA[0-9A-Z]{16})/g;
/** Stands for one hidden character, so that what is around a login keeps its place until a piece is cut out. */
const HIDDEN = "\uE000";

function hideLogins(text: string, hidden: (value: string) => string): string {
  if (!/[@=_-]|webhooks|\/bot|Bearer|Basic/.test(text)) return text;
  // `${token}` is the name of a secret and not the secret itself.
  const hide = (value: string) => {
    const written = value.replace(FILLED_IN, "");
    return NO_SECRET.test(value) || (written !== value && written.length < 6) ? value : hidden(value);
  };
  return text
    .replace(/((?:\/|\\\/){2})([^\s/\\?#"'`<>@]*(?:@[^\s/\\?#"'`<>@]*)*)@/g, (_, slashes: string, login: string) => {
      const at = login.replace(FILLED_IN, (x) => "_".repeat(x.length)).indexOf(":");
      return `${slashes}${at < 0 ? hide(login) : `${hide(login.slice(0, at))}:${hide(login.slice(at + 1))}`}@`;
    })
    .replace(/([?&;#:])([\w.%[\]-]{1,60})=([^\s&;"'`<>#\\]+)/g, (all: string, sign: string, name: string, value: string) => {
      const words = name.replace(/([a-z])([A-Z])/g, "$1_$2").toLowerCase().split(/[^a-z0-9]+/);
      return words.some((w) => WORDS.has(w)) ? `${sign}${name}=${hide(value)}` : all;
    })
    .replace(/(\/api(?:\/v\d+)?\/webhooks\/\d{1,30}\/|hooks\.slack\.com\/(?:services|workflows|triggers)\/[\w/]{1,60}\/|\/bot\d{5,20}:)([\w-]{8,300})/g, (_, where: string, value: string) => where + hidden(value))
    .replace(KNOWN_TOKENS, (all: string, kind?: string, value?: string) => (kind && value ? kind + hidden(value) : hidden(all)));
}

/**
 * Takes the login out of web addresses, so that a report can be passed on: `https://me:token@host/path?key=value` becomes
 * `https://***:***@host/path?key=***`. Host and path stay, since they say where something comes from.
 */
export function withoutLogins(text: string): string {
  return hideLogins(text, () => "***");
}

/** A piece of a long line. A login that is cut in two is hidden as well. */
export function pieceOf(text: string, from: number, to: number): string {
  const start = Math.max(0, from - 4000);
  const all = hideLogins(text.slice(start, to + 4000), (value) => HIDDEN.repeat(value.length));
  return all.slice(from - start, to - start).replace(/\uE000+/g, "***");
}
