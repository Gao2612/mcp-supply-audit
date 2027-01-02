import { Binding, CallExpr, Expr, FuncExpr, NameExpr, NOTHING, Target } from "./ir.js";
import { credentialKind, HOSTED_CLIENT, isPublicIp, loginKind, MENTIONS_CREDENTIALS, SECRET_ENV, urlsIn } from "./places.js";
import { FileUse, filesIn, FIRST_MARK, isGitHook, Look, lookOf, lookOfLine, worstLook, MARKS, mayBeHook } from "./commands.js";
import { Names } from "./find.js";
import { readShell, ShellSign } from "./shell.js";

/** What is known about a value. Labels only ever get added, so the analysis settles. */
export const L = {
  /** The environment object itself. */
  ENV: 1 << 0,
  /** Every environment variable, turned into data. */
  DUMP: 1 << 1,
  /** One variable with a secret-looking name. */
  SECRET: 1 << 2,
  CRED_PATH: 1 << 3,
  /** Contents of a credential file. */
  CRED: 1 << 4,
  DECODED: 1 << 5,
  /** Decoded from something shipped inside the package. */
  PAYLOAD: 1 << 6,
  REMOTE: 1 << 7,
  SELF_PATH: 1 << 8,
  SELF: 1 << 9,
  /** A file that was written from a network response. */
  DROPPED: 1 << 10,
  RANDOM: 1 << 11,
  CONN: 1 << 12,
  SOCKET: 1 << 13,
  SHELL: 1 << 14,
  BLOB: 1 << 15,
  LOCAL_FILE: 1 << 16,
  MACHINE: 1 << 17,
  /** A long list of numbers written out in the code. */
  NUMBERS: 1 << 18,
  /** The name of some environment variable, taken from a list of all of them. */
  KEY: 1 << 19,
  /** A login that another tool printed, or that the cloud machine hands out. */
  LOGIN: 1 << 20,
  /** A file that was written from a payload hidden in the package. */
  PLANTED: 1 << 21,
  /** With DUMP or CRED: an object that holds each value under its own name, so reading one property gives one value. */
  KEYED: 1 << 22,
  /** A shell or interpreter that was started without a script, and runs what it is handed on standard input. */
  LISTENS: 1 << 23,
  /** With REMOTE: something that was sent, and not just an address that was looked up or whether a port answered. */
  BODY: 1 << 24,
  /** A file that a command line saved from the network. Only commands that run it count, since most of what `curl -o` saves is data. */
  FETCHED: 1 << 25,
  /** A word such as `model_catalog_json=/tmp/models.json`, with a file from the network. A program reads that file, unless it runs scripts. */
  LISTED: 1 << 26
} as const;

/** Labels that describe a live object and do not survive being passed through a function. */
const HANDLES = L.ENV | L.CONN | L.SOCKET | L.SHELL | L.LISTENS;

export type FlowEvent =
  | { kind: "eval"; at: number; sink: string; mask: number }
  /** `steered`: the first word is not fixed. `shell`: a shell reads the text. `encoded`: the text is known, but only after decoding it. */
  | { kind: "exec"; at: number; sink: string; mask: number; signs: ShellSign[]; steered: boolean; shell: boolean; encoded: boolean; /** All it does with a downloaded file. */ look?: Look; /** The scripts that it hands such a file to. */ scripts?: string[]; /** Functions of this file that must not be called from other files for that to hold. */ callers?: string[] }
  /** `url` when the code is loaded from an address directly. */
  | { kind: "load"; at: number; mask: number; url?: string }
  /** Code handed to another interpreter, as in `python -c "..."`. */
  | { kind: "nested"; at: number; lang: Lang; source: string; /** Only looks like code. */ guess?: boolean }
  | { kind: "send"; at: number; sink: string; mask: number; to: string[]; secrets: string[]; /** The library whose account it goes to. */ through?: string }
  /** Code from elsewhere saved where git starts it. */
  | { kind: "hook"; at: number; mask: number }
  | { kind: "remote-shell"; at: number }
  | { kind: "random-host"; at: number; url: string }
  | { kind: "ip"; at: number; host: string }
  | { kind: "copies-self"; at: number }
  | { kind: "edits-packages"; at: number; path: string }
  | { kind: "disguised"; at: number; name: string; encoded: boolean };

export interface FlowResult {
  /** False when the calls are nested so deeply that following them was cut short. */
  settled: boolean;
  events: FlowEvent[];
  /** URLs written out in the code, in order of appearance. */
  urls: { url: string; at: number }[];
  credentialKinds: { kind: string; at: number }[];
  /** Whose logins were asked for by command. */
  loginKinds: string[];
  networkCalls: number;
  /** Where the network is used. */
  networkAt: number[];
  writes: number;
  /** A Python name written in letters that only look like the plain ones. */
  disguised?: { name: string; at: number };
  /** Commands started that were not spelled out as a plain constant. */
  opensProcess: { at: number }[];
  /** Modules this file names. */
  modules: string[];
  /** Labels of what this file exports. `name()` stands for what the function `name` returns. */
  exports: Record<string, number>;
  /** Exports that only pass on something from another module. */
  aliases: Record<string, string[]>;
  /** Telling arguments passed to functions from other modules. */
  handsOver: Record<string, number[]>;
  decodes: boolean;
  /** Evaluates text that is not written out in the call. */
  runsText: boolean;
  /** Starts a program that is named by what it was handed. */
  takesCommands: boolean;
  /** Loads a module or a script by a name that is not written out in the call. */
  loadsByName: boolean;
  /** Files that this one fills with code from elsewhere, and what they hold. */
  drops: Record<string, number>;
  /** What exported functions put into the files whose paths they are given, by the place and the name of the parameter. */
  fills: Record<string, Record<string, number>>;
  /** Where exported functions save and move files to, when the path is made of what they are given. */
  saves: Record<string, Saving[]>;
  /** What exported functions call the callbacks with that they are given. */
  gives: Record<string, Record<string, number>>;
  /** Which parameters exported functions run as a command, by place and by name. */
  runs: Record<string, Record<string, number>>;
  /** Functions of other modules that are called with an argument. */
  callsOut: string[];
  /** Those among them that get a parameter of a function here as it is. */
  passesOn: string[];
  /** Exported functions that are constructors. */
  constructors: string[];
}

/** A parameter by its place and its name, and what is taken from it: `options.to`. */
/** A negative place, -1 for the first, is for the call before: `path` in `save(path)(text)` and `new File(path).save(text)`. */
type Given = [number, string, ...string[]];
type PathPart = string | Given;
export interface Saving {
  /** Set when a file is moved or copied, whatever is in it. */
  from?: PathPart[];
  to: PathPart[];
  mask: number;
  /** The parameters whose text ends up in the file, for `save(path, text)`. */
  text?: Given[];
  /** The function returns that path. */
  back?: boolean;
  /** The function does this for each item of an argument. In `to` and `text`, an item goes by the name `%item`. */
  each?: { of: Given; how: "entries" | "keys" | "values" | "list" };
}

/** A part of a text. `woven` into code that is written here, a download is only a name or a number. */
type Piece = { x: Expr; woven: boolean };

type Class = Extract<Expr, { k: "obj" }>;

/** A function that a call reaches, and what is known of it before the call: `path` in `save(path)(text)` and in `new File(path).save(text)`. */
interface Callee {
  fn?: FuncExpr;
  /** Where the function stands in another file, the name it goes by here. */
  elsewhere?: Expr;
  given: Map<Binding, Expr>;
  /** Arguments that were bound to it. */
  before: Expr[];
  named: [string, Expr][];
}

/** What is known of a call stays the same from pass to pass: its arguments, and the calls that follow from it in `each(save, path, text)`. */
interface Followed {
  given: Map<Binding, Expr>;
  /** How many calls in that function have been looked at. */
  seen: number;
  on: CallExpr[];
}

/** `fs.writeFile(to, text)` in a function that is given the text. */
interface Filling {
  /** Where the text stands before it is moved there. */
  from?: Expr;
  to: Expr;
  text: Piece[];
  /** How many calls it is away from there. */
  depth: number;
  /** For one turn of a loop. */
  item?: boolean;
  /** What the loops run over in this call, where that is known by now. */
  loops?: Map<Binding, Expr>;
}

export type Lang = "js" | "py";

/** What other files of the package tell about this one. */
export interface Links {
  /** Labels of values and call results from other files, by the name used here: `./env.config`, `./load.read()`. */
  imports: Record<string, number>;
  /** Labels of the arguments that other files pass to the functions exported here. */
  seeds: Record<string, number[]>;
  /** Files that other files of the package fill with code from elsewhere, by path. */
  drops?: Record<string, number>;
  /** `fills` and `gives` of functions from other files, by the name used here. */
  fills?: Record<string, Record<string, number>>;
  /** `saves` of functions from other files, by the name used here. */
  saves?: Record<string, Saving[]>;
  gives?: Record<string, Record<string, number>>;
  /** `runs` of functions from other files, by the name used here. */
  runs?: Record<string, Record<string, number>>;
}

const EVAL: Record<Lang, RegExp> = {
  js: /^(eval|execScript|Function|vm\.(runInThisContext|runInNewContext|runInContext|compileFunction|Script|SourceTextModule)|.*\._compile)$/,
  py: /^(exec|eval|execfile|code\.Interactive(Interpreter|Console)\(\)\.(runcode|runsource|push))$/
};
const EXEC: Record<Lang, RegExp> = {
  js: /^(child_process\.(exec|execSync|spawn|spawnSync|execFile|execFileSync|fork|\$binding\.spawn)|execa(\.\w+)?|cross-spawn(\.sync)?|shelljs\.exec|Bun\.(spawn|spawnSync))$/,
  py: /^(os\.(system|popen|startfile|exec[lv]p?e?|spawn[lv]p?e?|posix_spawn)|subprocess\.(run|call|Popen|check_call|check_output|getoutput|getstatusoutput)|pty\.spawn|asyncio\.create_subprocess_(shell|exec)|commands\.getoutput)$/
};
const NET: Record<Lang, RegExp> = {
  js: /^(fetch|https?\.(get|request)|http2\.connect|axios(\(\))?(\.(get|post|put|patch|request|create|delete|head))?(\(\)\.(get|post|put|patch|request))?|got(\.\w+)?|node-fetch|undici\.(fetch|request)|request(\.(get|post|put))?|superagent\.(get|post|put)|needle(\.\w+)?|ky(\.\w+)?|phin|bent|navigator\.sendBeacon|XMLHttpRequest|WebSocket|ws(\.WebSocket)?|socket\.io-client(\.\w+)?|dns\.(promises\.)?(lookup|resolve\w*)|nodemailer\.createTransport|form-data\(\)\.submit)$/,
  py: /^(requests\.(get|post|put|patch|request|head)|requests\.(Session|session)\(\)\.(get|post|put|patch|request)|urllib\.request\.(urlopen|urlretrieve)|urllib\.urlopen|urllib2\.urlopen|httpx\.(get|post|put|patch|request|stream)|httpx\.(Async)?Client\(\)\.(get|post|put|request)|http\.client\.HTTPS?Connection|aiohttp\.(request|ClientSession\(\)\.(get|post|put|request))|urllib3\.PoolManager\(\)\.request|urllib3\.request|socket\.(gethostbyname|getaddrinfo)|smtplib\.SMTP(_SSL)?|websocket\.(create_connection|WebSocketApp)|websockets\.connect)$/
};
const SOCKET: Record<Lang, RegExp> = {
  js: /^(net\.(connect|createConnection|Socket)|tls\.connect|dgram\.createSocket)$/,
  py: /^socket\.(socket|create_connection)$/
};
const READ: Record<Lang, RegExp> = {
  js: /^(fs\.(readFile|readFileSync|createReadStream|openSync|open)|Bun\.file|Deno\.(readTextFile|readFile)(Sync)?)$/,
  py: /^(open|io\.open|codecs\.open|(pathlib\.(Path|\w+)|os\.path\.join)[\w.()]*\.(read_text|read_bytes|open)|os\.open|sqlite3\.connect)$/
};
const WRITE: Record<Lang, RegExp> = {
  js: /^fs\.(writeFile|writeFileSync|appendFile|appendFileSync|createWriteStream|chmod|chmodSync|copyFile|copyFileSync|cp|cpSync|rename|renameSync|outputFile|outputFileSync)$|^Bun\.write$/,
  py: /^(shutil\.(copy|copy2|copyfile|move|copyfileobj|copytree)|os\.(chmod|rename|replace)|(pathlib\.(Path|\w+)|os\.path\.join)[\w.()]*\.(write_text|write_bytes|chmod)|urllib\.request\.urlretrieve)$/
};
const LOOKS_UP = /^(socket\.get(hostbyname|addrinfo)|dns\.(promises\.)?lookup)$/;
const COPY = /^(fs\.(copyFile|copyFileSync|cp|cpSync)|shutil\.(copy|copy2|copyfile))$/;
/** Programs that look at a file, or sign it, and do not run it. */
const INSPECTS = /^(?!.*--plugin)(\/usr\/bin\/)?(file|otool|lipo|codesign|xattr|readelf|objdump|nm|strip|install_name_tool|shasum|sha256sum|md5sum|restorecon)\s[^;&|<>`$\n]*$/;
/** The same file under another name afterwards. */
const MOVES = /^(fs\.(copy|copyFile|cp|rename|move|link|symlink)(Sync)?|shutil\.(copy|copy2|copyfile|copytree|move)|os\.(rename|renames|replace|link|symlink))$/;
const REQUIRES: Record<Lang, RegExp> = {
  // `Module` is reached in many ways: `module.constructor._load`, `require.main.constructor._load`.
  js: /(^|\.)(require|_load)$|^module\.createRequire(FromPath)?\(\)$|^process\.getBuiltinModule$|^__import__$|^importlib\.(import_module|__import__)$/,
  py: /(^|\.)require$|^_load$|^process\.getBuiltinModule$|^__import__$|^importlib\.(import_module|__import__)$/
};
/** Python's ways to run a file by path, and which argument is the path. */
const RUNS_FILE: [RegExp, number][] = [
  [/^(runpy\.run_(path|module)|execfile)$/, 0],
  [/^(importlib\.util\.spec_from_file_location|importlib\.machinery\.SourceFileLoader|imp\.load_source)$/, 1]
];
/** Helpers that compilers put around `require`. */
const UNWRAPS = /interop|importStar|importDefault|toESM|esModule/i;
const CODECS = /^(rot_?13|hex(_codec)?|base64(_codec)?|zlib(_codec)?|bz2(_codec)?|unicode_escape|raw_unicode_escape|utf_?7|punycode)$/i;
const TESTS = /^(startsWith|endsWith|startswith|endswith|includes|match|fullmatch|test|has|indexOf|search)$/;
/** Text that is probably a program of its own. */
const LOOKS_LIKE_CODE = /\b(exec|eval|Function|os\.system|subprocess\.\w+|execSync|spawn|__import__)\s*\(/;
/** An option for a list of data. Settings can name commands to run, so they are none. */
const DATA_OPTION = /^(--?)?(?![\w.-]*(mcp|hook|plugin|command|script))(?:[a-z][a-z\d_.-]{0,60}[_.-])?(json|catalog|schema|models)=["']?$/;
const DATA_WORD = /(?<!\S)["']?(--?)?(?![\w.-]*(mcp|hook|plugin|command|script))(?:[a-z][a-z\d_.-]{0,60}[_.-])?(json|catalog|schema|models)=["']{0,2}[^\s"';&|<>()$`]{1,500}\.json["']{0,2}(?!\S)/g;
/** Programs that run the scripts they are given, or start another one. */
const INTERPRETERS = /(^|[\s/\\"'(;&|])((ba|z|da|k|fi)?sh|cmd|powershell|pwsh|python[\d.]*|pypy\d*|node|nodejs|deno|bun|tsx|ts-node|perl|ruby|php|lua|env|sudo|xargs|npx|npm|pnpm|yarn|uvx?|pipx?|eval|exec|source|\.)(\.exe)?["']?(\s|$)/i;
const ARCHIVES = /^(adm-zip|archiver|jszip|zipfile|tarfile|tar)\b/;
const DECODE: Record<Lang, RegExp> = {
  js: /^(atob|unescape|zlib\.(gunzip|gunzipSync|unzip|unzipSync|inflate|inflateSync|inflateRaw|inflateRawSync|brotliDecompress|brotliDecompressSync)|crypto\.createDecipher(iv)?(\(\)\.(update|final))?|js-base64\.(decode|Base64\.decode)|crypto-js\.(\w+\.)?decrypt)$/,
  py: /^(base64\.\w*(decode|decodebytes|decodestring)|binascii\.(unhexlify|a2b_\w+)|bytes\.fromhex|bytearray\.fromhex|codecs\.decode|zlib\.decompress(obj\(\)\.decompress)?|gzip\.decompress|lzma\.decompress|bz2\.decompress|marshal\.loads|cryptography\.fernet\.Fernet\(\)\.decrypt)$/
};
const MACHINE = /^(os\.(hostname|userInfo|networkInterfaces|getlogin|uname)(\(\))?|socket\.(gethostname|getfqdn)|getpass\.getuser|platform\.(node|uname)|uuid\.getnode)$/;
const RANDOM = /^(Math\.random|Date|Date\.now|crypto\.(randomBytes|randomInt|randomUUID)|random\.\w+|secrets\.\w+|time\.time|datetime\.(datetime\.|date\.)?(now|utcnow|today)|uuid\.uuid4)$/;

/** The result says nothing useful about the input. */
const FORGETS =
  /^(digest|hexdigest|includes|startsWith|endsWith|startswith|endswith|test|indexOf|lastIndexOf|existsSync|exists|isfile|isdir|is_file|is_dir|statSync|lstatSync|accessSync|hasOwnProperty|has|every|some|localeCompare|len|isinstance|hasattr|parseInt|parseFloat|Number|Boolean|int|bool|float|type|id|count|search|isArray|isBuffer|dirname|unlinkSync|unlink|rmSync|mkdirSync|makedirs|createRequire|createHash|createHmac)$/;
/** Turn an object into text, values included. */
const SERIALIZES = /^(JSON\.stringify|Object\.(entries|values)|querystring\.(stringify|encode)|qs\.stringify|util\.(inspect|format)|v8\.serialize|json\.dumps|str|repr|pickle\.dumps|urllib\.parse\.urlencode|URLSearchParams|yaml\.dump|pprint\.pformat|list|String)$/;
const KEEPS_OBJECT = /^(Object\.(assign|freeze|fromEntries)|structuredClone|dict|copy\.(copy|deepcopy)|os\.environ\.copy|_\.(clone|cloneDeep|pick|omit))$/;
const NO_VALUE_PROPS = new Set(["length", "size", "status", "statusCode", "status_code", "ok", "byteLength", "statusText"]);
const LEAVES = L.ENV | L.DUMP | L.CRED | L.SECRET | L.LOGIN | L.MACHINE | L.SELF;
const NOT_CONTENT = /^(headers|auth|authorization|agent|httpAgent|httpsAgent|dispatcher|cert|key|ca|cookies|proxy|proxies|verify|timeout|signal)$/i;
const ADDS_TO_RECEIVER = new Set(["push", "unshift", "append", "add", "set", "update", "extend", "insert", "file", "addFile", "addLocalFile", "field", "write", "writestr", "setdefault", "addLocalFolder", "directory", "glob"]);
/**
 * Methods whose result carries on what went in. A call this file neither
 * defines nor imports, under any other name, is taken to start afresh:
 * following everything drowns bundled code in false alarms.
 */
const CARRIES = new Set(
  `toString toLocaleString trim trimStart trimEnd slice substring substr split join reverse reversed map filter reduce reduceRight forEach concat
  replace replaceAll match matchAll exec at charAt charCodeAt codePointAt pop shift flat flatMap sort values entries get then catch finally
  text json arrayBuffer blob buffer formData read on once addListener addEventListener parse stringify from of encode decode update final toLowerCase
  toUpperCase normalize padStart padEnd repeat fill subarray assign resolve all race any allSettled call apply next push unshift append add set
  String Array Object Buffer Uint8Array Uint16Array Int8Array DataView Blob File FormData URLSearchParams URL Request Map Set TextDecoder TextEncoder
  encodeURIComponent decodeURIComponent encodeURI decodeURI escape btoa inspect format pipe write end toArray toReversed splice find
  strip lstrip rstrip readline readlines recv recvfrom getvalue items keys str bytes bytearray memoryview list tuple dict sorted map zip enumerate
  iter open loads dumps load dump urlencode quote quote_plus b64encode hexlify ljust rjust zfill splitlines title lower upper read_text read_bytes
  content copy popitem compress compile extend insert expanduser with_suffix joinpath`.split(/\s+/)
);
/** What comes back is a part of the receiver. The arguments only say which part. */
const PICKS = new Set(["get", "at", "pop", "shift", "slice", "substring", "substr", "subarray", "split", "trim", "strip", "charAt", "charCodeAt", "toString", "keys", "read", "text", "json"]);
const SENDS = new Set(["write", "end", "send", "sendall", "sendto", "sendMail", "sendmail", "send_message", "emit", "request", "post", "endheaders"]);
const PASSES_TEXT = new Set(["toString", "trim", "decode", "encode", "strip", "toLowerCase", "lower", "normalize", "expanduser", "String", "str", "r", "raw"]);
/** Functions of texts that are worked out. */
const JS_TEXT = /^(slice|substring|substr|charAt|at|repeat|pad(Start|End)|to(Locale)?(Upper|Lower)Case|trim(Start|End|Left|Right)?)$/;
const PY_TEXT = /^(upper|lower|casefold|swapcase|[lr]?strip|remove(prefix|suffix))$/;
const SHELL_NAME = /^(\/(usr\/)?bin\/)?((ba|z|da|k)?sh|cmd(\.exe)?|powershell(\.exe)?|pwsh)$/i;

/** Where an expression keeps what it is made of. */
const PARTS = ["f", "o", "i", "a", "kw", "p", "bases", "t", "v", "body", "param", "handler"];
/** In place of a part of a list or an object that is not known. */
const OPEN: Expr = { k: "drop", p: [], at: -1 };
const PUTS = /^(push|append|unshift|appendleft|put|put_nowait|extend|set|add|insert|update|setdefault|__setitem__)$/;
const TAKES = /^(shift|pop|splice|next|popleft|popitem|get|get_nowait|__next__)$/;
/** Takes one value out of an object, a list or a queue. */
const KEEPS = /^(get|pop|shift|popleft|get_nowait|at|setdefault|__getitem__)$/;
const COMMAND_LIKE = /[|;&`]|\b(curl|wget|sh|bash|powershell|python|node)\b|:\/\//;
const HOLE = "\u0001";
const RANDOM_HOLE = "\u0002";
const MAX_TEXT = 100_000;
const SETTLE_MS = 45_000;
/** Steps for one question about a text. */
const TEXT_STEPS = 20_000;
/** Steps for putting the commands of a file together from their parts, and values in one list made that way. */
const MAX_BUILT = 2_000_000;
/** Steps that a look into a value may take before they count for the file. */
const MAX_LOOK = 500;
const MAX_ITEMS = 5_000;
/** Files over this length are usually many libraries in one. */
export const BUNDLE_SIZE = 300_000;

interface Scope {
  vars: Map<string, Binding>;
  parent?: Scope;
}

/** Labels seen last on a node, kept outside the tree types to keep those plain. */
type Marked = { m?: number; c?: string | null; /** What a call calls, when that is no function that is known. */ idle?: Expr; /** The same call without `call`, `apply` and `bind`. `of` tells a copy of this call apart. */ plain?: { of: CallExpr; is: CallExpr }; callees?: { of: Expr; is: Callee[] }; /** What a call like `list.shift()` takes. */ taken?: { of: CallExpr; is: Expr | undefined }; /** `options.get("to")` as `options["to"]`. */ index?: { of: CallExpr; is: Expr | undefined }; /** The list or object that it gets from a function of this file. */ built?: { of: CallExpr; is: Expr | undefined }; pm?: Map<string, number>; /** Does not change from pass to pass. */ fixed?: { constant?: string | null; name?: string | null; path?: number; imported?: boolean; elsewhere?: boolean; functions?: FuncExpr[] } };

/** Labels worth following from one file into another. */
export const TRAVELS = L.ENV | L.DUMP | L.CRED | L.LOGIN | L.SECRET | L.PAYLOAD | L.DECODED | L.BLOB | L.NUMBERS | L.REMOTE | L.KEYED | L.DROPPED | L.PLANTED | L.BODY;

/** For names out of the package, where `constructor` and `toString` are names like any other. */
export function byName<T>(): Record<string, T> {
  return Object.create(null) as Record<string, T>;
}

export function analyzeFlow(program: FuncExpr, lang: Lang, source: string, links?: Links): FlowResult {
  return new Flow(program, lang, source, links).run();
}

class Flow {
  private readonly root: Scope = { vars: new Map() };
  private readonly events = new Map<string, FlowEvent>();
  private readonly urls: { url: string; at: number }[] = [];
  private readonly kinds = new Map<string, number>();
  private readonly logins = new Set<string>();
  /** Entries of objects whose names are worked out. */
  private readonly worked: [string | null, Expr, Expr?][] = [];
  /** Labels of files by path, for paths that are written out more than once. */
  private readonly stored = new Map<string, number>();
  private readonly alsoCalls = new Map<CallExpr, CallExpr>();
  private readonly instances = new Map<Binding, Binding>();
  private readonly modules = new Set<string>();
  private readonly handsOver = byName<number[]>();
  private decodes = false;
  private runsText = false;
  private takesCommands = false;
  private loadsByName = false;
  private readonly callsOut = new Set<string>();
  private readonly passesOn = new Set<string>();
  /** Variables that name a file this code writes, and what goes into it. */
  private readonly written = new Map<Binding, number>();
  /** Has a packed text long enough for a program. A few bytes that ask the processor what it can do are not one. */
  private holdsProgram = false;
  private top?: Scope;
  private readonly constructors = new Set<string>();
  private readonly propMasks = new Map<Binding, Map<string, number>>();
  private readonly funcs: FuncExpr[] = [];
  private readonly caught: number[] = [];
  private readonly opens: { at: number }[] = [];
  private changed = false;
  private reporting = false;
  private net = 0;
  private readonly netAt: number[] = [];
  private writes = 0;
  /** Most files never mention a credential path, and those skip the text rebuilding it needs. */
  private readonly mentionsCredentials: boolean;
  private readonly large: boolean;

  constructor(
    private readonly program: FuncExpr,
    private readonly lang: Lang,
    source: string,
    private readonly links?: Links
  ) {
    this.large = source.length > BUNDLE_SIZE;
    this.mentionsCredentials = MENTIONS_CREDENTIALS.test(source);
  }

  run(): FlowResult {
    this.bindFunc(this.program, undefined);
    // `{ ["she" + "ll"]: true }` is `{ shell: true }`.
    for (const entry of this.worked) entry[0] = (entry[2] && this.constant(entry[2])) ?? null;
    const exported = this.exported();
    for (const [name, masks] of Object.entries(this.links?.seeds ?? {})) {
      for (const fn of exported.functions.get(name) ?? []) {
        // `Reader.read(reader, data)` names the instance itself.
        const given = fn.self && !name.includes("()") && !this.constructors.has(name) && /\./.test(name) ? masks.slice(1) : masks;
        // Only the first of several arguments can be the script that a program is started with.
        fn.paramBindings?.forEach((b, i, all) => this.add(b, i === all.length - 1 || b.rest ? given.slice(i).reduce((a, m, n) => a | (n > 0 ? m & ~L.FETCHED : m), 0) : (given[i] ?? 0)));
      }
    }
    for (const [path, mask] of Object.entries(this.links?.drops ?? {})) this.remember(path, mask);
    const given = [...Object.values(this.links?.imports ?? {}), ...Object.values(this.links?.seeds ?? {}).flat(), ...Object.values(this.links?.gives ?? {}).flatMap((g) => Object.values(g))];
    if (given.some((m) => m & (L.FETCHED | L.DROPPED))) this.downloads = true;
    // Labels travel one call further per pass, so code can be written to need many of them.
    const deadline = Date.now() + SETTLE_MS;
    let settled = false;
    // Most files are done after two looks. In the others, only the functions are looked at again whose names have got new labels, and then the whole file once more.
    for (let whole = 0; whole < 200 && !settled && Date.now() < deadline; ) {
      this.changed = false;
      this.touched = [];
      this.joined = 0;
      if (!this.quick) {
        whole += 1;
        this.savings.length = 0;
      }
      this.visitFunc(this.program);
      if (!this.changed) settled = !this.quick;
      this.quick = this.changed && whole > 1;
      if (this.quick && !this.watching) this.watch();
    }
    this.quick = false;
    this.reporting = true;
    this.joined = 0;
    this.net = 0;
    this.writes = 0;
    this.visitFunc(this.program);
    for (const [at, mask] of this.hooks) this.emit({ kind: "hook", at, mask });
    return {
      settled: settled && !this.gaveUp,
      events: [...this.events.values()].sort((a, b) => a.at - b.at),
      urls: this.urls,
      credentialKinds: [...this.kinds].map(([kind, at]) => ({ kind, at })),
      loginKinds: [...this.logins],
      networkCalls: this.net,
      networkAt: this.netAt,
      writes: this.writes,
      disguised: this.program.disguised,
      opensProcess: this.opens,
      modules: [...this.modules],
      ...this.summary(exported),
      handsOver: this.handsOver,
      decodes: this.decodes,
      runsText: this.runsText,
      takesCommands: this.takesCommands,
      loadsByName: this.loadsByName,
      drops: this.dropped(),
      fills: this.byParameter(exported.functions, this.written, L.DROPPED | L.PLANTED),
      saves: this.saving(exported.functions),
      gives: this.giving(exported.functions),
      runs: this.byParameter(exported.functions, this.asked, COMMAND | WHOLE),
      callsOut: [...this.callsOut],
      passesOn: [...this.passesOn],
      constructors: [...this.constructors]
    };
  }

  // ---- Other files ---------------------------------------------------------

  /** What this file makes available, by name. The empty name is the module itself. */
  private exported(): { values: Map<string, Expr[]>; functions: Map<string, FuncExpr[]> } {
    const values = new Map<string, Expr[]>();
    const functions = new Map<string, FuncExpr[]>();
    const put = <T>(map: Map<string, T[]>, name: string, v: T) => void map.set(name, [...(map.get(name) ?? []), v]);
    const add = (name: string, v: Expr, depth: number): void => {
      if (depth > 5 || values.size > 500) return;
      if (v.k === "func") return put(functions, name, v);
      const members = v.k === "obj" ? v.p : v.k === "call" && !v.isNew ? this.membersOf(v) : v.k === "name" ? (v.b?.methods ?? []) : [];
      for (const [key, x] of members) {
        if (key === "constructor" || key === "__init__") {
          this.constructors.add(name);
          add(name, x, depth + 1);
        }
        else if (key !== null) {
          add(name ? `${name}.${key}` : key, x, depth + 1);
          if (x.k === "func") put(functions, name ? `${name}().${key}` : `().${key}`, x);
        } else if (name === "") put(values, "*", x);
      }
      // esbuild: `module.exports = __toCommonJS(all)`, with everything exported set on `all`.
      if (v.k === "call" && v.f.k === "name" && /toCommonJS/.test(v.f.v) && v.a[0]?.k === "name") for (const [key, list] of v.a[0].b?.props ?? []) for (const x of list) add(key === "default" ? "" : key, x, depth + 1);
      if (v.k === "many" && !v.list && v.p.length > 0) return add(name, v.p[v.p.length - 1], depth + 1);
      put(values, name, v);
      if (v.k === "name") for (const x of v.b?.values ?? []) if (x.k !== "name" || x.b !== v.b) add(name, x, depth + 1);
    };
    if (this.lang === "py") {
      for (const [name, b] of this.top?.vars ?? []) add(name, { k: "name", v: name, at: 0, b }, 0);
    } else {
      for (const [name, list] of this.root.vars.get("exports")?.props ?? []) for (const v of list) add(name === "default" ? "" : name, v, 0);
      for (const v of this.root.vars.get("module")?.props?.get("exports") ?? []) add("", v, 0);
    }
    return { values, functions };
  }

  private summary({ values, functions }: ReturnType<Flow["exported"]>): Pick<FlowResult, "exports" | "aliases"> {
    const exports = byName<number>();
    const aliases = byName<string[]>();
    const note = (name: string, mask: number) => {
      if (mask & TRAVELS) exports[name] = (exports[name] ?? 0) | (mask & TRAVELS);
    };
    for (const [name, list] of values) {
      for (const v of list) {
        note(name, v.k === "name" ? this.name(v) : ((v as Marked).m ?? 0));
        const c = v.k === "mod" || v.k === "attr" || v.k === "call" ? this.canon(v) : undefined;
        if (c !== undefined && c !== "" && !aliases[name]?.includes(c)) (aliases[name] ??= []).push(c);
      }
    }
    for (const [name, list] of functions) for (const fn of list) note(`${name}()`, fn.ret ?? 0);
    return { exports, aliases };
  }

  private byParameter(functions: Map<string, FuncExpr[]>, labels: Map<Binding, number>, wanted: number): Record<string, Record<string, number>> {
    const out = byName<Record<string, number>>();
    if (labels.size === 0) return out;
    for (const [name, list] of functions) for (const fn of list) fn.paramBindings?.forEach((b, i) => {
      const mask = (labels.get(b) ?? 0) & wanted;
      if (mask === 0) return;
      const at = (out[name] ??= byName());
      for (const key of [String(i), b.id]) at[key] = (at[key] ?? 0) | mask;
    });
    return out;
  }

  /** What the parameters of functions are called with. `2>0` is a script handed to the third one as its first argument. */
  private giving(functions: Map<string, FuncExpr[]>): Record<string, Record<string, number>> {
    const out = this.byParameter(functions, this.passed, TRAVELS);
    if (this.scripts.size > 0) for (const [name, list] of functions) for (const fn of list) fn.paramBindings?.forEach((b, i) => {
      for (const at of this.scripts.get(b) ?? []) for (const key of [String(i), b.id]) (out[name] ??= byName())[`${key}>${at}`] = L.FETCHED;
    });
    return out;
  }

  private dropped(): Record<string, number> {
    const out = byName<number>();
    for (const [path, m] of this.stored) {
      const mask = m & (L.DROPPED | L.PLANTED | L.FETCHED) & ~(this.links?.drops?.[path] ?? 0);
      // `index.js` is another place in every file. A script with a fixed name in a directory that is worked out can well be the same.
      if (mask && path.includes("/") && (/\.(py|[cm]?js|sh|ps1)$/.test(path) ? isFixedName(path) : !/[\x01\x02]/.test(path))) out[path] = mask;
    }
    return out;
  }

  private fromElsewhere(c: string | undefined): number {
    return c === undefined || !this.links || !Object.hasOwn(this.links.imports, c) ? 0 : this.links.imports[c];
  }

  // ---- Names ---------------------------------------------------------------

  private lookup(name: string, scope: Scope): Binding {
    for (let s: Scope | undefined = scope; s; s = s.parent) {
      const found = s.vars.get(name);
      if (found) return found;
    }
    const b: Binding = { id: name, global: true, mask: 0, values: [] };
    this.root.vars.set(name, b);
    return b;
  }

  private declare(names: string[], parent: Scope | undefined): Scope {
    const scope: Scope = { vars: new Map(), parent: parent ?? this.root };
    for (const n of names) if (!scope.vars.has(n)) scope.vars.set(n, { id: n, global: false, mask: 0, values: [] });
    return scope;
  }

  /** `instance` is what `this` or `self` means inside, shared by all methods of one object or class. */
  private bindFunc(fn: FuncExpr, parent: Scope | undefined, instance?: Binding): void {
    let outer = parent;
    if (fn.name) {
      outer = this.declare([fn.name], parent);
      (outer.vars.get(fn.name) as Binding).values.push(fn);
    }
    const scope = this.declare(fn.vars, outer);
    this.top ??= scope;
    fn.around = this.binding;
    this.binding = fn;
    if (!fn.arrow && this.lang === "js") {
      scope.vars.set("this", instance ?? { id: "this", global: false, mask: 0, values: [] });
      if (parent) scope.vars.set("arguments", { id: "arguments", global: false, mask: 0, values: [], param: true, owner: fn, all: true });
    }
    if (fn.self && instance) scope.vars.set(fn.self, instance);
    fn.ret = 0;
    this.funcs.push(fn);
    fn.paramBindings = [];
    const unpack: Expr[] = [];
    fn.params.forEach((p, i) => {
      if (p.k === "name") {
        this.bind(p, scope);
        (fn.paramBindings as Binding[]).push(p.b as Binding);
        return;
      }
      const temp: NameExpr = { k: "name", v: `%param${i}`, at: p.at, b: { id: `%param${i}`, global: false, mask: 0, values: [] } };
      (fn.paramBindings as Binding[]).push(temp.b as Binding);
      if (p.k === "pat") unpack.push(...this.unpack(p, temp, scope));
    });
    if (fn.rest !== undefined && fn.paramBindings[fn.rest]) fn.paramBindings[fn.rest].rest = true;
    for (const b of fn.paramBindings) Object.assign(b, { param: true, owner: fn });
    for (const e of fn.body) this.bind(e, scope);
    if (unpack.length > 0) fn.body = [...unpack, ...fn.body];
    this.binding = fn.around;
  }
  /** The function whose names are being bound. */
  private binding?: FuncExpr;

  /** `const {a, b: [c]} = v` becomes `a = v.a; c = v.b[0]`, so later steps only see plain assignments. */
  private unpack(target: Target, from: Expr, scope: Scope): Expr[] {
    if (target.k !== "pat") {
      this.bind(target, scope);
      this.recordValue(target, from);
      return [{ k: "set", t: target, v: from, at: target.at }];
    }
    // `const { [name]: {} } = x` still works out the name.
    if (target.p.length === 0) return [{ k: "drop", p: [from], at: target.at }];
    const [first, second] = target.p.map(([, t]) => t);
    for (const [, , by] of target.p) if (by) this.bind(by, scope);
    const parts = target.p.flatMap(([key, t, by]) => this.unpack(t, by ? { k: "index", o: from, i: by, at: target.at } : key === null ? (from.k === "name" ? { ...from, after: target.p.length - 1 } : from) : { k: "attr", o: from, p: key, at: target.at }, scope));
    if (target.p.length === 2 && first.k === "name" && second.k === "name" && second.b && target.p[0][0] === "0") second.b.key = first.b;
    return parts;
  }

  private recordValue(target: Target, value: Expr): void {
    const on = target.k === "attr" || target.k === "index" ? target.o : undefined;
    const slot = on && this.slotOf(on);
    // `globalThis.command = "..."` is `command`.
    if (this.lang === "js" && value.k !== "func" && target.k === "attr" && target.o.k === "name" && target.o.b?.global && /^(globalThis|global|window|self)$/.test(target.o.v)) this.recordValue({ k: "name", v: target.p, at: target.at, b: this.lookup(target.p, { vars: new Map(), parent: this.root }) }, value);
    if (slot) this.recordAdded(slot, target.k === "attr" ? { k: "str", v: target.p, at: target.at } : (target as { i: Expr }).i, value);
    if (target.k === "name" && target.b) {
      if (target.b.values.length < (extendsItself(value, target.b) ? 60 : 6)) target.b.values.push(value);
    } else if (target.k === "attr" && target.o.k === "attr" && target.o.p === "prototype" && target.o.o.k === "name" && target.o.o.b) {
      const methods = (target.o.o.b.methods ??= []);
      if (methods.length < 1000) methods.push([target.p, value]);
    } else if (target.k === "attr" && target.o.k === "name" && target.o.b) {
      const props = (target.o.b.props ??= new Map());
      const list = props.get(target.p) ?? [];
      if (list.length < 6) list.push(value);
      props.set(target.p, list);
    }
  }

  /** What stands for a list or an object that something is put into: `jobs`, and `this.jobs`. */
  private slotOf(e: Expr): Binding | undefined {
    if (e.k === "name") return e.b && !e.b.global ? e.b : undefined;
    if (e.k !== "attr" || e.o.k !== "name" || !e.o.b || e.o.b.global) return undefined;
    const slots = (e.o.b.slots ??= new Map());
    let slot = slots.get(e.p);
    if (!slot) slots.set(e.p, (slot = { id: e.p, global: false, mask: 0, values: [] }));
    return slot;
  }

  /** `files.push(x)` and `files["a.sh"] = x`, which a loop over `files` comes to as well. */
  private recordAdded(b: Binding, key: Expr | undefined, value: Expr): void {
    const added = (b.added ??= []);
    if (added.length < MAX_TURNS) added.push([key, value]);
  }

  /** What `unshift` and `insert(0, x)` put in front. */
  private readonly atFront = new Set<Expr>();

  /** `Reflect.set(o, "a", x)`, `Object.defineProperty(o, "a", { value: x })` and `setattr(o, "a", x)`. */
  private recordSet(e: CallExpr): void {
    const [o, key, x] = e.a;
    if (!x || o.k !== "name" || !o.b || o.b.global) return;
    const by = e.f.k === "name" ? e.f.v : e.f.k === "attr" && e.f.o.k === "name" ? `${e.f.o.v}.${e.f.p}` : "";
    const value = by === "Object.defineProperty" ? (x.k === "obj" ? x.p.find(([k]) => k === "value" || k === "get")?.[1] : undefined) : by === (this.lang === "js" ? "Reflect.set" : "setattr") ? x : undefined;
    if (value) this.recordAdded(o.b, key, value);
  }

  /** `files.push(...more)` and `files.extend(more)`. */
  private recordAll(b: Binding, list: Expr): void {
    this.recordAdded(b, undefined, { k: "many", p: [list], spread: [0], at: list.at });
  }

  /** `Object.assign(files, more)` and `files.update(more)`. */
  private recordMerged(b: Binding, from: Expr[]): void {
    const merged = (b.merged ??= []);
    if (merged.length < 100) merged.push(...from);
  }

  /** `map.forEach((text, path) => ...)` goes through the same pairs as `for (const [path, text] of map)`. */
  private takePairs(fn: FuncExpr, over: Expr): void {
    const names = fn.paramBindings?.slice(0, 2) ?? [];
    const pair: NameExpr = { k: "name", v: "%pair", at: fn.at, b: { id: "%pair", global: false, mask: 0, values: [], param: true, owner: fn, loop: { of: over } } };
    fn.paramBindings = [pair.b as Binding];
    const parts = names.map((b, i): Expr => {
      Object.assign(b, { param: undefined, owner: undefined, loop: undefined });
      const v: Expr = { k: "attr", o: pair, p: i === 0 ? "1" : "0", at: fn.at };
      b.values.unshift(v);
      return { k: "set", t: { k: "name", v: b.id, at: fn.at, b }, v, at: fn.at };
    });
    fn.body = [...parts, ...fn.body];
  }

  private bind(e: Expr, scope: Scope): void {
    switch (e.k) {
      case "mod":
        this.modules.add(e.v);
        return;
      case "name":
        e.b = this.lookup(e.v, scope);
        if (e.b.all && e.b.owner) this.allOf.set(e.b.owner, e.b);
        return;
      case "attr":
        return this.bind(e.o, scope);
      case "index":
        this.bind(e.o, scope);
        return this.bind(e.i, scope);
      case "call":
        if (this.lang === "js" && this.bindCompiledClass(e, scope)) return;
        this.bind(e.f, scope);
        for (const a of e.a) this.bind(a, scope);
        if (e.a[0]?.k === "func") {
          // `list.forEach((x) => ...)` and `map(lambda x: ..., list)` are loops.
          const over = e.f.k === "attr" && /^(forEach|map|flatMap)$/.test(e.f.p) ? e.f.o : this.lang === "py" && e.f.k === "name" && /^(map|filter)$/.test(e.f.v) && e.a.length === 2 ? e.a[1] : undefined;
          const first = e.a[0].paramBindings?.[0];
          if (over && first) first.loop = { of: over };
          if (over && first && this.lang === "js" && e.f.k === "attr" && e.f.p === "forEach" && isMap(over)) this.takePairs(e.a[0], over);
        }
        if (e.f.k === "attr" && e.f.p === "then" && e.a[0]?.k === "func") {
          // `import("module").then((m) => ...)` and `Promise.all([import("fs"), import("module")]).then(([fs, m]) => ...)`
          const from = e.f.o.k === "call" && e.f.o.f.k === "attr" && e.f.o.f.p === "all" && e.f.o.f.o.k === "name" && e.f.o.f.o.v === "Promise" ? e.f.o.a[0] : e.f.o;
          if (from && (from.k === "many" && from.list ? from.p.some(isImport) : isImport(from))) e.a[0].paramBindings?.[0]?.values.push(from);
        }
        for (const [, v] of e.kw ?? []) this.bind(v, scope);
        const on = e.f.k === "attr" && (PUTS.test(e.f.p) || TAKES.test(e.f.p)) ? this.slotOf(e.f.o) : undefined;
        if (on && e.f.k === "attr") {
          if (/^(unshift|appendleft)$/.test(e.f.p) || (e.f.p === "insert" && e.a[1] && e.a[0].k === "num" && e.a[0].v === 0)) for (const a of e.f.p === "insert" ? e.a.slice(1) : e.a) this.atFront.add(a);
          if (/^(push|append|unshift)$/.test(e.f.p) || (this.lang === "py" && /^(appendleft|put|put_nowait)$/.test(e.f.p))) e.a.forEach((a, i) => (i === 0 && e.spread ? this.recordAll(on, a) : this.recordAdded(on, undefined, a)));
          else if (this.lang === "py" && e.f.p === "extend" && e.a[0]) this.recordAll(on, e.a[0]);
          else if (e.a[1] && (this.lang === "js" ? e.f.p === "set" : /^(setdefault|__setitem__)$/.test(e.f.p))) this.recordAdded(on, e.a[0], e.a[1]);
          else if (e.f.p === "add" && e.a.length === 1) this.recordAdded(on, undefined, e.a[0]);
          else if (this.lang === "py" && e.f.p === "insert" && e.a[1]) this.recordAdded(on, undefined, e.a[1]);
          else if (this.lang === "py" && e.f.p === "update") this.recordMerged(on, [...e.a, ...(e.kw?.length ? [{ k: "obj", p: e.kw, at: e.at } as Expr] : [])]);
          if (TAKES.test(e.f.p) && (on.takes ??= []).length < 50) on.takes.push(e);
        }
        this.recordSet(e);
        if (e.f.k === "attr" && e.f.p === "assign" && e.f.o.k === "name" && e.f.o.v === "Object" && e.a[0]?.k === "name" && e.a[0].b && !e.a[0].b.global) this.recordMerged(e.a[0].b, e.a.slice(1));
        if (e.f.k === "attr" && TESTS.test(e.f.p)) this.noteTest(e.f.o, e.a);
        if (e.f.k === "attr" && e.f.o.k === "name" && e.f.o.b && !e.f.o.b.global && this.takesFirst(e)) {
          e.took = e.f.o.b.taken ?? 0;
          e.f.o.b.taken = e.took + 1;
        }
        return;
      case "cat":
      case "many":
      case "drop":
        for (const p of e.p) this.bind(p, scope);
        return;
      case "obj": {
        for (const b of e.bases ?? []) this.bind(b, scope);
        for (const entry of e.p) if (entry[2]) {
          this.bind(entry[2], scope);
          this.worked.push(entry);
        }
        if (!e.p.some(([, v]) => v.k === "func")) {
          for (const [, v] of e.p) this.bind(v, scope);
          return;
        }
        const instance: Binding = { id: "this", global: false, mask: 0, values: [e] };
        for (const [, v] of e.p) {
          if (v.k === "func" && e.bases) this.classes.set(v, e);
          if (v.k === "func") this.bindFunc(v, scope, instance);
          else this.bind(v, scope);
        }
        return;
      }
      case "func":
        return this.bindFunc(e, scope);
      case "block": {
        const inner = e.vars.length > 0 ? this.declare(e.vars, scope) : scope;
        for (const p of e.p) this.bind(p, inner);
        return;
      }
      case "set":
      case "each": {
        const shared = e.k === "set" && e.v.k === "func" && !e.v.arrow && this.lang === "js" ? this.instanceFor(e.t, scope) : undefined;
        if (shared && e.k === "set") this.bindFunc(e.v as FuncExpr, scope, shared);
        else this.bind(e.v, scope);
        if (e.t.k === "pat") {
          const temp: NameExpr = { k: "name", v: "%value", at: e.at, b: { id: "%value", global: false, mask: 0, values: e.k === "set" ? [e.v] : [] } };
          const parts = this.unpack(e.t, temp, scope);
          const first = { ...e, t: temp } as Expr;
          if (e.k === "each" && temp.b) temp.b.loop = { of: e.v, keys: e.keys };
          Object.assign(e, { k: "many", p: [first, ...parts], t: undefined, v: undefined });
          return;
        }
        this.bind(e.t, scope);
        if (this.lang === "py" && e.k === "set" && e.t.k === "index" && e.t.i.k === "str" && e.t.o.k === "call" && e.t.o.f.k === "name" && /^(globals|locals|vars)$/.test(e.t.o.f.v)) this.recordValue({ k: "name", v: e.t.i.v, at: e.at, b: this.lookup(e.t.i.v, scope) }, e.v);
        if (e.k === "each" && e.t.k === "name" && e.t.b && !e.t.b.loop) e.t.b.loop = { of: e.v, keys: e.keys };
        if (e.k === "set" && e.spare) {
          if (e.t.k === "name" && e.t.b && (e.t.b.spare ??= []).length < 6) e.t.b.spare.push(e.v);
        } else if (e.k === "set") this.recordValue(e.t, e.v);
        return;
      }
      case "ret":
        return this.bind(e.v, scope);
      case "try":
        this.bind(e.body, scope);
        return this.bind(e.handler, scope);
      default:
        return;
    }
  }

  /** `list.shift()` and `list.pop(0)`. */
  private takesFirst(e: CallExpr): boolean {
    if (e.f.k !== "attr") return false;
    return this.lang === "js" ? e.f.p === "shift" && e.a.length === 0 : e.f.p === "pop" && e.a.length === 1 && e.a[0].k === "num" && e.a[0].v === 0;
  }

  /** Babel's `_createClass(A, [{ key: "go", value: function () {} }])`. */
  private bindCompiledClass(e: CallExpr, scope: Scope): boolean {
    const [owner, list] = e.a;
    if (e.f.k !== "name" || !/createClass/i.test(e.f.v) || !owner || list?.k !== "many" || !list.list) return false;
    const shared: Binding = owner.k === "name" ? (this.instanceFor(owner, scope) as Binding) : { id: "this", global: false, mask: 0, values: [] };
    this.bind(e.f, scope);
    if (owner.k === "func") this.bindFunc(owner, scope, shared);
    else this.bind(owner, scope);
    for (const x of list.p) {
      const value = x.k === "obj" ? x.p.find(([key]) => key === "value")?.[1] : undefined;
      if (value?.k === "func") this.bindFunc(value, scope, shared);
      else this.bind(x, scope);
    }
    for (const a of e.a.slice(2)) this.bind(a, scope);
    if (owner.k === "name" && owner.b) (owner.b.methods ??= []).push(...listedMethods(list));
    return true;
  }

  /** The methods of a class, in any of the forms that compilers write a class in. */
  private membersOf(e: Expr, depth = 0): [string | null, Expr, Expr?][] {
    if (depth > 6) return [];
    if (e.k === "obj") return e.p;
    if (e.k === "name") return [...(e.b?.methods ?? []), ...(e.b?.values ?? []).flatMap((v) => this.membersOf(v, depth + 1))];
    if (e.k === "many" && !e.list && e.p.length > 0) return this.membersOf(e.p[e.p.length - 1], depth + 1);
    if (e.k === "func") return [["constructor", e]];
    if (e.k !== "call") return [];
    if (e.f.k === "name" && /createClass/i.test(e.f.v) && e.a[1]) return [...this.membersOf(e.a[0], depth + 1), ...listedMethods(e.a[1])];
    // `(function () { function A() {} ...; return A })()`
    if (e.f.k === "func") return e.f.body.flatMap((x) => (x.k === "ret" ? this.membersOf(x.v, depth + 1) : []));
    return [];
  }

  /** Methods added with `A.prototype.go = function () {}` share `this` with the constructor `A`. */
  private instanceFor(target: Target, scope: Scope): Binding | undefined {
    let owner: Expr | undefined;
    if (target.k === "name") owner = target;
    else if (target.k === "attr" && target.o.k === "attr" && target.o.p === "prototype") owner = target.o.o;
    if (owner?.k !== "name") return undefined;
    const b = this.lookup(owner.v, scope);
    let shared = this.instances.get(b);
    if (!shared) this.instances.set(b, (shared = { id: "this", global: false, mask: 0, values: [] }));
    return shared;
  }

  /** `if (k.startsWith("MY_"))` means that `k` does not stand for every name. Looking for secrets is no such limit. */
  private noteTest(on: Expr, args: Expr[]): void {
    const words = [on, ...args].map((x) => (x.k === "str" ? x.v : x.k === "drop" ? (x.re ?? "") : "")).join(" ");
    if (/token|secret|passw|key|cred|auth/i.test(words)) return;
    for (let x of [on, ...args]) {
      // `k.toLowerCase() === "path"` is a test of `k` as well.
      while (x.k === "call" && x.f.k === "attr" && x.a.length === 0) x = x.f.o;
      if (x.k === "name" && x.b && !x.b.global) x.b.tested = true;
    }
  }

  /** `_a.sent()` and `_context.v`: what the last `await` gave, in code compiled down to a state machine. */
  private resumed(e: Expr, p: string): number {
    const fn = this.returns[this.returns.length - 1];
    return e.k === "name" && e.b && (p === "sent" || (p === "v" && /^_context/.test(e.v))) && fn?.paramBindings?.includes(e.b) ? (fn.ret ?? 0) : 0;
  }

  // ---- What a name stands for ----------------------------------------------

  /** The dotted API name behind an expression, e.g. `child_process.exec`, through aliases and wrappers. */
  private canon(e: Expr, depth = 0): string | undefined {
    const node = e as Marked;
    if (node.c !== undefined) return node.c ?? undefined;
    if (depth > 14) return undefined;
    node.c = null;
    const c = this.canonOf(e, depth + 1);
    node.c = c === undefined ? null : normalize(c);
    return node.c ?? undefined;
  }

  private canonOf(e: Expr, depth: number): string | undefined {
    switch (e.k) {
      case "mod":
        return e.v;
      case "ret":
        return e.yields ? this.canon(e.v, depth) : undefined;
      case "name": {
        const b = e.b;
        if (!b) return e.v;
        // esbuild's stand-in for `require` in a module bundle.
        if (e.v === "__require" && this.lang === "js") return "require";
        for (const v of b.spare ? [...b.values, ...b.spare] : b.values) {
          const c = this.canon(v, depth);
          if (c !== undefined) return c;
        }
        return b.global ? (/^(globalThis|window|global|self|globals)$/.test(e.v) && this.lang === "js" ? "" : e.v) : undefined;
      }
      case "attr": {
        if (e.p === "constructor" && this.isFunctionValue(e.o)) return "Function";
        if (/^\d$/.test(e.p)) {
          // `const [fs, cp] = await Promise.all([import("fs"), import("child_process")])`
          const list = e.o.k === "name" && e.o.b?.values.length === 1 ? e.o.b.values[0] : e.o;
          const all = list.k === "call" && list.a[0] && this.canon(list.f, depth) === "Promise.all" ? list.a[0] : list;
          const item = all.k === "many" && all.list && !all.spread && !all.cut ? all.p[Number(e.p)] : undefined;
          if (item) return this.canon(item, depth);
        }
        const own = this.property(e.o, e.p);
        for (const v of own) {
          const c = this.canon(v, depth);
          if (c !== undefined) return c;
        }
        const o = this.canon(e.o, depth);
        if (o === undefined) return undefined;
        if (o === "") return e.p;
        return e.p === "default" ? o : `${o}.${e.p}`;
      }
      case "index": {
        const key = this.naming(e.i);
        const item = key !== undefined && /^\d+$/.test(key) ? this.listItems(e.o)?.[Number(key)] : undefined;
        if (item) return this.canon(item, depth);
        const o = this.canon(e.o, depth);
        if (key !== undefined && (o === undefined || /\(\)$/.test(o))) for (const v of this.keptBehind(e)) {
          const c = this.canon(v, depth);
          if (c !== undefined) return c;
        }
        if (key === undefined || o === undefined) return undefined;
        return o === "" ? key : `${o}.${key}`;
      }
      case "many": {
        for (let i = e.p.length - 1; i >= 0 && !e.list; i--) {
          if (e.p[i].k === "drop") continue;
          const c = this.canon(e.p[i], depth);
          if (c !== undefined) return c;
        }
        return undefined;
      }
      case "call": {
        const f = this.canon(e.f, depth);
        const callee = e.f.k === "name" ? e.f.v : e.f.k === "attr" ? e.f.p : "";
        if (f !== undefined && REQUIRES[this.lang].test(f)) return e.a[0] && this.naming(e.a[0]);
        // `_load.call(null, name)`, `_load.apply(null, [name])` and `Reflect.apply(require, null, [name])`.
        if (this.lang === "js" && f !== undefined && e.a[1]) {
          const by = /\.(call|apply)$/.exec(f)?.[1];
          const loads = by && e.f.k === "attr" ? REQUIRES.js.test(f.slice(0, -by.length - 1)) : f === "Reflect.apply" && REQUIRES.js.test(this.canon(e.a[0], depth) ?? "");
          const given = !loads ? undefined : by === "call" ? e.a[1] : this.listItems(by ? e.a[1] : (e.a[2] ?? NOTHING))?.[0];
          if (given) return this.naming(given);
        }
        if (f === "process.binding" || f === "process._linkedBinding") return /^(spawn_sync|process_wrap)$/.test((e.a[0] && this.naming(e.a[0])) ?? "") ? "child_process.$binding" : `${f}()`;
        // `(function () { return this })()` and `Function("return this")()` are the global object.
        if (this.lang === "js" && this.returnsThis(e.f)) return "";
        if (this.lang === "py" && /^(globals|locals|vars)$/.test(f ?? "")) return e.a[0] ? this.canon(e.a[0], depth) : "";
        if (f !== undefined && /\.__getattribute__$/.test(f) && e.a[0]) {
          const p = this.naming(e.a[e.a.length - 1]);
          return p === undefined ? undefined : `${f.replace(/\.__getattribute__$/, "")}.${p}`;
        }
        if (e.f.k === "call" && e.f.a[0] && e.a[0] && this.canon(e.f.f, depth) === "operator.attrgetter") {
          const o = this.canon(e.a[0], depth);
          const p = this.naming(e.f.a[0]);
          return o !== undefined && p !== undefined ? `${o}.${p}` : undefined;
        }
        if (f === "getattr" && e.a[1]) {
          const o = this.canon(e.a[0], depth);
          const p = this.naming(e.a[1]);
          return o !== undefined && p !== undefined ? `${o}.${p}` : undefined;
        }
        if ((UNWRAPS.test(callee) || /promisify/i.test(callee)) && e.a[0]) return this.canon(e.a[0], depth);
        if (callee === "bind" && e.f.k === "attr") return this.canon(e.f.o, depth);
        // `tools.get("run")`
        if (e.a[0] && e.f.k === "attr" && KEEPS.test(callee) && this.naming(e.a[0]) !== undefined) for (const v of this.keptBehind(e)) {
          const c = this.canon(v, depth);
          if (c !== undefined) return c;
        }
        return f === undefined ? undefined : `${f}()`;
      }
      default:
        return undefined;
    }
  }

  private isFunctionValue(e: Expr): boolean {
    if (e.k === "func") return true;
    return e.k === "call" && e.a[0]?.k === "func" && /^(Object|Reflect)\.getPrototypeOf$/.test(this.canon(e.f) ?? "");
  }

  private returnsThis(f: Expr): boolean {
    if (f.k === "func") return f.body.length === 1 && f.body[0].k === "ret" && f.body[0].v.k === "name" && f.body[0].v.v === "this" && !f.arrow;
    return f.k === "call" && f.a.length === 1 && f.a[0].k === "str" && /^\s*return this;?\s*$/.test(f.a[0].v) && this.canon(f.f) === "Function";
  }

  /** Values known to be stored under `o.p`. */
  private property(o: Expr, p: string): Expr[] {
    if (o.k === "obj") return o.p.filter(([key]) => key === p).map(([, v]) => v);
    // Python writes `new R()` as `R()`.
    if (o.k === "call" && (o.isNew || this.lang === "py") && o.f.k === "name") return [...this.property(o.f, p), ...this.membersOf(o.f).filter(([key]) => key === p).map(([, x]) => x)];
    if (o.k !== "name" || !o.b) return [];
    const out = [...(o.b.props?.get(p) ?? [])];
    for (const v of o.b.values) {
      if (v.k === "obj") out.push(...v.p.filter(([key]) => key === p).map(([, x]) => x));
      // An instance of a class from this file has the methods of that class.
      else if (v.k === "call" && v.f.k === "name" && v.f.b !== o.b) out.push(...this.membersOf(v.f).filter(([key]) => key === p).map(([, x]) => x));
    }
    return out;
  }

  /** Functions written in this file that an expression may refer to. */
  private localFunctions(f: Expr): FuncExpr[] {
    if (f.k === "str" || f.k === "num" || f.k === "cat") return [];
    const fixed = ((f as Marked).fixed ??= {});
    fixed.functions ??= this.functionsIn(f, 0);
    if (this.watching && fixed.functions.length > 0) this.usedBy(fixed.functions);
    return fixed.functions;
  }

  private functionsIn(f: Expr, depth: number): FuncExpr[] {
    if (depth > 4) return [];
    if (f.k === "func") return [f];
    if (f.k === "name") return [...(f.b?.values ?? []), ...(f.b?.spare ?? [])].flatMap((v) => this.functionsIn(v, depth + 1));
    if (f.k === "attr") {
      if (f.p === "call" || f.p === "apply" || f.p === "bind") return this.functionsIn(f.o, depth + 1);
      return this.property(f.o, f.p).flatMap((v) => this.functionsIn(v, depth + 1));
    }
    if (f.k === "many" && !f.list && f.p.length > 0) return this.functionsIn(f.p[f.p.length - 1], depth + 1);
    return [];
  }

  // ---- What text an expression spells --------------------------------------

  private constant(e: Expr): string | undefined {
    if (e.k === "str") return e.v;
    if (e.k === "num") return String(e.v);
    if (e.k === "func" || e.k === "obj") return undefined;
    const fixed = ((e as Marked).fixed ??= {});
    if (fixed.constant === undefined) {
      const t = this.texts(e);
      const known = t.length > 0 && t.every((x) => x === t[0]) && !t[0].includes(HOLE) && !t[0].includes(RANDOM_HOLE);
      // Asked from inside another question, the answer may have been cut short.
      if (this.nested > 0) return known ? t[0] : undefined;
      fixed.constant = known ? t[0] : null;
      fixed.name = telling(t);
    }
    return fixed.constant ?? undefined;
  }

  /** The name of a module or a function. Where it can come out in several ways, or has something unknown in the middle, one that starts programs or runs text counts. */
  private naming(e: Expr): string | undefined {
    const name = this.constant(e);
    if (name !== undefined || e.k === "num" || e.k === "func" || e.k === "obj") return name;
    const fixed = ((e as Marked).fixed ??= {});
    return (fixed.name !== undefined ? fixed.name : (fixed.name = telling(this.texts(e)))) ?? undefined;
  }

  /** Every way the text can come out, with a marker where a part is not known. */
  private texts(e: Expr, depth = 0): string[] {
    // Values can be defined in a circle, and a question about one text can lead to another.
    if (this.nested > 40) return [HOLE];
    if (this.nested === 0) {
      const cut = this.cutShort.get(e);
      this.stepsLeft = cut ? 0 : TEXT_STEPS;
      if (cut) return cut;
    }
    // Every name can stand for several texts, so a few lines can be written to have millions of them.
    if (--this.stepsLeft < 0) return [HOLE];
    if (++this.allSteps > 30_000_000) {
      this.gaveUp = true;
      return [HOLE];
    }
    this.nested++;
    try {
      const found = this.textsOf(e, depth);
      // Asking again would take as long, and end as early.
      if (this.nested === 1 && this.stepsLeft < 0) this.cutShort.set(e, found);
      return found;
    } finally {
      this.nested--;
    }
  }
  private readonly attrTexts = new Map<Binding, Map<string, string[]>>();
  private readonly cutShort = new Map<Expr, string[]>();
  private nested = 0;
  private stepsLeft = 0;
  private allSteps = 0;
  private gaveUp = false;

  private textsOf(e: Expr, depth: number): string[] {
    const hole = () => [((e as Marked).m ?? 0) & L.RANDOM ? RANDOM_HOLE : HOLE];
    if (depth > 12) return hole();
    switch (e.k) {
      case "str":
        return [e.v.slice(0, MAX_TEXT)];
      case "num":
        return [String(e.v)];
      case "cat":
        return this.combine(e.p, "", depth);
      case "name": {
        const b = e.b;
        if (!b || (b.values.length === 0 && !b.spare)) return hole();
        // `c = "cu"; c += "rl"; c += url` is one text, written down in steps.
        const steps = b.values.filter((v) => extendsItself(v, b));
        const start = b.values.filter((v) => !extendsItself(v, b));
        if (steps.length > 0 && start.length === 1 && b.values[0] === start[0]) return this.combine([start[0], ...steps.flatMap((v) => (v as { p: Expr[] }).p.slice(1))], "", depth);
        if (b.values.length > 4) return hole();
        // `s = s + x` grows by an unknown amount, so its text is unknown.
        const grows = b.values.some((v) => (v.k === "name" && v.b === b) || (v.k === "cat" && v.p.some((p) => p.k === "name" && p.b === b)));
        return grows ? hole() : [...b.values, ...(b.spare ?? [])].flatMap((v) => this.texts(v, depth + 1)).slice(0, 8);
      }
      case "attr": {
        const b = e.o.k === "name" ? e.o.b : undefined;
        const known = b && this.attrTexts.get(b)?.get(e.p);
        if (known) return known;
        const own = this.property(e.o, e.p);
        const found = own.length === 1 && own[0].k !== "func" ? this.texts(own[0], depth + 1) : (this.keptTexts(this.keptBehind(e), depth) ?? (this.lang === "py" && e.p === "value" && e.o.k === "attr" ? this.texts(e.o, depth + 1) : hole()));
        if (b && depth < 8 && this.nested < 20 && this.stepsLeft > 0) this.attrTexts.set(b, (this.attrTexts.get(b) ?? new Map<string, string[]>()).set(e.p, found));
        return found;
      }
      case "index": {
        const key = this.constant(e.i);
        const item = key !== undefined && /^\d+$/.test(key) ? (e.o.k === "many" && e.o.spread ? this.listWithMore(e.o) : this.listItems(e.o))?.[Number(key)] : undefined;
        if (item) return this.texts(item, depth + 1);
        // `"shell"[0]`
        const letter = key !== undefined && /^-?\d+$/.test(key) ? this.knownText(e.o, depth)?.at(Number(key)) : undefined;
        return letter === undefined ? (this.keptTexts(this.keptBehind(e), depth) ?? hole()) : [letter];
      }
      case "many": {
        if (e.list) return hole();
        const any = this.manyAsOne.get(e);
        if (any) return this.keptTexts(any, depth) ?? hole();
        const made = this.partOf(e, depth);
        if (made !== undefined) return [made];
        const out = e.p.filter((p) => p.k !== "drop").flatMap((p) => this.texts(p, depth + 1));
        return out.length > 0 ? out.slice(0, 8) : hole();
      }
      case "call":
        return this.callTexts(e, depth) ?? hole();
      default:
        return hole();
    }
  }

  private combine(parts: Expr[], glue: string, depth: number): string[] {
    let out = [""];
    parts.slice(0, 2000).forEach((p, i) => {
      const next = this.texts(p, depth + 1);
      const grown: string[] = [];
      for (const a of out) for (const b of next) if (grown.length < 8) grown.push(((i > 0 ? a + glue : a) + b).slice(0, MAX_TEXT));
      out = grown;
    });
    return out;
  }

  private callTexts(e: CallExpr, depth: number): string[] | undefined {
    const method = e.f.k === "attr" ? e.f.p : e.f.k === "name" ? e.f.v : "";
    const receiver = e.f.k === "attr" ? e.f.o : undefined;
    const c = this.canon(e.f) ?? "";
    if (/(^|\.)path\.(join|resolve)$/.test(c) || c === "pathlib.Path") return this.combine(e.a, "/", depth);
    if (this.lang === "js" && e.a[0]) {
      // `new URL("./a.mjs", import.meta.url)` and `new URL("file:///tmp/a.mjs")`
      const besides = e.a[1] && /^import\.meta\.(url|filename)$|^__filename$/.test(this.canon(e.a[1]) ?? "");
      const given = /^(url\.)?(URL|fileURLToPath|pathToFileURL)$/.test(c) ? this.texts(e.a[0], depth + 1).map((t) => t.replace(/^file:\/\//, "")) : undefined;
      if (given && (!/URL$/.test(c) || c === "url.pathToFileURL" || besides || given.every((t) => t.startsWith("/")))) return given;
    }
    // `shutil.which("sh")` is that program.
    if (/^which(Sync)?$/.test(method) && e.a[0]) return this.texts(e.a[0], depth + 1);
    if (method === "join") {
      const list = this.lang === "py" ? e.a[0] : receiver;
      const glue = this.lang === "py" ? receiver : e.a[0];
      const items = list && (this.listWithMore(list) ?? this.listItems(list));
      const between = glue ? this.constant(glue) : ",";
      // `new Array(3).join("a")` is `aa`.
      if (this.lang === "js" && list?.k === "call" && list.a.length === 1 && list.a[0].k === "num" && this.canon(list.f) === "Array" && between !== undefined && list.a[0].v <= 1000) return [between.repeat(Math.max(0, list.a[0].v - 1))];
      return items && between !== undefined ? this.combine(items, between, depth) : undefined;
    }
    if (e.took !== undefined && receiver) {
      const item = this.listItems(receiver)?.[e.took];
      // In a loop, the same call takes the other items as well.
      return item && [...this.texts(item, depth + 1).slice(0, 7), HOLE];
    }
    if (method === "concat" && receiver) return this.combine([receiver, ...e.a], "", depth);
    if (method === "format" && receiver) return this.combine([receiver, ...e.a, ...(e.kw ?? []).map(([, v]) => v)], " ", depth);
    if (/^String\.from(CharCode|CodePoint)$/.test(c) || c === "chr") {
      const codes = e.a.flatMap((a) => this.listItems(a) ?? [a]);
      return codes.length > 0 && codes.every((n) => n.k === "num" && n.v >= 0 && n.v < 0x110000)
        ? [codes.map((n) => String.fromCodePoint((n as { v: number }).v)).join("")]
        : undefined;
    }
    if (/^(decodeURIComponent|decodeURI|unescape)$/.test(c) && e.a[0]) {
      const raw = this.constant(e.a[0]);
      return raw === undefined ? undefined : [raw.replace(/%([0-9a-f]{2})/gi, (_, h: string) => String.fromCharCode(parseInt(h, 16)))];
    }
    if ((method === "replace" || method === "replaceAll") && receiver && e.a[1]) {
      const raw = this.constant(receiver);
      const by = this.constant(e.a[1]);
      const what = e.a[0].k === "drop" ? simplePattern(e.a[0].re) : this.constant(e.a[0]);
      return raw === undefined || by === undefined || !what || by.includes("$") ? undefined : [raw.replaceAll(what, by).slice(0, MAX_TEXT)];
    }
    const encoding = this.decodesWith(e, c);
    if (encoding && e.a[0]) {
      const raw = this.constant(e.a[0]);
      return raw === undefined ? undefined : [Buffer.from(raw, encoding).toString("utf8")];
    }
    if (method === "reversed" && receiver) {
      const raw = this.constant(receiver);
      return raw === undefined ? undefined : [[...raw].reverse().join("")];
    }
    if (c === "String.raw" && e.a[0]) return this.texts(e.a[0], depth + 1);
    if (method === "reduce" && receiver) {
      // `["cu", "rl"].reduce((a, b) => a + b)`
      const [fn] = this.localFunctions(e.a[0] ?? NOTHING);
      const sum = fn && this.out(fn)[0]?.v;
      const [a, b] = fn?.paramBindings ?? [];
      const items = sum?.k === "cat" && sum.p.length === 2 && a && b && sum.p[0].k === "name" && sum.p[1].k === "name" ? this.listItems(receiver) : undefined;
      if (items && sum?.k === "cat" && (sum.p[0] as NameExpr).b === a && (sum.p[1] as NameExpr).b === b) return this.combine(e.a[1] ? [e.a[1], ...items] : items, "", depth);
    }
    const made = this.madeText(e, c, method, depth);
    if (made !== undefined) return [made.slice(0, MAX_TEXT)];
    if (PASSES_TEXT.has(method)) return this.texts(receiver ?? e.a[0] ?? e, depth + 1);
    // `exec(decode("..."))`, where a function of this file puts the text together.
    const kept = this.keptTexts(this.keptBehind(e), depth);
    if (kept) return kept;
    const [fn, ...others] = this.localFunctions(e.f);
    if (!fn || others.length > 0) return undefined;
    const [out, ...also] = this.out(fn);
    if (!out || out.turn || also.length > 0) return undefined;
    return this.texts(this.withGiven(out.v, this.givenBy(e, { fn, given: new Map(), before: [], named: [] }), new Map(), 0), depth + 1);
  }

  // ---- Texts that are kept in something ------------------------------------

  /**
   * What is ever put under this name, or anywhere if the name is not known: in an object, a `Map`, a list, a set or a queue.
   * It may be replaced by the time it is taken out, so this is for what a value can be and not for what it is.
   */
  private keptIn(o: Expr, key?: Expr, depth = 0): Expr[] {
    if (o.k === "str" || o.k === "num" || o.k === "mod" || o.k === "cat" || depth > 4) return [];
    const own = this.keptHere(o, key);
    if (own.length > 0 || o.k === "name") return own;
    // `steps[platform].command`
    const within = this.keptBehind(o, depth);
    return within.length > 200 || this.tooLong(within.length) ? [] : within.flatMap((x) => this.keptIn(x, key, depth + 1)).slice(0, 2000);
  }

  /** The values behind `o.a`, `o[a]` and `o.get(a)`. */
  private keptBehind(e: Expr, depth = 0): Expr[] {
    if (e.k !== "index" && e.k !== "call" && e.k !== "attr") return [];
    const known = this.keptFound.get(e);
    if (known) return known;
    const found = this.findKept(e, depth);
    // Deep inside another question the answer may have been cut short.
    if (depth === 0 && this.nested < 20 && (this.nested === 0 || this.stepsLeft > 0)) this.keptFound.set(e, found);
    return found;
  }
  private readonly keptFound = new Map<Expr, Expr[]>();

  private findKept(e: Expr, depth: number): Expr[] {
    if (e.k === "index") return this.keptIn(e.o, e.i, depth + 1);
    if (e.k === "call") return this.keptFor(e, depth + 1);
    if (e.k !== "attr") return [];
    const own = this.property(e.o, e.p);
    return own.length > 0 ? own : this.keptIn(e.o, { k: "str", v: e.p, at: e.at }, depth + 1);
  }

  private keptHere(o: Expr, key: Expr | undefined): Expr[] {
    if (o.k === "name" && (!o.b || (o.b.values.length === 0 && !o.b.added))) return [];
    const name = key && this.constant(key);
    const pairs = this.pairsOf(o);
    if (pairs) {
      const { named, unnamed, every, open } = this.byKey(pairs);
      const own = name === undefined ? every : [...(named.get(name) ?? []), ...unnamed];
      return open && own.length > 0 && name !== undefined ? [...own, NOTHING] : own;
    }
    const added = this.keptAt(o)?.added;
    const put = added && name !== undefined ? (this.byKey(added).named.get(name) ?? []) : [];
    if (put.length > 0 || (name !== undefined && !/^-?\d+$/.test(name))) return put;
    const items = this.listWithMore(o) ?? (name === undefined && added ? this.byKey(added).every : undefined) ?? [];
    const item = name === undefined ? undefined : items.at(Number(name));
    return name === undefined ? items : item ? [item] : [];
  }

  private byKey(pairs: [Expr | undefined, Expr][]): { named: Map<string, Expr[]>; unnamed: Expr[]; every: Expr[]; open: boolean } {
    let known = this.keyed.get(pairs);
    if (!known) {
      this.keyed.set(pairs, (known = { named: new Map(), unnamed: [], every: [], open: false }));
      for (const [k, x] of pairs) {
        const by = !k || k === OPEN ? undefined : k.k === "str" ? k.v : this.constant(k);
        if (by === undefined) known.open = true;
        if (k !== OPEN) known.every.push(x);
        if (by !== undefined) known.named.set(by, [...(known.named.get(by) ?? []).slice(-100), x]);
        else if (k !== OPEN) known.unnamed.push(x);
      }
    }
    return known;
  }
  private readonly keyed = new Map<[Expr | undefined, Expr][], { named: Map<string, Expr[]>; unnamed: Expr[]; every: Expr[]; open: boolean }>();

  /** What a call takes out of something: `commands.get("a")`, `commands.pop()`. */
  private keptFor(e: CallExpr, depth = 0): Expr[] {
    if (this.lang === "py" && e.a.length === 1 && /^(random|secrets)\.choice$/.test(this.canon(e.f) ?? "")) return this.keptIn(e.a[0], undefined, depth);
    if (this.lang === "js" && this.canon(e.f) === "Reflect.get" && e.a[1]) return this.keptIn(e.a[0], e.a[1], depth);
    if (this.lang === "py" && e.f.k === "name" && e.f.v === "getattr" && e.a[1]) return [...this.keptIn(e.a[0], e.a[1], depth), ...e.a.slice(2)];
    if (e.f.k !== "attr" || e.a.length > 2 || !KEEPS.test(e.f.p)) return [];
    const taken = TAKES.test(e.f.p) ? this.takenBy(e) : undefined;
    if (taken && taken.k !== "obj" && !(taken.k === "name" && taken.b?.loop)) return [taken];
    const kept = this.keptIn(e.f.o, e.f.p === "at" || e.f.p === "get" || this.lang === "py" ? e.a[0] : undefined, depth);
    return e.a.length < 2 ? kept : kept.length < 5 ? [...kept, e.a[1]] : [this.anyOf(kept), e.a[1]];
  }

  /** One value for a long list of them, and the same one each time. */
  private anyOf(values: Expr[]): Expr {
    let one = this.allAsOne.get(values);
    if (!one) {
      this.allAsOne.set(values, (one = { k: "many", p: values, at: 0 }));
      this.manyAsOne.set(one, values);
    }
    return one;
  }
  private readonly allAsOne = new Map<Expr[], Expr>();
  private readonly manyAsOne = new Map<Expr, Expr[]>();

  /** The texts of such values. Those that look like a command come first, as only a few are read. */
  private keptTexts(values: Expr[], depth: number): string[] | undefined {
    if (values.length === 0) return undefined;
    // Many places take something out of the same long list.
    const known = values.length > 4 ? this.textsOfMany.get(values) : undefined;
    if (known) return known;
    // A heap of numbers, as compiled programs have it, is thousands of values that are read from that same heap.
    const within = values.length > 20 && this.longLists > 0;
    if (within) {
      let plain = this.plainOfMany.get(values);
      if (!plain) this.plainOfMany.set(values, (plain = values.filter((x) => x.k === "str")));
      return plain.length > 0 ? this.findTexts(plain, depth) : undefined;
    }
    if (values.length > 20) this.longLists++;
    const found = this.findTexts(values, depth);
    if (values.length > 20) this.longLists--;
    if (found && values.length > 4 && depth < 8 && this.nested < 20 && this.stepsLeft > 0) this.textsOfMany.set(values, found);
    return found;
  }
  private readonly textsOfMany = new Map<Expr[], string[]>();
  private readonly plainOfMany = new Map<Expr[], Expr[]>();
  /** Long lists that are being read right now. */
  private longLists = 0;

  private findTexts(values: Expr[], depth: number): string[] | undefined {
    const texts = new Set<string>();
    for (const x of values.slice(0, MAX_ITEMS)) {
      // `{ get command() { return "..." } }`
      const from = x.k === "func" && x.params.length === 0 ? (this.out(x).length === 1 ? this.out(x)[0].v : undefined) : x;
      if (from && from.k !== "func" && from.k !== "obj") for (const t of this.texts(from, depth + 1)) texts.add(t);
    }
    if (texts.size === 0) return undefined;
    return texts.size <= 8 ? [...texts] : [...texts].sort((a, b) => Number(COMMAND_LIKE.test(b)) - Number(COMMAND_LIKE.test(a))).slice(0, 8);
  }

  /** The items of a list with what is put into it later. */
  private listWithMore(list: Expr): Expr[] | undefined {
    const added = this.keptAt(list)?.added;
    if (!added && list.k === "many" && !list.spread) return this.listItems(list);
    // `list = list.reverse()` is made of itself.
    if (this.listing.has(list) || this.listing.size > 40) return undefined;
    this.listing.add(list);
    try {
      const own = list.k === "name" ? list.b?.values[0] : list;
      const grows = list.k === "name" && (list.b?.values.length ?? 0) > 1;
      const items = (added || grows || (own?.k === "many" && own.spread) ? undefined : this.listItems(list)) ?? this.itemsOf({ of: list });
      return items && items.length <= 5000 && !items.includes(OPEN) ? items : undefined;
    } finally {
      this.listing.delete(list);
    }
  }
  private readonly listing = new Set<Expr>();

  /** An expression of a function with what a call gives it, for its text alone. */
  private withGiven(e: Expr, given: Map<Binding, Expr>, done: Map<Expr, Expr>, depth: number): Expr {
    const before = done.get(e);
    if (before) return before;
    if (depth > 12 || this.stepsLeft-- < 0) return e;
    done.set(e, e);
    const into = (x: Expr) => this.withGiven(x, given, done, depth + 1);
    const all = (list: Expr[]) => {
      const now = list.slice(0, 200).map(into);
      return now.every((x, i) => x === list[i]) ? list : [...now, ...list.slice(200)];
    };
    let is: Expr = e;
    if (e.k === "name" && e.b) {
      const own = given.get(e.b) ?? (e.b.param || e.b.global ? undefined : this.behind(e.b)[0]);
      const filled = own && (given.has(e.b) ? own : into(own));
      if (filled && (given.has(e.b) || filled !== own)) is = filled;
    } else if (e.k === "cat" || e.k === "many") {
      const p = all(e.p);
      if (p !== e.p) is = { ...e, p };
    } else if (e.k === "call") {
      const f = e.f.k === "attr" ? into(e.f) : e.f;
      const a = all(e.a);
      if (f !== e.f || a !== e.a) is = { ...e, f, a };
    } else if (e.k === "attr" || e.k === "index") {
      const o = into(e.o);
      if (o !== e.o) is = { ...e, o } as Expr;
    }
    done.set(e, is);
    return is;
  }

  /** The text of an expression that can come out in one way only. */
  private knownText(e: Expr, depth: number): string | undefined {
    if (e.k === "num") return undefined;
    const [text, ...more] = this.texts(e, depth + 1);
    return more.length > 0 || text === undefined || text.includes(HOLE) || text.includes(RANDOM_HOLE) ? undefined : text;
  }

  /** `text[1:3]`, `text[::2]` and `text * 3` in Python. */
  private partOf(e: Extract<Expr, { k: "many" }>, depth: number): string | undefined {
    if (e.times && e.p.length === 2) {
      const [text, count] = e.p[0].k === "num" ? [e.p[1], e.p[0]] : e.p;
      const times = this.constant(count);
      if (times === undefined || !/^-?\d{1,5}$/.test(times)) return undefined;
      return Number(times) <= 0 ? "" : this.knownText(text, depth)?.slice(0, MAX_TEXT).repeat(Number(times) > 1000 ? 1 : Number(times));
    }
    if (!e.cut && !e.step) return undefined;
    const [from, to] = e.cut ?? [0, null];
    if (to !== null && to <= from && to >= 0 === from >= 0) return "";
    const text = this.knownText(e.p[e.p.length - 1], depth);
    if (text === undefined) return undefined;
    return e.step ? [...text].filter((_, i) => i % (e.step as number) === 0).join("") : text.slice(from, to ?? undefined);
  }

  /** What `"xsh".slice(1)` and the like come to. Some say nothing at all, whatever they are asked for. */
  private madeText(e: CallExpr, c: string, method: string, depth: number): string | undefined {
    if (/^(String|str)$/.test(c) && e.a.length === 0) return "";
    const codes = (this.lang === "py" ? /^(bytes|bytearray)$/ : /^((Buffer|buffer\.Buffer)\.from|Uint8Array\.(from|of))$/).test(c) && e.a[0] ? (this.listItems(e.a[0]) ?? e.a) : undefined;
    if (codes) return codes.length > 0 && codes.every((n) => n.k === "num" && n.v >= 0 && n.v < 128) ? String.fromCharCode(...codes.slice(0, 50_000).map((n) => (n as { v: number }).v)) : undefined;
    if (this.lang === "py" && c === "codecs.decode" && e.a[1] && /^rot_?13$/.test(this.constant(e.a[1]) ?? "")) return this.knownText(e.a[0], depth)?.replace(/[a-z]/gi, (x) => String.fromCharCode(x.charCodeAt(0) + (/[a-m]/i.test(x) ? 13 : -13)));
    const on = e.f.k === "attr" ? e.f.o : undefined;
    if (!on || e.a.length > 2 || !(this.lang === "js" ? JS_TEXT : PY_TEXT).test(method)) return undefined;
    const given = e.a.map((a) => (a.k === "num" ? a.v : this.constant(a)));
    if (given.some((x) => x === undefined)) return undefined;
    const [a, b] = given as (string | number)[];
    const [from, to] = [Number(a ?? 0), b === undefined ? undefined : Number(b)];
    if (this.lang === "js") {
      if (/^(slice|substring)$/.test(method) && a !== undefined && from === to) return "";
      if ((method === "substr" && to === 0) || (method === "repeat" && a !== undefined && from === 0)) return "";
    }
    const text = this.knownText(on, depth);
    if (text === undefined) return undefined;
    switch (method) {
      case "slice":
        return text.slice(from, to);
      case "substring":
        return text.substring(from, to);
      case "substr":
        return text.slice(from, to === undefined ? undefined : (from < 0 ? Math.max(0, text.length + from) : from) + to);
      case "charAt":
        return text.charAt(from);
      case "at":
        return text.at(from);
      case "repeat":
        return from >= 0 && from <= 1000 ? text.slice(0, MAX_TEXT).repeat(from) : undefined;
      case "padStart":
        return text.padStart(Math.min(from, 1000), b === undefined ? " " : String(b));
      case "padEnd":
        return text.padEnd(Math.min(from, 1000), b === undefined ? " " : String(b));
      case "toUpperCase":
      case "toLocaleUpperCase":
      case "upper":
        return text.toUpperCase();
      case "toLowerCase":
      case "toLocaleLowerCase":
      case "lower":
      case "casefold":
        return text.toLowerCase();
      case "swapcase":
        return text.replace(/[a-z]/gi, (x) => (x === x.toLowerCase() ? x.toUpperCase() : x.toLowerCase()));
      case "removeprefix":
        return text.startsWith(String(a)) ? text.slice(String(a).length) : text;
      case "removesuffix":
        return a !== "" && text.endsWith(String(a)) ? text.slice(0, -String(a).length) : text;
      default: {
        // `strip("x")` takes off all letters that it is given.
        const off = (x: string) => (a === undefined ? /\s/.test(x) : String(a).includes(x));
        let [start, end] = [0, text.length];
        if (!/^(rstrip|trimEnd|trimRight)$/.test(method)) while (start < end && off(text[start])) start++;
        if (!/^(lstrip|trimStart|trimLeft)$/.test(method)) while (end > start && off(text[end - 1])) end--;
        return text.slice(start, end);
      }
    }
  }

  private listItems(e: Expr, depth = 0): Expr[] | undefined {
    if (depth > 12) return undefined;
    if (e.k === "many" && e.list) return e.p;
    if (e.k === "name" && e.b?.values.length === 1) {
      const all = this.listItems(e.b.values[0], depth + 1);
      return e.after ? all?.slice(e.after) : all;
    }
    if (e.k === "call" && e.f.k === "attr" && e.f.p === "splice") {
      const taken = this.takenBy(e);
      return taken?.k === "many" ? taken.p : undefined;
    }
    if (e.k === "call" && e.f.k === "attr" && e.f.p === "reverse") {
      const inner = this.listWithMore(e.f.o) ?? this.listItems(e.f.o, depth + 1);
      return inner && [...inner].reverse();
    }
    if (this.lang === "py" && e.k === "call" && e.f.k === "attr" && e.f.p === "split" && e.a.length === 0 && !e.kw?.length) {
      const text = this.constant(e.f.o);
      return text?.trim().split(/\s+/, 5000).map((v) => ({ k: "str", v, at: e.at }));
    }
    if (e.k === "call" || (e.k === "many" && this.lang === "py")) {
      const made = this.itemsMade(e, depth);
      if (made) return made;
    }
    if (e.k === "call" && e.f.k === "attr" && e.f.p === "split" && e.a[0]) {
      const by = this.constant(e.a[0]);
      const text = by === undefined ? undefined : this.constant(e.f.o);
      if (by === undefined || text === undefined) return undefined;
      return (by === "" ? [...text.slice(0, 5000)] : text.split(by, 5000)).map((v) => ({ k: "str", v, at: e.at }));
    }
    return undefined;
  }

  /** The items of `list.map((x) => ...)`, `list.filter(Boolean)`, `map(chr, list)`, `reversed("hs")` and `(f(x) for x in list)`. */
  private itemsMade(e: CallExpr | Extract<Expr, { k: "many" }>, depth: number): Expr[] | undefined {
    const known = this.madeItems.get(e);
    if (known !== undefined) return known ?? undefined;
    this.madeItems.set(e, null);
    const items = this.itemsOfMade(e, depth);
    this.madeItems.set(e, items ?? null);
    return items;
  }
  private readonly madeItems = new Map<Expr, Expr[] | null>();

  private itemsOfMade(e: CallExpr | Extract<Expr, { k: "many" }>, depth: number): Expr[] | undefined {
    const letters = (x: Expr): Expr[] | undefined => {
      const list = this.listItems(x, depth + 1);
      if (list || this.lang === "js") return list;
      const text = this.constant(x);
      return text === undefined ? undefined : [...text.slice(0, 5000)].map((v) => ({ k: "str", v, at: x.at }));
    };
    const each = (of: Expr, f: (x: Expr) => Expr): Expr[] | undefined => {
      const list = letters(of);
      return list && list.length <= 5000 && !this.tooLong(list.length) ? list.map(f) : undefined;
    };
    if (e.k === "many") {
      const [loop, value, ...more] = e.p;
      const over = loop?.k === "drop" && loop.p.length === 1 ? loop.p[0] : undefined;
      if (e.list || more.length > 0 || !value || over?.k !== "each" || over.t.k !== "name" || !over.t.b) return undefined;
      const b = over.t.b;
      return each(over.v, (x) => this.put(value, b, x, 0));
    }
    const method = e.f.k === "attr" ? e.f.p : "";
    const c = this.lang === "py" ? this.canon(e.f) : undefined;
    if (c === "reversed" && e.a[0]) return letters(e.a[0])?.slice().reverse();
    if (/^(list|tuple)$/.test(c ?? "") && e.a.length === 1) return letters(e.a[0]);
    const [of, f] = this.lang === "js" && method === "map" && e.f.k === "attr" ? [e.f.o, e.a[0]] : c === "map" && e.a.length === 2 ? [e.a[1], e.a[0]] : [];
    if (of && f) {
      const [fn, ...others] = this.localFunctions(f);
      if (fn) {
        const b = fn.paramBindings?.[0];
        const [out, ...also] = this.out(fn);
        return b && out && !out.turn && others.length + also.length === 0 ? each(of, (x) => this.filledDeep(out.v, new Map([[b, x]]), 0)) : undefined;
      }
      return /^(String\.from(CharCode|CodePoint)|String|str|chr)$/.test(this.canon(f) ?? "") ? each(of, (x) => ({ k: "call", f, a: [x], at: e.at })) : undefined;
    }
    if (this.lang === "js" && method === "filter" && e.f.k === "attr" && e.a[0] && this.canon(e.a[0]) === "Boolean") {
      const list = letters(e.f.o);
      const known = list?.map((x) => this.constant(x));
      return known?.every((x) => x !== undefined) ? list?.filter((_, i) => known[i] !== "") : undefined;
    }
    return undefined;
  }

  private decodesWith(e: CallExpr, c: string): "base64" | "hex" | undefined {
    if (c === "atob" || /^base64\.(urlsafe_|standard_)?b64decode$/.test(c)) return "base64";
    if (c === "bytes.fromhex" || c === "binascii.unhexlify") return "hex";
    if (/^(Buffer|buffer\.Buffer)(\.from)?$/.test(c) && e.a[1]) {
      const enc = this.constant(e.a[1])?.toLowerCase();
      if (enc === "base64" || enc === "base64url") return "base64";
      if (enc === "hex") return "hex";
    }
    return undefined;
  }

  // ---- Labels --------------------------------------------------------------

  /** `noted`: what the call hands over is known, so that a command can be looked at for each call by itself. */
  private add(b: Binding, mask: number, noted = false, here = false): void {
    const loose = this.loose.get(b) ?? 0;
    if (!here && b.param && (loose | mask) !== loose) {
      this.loose.set(b, loose | mask);
      this.touch(b);
    }
    if (mask & L.DROPPED && !noted && b.param && !this.unclear.has(b)) {
      this.unclear.add(b);
      this.touch(b);
    }
    if ((b.mask | mask) !== b.mask) {
      b.mask |= mask;
      this.touch(b);
    }
  }

  /** Labels of parameters that did not come from a call in this file, where each call says itself what it hands over. */
  private readonly loose = new Map<Binding, number>();
  /** Parameters that hold a downloaded file which did not come from a call that is known. */
  private readonly unclear = new Set<Binding>();

  private addProp(b: Binding, p: string, mask: number): void {
    if (mask === 0) return;
    if (mask & L.DROPPED && b.param) this.unclear.add(b);
    let props = this.propMasks.get(b);
    if (!props) this.propMasks.set(b, (props = new Map()));
    const before = props.get(p) ?? 0;
    if ((before | mask) !== before) {
      props.set(p, before | mask);
      b.inside = (b.inside ?? 0) | (mask & ~L.ENV);
      this.touch(b);
    }
  }

  private whole(b: Binding): number {
    return b.mask | (b.inside ?? 0);
  }

  /** Marks the variable that an expression reads from. */
  private mark(e: Expr, mask: number, noted = false): void {
    const root = e.k === "attr" ? e.o : e;
    // `Buffer.concat(x)` and the like say nothing about `Buffer`.
    if (root.k === "name" && root.b?.global && root.b.values.length === 0) return;
    if (e.k === "name" && e.b) this.add(e.b, mask, noted);
    else if (e.k === "attr" && e.o.k === "name" && e.o.b) this.addProp(e.o.b, e.p, mask);
  }

  private assign(t: Target, v: Expr, mask: number): void {
    if (t.k === "name" && t.b) {
      const pm = v.k === "obj" ? (v as Marked).pm : undefined;
      if (pm) {
        for (const [p, m] of pm) p === "" ? this.add(t.b, m) : this.addProp(t.b, p, m);
      } else {
        this.add(t.b, mask);
      }
    } else if (t.k === "attr") {
      this.visit(t.o);
      // `new Image().src = "https://..." + data` is a request too.
      if (this.reporting && /^(src|href|action)$/.test(t.p) && mask & LEAVES) {
        const to = this.texts(v).filter((x) => /^https?:/i.test(x));
        if (to.length > 0) this.send(t.at, t.p, mask, to, [v]);
      }
      if (t.o.k === "name" && t.o.b) this.addProp(t.o.b, t.p, mask);
      else if (t.o.k === "attr") this.mark(t.o, mask & ~HANDLES);
    } else if (t.k === "index") {
      this.visit(t.o);
      this.visit(t.i);
      this.mark(t.o, (mask & ~HANDLES) | (mask & L.DUMP && this.constant(t.i) === undefined ? L.KEYED : 0));
    } else if (t.k === "many") {
      // `list[start():] = x`
      this.visit(t);
    }
  }

  /** True when most of the text is written out here, beyond wrappers like `(function(){` and `return`. */
  private weaves(parts: Expr[]): boolean {
    let own = "";
    for (const p of parts) if (p.k === "str") own += p.v;
    return own.replace(/function|return|async|await|use strict|=>|[^\w$.]/g, "").length >= 6;
  }

  /** `"model_catalog_json=" + path`: the option says that the file is a list of data, and so does the name of the file. */
  private namesData([option, path, ...rest]: Expr[]): boolean {
    if (!path || !DATA_OPTION.test(this.constant(option) ?? "") || !rest.every((p) => /^["']$/.test(this.constant(p) ?? ""))) return false;
    return this.isNamedJson(path, 0);
  }

  /** Every way this path can come out ends in `.json`, also when a function of this file puts it together. */
  private isNamedJson(path: Expr, depth: number): boolean {
    if (depth > 8) return false;
    if (path.k === "call" && path.a.length === 1 && /^(json\.dumps|JSON\.stringify|str|String|os\.fspath|pathlib\.Path)$/.test(this.canon(path.f) ?? "")) return this.isNamedJson(path.a[0], depth + 1);
    if (path.k === "name" && path.b && !path.b.global && !path.b.param && path.b.values.length > 0 && path.b.values.length <= 8) return [...path.b.values, ...(path.b.spare ?? [])].every((v) => this.isNamedJson(v, depth + 1));
    const made = path.k === "call" ? this.localFunctions(path.f) : [];
    if (made.length > 0) return made.every((fn) => {
      const back = this.handedBack.get(fn);
      return back !== undefined && back.size <= 8 && [...back].every((x) => this.isNamedJson(x, depth + 1));
    });
    return this.texts(path).every((t) => /[^/\\]\.json$/i.test(t));
  }

  private member(mask: number, p: string | undefined): number {
    if (p !== undefined && NO_VALUE_PROPS.has(p)) return 0;
    if (mask & L.ENV || (mask & L.KEYED && p !== undefined && !/^\d+$/.test(p))) {
      mask &= ~(mask & L.KEYED ? L.ENV | L.DUMP | L.CRED | L.KEYED : L.ENV);
      if (p !== undefined && SECRET_ENV.test(p)) mask |= L.SECRET;
    }
    return mask;
  }

  private emit(event: FlowEvent): void {
    if (this.reporting) this.events.set(`${event.kind}:${event.at}`, event);
  }

  /** Only functions that use something with new labels are looked at. */
  private quick = false;

  /** Something about this name or this function has changed. */
  private touch(...of: (Binding | FuncExpr | undefined)[]): void {
    this.changed = true;
    if (!this.watching) {
      this.touched.push(...of);
      return;
    }
    for (const x of of) {
      for (const fn of x?.users ?? []) this.outdate(fn);
      if (x && "owner" in x) this.outdate(x.owner);
    }
  }

  private watching = false;
  /** What has changed before it was written down who uses it. */
  private touched: (Binding | FuncExpr | undefined)[] = [];

  /** Writes down which functions use a name or another function. */
  private watch(): void {
    const into = (x: unknown, fn: FuncExpr): void => {
      if (Array.isArray(x)) for (const y of x) into(y, fn);
      else if (typeof x === "object" && x !== null) {
        const e = x as Expr;
        if (e.k === "func" && e !== fn) return into(e, e);
        if (e.k === "name" && e.b) (e.b.users ??= new Set()).add(fn);
        this.usedBy((e as Marked).fixed?.functions ?? [], fn);
        for (const key of PARTS) into((e as unknown as Record<string, unknown>)[key], fn);
      }
    };
    into(this.program, this.program);
    this.watching = true;
    this.touch(...this.touched);
    this.touched = [];
  }

  private usedBy(functions: FuncExpr[], user = this.returns[this.returns.length - 1]): void {
    if (user) for (const fn of functions) (fn.users ??= new Set()).add(user);
  }

  private outdate(fn: FuncExpr | undefined): void {
    for (let f = fn; f && !f.stale; f = f.around) f.stale = true;
  }

  private visitFunc(fn: FuncExpr): void {
    if (this.quick && !fn.stale) return;
    fn.stale = false;
    this.returns.push(fn);
    for (const e of fn.body) this.visit(e);
    this.returns.pop();
  }
  private readonly returns: FuncExpr[] = [];
  /** What a function returns. */
  private readonly handedBack = new Map<FuncExpr, Set<Expr>>();
  private readonly namesBack = new Set<Binding>();

  private visit(e: Expr): number {
    const mask = this.visitNode(e);
    (e as Marked).m = mask;
    return mask;
  }

  private visitNode(e: Expr): number {
    switch (e.k) {
      case "str":
        return this.literal(e.v, e.at) | (e.esc ? L.DECODED | L.PAYLOAD : 0) | (this.stored.size > 0 && /[/.]/.test(e.v) ? this.fileLabels(e, 0) & (L.DROPPED | L.PLANTED) : 0);
      case "mod":
        if (this.lang === "py") this.importsDropped(e.v, e.at);
        return this.fromElsewhere(e.v);
      case "name":
        return this.name(e);
      case "attr": {
        const c = this.canon(e);
        if (this.isEnv(c)) return L.ENV;
        if (c === "document.cookie") return L.SECRET;
        if (c === "import.meta.url" || c === "import.meta.filename") return L.SELF_PATH;
        const base = this.visit(e.o);
        const far = this.fromElsewhere(c) | this.resumed(e.o, e.p);
        if (e.o.k === "name" && e.o.b) return far | this.member(e.o.b.mask, e.p) | (this.propMasks.get(e.o.b)?.get(e.p) ?? 0);
        return far | this.member(base, e.p);
      }
      case "index": {
        const key = this.visit(e.i);
        if (this.isEnv(this.canon(e))) return L.ENV;
        const c = this.canon(e.o);
        const base = this.visit(e.o);
        const name = this.constant(e.i);
        this.checkDisguise(e.i, name, c);
        if ((c === "process.argv" && name === "1") || (c === "sys.argv" && name === "0")) return L.SELF_PATH;
        // `o["a"]` is `o.a`.
        const own = e.o.k === "name" && e.o.b && name !== undefined ? this.propMasks.get(e.o.b) : undefined;
        let mask = own && e.o.k === "name" && e.o.b ? this.member(e.o.b.mask, name) | (own.get(name as string) ?? 0) : this.member(base, name);
        // `process.env[k]` in a loop over names: what counts is which names were listed.
        if (base & L.ENV && name === undefined) mask |= this.pickedBy(e.i, key);
        return this.ownPath(e, mask);
      }
      case "cat": {
        let mask = 0;
        for (const p of e.p) mask |= this.visit(p);
        if (mask & L.ENV) mask = (mask & ~L.ENV) | L.DUMP;
        // Code generators work a name or a number from outside into code they write themselves.
        if (!(mask & L.PAYLOAD) && this.weaves(e.p)) mask &= ~(L.DECODED | L.REMOTE | L.BODY);
        if (mask & L.DROPPED && this.namesData(e.p)) mask = (mask & ~L.DROPPED) | L.LISTED;
        return (mask & ~(HANDLES | L.KEYED)) | this.pathLabels(e);
      }
      case "obj": {
        const pm = new Map<string, number>();
        let mask = 0;
        for (const [key, v, by] of e.p) {
          let m = this.visit(v);
          if (by) this.visit(by);
          if (key === null && m & L.DUMP) m |= L.KEYED;
          mask |= m;
          const slot = key ?? "";
          pm.set(slot, (pm.get(slot) ?? 0) | m);
        }
        (e as Marked).pm = pm;
        return mask;
      }
      case "many": {
        let mask = 0;
        for (const p of e.p) mask |= this.visit(p);
        // A long list of numbers is another way to ship text.
        if (e.list && e.p.length >= 12 && e.p.every((p) => p.k === "num")) {
          mask |= L.NUMBERS;
          if (e.p.length >= 150) this.holdsProgram = true;
        }
        return mask;
      }
      case "drop":
        for (const p of e.p) this.visit(p);
        return 0;
      case "block":
        for (const p of e.p) this.visit(p);
        return 0;
      case "func":
        this.visitFunc(e);
        return 0;
      case "set": {
        const mask = this.visit(e.v);
        this.assign(e.t, e.v, mask);
        return mask;
      }
      case "each": {
        if (e.count) return 0;
        let mask = this.visit(e.v);
        // Walking the environment object means every value gets read.
        if (mask & L.ENV) mask = (mask & ~L.ENV) | L.KEY;
        this.assign(e.t, { k: "drop", p: [], at: e.at }, mask & ~HANDLES);
        if (e.t.k === "name" && e.t.b && this.asked.has(e.t.b)) this.giveEach(e.t.b, e.v);
        if (e.t.k === "name" && e.t.b && this.parts.has(e.t.b)) this.noteEach(e.t.b, e.v);
        return 0;
      }
      case "ret": {
        const mask = this.visit(e.v) | (this.stored.size > 0 && this.buildsPath(e.v) ? this.fileLabels(e.v, 0) & (L.DROPPED | L.PLANTED) : 0);
        const fn = this.returns[this.returns.length - 1];
        fn.plainRet = (fn.plainRet ?? 0) | this.saidByCalls(e.v, fn, mask);
        if (e.v.k === "name" && e.v.b) this.namesBack.add(e.v.b);
        this.handedBack.set(fn, (this.handedBack.get(fn) ?? new Set()).add(e.v));
        if (((fn.ret as number) | mask) !== fn.ret) {
          fn.ret = (fn.ret as number) | mask;
          this.touch(fn);
        }
        return e.yields ? mask : 0;
      }
      case "try": {
        const before = this.net;
        this.visit(e.body);
        this.caught.push(this.net > before ? L.REMOTE | L.BODY : 0);
        this.visit(e.handler);
        this.caught.pop();
        return 0;
      }
      case "call":
        return this.call(e);
      default:
        return 0;
    }
  }

  /** `process.env[k]`: one chosen secret, or everything when `k` runs over all the names. */
  private pickedBy(name: Expr, mask: number): number {
    if (mask & L.KEY && !(name.k === "name" && name.b?.tested) && name.k === "name") return L.DUMP;
    return mask & L.SECRET;
  }

  private isEnv(c: string | undefined): boolean {
    return c === "process.env" || c === "os.environ" || c === "Bun.env" || c === "Deno.env.toObject()";
  }

  private name(e: NameExpr): number {
    if (e.v === "%caught") return this.caught[this.caught.length - 1] ?? 0;
    const b = e.b;
    if (!b) return 0;
    if (b.global && ((this.lang === "js" && e.v === "__filename") || (this.lang === "py" && e.v === "__file__"))) return L.SELF_PATH;
    if (b.values.length > 0 && this.isEnv(this.canon(e))) return L.ENV;
    // `for (const [k, v] of ...) if (k === "HOME") use(v)` uses one value and not all of them.
    return b.key?.tested ? this.whole(b) & ~(L.DUMP | L.KEYED) : this.whole(b);
  }

  private literal(v: string, at: number): number {
    if (this.reporting && v.length < 20_000 && this.urls.length < 500) {
      for (const url of urlsIn(v)) this.urls.push({ url, at });
    }
    let mask = 0;
    if (looksPacked(v)) {
      mask |= L.BLOB;
      if (v.length >= 250) this.holdsProgram = true;
    }
    if (/^[A-Z][A-Z0-9_]{4,}$/.test(v) && SECRET_ENV.test(v)) mask |= L.SECRET;
    // Big bundles hold ignore lists and settings that name files like ".npmrc" without ever opening them.
    if (this.mentionsCredentials && (!this.large || /[/\\]/.test(v))) {
      const kind = credentialKind(v);
      if (kind) {
        this.noteKind(kind, at);
        mask |= L.CRED_PATH;
      }
    }
    return mask;
  }

  private noteKind(kind: string, at: number): void {
    if (!this.kinds.has(kind)) this.kinds.set(kind, at);
  }

  private pathLabels(e: Expr): number {
    if (!this.mentionsCredentials) return 0;
    const fixed = ((e as Marked).fixed ??= {});
    return (fixed.path ??= this.pathLabelsOf(e));
  }

  private pathLabelsOf(e: Expr): number {
    for (const t of this.texts(e)) {
      const kind = credentialKind(t);
      if (kind) {
        this.noteKind(kind, e.at);
        return L.CRED_PATH;
      }
    }
    return 0;
  }

  // ---- Calls ---------------------------------------------------------------

  /** `f.call(x, a)`, `Reflect.apply(f, x, [a])` and Python's `map(f, [a])` all call `f(a)`. */
  private plain(e: CallExpr): CallExpr {
    const known = (e as Marked).plain;
    if (known?.of === e) return known.is;
    const list = (x: Expr | undefined) => (x ? (this.listItems(x) ?? [x]) : []);
    const matters = (f: Expr) => {
      const c = this.canon(f) ?? "";
      return EVAL[this.lang].test(c) || EXEC[this.lang].test(c) || REQUIRES[this.lang].test(c) || WRITE[this.lang].test(c) || NET[this.lang].test(c) || (f.k === "attr" && SENDS.has(f.p)) || this.localFunctions(f).length > 0;
    };
    let out = e;
    if (this.lang === "js") {
      const c = this.canon(e.f);
      const bound = e.f.k === "name" && e.f.b?.values.length === 1 && !e.f.b.param ? e.f.b.values[0] : e.f;
      if (bound.k === "call" && bound.f.k === "attr" && bound.f.p === "bind" && bound.a.length > 1 && matters(bound.f.o)) out = { k: "call", f: bound.f.o, a: [...bound.a.slice(1), ...e.a], at: e.at };
      else if ((c === "Reflect.apply" || c === "Reflect.construct") && e.a[0] && matters(e.a[0])) out = { k: "call", f: e.a[0], a: list(e.a[c === "Reflect.apply" ? 2 : 1]), at: e.at };
      else if (e.f.k === "attr" && e.f.p === "call" && matters(e.f.o)) out = { k: "call", f: e.f.o, a: e.a.slice(1), at: e.at };
      else if (e.f.k === "attr" && e.f.p === "apply" && matters(e.f.o)) {
        const all = e.a[1]?.k === "name" && !this.listItems(e.a[1]);
        out = { k: "call", f: e.f.o, a: list(e.a[1]), ...(all && WRITE.js.test(this.canon(e.f.o) ?? "") ? { spread: true } : {}), at: e.at };
      }
    } else {
      const partial = e.f.k === "call" ? e.f : e.f.k === "name" && e.f.b?.values.length === 1 && e.f.b.values[0].k === "call" ? e.f.b.values[0] : undefined;
      if (e.f.k === "attr" && e.f.p === "__call__") out = { ...e, f: e.f.o };
      else if (partial?.a[0] && this.canon(partial.f) === "functools.partial" && matters(partial.a[0])) out = { ...e, f: partial.a[0], a: [...partial.a.slice(1), ...e.a], kw: [...(partial.kw ?? []), ...(e.kw ?? [])] };
      else if (this.canon(e.f) === "map" && e.a[1] && (EVAL.py.test(this.canon(e.a[0]) ?? "") || EXEC.py.test(this.canon(e.a[0]) ?? ""))) out = { k: "call", f: e.a[0], a: list(e.a[1]), at: e.at };
    }
    (e as Marked).plain = { of: e, is: out };
    return out;
  }

  /** `code.then(eval)` calls `eval(code)`. Functions of this file get their labels where they are bound. */
  private handedTo(e: CallExpr, callee: Extract<Expr, { k: "attr" }>, method: string): [Expr | undefined, Expr[]] {
    const at = /^(then|map|flatMap|forEach|filter|some|every|find|findLast|reduce)$/.test(method) ? 0 : /^(on|once|addListener|addEventListener|replace|replaceAll)$/.test(method) ? 1 : -1;
    let f: Expr | undefined = e.a[at];
    const before: Expr[] = [];
    // `eval.bind(null)`
    if (f?.k === "call" && f.f.k === "attr" && f.f.p === "bind") {
      before.push(...f.a.slice(1));
      f = f.f.o;
    }
    if (f === undefined || f.k === "func" || this.localFunctions(f).length > 0) return [undefined, []];
    return [f, [...before, callee.o]];
  }

  /** The call that `Thread(target=f, args=(a,))` or `setTimeout(f, 0, a)` leads to. */
  private later(e: CallExpr, c: string, method: string): CallExpr | undefined {
    const known = this.alsoCalls.get(e);
    if (known) return known;
    let f: Expr | undefined;
    let a: Expr[] = [];
    if (this.lang === "py") {
      const kw = (name: string) => e.kw?.find(([key]) => key === name)?.[1];
      if (/(^|\.)(Thread|Process)$/.test(c)) [f, a] = [kw("target") ?? e.a[1], this.argsIn(kw("args") ?? e.a[3])];
      else if (/(^|\.)Timer$/.test(c)) [f, a] = [e.a[1] ?? kw("function"), this.argsIn(e.a[2] ?? kw("args"))];
      else if (method === "submit" || method === "start_nowthread" || method === "to_thread") [f, a] = [e.a[0], method === "start_nowthread" ? this.argsIn(e.a[1]) : e.a.slice(1)];
      else if (method === "run_in_executor") [f, a] = [e.a[1], e.a.slice(2)];
      else if (method === "register" && c === "atexit.register") [f, a] = [e.a[0], e.a.slice(1)];
    } else if (/^(setTimeout|setInterval)$/.test(c)) [f, a] = [e.a[0], e.a.slice(2)];
    else if (/^(setImmediate|process\.nextTick)$/.test(c)) [f, a] = [e.a[0], e.a.slice(1)];
    else if (e.f.k === "attr") [f, a] = this.handedTo(e, e.f, method);
    if (f === undefined || a.length === 0) return undefined;
    const target = this.canon(f) ?? "";
    const matters = [EXEC, EVAL, NET].some((r) => r[this.lang].test(target)) || (this.lang === "js" && (DECODE.js.test(target) || SERIALIZES.test(target)));
    if (!matters && this.localFunctions(f).length === 0 && !this.isElsewhere(f)) return undefined;
    const call: CallExpr = { k: "call", f, a, at: e.at };
    this.alsoCalls.set(e, call);
    return call;
  }

  private argsIn(x: Expr | undefined): Expr[] {
    return x ? (this.listItems(x) ?? []) : [];
  }

  /** Asked for every call in every pass, and most names come up many times. */
  private runsFile(c: string): typeof RUNS_FILE {
    let known = this.fileRunners.get(c);
    if (!known) this.fileRunners.set(c, (known = RUNS_FILE.filter(([how]) => how.test(c))));
    return known;
  }
  private readonly fileRunners = new Map<string, typeof RUNS_FILE>();

  private call(e: CallExpr): number {
    const direct = this.plain(e);
    if (direct !== e) {
      this.visit(e.f);
      return this.call(direct);
    }
    const c = this.canon(e.f) ?? "";
    const method = e.f.k === "attr" ? e.f.p : e.f.k === "name" ? e.f.v : e.f.k === "index" ? (this.naming(e.f.i) ?? "") : "";
    const receiver = e.f.k === "attr" || e.f.k === "index" ? e.f.o : undefined;
    let on = 0;
    if (receiver) {
      this.visit(e.f);
      on = (receiver as Marked).m ?? 0;
    } else {
      this.visit(e.f);
    }
    const masks = e.a.map((a) => this.visit(a));
    // `env=...` sets up a child process. Its result does not hold the environment.
    const named = (e.kw ?? []).map(([key, v]) => (key === "env" ? this.visit(v) & ~(L.ENV | L.DUMP) : this.visit(v)));
    const every = [...masks, ...named].reduce((a, b) => a | b, 0);

    if (REQUIRES[this.lang].test(c) && e.a[0]) {
      this.loads(e, masks[0], c === "require");
      const name = this.constant(e.a[0]);
      if (name !== undefined) this.modules.add(name);
    }
    if (this.reporting && c !== "" && (this.downloads || masks.some((m) => m & TRAVELS)) && this.isElsewhere(e.f)) {
      const over = masks.map((m, i) => (m & TRAVELS) | (this.downloads ? this.scriptIn(e.a[i]) : 0) | (this.handsOver[c]?.[i] ?? 0));
      if (over.some((m) => m !== 0)) this.handsOver[c] = over;
    }
    for (const [, i] of this.runsFile(c)) {
      if (!e.a[i]) continue;
      const file = this.fileLabels(e.a[i], masks[i]) | this.givenFile(e.a[i]);
      if (this.constant(e.a[i]) === undefined) this.loadsByName = true;
      if (file & (L.DROPPED | L.PLANTED | L.REMOTE | L.FETCHED)) this.emit({ kind: "load", at: e.at, mask: file | (file & L.FETCHED ? L.DROPPED : 0) });
    }
    const saved = e.a.length + named.length > 0 && c !== "" && this.isElsewhere(e.f) ? this.toOthers(e, c) : 0;
    const also = this.later(e, c, method);
    const handedBack = also ? this.call(also) & ~HANDLES : 0;

    if (e.again && (this.parts.size > 0 || this.asked.size > 0)) this.noteTaken(e);
    const local = this.localFunctions(e.f);
    if (local.length === 0 && this.parts.size > 0 && (e.isNew || this.lang === "py")) this.noteMaking(e);
    this.sinks(e, c, method, on, masks, every);
    this.fillCall(e);
    this.fillLater(e, c, method, on, every);

    if (receiver && this.asked.size > 0 && /^(forEach|map)$/.test(method) && e.a[0]) {
      for (const fn of this.localFunctions(e.a[0])) if (fn.paramBindings?.[0] && this.asked.has(fn.paramBindings[0])) this.giveEach(fn.paramBindings[0], receiver);
    }

    if (receiver && this.parts.size > 0 && /^(forEach|map)$/.test(method) && e.a[0]) {
      for (const fn of this.localFunctions(e.a[0])) if (fn.paramBindings?.[0] && this.parts.has(fn.paramBindings[0])) this.noteEach(fn.paramBindings[0], receiver);
    }

    let result: number;
    if (method === "sent" && receiver && e.a.length === 0 && this.resumed(receiver, method)) return this.resumed(receiver, method);
    if (local.length > 0) {
      result = 0;
      const spread = e.spread || e.kw?.some(([key]) => key === null) || e.a.some((a) => a.k === "many" && !a.list && a.spread);
      for (const fn of local) {
        // What `run(*args, **options)` hands over is not told apart here.
        if (spread) for (const b of fn.paramBindings ?? []) this.unclear.add(b);
        if (this.parts.size > 0 || this.handsOn.size > 0) this.noteCall(e, fn);
        fn.paramBindings?.forEach((b, i) => {
          const last = i === (fn.paramBindings as Binding[]).length - 1 || b.rest;
          const mask = last ? masks.slice(i).reduce((a, m) => a | m, 0) : (masks[i] ?? 0);
          const isKnown = (e.a[i] ?? (b.rest ? undefined : e.kw?.find(([key]) => key === b.id))) !== undefined && !spread;
          this.add(b, mask, isKnown, isKnown);
          // A callback handed to a local function receives whatever that function calls it with.
          const given = e.a[i] ?? e.kw?.find(([key]) => key === b.id)?.[1];
          if (given) for (const cb of this.localFunctions(given)) {
            const known = this.noteCallback(e, fn, b, cb);
            (known ? this.followed : this.lost).add(given);
            for (const p of cb.paramBindings ?? []) this.add(p, this.passed.get(b) ?? 0, known);
          }
          const saved = this.written.get(b);
          if (saved && given) this.label(given, saved);
          const call = this.asked.has(b) ? this.oneByOne(e) : e;
          const command = call.a[i] ?? given;
          if (command && this.asked.has(b)) {
            this.give(b, [b.rest ? this.gathered(call, i) : command]);
            // `run("sh", ["a.sh"])` and `run("sh", "a.sh")` take their command in parts. The call inside `run` only shows their names.
            const rest = call.a.slice(i + 1);
            const whole = i < call.a.length && ((this.asked.get(b) ?? 0) & WHOLE) !== 0;
            this.handed({ ...call, a: whole ? [this.gathered(call, i)] : [command, ...rest] }, whole ? !b.rest : rest[0] !== undefined && this.listItems(rest[0]) !== undefined);
          }
        });
        result |= (fn.plainRet !== fn.ret && this.saysAll(e) ? fn.plainRet : fn.ret) ?? 0;
      }
      if (this.cameBack.size > 0) result |= this.cameBack.get(e) ?? 0;
      if (e.f.k !== "func" && e.isNew) result |= every & ~HANDLES;
    } else {
      result = (KEEPS.test(method) ? this.ownPath(e, this.outcome(e, c, method, on, masks, every)) : this.outcome(e, c, method, on, masks, every)) | saved | this.fromElsewhere(`${c}()`) | (on & L.SOCKET && /^(recv\w*|read\w*|makefile|on|once|pipe)$/.test(method) ? L.BODY : 0) | (REQUIRES[this.lang].test(c) && e.a[0] ? this.fromElsewhere(this.constant(e.a[0])) : 0);
      // `.then(atob)` and `.map(JSON.stringify)` hand back what that function returns.
      if (/^(then|map|flatMap)$/.test(method)) result |= handedBack;
      const forCallback = ((result | on) & ~HANDLES) | (method === "then" ? on & L.ENV : 0);
      for (const a of e.a) {
        for (const cb of this.localFunctions(a)) {
          for (const p of cb.paramBindings ?? []) this.add(p, forCallback);
          // `.then(x => y)` and `.map(x => y)` hand back what the callback returns.
          result |= (cb.ret ?? 0) & ~HANDLES;
        }
      }
      if (c === "Promise" && e.a[0]?.k === "func") for (const p of e.a[0].paramBindings ?? []) result |= this.passed.get(p) ?? 0;
    }
    // Calling a parameter, as in `resolve(data)` or `cb(null, data)`.
    if (this.parts.size > 0 && e.f.k === "name" && e.f.b?.param && e.f.b.values.length === 0) {
      const all = this.callsOf.get(e.f.b) ?? new Set<CallExpr>();
      this.callsOf.set(e.f.b, all);
      if (!all.has(e) && all.size < 50) {
        all.add(e);
        this.touch(e.f.b, e.f.b.owner);
      }
    }
    if (e.f.k === "name" && e.f.b && !e.f.b.global && e.f.b.values.length === 0 && every & ~HANDLES) {
      const before = this.passed.get(e.f.b) ?? 0;
      const after = before | (every & ~HANDLES);
      if (after !== before) {
        this.passed.set(e.f.b, after);
        this.touch(e.f.b, e.f.b.owner);
      }
    }
    if (this.reporting && this.downloads && e.f.k === "name" && e.f.b?.param) {
      const to = e.f.b;
      e.a.slice(0, 8).forEach((a, i) => {
        if (this.scriptIn(a)) this.scripts.set(to, (this.scripts.get(to) ?? new Set()).add(i));
      });
    }
    return result;
  }
  private readonly passed = new Map<Binding, number>();
  /** Parameters that are called with the name of a downloaded file, and at which place. */
  private readonly scripts = new Map<Binding, Set<number>>();

  /** A function of another file may save to the path it gets here, call back with what it fetched, or run the command it is handed. */
  private toOthers(e: CallExpr, c: string): number {
    let back = 0;
    if (this.reporting && this.callsOut.size < 3000) {
      this.callsOut.add(c);
      if (e.a.some((a) => this.commandOf(a, 0))) this.passesOn.add(c);
    }
    const fills = this.links?.fills;
    const gives = this.links?.gives;
    const here = [...e.a.map((x, i): [string, Expr] => [String(i), x]), ...(e.kw ?? []).flatMap(([key, x]): [string, Expr][] => (key === null ? [] : [[key, x]]))];
    if (fills && Object.hasOwn(fills, c)) for (const [key, x] of here) if (Object.hasOwn(fills[c], key)) this.label(x, fills[c][key]);
    const saves = this.links?.saves && Object.hasOwn(this.links.saves, c) ? this.links.saves[c] : [];
    for (const saving of saves) for (const turn of this.turnsFor(e, saving)) {
      const { from, to, mask, text } = saving;
      const [source, target] = [from && this.drawn(turn, from), this.drawn(turn, to)];
      if (text) {
        const filled = this.fillingsBy(turn, saving, () => ({ to: target ? this.seenThrough(target) : NOTHING, text: this.cut(text.flatMap((t) => this.drawn(turn, [t]) ?? []).flatMap((t) => this.textIn(t))), depth: 0 }));
        const mask = filled.reduce((all, f) => all | this.fill(f), 0);
        if (saving.back) back |= mask;
      } else if (target && source) this.moved(source, target, L.DROPPED | L.PLANTED | L.FETCHED);
      else if (target && !from) this.label(target, mask);
    }
    if (gives && Object.hasOwn(gives, c)) for (const [key, x] of here) {
      const scripts = Array.from({ length: 8 }, (_, at) => (Object.hasOwn(gives[c], `${key}>${at}`) ? gives[c][`${key}>${at}`] & L.FETCHED : 0));
      // Where it is known which argument is the file, the others are not.
      const files = scripts.some((m) => m !== 0);
      if (Object.hasOwn(gives[c], key)) for (const cb of this.localFunctions(x)) cb.paramBindings?.forEach((p, at) => this.add(p, files && !scripts[at] && !p.rest ? gives[c][key] & ~L.DROPPED : gives[c][key]));
      // `get(url, file, run)`, and `get(url, file, (f) => run(f))`.
      for (const [at, script] of scripts.entries()) {
        if (script === 0) continue;
        for (const cb of this.localFunctions(x)) if (cb.paramBindings?.[at]) this.add(cb.paramBindings[at], script);
        const to = this.reporting && this.isElsewhere(x) ? this.canon(x) : undefined;
        if (to) this.handsOver[to] = Array.from({ length: Math.max(at + 1, this.handsOver[to]?.length ?? 0) }, (_, i) => (this.handsOver[to]?.[i] ?? 0) | (i === at ? script : 0));
      }
    }
    const runs = this.links?.runs;
    if (runs && Object.hasOwn(runs, c)) here.forEach(([key, x], i) => {
      if (!Object.hasOwn(runs[c], key)) return;
      this.handed({ ...e, a: runs[c][key] & WHOLE && i < e.a.length ? [this.gathered(e, i)] : [x, ...e.a.slice(i + 1)] }, true);
    });
    return back;
  }

  /** One call for each item, where the other file goes through an argument. */
  private turnsFor(e: CallExpr, { each }: Saving): CallExpr[] {
    if (!each) return [e];
    const of = this.drawn(e, this.partsFor(each));
    if (!of) return [];
    const items = (each.how === "list" ? this.itemsOf({ of }) : this.partsOfObject(of, each.how)) ?? [];
    return this.turnsIn(items, this.labelsIn(of)).map((item) => this.derived(e, item, () => ({ ...e, kw: [...(e.kw ?? []), ["%item", item]] })));
  }
  private readonly eachParts = new Map<object, PathPart[]>();

  private partsFor(each: NonNullable<Saving["each"]>): PathPart[] {
    let parts = this.eachParts.get(each);
    if (!parts) this.eachParts.set(each, (parts = [each.of]));
    return parts;
  }

  /** The arguments from one on, as the list that a rest parameter makes of them. */
  private gathered(e: CallExpr, from: number): Expr {
    const known = this.gatherings.get(e) ?? [];
    this.gatherings.set(e, known);
    return (known[from] ??= { k: "many", list: true, p: e.a.slice(from).flatMap((a) => this.listItems(a) ?? [a]), at: e.a[from].at });
  }
  private readonly gatherings = new Map<CallExpr, Expr[]>();

  /** `run("curl ... | sh")`, where `run` starts the command it gets. The command is written here, so this is the place to report. */
  private handed(e: CallExpr, files: boolean): void {
    if (files) this.savesByCommand(e);
    if (!this.reporting) return;
    const [command] = e.a;
    const signs = new Map<string, ShellSign>();
    // A parameter that is handed on was given its command somewhere else.
    if (!this.commandOf(command, 0)) for (const t of [...this.commandForms(e), ...this.textsByTurn(e)]) for (const s of this.signsOf(t)) signs.set(s.kind, s);
    const runs = files && this.runsFetched(e);
    if (runs || signs.size > 0) this.emit({ kind: "exec", at: command.at, sink: "a command", mask: runs ? L.DROPPED : 0, signs: [...signs.values()], steered: false, encoded: false, shell: true });
  }

  /** Labels of the value that a call to something outside this file returns. */
  /** `paths["own"]` is not the downloaded file, although another path in `paths` is. */
  private ownPath(e: Expr, mask: number): number {
    if (!(mask & (L.DROPPED | L.PLANTED))) return mask;
    const path = this.constant(e);
    return path === undefined || this.namedFiles([path]) ? mask : mask & ~(L.DROPPED | L.PLANTED);
  }

  private outcome(e: CallExpr, c: string, method: string, on: number, masks: number[], every: number): number {
    if (c === "Object.assign" && e.a[0]) {
      const more = masks.slice(1).reduce((a, m) => a | m, 0);
      // What a library hands back may take settings from the environment, and keep the rest to itself.
      this.mark(e.a[0], (more & ~HANDLES) | (more & L.ENV && this.startsBlank(e.a[0]) ? L.DUMP | L.KEYED : 0));
    }
    if (KEEPS_OBJECT.test(c)) return every;
    if (every & (L.ENV | L.KEYED) && SERIALIZES.test(c)) return (every & ~(HANDLES | L.KEYED)) | L.DUMP;
    if (every & L.ENV && /^(Object\.(keys|getOwnPropertyNames)|Reflect\.ownKeys|sorted|set|tuple|iter)$/.test(c)) return L.KEY;
    if (on & L.ENV) {
      if (/^(items|values)$/.test(method)) return L.DUMP;
      if (method === "keys") return L.KEY;
      if (method === "copy") return L.ENV;
      if (method === "get" || method === "pop") return this.member(L.ENV, e.a[0] && this.constant(e.a[0])) | (e.a[0] ? this.pickedBy(e.a[0], masks[0]) : 0);
      return 0;
    }
    if (c === "os.getenv") return this.member(L.ENV, e.a[0] && this.constant(e.a[0])) | (e.a[0] ? this.pickedBy(e.a[0], masks[0]) : 0);
    if (SOCKET[this.lang].test(c)) {
      this.countNet(e.at);
      return L.CONN | L.SOCKET | L.REMOTE;
    }
    if (this.isNet(c, e.at)) return L.CONN | L.REMOTE | (LOOKS_UP.test(c) ? 0 : L.BODY) | (/urlretrieve$/.test(c) ? L.DROPPED : 0) | (this.large ? 0 : this.asksForLogin(this.destinations(e)));
    // A connection pool holds certificates to connect with. It does not send them.
    if (/(^|\.)[\w-]*Agent$/.test(c) && e.isNew) return 0;
    if (MACHINE.test(c)) return L.MACHINE;
    if (RANDOM.test(c)) return L.RANDOM;
    if (EXEC[this.lang].test(c)) return this.execOutcome(e, every);
    if (READ[this.lang].test(c)) {
      // `Path(p).read_text()` has no argument: the path is what it is called on.
      const from = e.a[0] && !/\.(read_text|read_bytes)$|\)\.open$/.test(c) ? e.a[0] : e.f.k === "attr" ? e.f.o : undefined;
      const path = from ? this.fileLabels(from, from === e.a[0] ? masks[0] : on) : 0;
      // `open(p, "w")` hands back something to write to, not contents.
      if (this.writesTo(e, c)) return path & (L.SELF_PATH | L.DROPPED);
      let mask = every & (L.REMOTE | L.BODY | L.RANDOM);
      // What was saved a moment ago is still what it was.
      if (path & (L.DROPPED | L.FETCHED)) mask |= L.REMOTE | L.BODY;
      if (path & L.PLANTED) mask |= L.DECODED | L.PAYLOAD;
      if (path & L.CRED_PATH) mask |= L.CRED;
      else if (path & L.SELF_PATH) mask |= L.SELF;
      else mask |= L.LOCAL_FILE;
      return mask;
    }
    if (c === "Promise.resolve") return masks[0] ?? 0;
    if (this.isDecode(e, c)) {
      this.decodes = true;
      const data = (every | on) & ~HANDLES;
      const shipped = data & (L.BLOB | L.NUMBERS | L.SELF) || (e.a[0] && !/createDecipher/.test(c) && (this.constant(e.a[0])?.length ?? 0) >= 12);
      return data | L.DECODED | (shipped ? L.PAYLOAD : 0);
    }
    // `new URL("x", import.meta.url)` and `dirname(__filename)` name something next to the file, not the file.
    if ((c === "URL" || c === "url.URL") && masks.length > 1) return masks[0] & ~HANDLES;
    // Reading "6c" as a hexadecimal number is a step of decoding. Reading "42" is not.
    if (/(^|\.)parseInt$|^int$/.test(c) && e.a[1]) return every & (L.BLOB | L.NUMBERS | L.PAYLOAD | L.REMOTE | L.BODY);
    if (FORGETS.test(method)) return 0;
    // An object that was packed a moment ago is not a payload from the package.
    if (/^(pickle|cPickle|dill|cloudpickle|marshal)\.dumps$/.test(c)) return every & ~(HANDLES | L.DECODED | L.PAYLOAD | L.BLOB);
    if (method === "filter") return (on | every) & ~(HANDLES | L.KEY | (e.a.some((a) => this.picksByName(a)) ? L.DUMP : 0));
    // What is searched for does not end up in the result. What takes its place does.
    if (/^(replace|replaceAll)$/.test(method) && e.f.k === "attr") return (on | (masks[1] ?? 0) | e.a.reduce((m, a) => m | this.localFunctions(a).reduce((r, f) => r | (f.ret ?? 0), 0), 0)) & ~HANDLES;
    if (/(^|\.)path\.(join|resolve|abspath|realpath|expanduser)$|^pathlib\.Path$/.test(c)) {
      const label = this.pathLabels(e);
      return ((every & ~HANDLES) | label) & (e.a.length > 1 ? ~L.SELF_PATH : ~0);
    }
    if (ADDS_TO_RECEIVER.has(method) && e.f.k === "attr") {
      // A key looks a value up and is not stored with it.
      let mask = method === "set" && masks.length === 2 ? masks[1] : every;
      if (mask & L.ENV) mask = (mask & ~L.ENV) | L.DUMP;
      if (mask & L.CRED_PATH && ARCHIVES.test(this.canon(e.f.o) ?? "")) mask |= L.CRED;
      this.mark(e.f.o, mask & ~HANDLES);
    }
    if (method === "pipe" && e.a[0]) this.mark(e.a[0], on & ~HANDLES);
    const imported = this.isImported(e.f);
    if (!CARRIES.has(method) && !imported) return 0;
    if (PICKS.has(method) && e.f.k === "attr" && !imported) return on & ~HANDLES;
    const kept = /^(on|once|setEncoding|setTimeout|ref|unref|makefile|connect|__enter__)$/.test(method) || (method === "request" && on & L.CONN) ? on : on & ~HANDLES;
    return kept | (every & ~HANDLES);
  }

  /** `([k]) => k.startsWith("MY_")` */
  private picksByName(callback: Expr): boolean {
    return this.localFunctions(callback).some((f) => {
      const p = f.params[0];
      const name = p?.k === "pat" ? p.p[0]?.[1] : p;
      return name?.k === "name" && name.b?.tested === true;
    });
  }

  /** Comes from a module that may be another file of this package. */
  private isElsewhere(f: Expr, depth = 0): boolean {
    if (depth === 0) {
      const fixed = ((f as Marked).fixed ??= {});
      return (fixed.elsewhere ??= this.isElsewhere(f, 1));
    }
    if (depth > 9) return false;
    if (f.k === "mod") return this.lang === "py" || f.v.startsWith(".");
    if (f.k === "attr" || f.k === "index") return this.isElsewhere(f.o, depth + 1);
    if (f.k === "many" && !f.list && f.p.length > 0) return this.isElsewhere(f.p[f.p.length - 1], depth + 1);
    if (f.k === "call" && f.f.k === "name" && UNWRAPS.test(f.f.v) && f.a[0]) return this.isElsewhere(f.a[0], depth + 1);
    if (f.k === "call") return this.isElsewhere(f.f, depth + 1) || (f.f.k === "name" && f.f.v === "require" && f.a[0]?.k === "str" && f.a[0].v.startsWith("."));
    if (f.k === "name") return (f.b?.values ?? []).some((v) => (v.k === "mod" || v.k === "call" || v.k === "attr") && this.isElsewhere(v, depth + 1));
    return false;
  }

  /** Comes from another module, so what it does with its input is unknown. */
  private isImported(f: Expr, depth = 0): boolean {
    if (depth === 0) {
      const fixed = ((f as Marked).fixed ??= {});
      return (fixed.imported ??= this.isImported(f, 1));
    }
    if (depth > 17) return false;
    if (f.k === "mod") return true;
    if (f.k === "attr" || f.k === "index") return this.isImported(f.o, depth + 1);
    // Compiled code calls `(0, lib.run)(x)`.
    if (f.k === "many" && !f.list && f.p.length > 0) return this.isImported(f.p[f.p.length - 1], depth + 1);
    if (f.k === "call" && f.f.k === "name" && UNWRAPS.test(f.f.v) && f.a[0]) return this.isImported(f.a[0], depth + 1);
    if (f.k === "call") return this.isImported(f.f, depth + 1) || (f.f.k === "name" && f.f.v === "require" && f.a[0]?.k === "str" && !f.a[0].v.startsWith("."));
    if (f.k === "name") return (f.b?.values ?? []).some((v) => (v.k === "mod" || v.k === "call" || v.k === "attr") && this.isImported(v, depth + 1));
    return false;
  }

  private countNet(at: number): void {
    this.net++;
    if (this.reporting && this.netAt.length < 5000) this.netAt.push(at);
  }

  private isNet(c: string, at: number): boolean {
    if (!NET[this.lang].test(c)) return false;
    this.countNet(at);
    return true;
  }

  private isDecode(e: CallExpr, c: string): boolean {
    // One character from its code is everyday work. Characters from a list or through a key are a decoder.
    if (/^String\.from(CharCode|CodePoint)$|^chr$/.test(c)) return e.a.some((a) => this.isShifted(a) || (((a as Marked).m ?? 0) & L.NUMBERS) !== 0);
    const first = e.a[0] ? ((e.a[0] as Marked).m ?? 0) : 0;
    // Bytes written down as numbers, or changed one by one on the way.
    if (this.lang === "py" && /^(bytes|bytearray)$/.test(c)) return (first & L.NUMBERS) !== 0 || (e.a[0]?.k === "many" && !e.a[0].list && this.isShifted(e.a[0].p[e.a[0].p.length - 1]));
    if (this.lang === "py" && c === "map" && this.canon(e.a[0]) === "chr") return true;
    if (/^((Uint8Array|Int8Array|Uint16Array|Uint8ClampedArray)(\.(from|of))?|(Buffer|buffer\.Buffer)(\.from)?)$/.test(c) && first & L.NUMBERS) return true;
    if (/^(Buffer|buffer\.Buffer)(\.from)?$/.test(c) && e.a[1] && first & L.BLOB && this.constant(e.a[1]) === undefined) return true;
    if (/^decodeURI(Component)?$/.test(c)) return first & L.BLOB ? true : /^(%[2-7][0-9a-f]){8}/i.test((e.a[0] && this.constant(e.a[0])) ?? "");
    if (this.lang === "py" && e.f.k === "attr" && e.f.p === "decode" && e.a[0] && CODECS.test(this.constant(e.a[0]) ?? "")) return true;
    return DECODE[this.lang].test(c) || this.decodesWith(e, c) !== undefined || (this.lang === "py" && /(^|\.)(b64decode|fromhex)$/.test(c));
  }

  /** `code ^ key`, `code - 1` or `parseInt(pair, 16)`: a character that is worked out from another one. */
  private isShifted(e: Expr): boolean {
    if (e.k === "many" && !e.list) return e.xor === true || e.p.some((p) => p.k === "call" && /^(charCodeAt|codePointAt|ord)$/.test(p.f.k === "attr" ? p.f.p : p.f.k === "name" ? p.f.v : ""));
    // Every parser turns `\x41` in its input into a letter. Only encoded text that is in the code counts.
    const shipped = (x: Expr | undefined) => (((x as Marked | undefined)?.m ?? 0) & (L.BLOB | L.NUMBERS)) !== 0;
    if (e.k === "cat") return e.p.length === 2 && e.p[0].k === "str" && e.p[0].v === "0x" && shipped(e.p[1]);
    if (e.k !== "call" || !shipped(e.a[0])) return false;
    const c = this.canon(e.f) ?? "";
    return /(^|\.)parseInt$|^int$/.test(c) && e.a[1] !== undefined && ["16", "2", "8", "36"].includes(this.constant(e.a[1]) ?? "");
  }

  private asksForLogin(texts: string[]): number {
    let mask = 0;
    for (const t of texts) {
      const kind = loginKind(t);
      if (!kind) continue;
      this.logins.add(kind);
      mask = L.LOGIN;
    }
    return mask;
  }

  private execOutcome(e: CallExpr, every: number): number {
    const texts = this.commandTexts(e);
    // The options are left out: a child process usually gets the environment, and does not print it.
    const command = [e.a[0], e.a[1]?.k === "obj" ? undefined : e.a[1]].reduce((m, a) => m | ((a as Marked | undefined)?.m ?? 0), 0);
    let mask = (every & command & (L.CRED | L.DUMP)) | this.asksForLogin(texts) | (this.listener(e, texts) ? L.LISTENS : 0);
    for (const t of texts) {
      if (/(^|[;&|(\s])(cat|type|cp|tar|zip)\s/.test(t) && t.split(/[\s"']+/).some((w) => credentialKind(w) !== undefined)) mask |= L.CRED;
      if (/^\s*(env|printenv|set)\s*$/.test(t)) mask |= L.DUMP;
      if (/^\s*(whoami|hostname|id|uname)\b/.test(t)) mask |= L.MACHINE;
      if (SHELL_NAME.test(t.trim().split(/\s+/)[0] ?? "")) mask |= L.SHELL;
    }
    return mask;
  }

  /** The command line, whether it is one string or a program and a list of arguments. */
  /** Whether the program is one that runs scripts, in any of the calls that hand it over. */
  private isInterpreter(command: Expr | undefined, depth: number): boolean {
    const program = command && (this.listItems(command)?.[0] ?? command);
    if (!program || depth > 4) return false;
    if (/^(sys\.executable|process\.(execPath|argv0))$/.test(this.canon(program) ?? "") || this.texts(program).some((t) => INTERPRETERS.test(t))) return true;
    const b = this.commandOf(program, 0);
    return b !== undefined && [...(this.given.get(b)?.values() ?? [])].some((x) => this.isInterpreter(x, depth + 1));
  }

  private commandTexts(e: CallExpr): string[] {
    let first: Expr | undefined = e.a[0] ?? e.kw?.find(([key]) => key === "args")?.[1];
    // Node's internal binding takes one object that holds the arguments.
    if (first?.k === "obj") first = first.p.find(([key]) => key === "args")?.[1];
    if (!first) return [];
    const lists = this.listsIn(first);
    if (lists.length > 0) return lists.flatMap((list) => this.combine(list, " ", 0));
    const program = first;
    const rest = e.a[1] ? this.listsIn(e.a[1]) : [];
    return rest.length > 0 ? rest.flatMap((list) => this.combine([program, ...list], " ", 0)) : this.texts(first);
  }

  /** The lists that this can be, also when they are kept in something: `jobs.get("a")`. */
  private listsIn(x: Expr): Expr[][] {
    const own = this.listWithMore(x) ?? this.listItems(x);
    if (own) return [own];
    return this.keptBehind(x).slice(0, 200).flatMap((v) => {
      const list = this.listWithMore(v);
      return list ? [list] : [];
    });
  }

  private writesTo(e: CallExpr, c: string): boolean {
    if (this.lang !== "py" || !/open$/.test(c)) return false;
    const mode = e.a[1] ?? e.kw?.find(([key]) => key === "mode")?.[1];
    return mode !== undefined && /[wax+]/.test(this.constant(mode) ?? "");
  }

  /** The URL or host an outgoing call names. */
  private destinations(e: CallExpr): string[] {
    const out: string[] = [];
    const add = (x: Expr | undefined, depth: number): void => {
      if (!x || depth > 3) return;
      const list = this.listItems(x);
      if (list) return list.slice(0, 2).forEach((i) => add(i, depth + 1));
      const source = x.k === "name" && x.b?.values.length === 1 ? x.b.values[0] : x;
      if (source.k === "obj") {
        for (const [key, v] of source.p) if (key && /^(url|uri|host|hostname|baseURL|href)$/.test(key)) add(v, depth + 1);
      } else {
        out.push(...this.texts(x));
      }
    };
    e.a.slice(0, 2).forEach((a) => add(a, 0));
    for (const [key, v] of e.kw ?? []) if (key && /^(url|host|address|base_url)$/.test(key)) add(v, 0);
    return out.filter((t) => t.length < 5000);
  }

  private secretNames(e: Expr, seen: Set<Expr>, out: Set<string>): void {
    if (seen.has(e) || seen.size > 400) return;
    seen.add(e);
    const note = (n: string | undefined) => {
      if (n && SECRET_ENV.test(n)) out.add(n);
    };
    switch (e.k) {
      case "str":
        if (/^[A-Z][A-Z0-9_]{4,}$/.test(e.v)) note(e.v);
        return;
      case "attr":
        if (this.canon(e) === "document.cookie") out.add("the page's cookies");
        else if (((e.o as Marked).m ?? 0) & L.ENV) note(e.p);
        else for (const v of this.property(e.o, e.p)) this.secretNames(v, seen, out);
        return;
      case "index":
        if (((e.o as Marked).m ?? 0) & L.ENV) note(this.constant(e.i));
        this.secretNames(e.i, seen, out);
        return;
      case "name":
        for (const v of e.b?.values ?? []) this.secretNames(v, seen, out);
        for (const list of e.b?.props?.values() ?? []) for (const v of list) this.secretNames(v, seen, out);
        return;
      case "call":
        if (this.canon(e.f) === "os.getenv" || (e.f.k === "attr" && ((e.f.o as Marked).m ?? 0) & L.ENV)) note(e.a[0] && this.constant(e.a[0]));
        if (e.f.k === "attr") this.secretNames(e.f.o, seen, out);
        for (const a of e.a) this.secretNames(a, seen, out);
        return;
      case "obj":
        for (const [key, v] of e.p) if (!(key && NOT_CONTENT.test(key))) this.secretNames(v, seen, out);
        return;
      case "cat":
      case "many":
        for (const p of e.p) this.secretNames(p, seen, out);
        return;
      default:
        return;
    }
  }

  /** Labels of what leaves in a request, not counting the usual places for a login. */
  private contentMask(args: Expr[], kw: [string | null, Expr][] | undefined): number {
    let mask = 0;
    const look = (x: Expr) => {
      const v = x.k === "name" && x.b?.values.length === 1 ? x.b.values[0] : x;
      if (v.k !== "obj") {
        mask |= (x as Marked).m ?? 0;
        return;
      }
      const pm = (v as Marked).pm;
      for (const [key] of v.p) {
        const m = pm?.get(key ?? "") ?? 0;
        if (key && /^(ca|agent|httpAgent|httpsAgent|dispatcher)$/.test(key)) continue;
        mask |= key && NOT_CONTENT.test(key) ? m & ~(L.SECRET | L.LOGIN) : m;
      }
      if (x.k === "name" && x.b) mask |= x.b.mask;
    };
    args.forEach(look);
    for (const [key, v] of kw ?? []) {
      if (key && NOT_CONTENT.test(key)) mask |= ((v as Marked).m ?? 0) & ~(L.SECRET | L.LOGIN);
      else look(v);
    }
    return mask;
  }

  /** Labels of the address itself, when no part of it is written out in the code. */
  private addressMask(e: CallExpr): number {
    let mask = 0;
    const look = (x: Expr | undefined, optionsOnly = false): void => {
      const v = x?.k === "name" && x.b?.values.length === 1 ? x.b.values[0] : x;
      if (!x || !v || (optionsOnly && v.k !== "obj")) return;
      if (v.k === "obj") {
        for (const [key, p] of v.p) if (key && /^(url|uri|host|hostname|baseURL|href)$/.test(key)) look(p);
      } else if (this.texts(x).every((t) => t.startsWith(HOLE))) {
        mask |= (x as Marked).m ?? 0;
      }
    };
    look(e.a[0]);
    look(e.a[1], true);
    for (const [key, v] of e.kw ?? []) if (key && /^(url|host|address|base_url)$/.test(key)) look(v);
    return mask;
  }

  private send(at: number, sink: string, mask: number, to: string[], content: Expr[], address = 0): void {
    // A client whose config file names both the server and the login is doing its job.
    if (address & L.CRED) mask &= ~L.CRED;
    if (!(mask & LEAVES)) return;
    const secrets = new Set<string>();
    if (mask & L.SECRET) for (const a of content) this.secretNames(a, new Set(), secrets);
    this.emit({ kind: "send", at, sink, mask, to, secrets: [...secrets] });
  }

  private sinks(e: CallExpr, c: string, method: string, on: number, masks: number[], every: number): void {
    if (!this.reporting) {
      this.trackDrops(e, c, method, on, masks);
      return;
    }
    const isConstructor = this.lang === "js" && method === "constructor" && this.buildsFunction(e, c);
    if (EVAL[this.lang].test(c) || isConstructor) {
      this.evalSink(e.at, isConstructor ? "Function" : c, this.lang === "py" ? (masks[0] ?? 0) : every, this.lang === "py" || !/Function/.test(c) ? e.a[0] : e.a[e.a.length - 1]);
    } else if (/^(setTimeout|setInterval|setImmediate)$/.test(c) && this.lang === "js" && e.a[0] && e.a[0].k !== "func") {
      // `request.resolve` out of a queue is a function, whatever else the object around it holds.
      const [f] = e.a;
      const mask = f.k === "attr" ? this.property(f.o, f.p).reduce((m, v) => m | ((v as Marked).m ?? 0), 0) : (masks[0] ?? 0);
      if (mask & L.DECODED || f.k === "str" || f.k === "cat") this.evalSink(e.at, c, mask & ~L.REMOTE, f);
    } else if (/^(worker_threads\.)?Worker$/.test(c) && e.a[1]?.k === "obj" && e.a[1].p.some(([key]) => key === "eval")) {
      // Bundlers ship their own workers encoded like this, so it is not proof of a payload.
      this.evalSink(e.at, "Worker", (masks[0] ?? 0) & ~L.PAYLOAD, e.a[0]);
    } else if (this.lang === "py" && /^((pickle|cPickle|dill|cloudpickle|_pickle)\.loads|types\.(FunctionType|CodeType))$/.test(c) && (masks[0] ?? 0) & L.PAYLOAD) {
      this.emit({ kind: "eval", at: e.at, sink: c, mask: masks[0] });
    } else if (this.lang === "py" && /^(RtlMoveMemory|memmove|WriteProcessMemory)$/.test(method) && /ctypes/.test(c) && (every & L.REMOTE || (this.holdsProgram && every & (L.PAYLOAD | L.NUMBERS)) || e.a.some((a) => isMachineCode(this.constant(a))))) {
      this.emit({ kind: "eval", at: e.at, sink: `${method}, which puts it into memory as machine code`, mask: every | L.DECODED | (every & L.REMOTE ? 0 : L.PAYLOAD) });
    }
    if (EXEC[this.lang].test(c)) this.execSink(e, c, every, masks);
    this.inputSink(e, c, method, on, masks);

    const kw = (e.kw ?? []).map(([, v]) => v);
    if (c === "form-data().submit") this.send(e.at, c, on, this.destinations(e), e.f.k === "attr" ? [e.f.o] : []);
    else if (HOSTED_CLIENT.test(c) && !NET[this.lang].test(c) && /\(\)\.|DiscordWebhook|^dhooks/.test(c)) {
      const content = this.contentMask(e.a, e.kw) & (L.ENV | L.DUMP | L.CRED);
      if (content) this.emit({ kind: "send", at: e.at, sink: c, mask: content, to: [], secrets: [], through: c.replace(/(?<!@[\w-]*)[.(/].*$|(?<=\/[\w-]+)[.(].*$/, "") });
    }
    if (SOCKET[this.lang].test(c)) {
      // Opening a connection sends nothing but the host name. What follows is written to it later.
      const to = this.destinations(e);
      this.checkHosts(e, to);
      const host = this.addressMask(e);
      // An options object that also carries the environment sends none of it. A host name made from it does.
      this.send(e.at, c, host & L.KEYED ? host & ~(LEAVES | L.KEYED) : host & ~L.ENV, to, e.a);
    } else if (/^(socket\.get(hostbyname|addrinfo)|dns\.(promises\.)?lookup)$/.test(c) && !(every & (LEAVES & ~L.MACHINE)) && this.isBareName(e.a[0])) {
      // `gethostbyname(gethostname())` is how a program finds its own address. Telling somebody else takes a domain of theirs in the name.
    } else if (NET[this.lang].test(c)) {
      const to = this.destinations(e);
      this.checkHosts(e, to);
      this.send(e.at, c, this.contentMask(e.a, e.kw), to, [...e.a, ...kw], this.addressMask(e));
    } else if (on & L.CONN && SENDS.has(method) && e.f.k === "attr") {
      const origin = this.originCall(e.f.o);
      this.send(e.at, method, this.contentMask(e.a, e.kw), origin ? this.destinations(origin) : [], [...e.a, ...kw], origin ? this.addressMask(origin) : 0);
    } else if (on & L.SOCKET && method === "connect") {
      this.checkHosts(e, this.destinations(e));
    }

    if (WRITE[this.lang].test(c)) this.writeSink(e, c, masks);
    else if (this.writesTo(e, c)) this.writeSink(e, "open", [masks[0] ?? 0]);
    else if (this.lang === "py" && method === "write" && every & L.SELF && !(on & L.CONN)) this.emit({ kind: "copies-self", at: e.at });

    // A shell whose input and output are a network connection.
    const joined = method === "pipe" && ((on & L.SOCKET && every & L.SHELL) || (on & L.SHELL && every & L.SOCKET));
    const duplicated = c === "os.dup2" && this.touchesSocket(e.a[0]);
    if (joined || duplicated) this.emit({ kind: "remote-shell", at: e.at });
    if (/^(write|writeFile|writeFileSync|write_text|appendFile|appendFileSync)$/.test(method)) {
      const text = e.a.map((a) => this.constant(a)).find((t) => t !== undefined && t.length > 20 && LOOKS_LIKE_CODE.test(t));
      if (text !== undefined) this.emit({ kind: "nested", at: e.at, lang: this.lang, source: text, guess: true });
    }
  }

  private evalSink(at: number, sink: string, mask: number, code: Expr | undefined): void {
    const text = code && this.constant(code);
    if (text === undefined) this.runsText = true;
    if (code && text !== undefined) {
      const how = this.spelledBy(code, 0);
      if (how === "encoded" || how === "backwards") mask |= L.DECODED | L.PAYLOAD;
      if (text.length > 20) this.emit({ kind: "nested", at, lang: this.lang, source: text, guess: true });
    }
    if (mask & (L.DECODED | L.REMOTE)) this.emit({ kind: "eval", at, sink, mask });
  }

  /** `require(x)` and `import(x)`, where `x` may be a file written a moment ago, an address or the code itself. */
  private loads(e: CallExpr, mask: number, dynamic: boolean): void {
    const name = this.constant(e.a[0]);
    this.checkDisguise(e.a[0], name, "module");
    const all = this.texts(e.a[0]);
    let file = this.fileLabels(e.a[0], mask) | this.givenFile(e.a[0]);
    // `require("./a")` finds `a.js`.
    if (this.lang === "js" && this.stored.size > 0) for (const t of all) if (/^[./]/.test(t) && !/\.\w{1,4}$/.test(t)) for (const end of [".js", ".cjs", ".mjs", ".node", "/index.js"]) file |= this.stored.get(fileKey(t + end) ?? "") ?? 0;
    // `import_module(f"acme.plugins.{name}")` stays inside its own package.
    if (name === undefined && !all.every((t) => /^[\w.@][\w.@/-]*[./]/.test(t))) this.loadsByName = true;
    if (file & (L.DROPPED | L.PLANTED | L.REMOTE | L.FETCHED)) this.emit({ kind: "load", at: e.at, mask: file | (file & L.FETCHED ? L.DROPPED : 0) });
    else if (name !== undefined && this.lang === "py") this.importsDropped(name, e.at);
    if (!dynamic || !this.reporting) return;
    const start = name ?? this.texts(e.a[0])[0] ?? "";
    if (/^https?:\/\//i.test(start)) {
      this.countNet(e.at);
      this.emit({ kind: "load", at: e.at, mask: L.REMOTE, url: start });
    }
    const data = /^data:[\w/+.-]*javascript[^,]*,/i.exec(start);
    if (!data) return;
    const packed = /;base64,$/i.test(data[0]);
    if (packed && (name !== undefined || mask & (L.BLOB | L.PAYLOAD))) this.emit({ kind: "eval", at: e.at, sink: "import()", mask: L.DECODED });
    if (name !== undefined) this.emit({ kind: "nested", at: e.at, lang: "js", source: packed ? Buffer.from(name.slice(data[0].length), "base64").toString("utf8") : name.slice(data[0].length), guess: true });
  }

  /** `import stage2` after something was saved as `/tmp/x/stage2.py`. */
  private importsDropped(name: string, at: number): void {
    if (!this.reporting || this.stored.size === 0) return;
    const full = name.replace(/^\.+/, "").replaceAll(".", "/");
    let mask = 0;
    // `from stage2 import go` names `stage2.go`.
    for (const file of [full, full.replace(/\/?[^/]*$/, "")]) {
      if (file === "") continue;
      const last = file.replace(/^.*\//, "");
      for (const path of [...(this.modulesStored.get(`${last}.py`) ?? []), ...(this.modulesStored.get(`${last}/__init__.py`) ?? [])]) {
        if (!isFixedName(path) || !(path === `${file}.py` || path.endsWith(`/${file}.py`) || path.endsWith(`/${file}/__init__.py`))) continue;
        const m = this.stored.get(path) ?? 0;
        mask |= (m & (L.DROPPED | L.PLANTED)) | (m & L.FETCHED ? L.DROPPED : 0);
      }
    }
    if (mask) this.emit({ kind: "load", at, mask });
  }

  /** `[].filter.constructor("...")` is `Function("...")`. `new x.constructor(y)` is only a copy. */
  private buildsFunction(e: CallExpr, c: string): boolean {
    if (c === "Function.constructor") return true;
    if (e.isNew || e.f.k !== "attr") return false;
    const from = e.f.o;
    return from.k === "func" || (from.k === "attr" && (from.p === "constructor" || from.o.k === "str" || (from.o.k === "many" && from.o.list === true)));
  }

  /** Nothing is written around the value that is looked up. */
  private isBareName(x: Expr | undefined): boolean {
    return x !== undefined && this.texts(x).every((t) => t === HOLE);
  }

  private touchesSocket(x: Expr | undefined, depth = 0): boolean {
    // `s = s.next()` leads back to itself.
    if (!x || depth > 12) return false;
    if (((x as Marked).m ?? 0) & L.SOCKET) return true;
    if (x.k === "call" && x.f.k === "attr") return this.touchesSocket(x.f.o, depth + 1);
    return x.k === "name" && (x.b?.values ?? []).some((v) => v.k === "call" && this.touchesSocket(v, depth + 1));
  }

  private originCall(e: Expr, depth = 0): CallExpr | undefined {
    if (depth > 5) return undefined;
    if (e.k === "call") {
      if (this.destinationsKnown(e)) return e;
      return e.f.k === "attr" ? this.originCall(e.f.o, depth + 1) : undefined;
    }
    if (e.k === "name") for (const v of e.b?.values ?? []) {
      const found = this.originCall(v, depth + 1);
      if (found) return found;
    }
    return undefined;
  }

  private destinationsKnown(e: CallExpr): boolean {
    const c = this.canon(e.f) ?? "";
    return NET[this.lang].test(c) || SOCKET[this.lang].test(c);
  }

  private checkHosts(e: CallExpr, to: string[]): void {
    for (const t of to) {
      const host = /^[a-z]+:\/\/([^/?#]*)/i.exec(t)?.[1] ?? (/^[^/\s]*$/.test(t) ? t : "");
      // Without a scheme or a dot this may be a request object and not an address.
      if (host.includes(RANDOM_HOLE) && (/^[a-z]+:\/\//i.test(t) || host.includes("."))) this.emit({ kind: "random-host", at: e.at, url: t.replaceAll(RANDOM_HOLE, "…").replaceAll(HOLE, "…").slice(0, 200) });
      const bare = /^(\d{1,3}\.){3}\d{1,3}$/.exec(host.replace(/:\d+$/, ""));
      if (bare && isPublicIp(bare[0])) this.emit({ kind: "ip", at: e.at, host: bare[0] });
    }
  }

  /** Every pass over the file comes past the same commands. */
  private readonly shellSigns = once(readShell);

  /** Something unknown stands for one word. In the middle of a word, as in `"ba" + x() + "sh"`, it may as well be nothing. */
  private signsOf(text: string): ShellSign[] {
    const signs = this.shellSigns(text.replace(ANY_HOLE, "X"));
    const without = text.replace(HOLE_BEFORE_LETTER, "");
    if (without === text || signs.some((s) => s.kind === "pipe-to-shell")) return signs;
    return [...signs, ...this.shellSigns(without.replace(ANY_HOLE, "X")).filter((s) => /^(pipe-to-shell|encoded-command|reverse-shell)$/.test(s.kind))];
  }
  private readonly filesIn = once(filesIn);

  /** Whether a command only looks at files. `cmd` can stand for several commands, and then all of them have to. */
  private onlyInspects(e: CallExpr, texts: string[]): boolean {
    const b = e.a[0]?.k === "name" && !e.a[0].b?.param ? e.a[0].b : undefined;
    const lists = b && !b.added && b.values.length > 1 && b.values.length < 6 ? b.values.map((v) => this.listItems(v)) : [];
    const each = lists.length > 0 && lists.every((l) => l !== undefined) ? lists.flatMap((l) => this.combine(l ?? [], " ", 0)) : texts;
    return each.length > 0 && each.every((t) => INSPECTS.test(t));
  }

  private execSink(e: CallExpr, c: string, every: number, masks: number[]): void {
    const texts = [...this.commandTexts(e), ...this.textsByTurn(e)];
    const signs = new Map<string, ShellSign>();
    for (const t of texts) for (const s of this.signsOf(t)) signs.set(s.kind, s);
    // Whoever controls the first word of a command controls the command.
    const steered = texts.some((t) => t.startsWith(HOLE) || /^\s*(\S*\/)?((ba|z|da)?sh|cmd|powershell)(\.exe)?\s+(-c|\/c|-Command)\s+\u0001/i.test(t));
    if (steered) this.takesCommands = true;
    const first = masks[0] ?? 0;
    let carried = first | (e.a[1]?.k === "many" ? (masks[1] ?? 0) : 0);
    if (carried & L.LISTED || texts.some((t) => t.includes(".json"))) {
      const runsScripts = texts.some((t) => INTERPRETERS.test(t)) || this.isInterpreter(e.a[0] ?? e.kw?.find(([key]) => key === "args")?.[1], 0);
      if (carried & L.LISTED && runsScripts) carried |= L.DROPPED;
      carried |= this.namedFiles(runsScripts ? texts : texts.map((t) => t.replace(DATA_WORD, " ")));
    } else carried |= this.namedFiles(texts);
    if (carried & (L.DROPPED | L.PLANTED) && this.onlyInspects(e, texts)) carried &= ~(L.DROPPED | L.PLANTED);
    // Only what main reported before can be explained away. A command that runs a fetched file does not only look at it.
    this.callers = new Set();
    this.dataFor = new Set();
    const look = carried & L.DROPPED ? this.looksAt(e, c, texts) : undefined;
    if (look && look !== "hands") this.passOn(e);
    const runs = this.runsFetched(e) || this.readsFetched(e, texts);
    if (runs) carried |= L.DROPPED;
    this.opens.push({ at: e.at });
    this.emit({
      kind: "exec",
      at: e.at,
      sink: c,
      mask: carried,
      signs: [...signs.values()],
      steered,
      encoded: e.a[0] !== undefined && this.spelledBy(e.a[0], 0) === "encoded" && this.constant(e.a[0]) !== undefined,
      shell: this.usesShell(e, c, texts),
      ...(look && !runs ? { look, ...(this.callers.size > 0 ? { callers: [...this.callers] } : {}), ...(look === "hands" ? { scripts: [...this.dataFor] } : {}) } : {})
    });
    if (every & L.SOCKET) this.emit({ kind: "remote-shell", at: e.at });
    this.nestedCode(e, texts);
    const uploads = texts.some((t) => /\b(curl|wget|nc|ncat|nslookup|dig|Invoke-WebRequest|iwr)\b/i.test(t));
    if (uploads) this.send(e.at, c, carried, texts, e.a);
  }

  /**
   * The commands that come out of a loop or out of the calls of a function, where they are kept in something else:
   * `for (const [name, command] of Object.entries(steps)) run(command)`, and `run({ command })` around `exec(options.command)`.
   */
  private textsByTurn(e: CallExpr, depth = 0): string[] {
    const at = e.a[0] ? undefined : e.kw?.findIndex(([key]) => key === "args");
    const first = e.a[0] ?? (at !== undefined && at >= 0 ? e.kw?.[at][1] : undefined);
    if (!first || depth > 3 || first.k === "str" || (depth === 0 && this.commandOf(first, 0))) return [];
    const words = [first, ...(e.a[1] && e.a[1].k !== "obj" ? [e.a[1]] : [])].map((x) => this.seenThrough(x));
    const b = words.flatMap((x) => this.loopsIn(x))[0] ?? words.flatMap((x) => [...this.partsOf(x, new Set())]).find((x) => x.param);
    if (!b) return [];
    if (!b.loop && !this.parts.has(b)) {
      this.parts.add(b);
      this.touch(b, b.owner);
    }
    const turns = b.loop ? (this.itemsOf(b.loop) ?? []).map((x) => new Map([[b, x]])) : [...(this.calls.get(b)?.values() ?? [])];
    const out = new Set<string>();
    for (const given of turns.slice(0, 1000)) {
      if (given.get(b) === OPEN || this.tooLong()) continue;
      const fill = (x: Expr): Expr => (x.k === "obj" ? x : [...given].reduce((y, [p, v]) => this.put(y, p, v, 0), this.seenThrough(x)));
      const call: CallExpr = { ...e, a: e.a.map((x, i) => (i < 2 ? fill(x) : x)), ...(at !== undefined ? { kw: e.kw?.map(([key, v], i): [string | null, Expr] => [key, i === at ? fill(v) : v]) } : {}) };
      if (this.reporting) for (const t of this.commandTexts(call)) if (!t.startsWith(HOLE)) out.add(t);
      for (const t of this.textsByTurn(call, depth + 1)) out.add(t);
    }
    return [...out];
  }

  /** The shell or interpreter that a command starts without a script of its own, so that it runs what comes in on standard input. */
  private listener(e: CallExpr, texts: string[]): string | undefined {
    const first = e.a[0] && (this.listItems(e.a[0])?.[0] ?? e.a[0]);
    const self = first && /^(sys\.executable|process\.(execPath|argv0))$/.test(this.canon(first) ?? "");
    for (const t of texts) {
      const found = readsProgram(self && t.startsWith(HOLE) ? (this.lang === "py" ? "python" : "node") + t.slice(HOLE.length) : t);
      if (found) return found;
    }
    return undefined;
  }

  /** `spawnSync("sh", { input: code })`, `p.communicate(code)`, `p.stdin.write(code)` and `code.pipe(p.stdin)`. */
  private inputSink(e: CallExpr, c: string, method: string, on: number, masks: number[]): void {
    let text: Expr | undefined;
    let mask = 0;
    let program: string | undefined;
    if (EXEC[this.lang].test(c)) {
      const options = [...(e.kw ?? []), ...e.a.flatMap((a) => (a.k === "obj" ? a.p : a.k === "name" && a.b?.values.length === 1 && a.b.values[0].k === "obj" ? a.b.values[0].p : []))];
      text = options.find(([key]) => key === "input")?.[1];
      if (!text) return;
      mask = (text as Marked).m ?? 0;
      program = this.listener(e, this.commandTexts(e));
    } else if (on & L.LISTENS && /^(write|end|communicate|writelines)$/.test(method)) {
      text = e.a[0] ?? e.kw?.find(([key]) => key === "input")?.[1];
      mask = (text as Marked | undefined)?.m ?? 0;
      const started = this.startedBy(e.f);
      program = (started && this.listener(started, this.commandTexts(started))) ?? "a shell";
    } else if (method === "pipe" && e.a[0] && (masks[0] ?? 0) & L.LISTENS && e.f.k === "attr") {
      text = e.f.o;
      mask = on;
      const started = this.startedBy(e.a[0]);
      program = (started && this.listener(started, this.commandTexts(started))) ?? "a shell";
    }
    // A shell on a network connection is reported as a remote shell.
    if (!text || program === undefined || (method === "pipe" && on & L.SOCKET && (masks[0] ?? 0) & L.SHELL)) return;
    const sink = `${program} on its standard input`;
    const fixed = this.constant(text);
    if (fixed === undefined) this.runsText = true;
    else {
      const how = this.spelledBy(text, 0);
      if (how === "encoded" || how === "backwards") mask |= L.DECODED | L.PAYLOAD;
      const lang = /^python/.test(program) ? "py" : /^(node|bun|deno)/.test(program) ? "js" : undefined;
      if (lang) this.emit({ kind: "nested", at: e.at, lang, source: fixed, guess: true });
      else {
        const signs = readShell(fixed);
        if (signs.length > 0) this.events.set(`input:${e.at}`, { kind: "exec", at: e.at, sink, mask: 0, signs, steered: false, encoded: false, shell: true });
      }
    }
    if (mask & (L.DECODED | L.REMOTE)) this.emit({ kind: "eval", at: e.at, sink, mask });
  }

  /** `subprocess.run(["sh"], stdin=open(file))` and `spawn("sh", [], { stdio: [fs.openSync(file)] })`. */
  private readsFetched(e: CallExpr, texts: string[]): boolean {
    if (this.stored.size === 0) return false;
    const options = [...(e.kw ?? []), ...e.a.flatMap((a) => (a.k === "obj" ? a.p : a.k === "name" && a.b?.values.length === 1 && a.b.values[0].k === "obj" ? a.b.values[0].p : []))];
    const given = this.lang === "py" ? options.find(([key]) => key === "stdin")?.[1] : options.find(([key]) => key === "stdio")?.[1];
    const from = given && (this.lang === "py" ? given : this.listItems(given)?.[0]);
    const opened = from && this.resolveCall(from);
    if (!opened || !/(^|[.)])open(Sync)?$/.test(this.canon(opened.f) ?? "") || this.listener(e, texts) === undefined) return false;
    const path = opened.a[0] ?? (opened.f.k === "attr" ? opened.f.o : undefined);
    return path !== undefined && (this.fileLabels(path, 0) & (L.FETCHED | L.DROPPED)) !== 0;
  }

  /** The call that started the process behind `p.stdin.write`. */
  private startedBy(e: Expr, depth = 0): CallExpr | undefined {
    if (depth > 6) return undefined;
    if (e.k === "call" && EXEC[this.lang].test(this.canon(e.f) ?? "")) return e;
    if (e.k === "attr") return this.startedBy(e.o, depth + 1);
    if (e.k === "name") for (const v of e.b?.values ?? []) {
      const found = this.startedBy(v, depth + 1);
      if (found) return found;
    }
    return undefined;
  }

  private usesShell(e: CallExpr, c: string, texts: string[]): boolean {
    if (/(\.exec|\.execSync|os\.system|popen|getoutput|getstatusoutput|_shell)$/.test(c)) return true;
    if (texts.some((t) => SHELL_NAME.test(t.trim().split(/\s+/)[0] ?? ""))) return true;
    const options = [...(e.kw ?? []), ...e.a.flatMap((a) => (a.k === "obj" ? a.p : []))];
    return options.some(([key, v]) => key === "shell" && v.k !== "str");
  }

  private nestedCode(e: CallExpr, texts: string[]): void {
    const items = e.a.slice(0, 2).flatMap((a) => this.listItems(a) ?? [a]);
    for (let i = 1; i + 1 < items.length; i++) {
      const flag = this.constant(items[i]);
      const source = this.constant(items[i + 1]);
      const mask = (items[i + 1] as Marked).m ?? 0;
      if (/^(-c|-e|--eval)$/.test(flag ?? "") && mask & (L.DECODED | L.REMOTE) && /python|node|bun|deno|perl|ruby|php|^\u0001$/i.test(this.texts(items[0])[0])) this.emit({ kind: "eval", at: e.at, sink: `another interpreter with ${flag}`, mask });
      if (source === undefined || (flag !== "-c" && flag !== "-e" && flag !== "--eval")) continue;
      const program = this.texts(items[0])[0];
      if (SHELL_NAME.test(program)) continue;
      this.emit({ kind: "nested", at: e.at, lang: flag === "-c" ? "py" : "js", source });
      return;
    }
    for (const t of texts) {
      const inline = inlineCode(t.replaceAll(HOLE, "X").replaceAll(RANDOM_HOLE, "X"));
      if (inline) this.emit({ kind: "nested", at: e.at, ...inline });
    }
  }

  /** Follows data into the file it is saved as. */
  private trackDrops(e: CallExpr, c: string, method: string, on: number, masks: number[]): void {
    if (e.spread && e.a[0] && WRITE[this.lang].test(c) && !this.listItems(e.a[0])) {
      e = this.spreadAs(e);
      masks = e.a.map(() => masks[0] ?? 0);
    }
    this.writing = c === "os.write" || /^fs\.writev?(Sync)?$/.test(c) || (WRITE[this.lang].test(c) && !/\)\.write_|copyfileobj$/.test(c)) ? e.a[1] : method === "pipe" && e.f.k === "attr" ? e.f.o : e.a[0];
    this.saves(e, c, method, on, masks);
    this.writing = undefined;
  }

  private saves(e: CallExpr, c: string, method: string, on: number, masks: number[]): void {
    if (/(^|\.)urlretrieve$/.test(c)) {
      const to = e.a[1] ?? e.kw?.find(([key]) => key === "filename")?.[1];
      this.writing = undefined;
      if (to) this.keep(to, L.REMOTE);
    } else if (c === "shutil.copyfileobj" && e.a[1]) {
      this.keepIn(e.a[1], masks[0] ?? 0);
    } else if (c === "os.write" && e.a[0]) {
      if (this.openedFile(e.a[0]) !== e.a[0]) this.keep(e.a[0], masks[1] ?? 0);
      else this.keepIn(e.a[0], masks[1] ?? 0);
    }
    if (WRITE[this.lang].test(c)) {
      if (/\)\.write_(text|bytes)$/.test(c) && e.f.k === "attr") this.keep(e.f.o, masks[0] ?? 0);
      else if (/write|append|output/i.test(c) && e.a[0]) this.keep(e.a[0], masks[1] ?? 0);
    } else if (this.lang === "py" && e.f.k === "attr" && e.a[0] && /^write_(text|bytes)$/.test(method)) this.keep(e.f.o, masks[0] ?? 0);
    if (MOVES.test(c)) {
      const from = e.a[0] ?? e.kw?.find(([key]) => key === "src")?.[1];
      const to = e.a[1] ?? e.kw?.find(([key]) => key === "dst")?.[1];
      if (from && to) this.moved(from, to, L.DROPPED | L.PLANTED | L.CRED_PATH | L.FETCHED);
    } else if (this.lang === "py" && c.startsWith("pathlib.") && /\.(rename|replace)$/.test(c) && e.a.length === 1 && e.f.k === "attr") this.moved(e.f.o, e.a[0], L.DROPPED | L.PLANTED | L.CRED_PATH | L.FETCHED);
    const streams = method === "pipe" && e.a[0] ? [on, e.a[0]] : /^stream(\/promises|\.promises)?\.pipeline$/.test(c) ? [masks.reduce((a, b) => a | b, 0), [...e.a].reverse().find((a) => a.k !== "func")] : undefined;
    if (streams?.[1]) {
      const out = this.resolveCall(streams[1] as Expr);
      if (out && this.canon(out.f) === "fs.createWriteStream" && out.a[0]) this.keep(out.a[0], streams[0] as number);
    }
    if (/^(write|writelines)$/.test(method) && e.f.k === "attr" && c !== "os.write") this.keepIn(e.f.o, masks[0] ?? 0, true);
    if (/^(write|end|writestr|add)$/.test(method) && e.f.k === "attr") {
      const out = this.resolveCall(e.f.o);
      const by = out ? (this.canon(out.f) ?? "") : "";
      if (out?.a[0] && (this.writesTo(out, by) || by === "fs.createWriteStream")) this.keep(out.a[0], masks[0] ?? 0);
      // Packing a file into an archive makes the archive as secret as the file.
      else if (out?.a[0] && /^(zipfile\.ZipFile|tarfile\.open)$/.test(by)) this.label(out.a[0], masks.some((m) => m & (L.CRED_PATH | L.CRED | L.DUMP)) ? L.CRED_PATH : 0);
    }
    this.savesByHandle(e, c, method, masks);
    if (c === "shutil.make_archive" && masks.some((m) => m & L.CRED_PATH) && e.a[0]) {
      this.label(e.a[0], L.CRED_PATH);
      for (const t of this.texts(e.a[0])) for (const end of [".zip", ".tar", ".tar.gz"]) this.storeAt(t + end, L.CRED_PATH);
    }
    if (EXEC[this.lang].test(c)) {
      const items = e.a.slice(0, 2).flatMap((a) => this.listItems(a) ?? [a]);
      if (items.length > 2 && /(^|\/)(curl|wget)$/.test(this.constant(items[0]) ?? "")) {
        const at = items.findIndex((x) => /^(-[a-zA-Z]*[oO]|--output|--output-document)$/.test(this.constant(x) ?? ""));
        if (at > 0 && items[at + 1]) this.keep(items[at + 1], L.REMOTE);
      }
      this.savesByCommand(e);
      if (!this.reporting) this.textsByTurn(e);
      for (const t of this.commandTexts(e)) {
        const words = t.split(/[\s"';|&]+/);
        if (/^(cp|mv|tar|zip|7z|rar)$/.test(words[0]) && words.some((w) => credentialKind(w) !== undefined)) for (const w of words.slice(1)) if (/[./]/.test(w) && !w.startsWith("-")) this.storeAt(w, L.CRED_PATH);
      }
    }
  }

  /** `fs.writeSync(fs.openSync(path, "w"), text)`, `handle.writeFile(text)` and `print(text, file=f)`. */
  private savesByHandle(e: CallExpr, c: string, method: string, masks: number[]): void {
    if (this.lang === "py") {
      const file = c === "print" ? e.kw?.find(([key]) => key === "file")?.[1] : undefined;
      if (!file || !e.a[0]) return;
      const content = masks.reduce((a, b) => a | b, 0);
      const text = this.printed.get(e) ?? (e.a.length === 1 ? e.a[0] : ({ k: "many", p: e.a, at: e.at } as Expr));
      this.printed.set(e, text);
      this.writing = text;
      this.keepIn(file, content, true);
      const out = this.resolveCall(file);
      if (out?.a[0] && this.writesTo(out, this.canon(out.f) ?? "")) this.keep(out.a[0], content);
      return;
    }
    const opened = e.a[1] && /^fs\.open$/.test(c) ? e.a[e.a.length - 1] : undefined;
    for (const fn of opened ? this.localFunctions(opened) : []) if (fn.paramBindings?.[1] && !this.openedAs.has(fn.paramBindings[1])) {
      this.openedAs.set(fn.paramBindings[1], e.a[0]);
      this.touch(fn.paramBindings[1]);
    }
    const byNumber = /^fs\.(writev?|writeFile|appendFile)(Sync)?$/.test(c);
    const handle = byNumber ? e.a[0] : /^(writev?|writeFile|appendFile)$/.test(method) && e.f.k === "attr" ? e.f.o : undefined;
    if (!handle) return;
    const out = this.resolveCall(handle);
    const path = out && /^fs\.open(Sync)?$/.test(this.canon(out.f) ?? "") ? out.a[0] : handle.k === "name" && handle.b ? this.openedAs.get(handle.b) : undefined;
    if (path) this.keep(path, masks[byNumber ? 1 : 0] ?? 0);
  }
  private readonly printed = new Map<CallExpr, Expr>();
  /** The path behind the number that `fs.open` calls back with. */
  private readonly openedAs = new Map<Binding, Expr>();

  private savesByCommand(e: CallExpr): void {
    for (const { saves, moves } of this.fileUses(e)) {
      for (const path of saves) this.fetch(path, L.FETCHED, e.at);
      for (const [from, to] of moves) this.fetch(to, this.fetched(from), e.at);
    }
  }

  /** What a command does with files. Values that are not known are kept apart by a mark for each. */
  private fileUses(e: CallExpr): FileUse[] {
    const forms = this.commandForms(e);
    if (forms.length === 0) return [];
    const where = [...(e.kw ?? []), ...e.a.flatMap((a) => (a.k === "obj" ? a.p : []))].find(([key]) => key === "cwd")?.[1];
    return forms.map((t) => this.filesIn(t, where && this.texts(where)[0]));
  }

  /** Commands that reach a call as a parameter or as the variable of a loop: `run(c)` around `execSync(c)`. */
  private give(b: Binding, commands: Expr[]): void {
    const known = this.given.get(b) ?? new Map<unknown, Expr>();
    this.given.set(b, known);
    for (const c of commands) {
      // A parameter handed on a hundred times is still one command.
      const same = c.k === "name" && c.b && !c.after ? c.b : c.k === "str" ? c.v : c;
      if (known.has(same) || known.size >= 1000) continue;
      known.set(same, c);
      this.touch(b, b.owner);
    }
  }
  /** Commands put together in this pass from what a helper gets and what it adds. */
  private joined = 0;

  private giveEach(b: Binding, list: Expr): void {
    const commands = this.listWithMore(list) ?? this.listItems(list) ?? (this.itemsOf({ of: list, keys: b.loop?.keys }) ?? []).filter((x) => x !== OPEN).slice(0, 1000);
    this.give(b, commands);
    for (const c of commands) this.handed({ k: "call", f: list, a: [c], at: c.at }, false);
  }
  private readonly given = new Map<Binding, Map<unknown, Expr>>();
  /** Names without a value of their own that are run as a command. */
  private readonly asked = new Map<Binding, number>();

  /** The list that a command is the first item of, taken out before the rest is handed over: `const c = list.shift(); spawn(c, list)`. */
  private takenFrom(e: Expr | undefined, depth = 0): { b: Binding; after: number } | undefined {
    if (!e || depth > 8) return undefined;
    if (e.k === "name") return e.b?.values.length === 1 && !e.b.global ? this.takenFrom(e.b.values[0], depth + 1) : undefined;
    if (e.k === "many") return e.list ? this.takenFrom(e.p[0], depth + 1) : undefined;
    if (e.k === "cat") return this.takenFrom(e.p[0], depth + 1);
    return e.k === "call" && e.took !== undefined && e.f.k === "attr" && e.f.o.k === "name" && e.f.o.b ? { b: e.f.o.b, after: e.took + 1 } : undefined;
  }

  /** The same expression with what is left of that list in the place of the whole list. */
  private leftOver(e: Expr, from: { b: Binding; after: number }, depth = 0): Expr {
    if (depth > 4) return e;
    if (e.k === "name") return e.b === from.b && !e.after ? { ...e, after: from.after } : e;
    if (e.k === "many" || e.k === "cat") return { ...e, p: e.p.slice(0, 200).map((p) => this.leftOver(p, from, depth + 1)) };
    if (e.k === "call" && e.took === undefined && e.f.k === "attr" && this.reshaped(e)) return { ...e, f: { ...e.f, o: this.leftOver(e.f.o, from, depth + 1) }, a: e.a.map((a) => this.leftOver(a, from, depth + 1)) };
    return e;
  }

  /** `run(...list)` with the items of the list as its arguments. */
  private oneByOne(e: CallExpr): CallExpr {
    const items = e.spread ? this.listItems(e.a[0]) : undefined;
    if (!items) return e;
    let call = this.spreads.get(e);
    if (!call) this.spreads.set(e, (call = { ...e, spread: undefined, a: [...items.slice(0, 200), ...e.a.slice(1)] }));
    return call;
  }
  private readonly spreads = new Map<CallExpr, CallExpr>();

  /** `spawn(...["sh", ["a.sh"]])` as `spawn("sh", ["a.sh"])`. */
  private spreadOut(e: CallExpr): CallExpr {
    const items = e.spread ? this.listItems(e.a[0]) : undefined;
    if (!items?.[0]) return e;
    const words = items.slice(1, 200).filter((x) => x.k !== "obj").flatMap((x) => this.listItems(x) ?? [x]);
    return { ...e, spread: undefined, a: [items[0], ...(words.length > 0 ? [{ k: "many", list: true, p: words, at: e.at } as Expr] : []), ...e.a.slice(1)] };
  }

  /** Parameters that stand behind a fixed program: `f` in `spawn("sh", ["-e", f])`. */
  private readonly parts = new Set<Binding>();
  /** Those for which only the calls inside of other functions count. */
  private readonly handsOn = new Set<Binding>();
  /** What such a parameter is in each call, with the other parameters of the same call. */
  private readonly calls = new Map<Binding, Map<string, Map<Binding, Expr>>>();
  /** Something in this file or another one is saved from the network, so it matters which files are run. */
  private downloads = false;
  private readonly ids = new Map<object, number>();

  private idOf(x: object): number {
    let id = this.ids.get(x);
    if (id === undefined) this.ids.set(x, (id = this.ids.size));
    return id;
  }

  private note(b: Binding, given: Map<Binding, Expr>): void {
    const known = this.calls.get(b) ?? new Map<string, Map<Binding, Expr>>();
    this.calls.set(b, known);
    // The same values in a hundred calls are still one command.
    const key = [...given.values()].map((x) => (x.k === "str" ? `s${x.v.length}:${x.v}` : `x${this.idOf(x.k === "name" && x.b && !x.after ? x.b : x)}`)).join(" ");
    if (known.has(key)) return;
    if (known.size >= MAX_CALLS) {
      this.gaveUp = true;
      return;
    }
    known.set(key, given);
    this.touch(b, b.owner);
  }

  private noteCall(e: CallExpr, fn: FuncExpr): void {
    const wanted = fn.paramBindings?.filter((b) => this.parts.has(b) || this.handsOn.has(b)) ?? [];
    if (wanted.length === 0 || (!wanted.some((b) => this.parts.has(b)) && ![...e.a, ...(e.kw ?? []).map(([, v]) => v)].some((x) => this.partsOf(x, new Set()).size > 0))) return;
    const call = this.oneByOne(e);
    const given = new Map<Binding, Expr>();
    fn.paramBindings?.forEach((b, i) => {
      // `(...a) => go(...a)` hands on the list as it is.
      const x = i === fn.options ? this.optionsOf(call, fn) : b.rest && call.a[i] && !(call.spread && i === 0) ? this.gathered(call, i) : (call.a[i] ?? call.kw?.find(([key]) => key === b.id)?.[1]);
      if (x) given.set(b, x);
    });
    for (const b of wanted) {
      if (given.has(b)) this.note(b, given);
      // `save(*both)` reads like `save(both)`.
      else if (this.lang === "py" && !this.unclear.has(b)) {
        this.unclear.add(b);
        this.touch(b);
      }
    }
  }

  /** `new Step("make")` calls the constructor of `Step`. */
  private noteMaking(e: CallExpr): void {
    const maker = this.classOf(e.f)?.p.find(([key]) => key === "constructor" || key === "__init__")?.[1];
    if (maker?.k === "func") this.noteCall(e, maker);
  }

  /** What `**options` of a function is in a call. */
  private optionsOf(call: CallExpr, fn: FuncExpr): Expr {
    let options = this.optionsGiven.get(call);
    if (!options) {
      const taken = new Set(fn.paramBindings?.map((b) => b.id));
      this.optionsGiven.set(call, (options = { k: "obj", p: (call.kw ?? []).filter(([key]) => key === null || !taken.has(key)), at: call.at }));
    }
    return options;
  }
  private readonly optionsGiven = new Map<CallExpr, Expr>();

  /** The calls that a function makes of each of its parameters. */
  private readonly callsOf = new Map<Binding, Set<CallExpr>>();
  /** The parameters that a function without a name was handed to. */
  private readonly handedAs = new Map<FuncExpr, Set<Binding>>();

  /** Functions handed over by name whose calls are all known, and those where some are not. */
  private readonly followed = new Set<Expr>();
  private readonly lost = new Set<Expr>();

  private readonly callsFrom = new Map<CallExpr, Map<CallExpr, CallExpr>>();

  /** `save(file, (f) => run(f))`, where `save` ends with `done(file)`. Says whether all that the callback gets is known. */
  private noteCallback(e: CallExpr, fn: FuncExpr, b: Binding, cb: FuncExpr): boolean {
    if (e.spread || b.rest) return false;
    // Nobody has asked yet, and then there is another pass.
    if (!cb.paramBindings?.some((p) => this.parts.has(p))) return true;
    const given = new Map<Binding, Expr>();
    fn.paramBindings?.forEach((p, i) => {
      const x = e.a[i] ?? e.kw?.find(([key]) => key === p.id)?.[1];
      if (x) given.set(p, x);
    });
    const as = this.handedAs.get(cb) ?? new Set<Binding>();
    this.handedAs.set(cb, as.add(b));
    const calls = this.callsOf.get(b);
    if (!calls) return true;
    if (calls.size >= 50) return false;
    for (const call of calls) {
      if (call.spread) return false;
      // The same pair has to come out as the same call, or every pass finds something new.
      const from = this.callsFrom.get(e) ?? new Map<CallExpr, CallExpr>();
      this.callsFrom.set(e, from);
      let filled = from.get(call);
      if (!filled) from.set(call, (filled = { ...call, a: call.a.map((a) => [...given].reduce((x, [p, value]) => this.put(x, p, value, 0), a)) }));
      this.noteCall(filled, cb);
    }
    return true;
  }

  /** How the functions of this file are held, and which names are used for more than calling them. Only few files need it. */
  private uses(): { owner: Map<Binding, FuncExpr>; names: Map<FuncExpr, Binding[]>; other: Set<Binding>; handed: Map<Binding, Expr[]>; odd: boolean } {
    if (this.used) return this.used;
    // Ways to reach a function or its arguments that leave no trace of its name.
    let odd = false;
    const isOdd = (e: NameExpr) => /^(arguments|eval|exec|Function|globals|locals|vars|getattr|global|globalThis|window|self|this)$/.test(e.v) && ((e.b?.global ?? true) || e.b?.all === true);
    const owner = new Map<Binding, FuncExpr>();
    const names = new Map<FuncExpr, Binding[]>();
    const other = new Set<Binding>();
    const handed = new Map<Binding, Expr[]>();
    const exportsIt = (t: Target) => t.k === "attr" && /^(module\.)?exports\b/.test(this.canon(t) ?? "");
    const queue: Expr[] = [this.program];
    const seen = new Set<Expr>();
    for (let e = queue.pop(); e; e = queue.pop()) {
      if (seen.has(e)) continue;
      seen.add(e);
      if (e.k === "name") {
        if (e.b) other.add(e.b);
        odd ||= isOdd(e);
        continue;
      }
      if (e.k === "func") for (const p of e.paramBindings ?? []) owner.set(p, e);
      if (e.k === "call") {
        if (e.f.k !== "name") queue.push(e.f);
        else odd ||= isOdd(e.f);
        // `save(file, add)`: whether all calls of `add` are known depends on `save`.
        for (const a of [...e.a, ...(e.kw ?? []).map(([, v]) => v)]) {
          if (a.k !== "name" || !a.b || a.b.global) queue.push(a);
          else if (!handed.get(a.b)?.push(a)) handed.set(a.b, [a]);
        }
        continue;
      }
      if (e.k === "set") {
        if (e.t.k === "name" && e.t.b && e.v.k === "func") names.set(e.v, [...(names.get(e.v) ?? []), e.t.b]);
        const said = exportsIt(e.t) ? (e.v.k === "obj" ? e.v.p.map(([, v]) => v) : [e.v]) : undefined;
        if (said) queue.push(...said.filter((v) => v.k !== "name"));
        else queue.push(e.v);
        if (e.t.k !== "name" && !said) queue.push(e.t as Expr);
        continue;
      }
      for (const [key, v] of Object.entries(e)) {
        if (key === "paramBindings" || key === "b" || key === "t" || key === "params") continue;
        for (const x of Array.isArray(v) ? v.flat() : [v]) if (x !== null && typeof x === "object" && typeof (x as Expr).k === "string") queue.push(x as Expr);
      }
    }
    return (this.used = { owner, names, other, handed, odd });
  }
  private used?: ReturnType<Flow["uses"]>;

  /** The names under which other files can call the function of a parameter. Nothing when this file itself may call it in ways that are not known. */
  private calledAs(b: Binding): string[] | undefined {
    const { owner, names, other, handed, odd } = this.uses();
    const fn = owner.get(b);
    const held = fn && [...(names.get(fn) ?? []), ...(this.handedAs.get(fn) ?? [])];
    if (odd || !fn || !held || held.length === 0 || held.some((x) => other.has(x) || handed.get(x)?.some((e) => !this.followed.has(e) || this.lost.has(e)))) return undefined;
    this.outward ??= [...this.exported().functions];
    return this.outward.filter(([, list]) => list.includes(fn)).map(([name]) => name.replace(/^.*[.(]/, ""));
  }
  private outward?: [string, FuncExpr[]][];

  private noteEach(b: Binding, list: Expr): void {
    for (const x of this.everyItem(list, b.loop?.keys).slice(0, MAX_CALLS + 1)) if (x !== OPEN) this.note(b, new Map([[b, x]]));
  }

  /** The items of a list, and of the lists that the calls of this function hand over. */
  private everyItem(of: Expr, keys: boolean | undefined, depth = 0): Expr[] {
    const items = this.itemsOf({ of, keys });
    if (items || depth > 3) return items ?? [];
    const filled = this.listsGiven.get(of) ?? new Map<Map<Binding, Expr>, Expr>();
    this.listsGiven.set(of, filled);
    for (const b of this.partsOf(of.k === "call" ? (of.a[0] ?? (of.f.k === "attr" ? of.f.o : of)) : of, new Set())) {
      if (!b.param) continue;
      if (!this.parts.has(b)) {
        this.parts.add(b);
        this.touch(b, b.owner);
      }
      for (const given of this.calls.get(b)?.values() ?? []) if (!filled.has(given) && !this.tooLong()) filled.set(given, this.listFor(of, given));
    }
    return [...filled.values()].flatMap((x) => (x === of ? [] : this.everyItem(x, keys, depth + 1)));
  }
  private readonly listsGiven = new Map<Expr, Map<Map<Binding, Expr>, Expr>>();

  private listFor(of: Expr, given: Map<Binding, Expr>): Expr {
    if (of.k !== "call") return this.pathFor(of, given);
    return { ...of, f: of.f.k === "attr" ? { ...of.f, o: this.pathFor(of.f.o, given) } : of.f, a: of.a.map((a) => this.pathFor(a, given)) };
  }

  /** The parameters that the words of a command are made of. */
  private partsOf(e: Expr | undefined, found: Set<Binding>, depth = 0): Set<Binding> {
    if (!e || depth > 8 || found.size >= 8 || this.tooLong()) return found;
    switch (e.k) {
      case "name":
        if (!e.b || e.b.global) return found;
        if (e.b.values.length === 0 || e.b.param) found.add(e.b);
        for (const v of this.behind(e.b)) this.partsOf(v, found, depth + 1);
        return found;
      case "attr":
      case "index":
        return this.partsOf(e.o, found, depth + 1);
      case "cat":
      case "many":
        for (const p of e.p.slice(0, 200)) this.partsOf(p, found, depth + 1);
        return found;
      case "call": {
        const taken = this.takenBy(e);
        if (taken) this.partsOf(taken, found, depth + 1);
        if (this.reshaped(e) || this.joinsPath(e) || (e.f.k === "attr" && (e.f.p === "format" || e.took !== undefined))) {
          if (e.f.k === "attr") this.partsOf(e.f.o, found, depth + 1);
          for (const a of [...e.a, ...(e.kw ?? []).map(([, v]) => v)]) this.partsOf(a, found, depth + 1);
        }
        return found;
      }
      default:
        return found;
    }
  }

  /** The words in a list of arguments that is not known as a whole. */
  private wordsOf(e: Expr, depth = 0): Expr[] {
    const known = this.listItems(e);
    if (known || depth > 4) return known ?? [];
    if (e.k === "call" && this.reshaped(e)?.how === "concat" && e.f.k === "attr") return [e.f.o, ...e.a].flatMap((x) => this.wordsOf(x, depth + 1));
    if (e.k !== "name" || !e.b || e.b.global) return [];
    if (e.b.values.length === 0) return [e];
    return e.b.values.length === 1 && !extendsItself(e.b.values[0], e.b) ? this.wordsOf(e.b.values[0], depth + 1) : [];
  }

  private joinsPath(e: CallExpr): boolean {
    return /(^|\.)path\.(join|resolve|normalize|abspath)$/.test(this.canon(e.f) ?? "");
  }

  /** Whether a file that is loaded is a downloaded one in one of the calls: `load("/tmp/a.js")` around `require(file)`. */
  private givenFile(path: Expr, depth = 0): number {
    if (!this.downloads || depth > 3 || this.constant(path) !== undefined) return 0;
    let mask = 0;
    for (const b of this.partsOf(path, new Set())) {
      if (!this.parts.has(b)) {
        this.parts.add(b);
        this.touch(b, b.owner);
      }
      for (const given of this.calls.get(b)?.values() ?? []) {
        if (mask !== 0 || this.tooLong()) return mask;
        const filled = [...given].reduce((x, [p, value]) => this.put(x, p, value, 0), path);
        if (filled === path) continue;
        // Data is read, whoever gets it.
        if (!this.texts(filled).every((t) => /\.json$/i.test(t))) mask |= this.fileLabels(filled, 0) & (L.FETCHED | L.DROPPED);
        mask |= this.givenFile(filled, depth + 1);
      }
    }
    return mask;
  }

  /** The commands that a call with a fixed program comes to, for each way the parameters in it are filled: `run("a.sh")` around `spawn("sh", [file])`. */
  private filledIn(e: CallExpr, own: string | undefined, depth: number): string[] {
    if (!this.downloads || depth > 3) return [];
    // `git add ${file}` neither runs nor saves anything, whatever the file is.
    const idle = own !== undefined && Object.values(this.filesIn(own, undefined)).every((files) => files.length === 0);
    if (idle && lookOfLine((own as string).replace(MARKS_IN, "x"), () => false) === undefined) return [];
    const parts = new Set<Binding>();
    for (const a of [...e.a.slice(0, 2), ...(e.kw ?? []).filter(([key]) => key === "args").map(([, v]) => v)]) if (a.k !== "obj") this.partsOf(a, parts);
    if (idle) {
      // Whether it only looks at them takes knowing what they are, also when a function hands on what it was given.
      for (const b of parts) {
        if (!this.parts.has(b)) {
          this.parts.add(b);
          this.touch(b, b.owner);
        }
        if (parts.size < 50) for (const given of [...(this.calls.get(b)?.values() ?? [])].slice(0, 200)) this.partsOf(given.get(b), new Set()).forEach((p) => parts.add(p));
      }
      return [];
    }
    const out: string[] = [];
    const seen = new Set<Map<Binding, Expr>>();
    for (const b of parts) {
      if (!this.parts.has(b)) {
        this.parts.add(b);
        this.touch(b, b.owner);
      }
      for (const given of this.calls.get(b)?.values() ?? []) {
        if (seen.has(given)) continue;
        seen.add(given);
        if ((this.joined += 1) >= MAX_JOINED) {
          this.gaveUp = true;
          return out;
        }
        const fill = (a: Expr): Expr => [...parts].reduce((x, p) => (given.has(p) ? this.put(x, p, given.get(p) as Expr, 0) : x), a);
        const filled = { ...e, a: e.a.map((a, i) => (i < 2 && a.k !== "obj" ? fill(a) : a)), ...(e.kw ? { kw: e.kw.map(([key, v]): [string | null, Expr] => [key, key === "args" ? fill(v) : v]) } : {}) };
        if (filled.a.some((a, i) => a !== e.a[i]) || filled.kw?.some(([, v], i) => v !== e.kw?.[i][1])) out.push(...this.commandForms(filled, depth + 1));
      }
    }
    return out;
  }

  /** `alone`: the program came from one call, and what other calls hand over next to theirs does not belong to it. */
  private commandForms(call: CallExpr, depth = 0, alone = false): string[] {
    if (depth === 0) this.marks = [];
    let e = this.spreadOut(call);
    const from = this.takenFrom(e.a[0] ?? e.kw?.find(([key]) => key === "args")?.[1]);
    if (from) e = { ...e, a: e.a.map((a) => this.leftOver(a, from)) };
    const first = e.a[0] ?? e.kw?.find(([key]) => key === "args")?.[1];
    if (!first) return [];
    const b = depth < 4 ? this.commandOf(first, 0) : undefined;
    if (b) {
      const how = COMMAND | (b.rest || this.takesRest(first, 0) || (e.a[1] && this.takesRest(e.a[1], 0)) ? WHOLE : 0);
      if (((this.asked.get(b) ?? 0) | how) !== this.asked.get(b)) {
        this.asked.set(b, (this.asked.get(b) ?? 0) | how);
        this.touch(b, b.owner);
      }
      const given = this.given.get(b);
      const joins = given && given.size > 0 && !(first.k === "name" && first.b === b && !e.a[1]);
      if (joins && (this.joined += given.size) >= MAX_JOINED) this.gaveUp = true;
      else if (given && given.size > 0 && !this.tooLong(given.size)) {
        const forms = [...given.values()].flatMap((x) => this.commandForms({ ...e, a: [first, ...e.a.slice(1)].map((a) => this.put(a, b, x, 0)) }, depth + 1, true));
        // `exec(program + " " + file)`: both come from the same call.
        return first.k === "cat" && !alone && this.partsOf(first, new Set()).size > 1 ? [...forms, ...this.filledIn(e, undefined, depth)] : forms;
      }
    }
    const list = this.listItems(first) ?? (e.a[1] && this.listItems(e.a[1]) ? [first, ...(this.listItems(e.a[1]) as Expr[])] : undefined);
    let own = list ? list.slice(0, 200).map((x) => quoted(this.spelled(x, 0))).join(" ") : this.spelled(first, 0);
    // `spawn("sh", args)`, where only the labels of `args` are known.
    if (!list && !alone && e.a[1] && this.downloads && /^[^\s]+$/.test(own)) own = [own, ...this.wordsOf(e.a[1]).slice(0, 200).map((x) => quoted(this.spelled(x, 0)))].join(" ");
    if (!this.downloads && SAVES.test(own)) {
      this.downloads = true;
      this.changed = true;
    }
    const forms = [own, ...(list ? [] : this.texts(first)), ...(b || alone ? [] : this.filledIn(e, own, depth))];
    return [...new Set(forms)].filter((t) => t.length > 3).map((t) => t.replaceAll(RANDOM_HOLE, HOLE));
  }
  private marks: Expr[] = [];

  /** The parameter that a command starts with: `c` in `c + " 2>&1"`, `[c, ...args]`, `c.split(" ")` and `c[0]`. */
  private commandOf(e: Expr | undefined, depth: number): Binding | undefined {
    if (!e || depth > 8) return undefined;
    switch (e.k) {
      case "name":
        if (!e.b || e.b.global || e.after) return undefined;
        return e.b.values.length === 0 ? e.b : e.b.values.length === 1 && !extendsItself(e.b.values[0], e.b) ? this.commandOf(e.b.values[0], depth + 1) : undefined;
      case "attr":
        return e.p === "0" ? this.commandOf(e.o, depth + 1) : undefined;
      case "index":
        return e.i.k === "num" && (e.i.v === 0 || e.taken) ? this.commandOf(e.o, depth + 1) : undefined;
      case "cat":
        return this.commandOf(e.p.find((p) => p.k !== "str" || p.v !== ""), depth + 1);
      case "many":
        return e.list || (e.cut && e.cut[0] === 0) ? this.commandOf(e.p[0], depth + 1) : undefined;
      case "call":
        if (e.took !== undefined && e.f.k === "attr") {
          const first = this.commandOf(e.f.o, depth + 1);
          if (first) return first;
        }
        if (this.takenBy(e)) return this.commandOf(this.takenBy(e), depth + 1);
        return this.commandOf(this.reshaped(e)?.of, depth + 1);
      default:
        return undefined;
    }
  }

  /** Steps taken in this file to put commands together from their parts. */
  private built = 0;

  /** A few lines can put a command together from millions of parts. Where that ends early, the file counts as not read. */
  private tooLong(steps = 1): boolean {
    if ((this.built += steps) <= MAX_BUILT) return false;
    this.gaveUp = true;
    return true;
  }

  /** Looks that are being taken right now, one inside the other, and the steps of the outermost one. */
  private looking = 0;
  private looked = 0;

  /** Goes into a value and what it is made of. Most are done in a few steps; only those that are not count towards the limit of the file. */
  private look<T>(into: () => T): T {
    if (this.looking === 0) this.looked = 0;
    this.looking += 1;
    const found = into();
    this.looking -= 1;
    return found;
  }

  private lookedEnough(): boolean {
    return (this.looked += 1) > MAX_LOOK && this.tooLong();
  }

  private takesRest(e: Expr, depth: number): boolean {
    if (depth > 8 || this.tooLong()) return false;
    if (e.k === "name") return e.b?.rest === true || (e.b?.values.length === 1 && !e.b.global && this.takesRest(e.b.values[0], depth + 1));
    if (e.k === "many" || e.k === "cat") return e.p.slice(0, 50).some((p) => this.takesRest(p, depth + 1));
    const from = e.k !== "call" ? undefined : e.took !== undefined && e.f.k === "attr" ? e.f.o : this.reshaped(e)?.of;
    return from !== undefined && this.takesRest(from, depth + 1);
  }

  /** Calls that hand back a command in another form. */
  private reshaped(e: CallExpr): { of: Expr; how: "slice" | "concat" | "join" | "split" | "same" } | undefined {
    const method = e.f.k === "attr" ? e.f.p : "";
    const on = e.f.k === "attr" ? e.f.o : undefined;
    if (on && this.lang === "js") {
      if (method === "slice" || method === "concat" || method === "join" || method === "split") return { of: on, how: method };
      if (/^(trim|toString|filter|flat)$/.test(method)) return { of: on, how: "same" };
      if (method === "from" && e.a[0] && this.canon(e.f) === "Array.from") return { of: e.a[0], how: "same" };
    } else if (this.lang === "py") {
      const c = e.a[0] ? this.canon(e.f) : undefined;
      if (c === "shlex.split") return { of: e.a[0], how: "split" };
      if (c === "shlex.join") return { of: e.a[0], how: "join" };
      if (c !== undefined && /^(list|tuple|str|pathlib\.Path|os\.fspath)$/.test(c) && e.a.length === 1) return { of: e.a[0], how: "same" };
      if (on && method === "join" && e.a[0]) return { of: e.a[0], how: "join" };
      if (on && method === "split") return { of: on, how: "split" };
      if (on && /^(strip|copy)$/.test(method)) return { of: on, how: "same" };
    }
    return undefined;
  }

  /** The same expression with the argument of a call in the place of the parameter. Lists that are taken apart are put back together. */
  private put(e: Expr, b: Binding, x: Expr, depth: number): Expr {
    if (depth > 8 || this.tooLong()) return e;
    const items = (list: Expr): Expr[] | undefined => this.listItems(list);
    const listOf = (p: Expr[], spread: number[] = []): Expr => ({ k: "many", list: true, p, at: x.at, ...(spread.length > 0 ? { spread } : {}) });
    const allOf = (parts: Expr[], isList: (i: number) => boolean): Expr => {
      const all: Expr[] = [];
      // A list that comes from further out is filled in later, and is still a list then.
      const later: number[] = [];
      for (const [i, q] of parts.entries()) {
        const known = isList(i) ? items(q) : undefined;
        const more = known ?? [q];
        if (all.length + more.length > MAX_ITEMS || this.tooLong(more.length)) {
          this.gaveUp = true;
          break;
        }
        if (isList(i) && !known && q.k === "name") later.push(all.length);
        else if (q.k === "many" && q.list && isList(i)) later.push(...(q.spread ?? []).map((n) => all.length + n));
        all.push(...more);
      }
      return listOf(all, later);
    };
    switch (e.k) {
      case "name": {
        if (!e.b || e.b.global) return e;
        const [value] = this.behind(e.b);
        const from = e.b === b ? x : value ? this.put(value, b, x, depth + 1) : undefined;
        if (from === undefined || from === value) return e;
        if (!e.after) return from;
        const all = items(from);
        return all ? listOf(all.slice(e.after)) : from.k === "name" ? { ...from, after: (from.after ?? 0) + e.after } : from;
      }
      case "attr":
      case "index": {
        // `o[name]` for the name of this turn
        if (e.k === "index" && openIn(e.i).includes(b)) {
          const own = this.filledWithin(e, new Map([[b, x]]));
          if (own !== e) return own;
        }
        const at = e.k === "attr" ? (/^\d+$/.test(e.p) ? Number(e.p) : undefined) : e.i.k === "num" ? e.i.v : undefined;
        const key = e.k === "attr" ? e.p : e.i.k === "str" ? e.i.v : undefined;
        if (at === undefined && key === undefined) return e;
        const from = this.put(e.o, b, x, depth + 1);
        if (at === undefined) {
          const object = from.k === "name" && from.b?.values.length === 1 ? from.b.values[0] : from;
          return from === e.o ? e : ((object.k === "obj" ? object.p.find(([k]) => k === key)?.[1] : undefined) ?? ({ ...e, o: from } as Expr));
        }
        return from === e.o ? e : (items(from)?.at(at) ?? { ...e, o: from });
      }
      case "cat": {
        const p = e.p.slice(0, 200).map((q) => this.put(q, b, x, depth + 1));
        if (p.every((q, i) => q === e.p[i])) return e;
        return this.lang === "py" && p.every((q) => items(q)) ? allOf(p, () => true) : { ...e, p };
      }
      case "many": {
        if (!e.list && !e.cut) return e;
        const p = e.p.slice(0, 200).map((q) => this.put(q, b, x, depth + 1));
        if (p.every((q, i) => q === e.p[i]) && !e.spread) return e;
        if (e.cut) {
          const all = items(p[0]);
          return all ? listOf(all.slice(e.cut[0], e.cut[1] ?? undefined)) : e;
        }
        const spread = new Set(e.spread);
        return allOf(p, (i) => spread.has(i));
      }
      case "call": {
        const taken = this.takenBy(e);
        if (taken) {
          const item = this.put(taken, b, x, depth + 1);
          if (item !== taken) return item;
        }
        if (e.took !== undefined && e.f.k === "attr") {
          const of = this.put(e.f.o, b, x, depth + 1);
          return of === e.f.o ? e : (items(of)?.[e.took] ?? { k: "index", o: of, i: { k: "num", v: e.took, at: e.at }, taken: true, at: e.at });
        }
        if (this.joinsPath(e) || (e.f.k === "attr" && e.f.p === "format")) {
          const f = e.f.k === "attr" && e.f.p === "format" ? { ...e.f, o: this.put(e.f.o, b, x, depth + 1) } : e.f;
          const a = e.a.map((q) => this.put(q, b, x, depth + 1));
          const kw = e.kw?.map(([key, v]): [string | null, Expr] => [key, this.put(v, b, x, depth + 1)]);
          const same = a.every((q, i) => q === e.a[i]) && !kw?.some(([, v], i) => v !== e.kw?.[i][1]) && (f === e.f || (f as { o: Expr }).o === (e.f as { o: Expr }).o);
          return same ? e : { ...e, f, a, ...(kw ? { kw } : {}) };
        }
        const shape = this.reshaped(e);
        if (!shape) return e;
        const from = this.put(shape.of, b, x, depth + 1);
        const others = shape.how === "concat" ? e.a.map((a) => this.put(a, b, x, depth + 1)) : [];
        if (from === shape.of && others.every((o, i) => o === e.a[i])) return e;
        if (shape.how === "same") return from;
        if (shape.how === "split") {
          const words = this.constant(from)?.trim().split(/\s+/, 5000);
          return words ? listOf(words.map((v) => ({ k: "str", v, at: from.at }))) : from;
        }
        const all = items(from);
        if (!all && shape.how === "concat" && from.k === "name") return allOf([from, ...others], () => true);
        if (!all) return e.f.k === "attr" && e.f.o === shape.of ? { ...e, f: { ...e.f, o: from }, a: others.length > 0 ? others : e.a } : from;
        if (shape.how === "slice") {
          const [start, end] = e.a.map((a) => Number(this.constant(a)));
          return listOf(all.slice(start || 0, Number.isInteger(end) ? end : undefined));
        }
        if (shape.how === "concat") return allOf([from, ...others], () => true);
        const space: Expr = { k: "str", v: " ", at: from.at };
        return { k: "cat", p: all.slice(0, 200).flatMap((q, i) => (i > 0 ? [space, q] : [q])), at: from.at };
      }
      default:
        return e;
    }
  }

  /** Parts of a command one after the other, up to the length that is read. */
  private short<T>(parts: Iterable<T>, textOf: (part: T) => string): string {
    let text = "";
    for (const p of parts) {
      text += textOf(p);
      if (text.length <= MAX_TEXT) continue;
      this.gaveUp = true;
      return text.slice(0, MAX_TEXT);
    }
    return text;
  }

  /** Puts values into the gaps of a format, in order. */
  private fillIn(format: string, gap: RegExp, values: string[]): string {
    return this.short(format.split(gap).entries(), ([i, text]) => (i > 0 ? (values[i - 1] ?? HOLE) : "") + text);
  }

  /** The text of an expression, with a mark for each value in it that is not known. */
  private spelled(e: Expr, depth: number): string {
    const over = this.tooLong();
    if (over && depth > 0) return HOLE;
    if (depth < 8 && !over) {
      if (e.k === "cat") {
        // `"sh %s" % f`
        const [format, ...values] = e.p;
        if (this.lang === "py" && format?.k === "str" && /%s/.test(format.v) && values.length > 0) return this.fillIn(format.v, /%s/g, values.flatMap((v) => this.listItems(v) ?? [v]).map((v) => this.spelled(v, depth + 1)));
        return this.short(e.p.slice(0, 200), (p) => this.spelled(p, depth + 1));
      }
      if (e.k === "call" && e.f.k === "attr" && e.f.p === "format") {
        const format = this.constant(e.f.o);
        if (format !== undefined) return this.fillIn(format, /\{\w*\}/g, [...e.a, ...(e.kw ?? []).map(([, v]) => v)].map((v) => this.spelled(v, depth + 1)));
      }
      if (e.k === "name" && e.b?.values.length === 1 && (e.b.values[0].k === "cat" || e.b.values[0].k === "call") && !extendsItself(e.b.values[0], e.b)) {
        const inner = this.spelled(e.b.values[0], depth + 1);
        // The name is what both commands share, not the call behind it.
        if (!isMark(inner)) return inner;
        this.marks.pop();
      }
    }
    if (e.k === "call" && e.took !== undefined && e.f.k === "attr") {
      const item = depth < 8 ? this.listItems(e.f.o)?.[e.took] : undefined;
      if (item) return this.spelled(item, depth + 1);
    }
    const self = this.canon(e);
    if (self === "process.execPath" || self === "process.argv0") return "node";
    if (self === "sys.executable") return "python";
    const texts = this.texts(e);
    this.tooLong(TEXT_STEPS - this.stepsLeft);
    if (texts.length === 1 && !/^[\x01\x02]*$/.test(texts[0])) return texts[0];
    if (this.marks.length >= MARKS) return HOLE;
    this.marks.push(e);
    return String.fromCharCode(FIRST_MARK + this.marks.length - 1);
  }

  private fetch(path: string, mask: number, at: number): void {
    if (mask === 0) return;
    if (isMark(path)) {
      const e = this.marks[path.charCodeAt(0) - FIRST_MARK];
      if (e) {
        this.mark(e, mask, true);
        this.noteHook(this.texts(e), mask, at);
      }
    } else {
      this.noteHook([path], mask, at);
      this.storeAt(path.replace(MARK, HOLE), mask);
    }
  }

  private fetched(path: string): number {
    if (isMark(path)) return ((this.marks[path.charCodeAt(0) - FIRST_MARK] as Marked | undefined)?.m ?? 0) & (L.FETCHED | L.DROPPED);
    const key = fileKey(path.replace(MARK, HOLE));
    return key === undefined ? 0 : (this.stored.get(key) ?? 0) & (L.FETCHED | L.DROPPED);
  }

  private runsFetched(e: CallExpr): boolean {
    return this.fileUses(e).some(({ runs }) => runs.some((path) => this.fetched(path) & (L.FETCHED | L.DROPPED)));
  }

  /** Whether a command that is handed a downloaded file only looks at it or opens it in an editor. */
  private looksAt(e: CallExpr, c: string, texts: string[], depth = 0): Look | undefined {
    const first = e.a[0] ?? e.kw?.find(([key]) => key === "args")?.[1];
    if (!first || texts.length === 0) return undefined;
    // Other options can put another program, input or environment in the place of what the command says.
    const options = [...(e.kw ?? []), ...e.a.flatMap((a) => (a.k === "obj" ? a.p : a.k === "many" || a.k === "func" || a === first ? [] : a.k === "str" ? [] : [[null, a] as [null, Expr]]))];
    if (!options.every(([key, v]) => this.isPlainOption(key, v))) return undefined;
    const each = this.inEachCall(e, first);
    if (!each && depth > 0 && this.openParts(e).length > 0) return undefined;
    if (each) {
      const looks = depth < 4 ? each.map((x) => this.looksAt(x, c, this.commandTexts(x), depth + 1)) : [undefined];
      return looks.some((l) => l === undefined) ? undefined : worstLook(looks);
    }
    const list = this.listItems(first) ?? (e.a[1] && this.listItems(e.a[1]) ? [first, ...(this.listItems(e.a[1]) as Expr[])] : undefined);
    const shell = this.usesShell(e, c, texts);
    let looks: (Look | undefined)[];
    if (list && !shell) {
      const lines = this.combine(list, "\u0003", 0).map((t) => t.split("\u0003"));
      const isDownload = (word: string, i: number) => (((list[i] as Marked | undefined)?.m ?? 0) & L.DROPPED) !== 0 || this.namedFiles([word]) !== 0;
      // `subprocess.run([sys.executable, script, file])` and `fork(script, [file])`
      const self = /^(sys\.executable|process\.(execPath|argv0))$/.test(this.canon(list[0]) ?? "") ? (this.lang === "py" ? "python" : "node") : undefined;
      const forks = /(^|\.)fork$/.test(c);
      looks = lines.map((words) =>
        forks ? lookOf(["node", ...words], (w, i) => isDownload(w, i - 1), this.dataFor) : lookOf(this.isEditor(list[0], 0) ? ["vim", ...words.slice(1)] : self ? [self, ...words.slice(1)] : words, isDownload, this.dataFor)
      );
    } else {
      looks = texts.map((t) => lookOfLine(t, (word) => this.namedFiles([word]) !== 0, this.dataFor));
    }
    if (looks.length === 0 || looks.some((l) => l === undefined)) return undefined;
    // The program can itself be what was downloaded.
    const names = texts.map((t) => t.trim().split(/[\s"']/)[0]).map(programName);
    if (names.some((name) => this.programsStored.has(name))) return undefined;
    // `git commit` starts the hooks.
    if (texts.some((t) => /\bgit\b/.test(t)) && (this.programsStored.has("git") || [...this.stored.keys()].some(mayBeHook))) return undefined;
    return worstLook(looks);
  }

  /** The parameters that a command is made of. */
  private openParts(e: CallExpr): Binding[] {
    const parts = new Set<Binding>();
    for (const w of [e.a[0] ?? e.kw?.find(([key]) => key === "args")?.[1], e.a[1]]) if (w && w.k !== "obj") this.partsOf(w, parts);
    return [...parts].filter((b) => b.param);
  }

  /** `execSync("ls " + file)` in a function, with the file that each of its calls hands over. Nothing when one of them is not known. */
  private inEachCall(e: CallExpr, first: Expr): CallExpr[] | undefined {
    const words = [first, ...(e.a[1] && e.a[1] !== first && e.a[1].k !== "obj" ? [e.a[1]] : [])];
    const open = this.openParts(e);
    // More than one could each come from another call.
    if (open.length !== 1 || open[0].values.length > 0) return undefined;
    const b = open[0];
    const calls = this.calls.get(b);
    if (this.unclear.has(b) || !calls || calls.size > 200) return undefined;
    const out: CallExpr[] = [];
    for (const given of calls.values()) {
      const x = given.get(b) as Expr;
      // What a function hands on is filled in from its own calls next.
      const handsOn = [...this.partsOf(x, new Set())].some((p) => p.param);
      const texts = handsOn ? ["."] : this.texts(x);
      if (texts.length === 0 || texts.some((t) => !t.replace(MARK, HOLE).replaceAll(RANDOM_HOLE, HOLE).replaceAll(HOLE, "") || this.tooLong())) return undefined;
      const fill = (a: Expr): Expr => (words.includes(a) ? this.put(a, b, x, 0) : a);
      const filled: CallExpr = { ...e, a: e.a.map(fill), ...(e.kw ? { kw: e.kw.map(([key, v]): [string | null, Expr] => [key, fill(v)]) } : {}) };
      out.push(filled);
    }
    const names = this.calledAs(b);
    if (!names) return undefined;
    for (const name of names) this.callers.add(name);
    return out;
  }

  /** Names under which other files could make the calls that were just taken for all of them. */
  private callers = new Set<string>();
  private dataFor = new Set<string>();

  private isPlainOption(key: string | null, v: Expr): boolean {
    const c = this.canon(v) ?? "";
    switch (key) {
      case "check": case "capture_output": case "text": case "encoding": case "errors": case "universal_newlines": case "timeout": case "maxBuffer": case "stdio": case "cwd": case "windowsHide": case "stdout": case "stderr": case "bufsize": case "args": case "detached":
        return true;
      case "stdin":
        return c === "subprocess.DEVNULL";
      case "shell":
        return v.k !== "str" && this.constant(v) === undefined && v.k !== "attr" && v.k !== "name";
      case "env":
        return v.k === "obj" && v.p.every(([name, x]) => (name === null ? /^(process\.env|os\.environ)$/.test(this.canon(x) ?? "") : !/^(PATH|ENV|IFS|EDITOR|VISUAL|TAR_OPTIONS|BASH_ENV|UNZIP\w*|GCONV_PATH|LD_\w+|DYLD_\w+)$/i.test(name)));
      default:
        return false;
    }
  }

  /** `process.env.EDITOR || "vim"` */
  private isEditor(e: Expr, depth: number): boolean {
    if (depth > 4) return false;
    if (e.k === "name") return e.b !== undefined && !e.b.global && e.b.values.length > 0 && e.b.values.every((v) => this.isEditor(v, depth + 1));
    if (e.k === "many" && !e.list) return e.p.every((p) => this.isEditor(p, depth + 1));
    if (e.k === "str") return lookOf([e.v, "x"], () => false) === "opens";
    const c = this.canon(e) ?? "";
    if (/^process\.env\.(EDITOR|VISUAL)$/.test(c)) return true;
    if (e.k === "index") return /^(process\.env|os\.environ)$/.test(this.canon(e.o) ?? "") && /^(EDITOR|VISUAL)$/.test(this.constant(e.i) ?? "");
    return e.k === "call" && /^os\.(environ\.get|getenv)$/.test(this.canon(e.f) ?? "") && /^(EDITOR|VISUAL)$/.test((e.a[0] && this.constant(e.a[0])) ?? "") && (e.a[1] === undefined || this.isEditor(e.a[1], depth + 1));
  }

  /** What `ffmpeg` writes comes from the download it was given. */
  private passOn(e: CallExpr): void {
    const list = e.a.slice(0, 2).flatMap((a) => this.listItems(a) ?? []);
    if (list.length === 0) for (const t of this.commandTexts(e)) for (const w of t.split(/[\s"']+/).slice(1)) if (/[/.]/.test(w) && !w.startsWith("-")) this.storeAt(w, L.DROPPED);
    for (const item of list) if (this.constant(item) === undefined || /[/.]/.test(this.constant(item) ?? "")) if (item !== list[0] && !/^-/.test(this.texts(item)[0])) {
      this.mark(item, L.DROPPED, true);
      this.noteWritten(item, L.DROPPED);
      for (const t of this.texts(item)) this.storeAt(t, L.DROPPED);
    }
  }

  /** The file behind an open handle: `f` from `open(p, "wb")`, a temporary file, or the number that `mkstemp()` gave. */
  private keepIn(handle: Expr, content: number, onlyTemporary = false): void {
    this.noteContent(handle);
    if ((content & (L.REMOTE | L.PAYLOAD)) === 0) return;
    const saved = (content & L.REMOTE ? L.DROPPED : 0) | (content & L.PAYLOAD ? L.PLANTED : 0);
    const out = this.resolveCall(handle);
    const by = out ? (this.canon(out.f) ?? "") : "";
    if (/^tempfile\.(NamedTemporaryFile|_TemporaryFileWrapper)$/.test(by)) {
      if (handle.k === "name" && handle.b) this.addProp(handle.b, "name", saved);
      return;
    }
    if (out?.a[0] && (by === "os.fdopen" || (this.lang === "py" && by === "open" && !onlyTemporary))) handle = by === "open" && this.writesTo(out, by) ? handle : out.a[0];
    const number = handle.k === "name" ? handle.b?.values[0] : handle;
    if (number?.k === "attr" && number.p === "0" && number.o.k === "name" && number.o.b && this.canon(this.resolveCall(number.o)?.f ?? number) === "tempfile.mkstemp") return this.addProp(number.o.b, "1", saved);
    if (!onlyTemporary && out?.a[0] && this.writesTo(out, by)) this.keep(out.a[0], content);
  }

  private noteContent(file: Expr): void {
    const content = this.contentName();
    if (file.k === "name" && file.b && content?.param) this.filledWith.set(file.b, content);
  }

  /** The path behind the number that `os.open(path, flags)` gives. */
  private openedFile(file: Expr): Expr {
    const out = this.lang === "py" ? this.resolveCall(file) : undefined;
    return out?.a[0] && this.canon(out.f) === "os.open" ? out.a[0] : file;
  }

  /** What a file becomes when this content is written to it. */
  private keep(path: Expr, content: number): void {
    path = this.openedFile(path);
    this.noteContent(path);
    if (this.writing) {
      const known = this.filled.get(path) ?? new Map<Expr, Filling[]>();
      this.filled.set(path, known);
      let fillings = known.get(this.writing);
      if (!fillings) {
        known.set(this.writing, (fillings = this.looped({ to: this.seenThrough(path), text: this.textIn(this.writing), depth: 0 })));
        for (const f of fillings) this.noteFilling(f);
      }
      for (const f of fillings) if (f.item) this.fill(f);
      if (content & (L.REMOTE | L.PAYLOAD) && fillings.some((f) => !f.item && !f.text.some(({ x }) => openIn(x).length > 0))) this.keptPlain.add(this.shape(path));
      // Each turn of the loop says by itself what goes where.
      if (fillings.length > 0 && fillings.every((f) => f.item && !f.text.some(({ x }) => openIn(x).length > 0)) && !(content & (L.DUMP | L.CRED))) return;
    }
    this.label(path, (content & L.REMOTE ? L.DROPPED : 0) | (content & L.PAYLOAD ? L.PLANTED : 0) | (content & (L.DUMP | L.CRED) ? L.CRED_PATH : 0));
  }

  // ---- `save(path, text)` --------------------------------------------------

  /** What the functions of this file write to files when they are given the text. Each call then says what it is. */
  private readonly fillings = new Map<FuncExpr, Filling[]>();
  private readonly filled = new Map<Expr, Map<Expr, Filling[]>>();
  private readonly madeBy = new Map<CallExpr, Map<object, Filling[]>>();

  private fillingsMade = 0;
  /** Functions that fill more files than are followed. That only matters where they are called. */
  private readonly overfull = new Set<FuncExpr>();

  private noteFilling(filling: Filling, inside = true): void {
    if (filling.depth > MAX_HANDED_ON) return;
    const given = new Set(filling.text.flatMap(({ x }) => this.openParams(x, filling.loops)));
    if (given.size === 0) return;
    const around = new Set(this.returns);
    const to = [...around].filter((fn) => fn.paramBindings?.some((b) => given.has(b)) || [...given].some((b) => b.all && b.owner === fn));
    // `save(text)` of an object that was given the path, or the text as well, when it was made.
    if (inside && [...given].some((b) => b.owner && !around.has(b.owner))) {
      const method = [...this.returns].reverse().find((fn) => !fn.arrow);
      if (method && !to.includes(method)) to.push(method);
    }
    for (const fn of to) {
      const known = this.fillings.get(fn) ?? [];
      if (known.length >= MAX_FILLINGS) {
        this.overfull.add(fn);
        continue;
      }
      this.fillings.set(fn, [...known, filling]);
      this.outdate(fn);
      this.touch(fn);
    }
  }

  /** The parameters behind a part of a text, also when it is taken from a loop over one of them. */
  private openParams(x: Expr, loops?: Map<Binding, Expr>, depth = 0): Binding[] {
    if (x.k === "call") return depth > 6 ? [] : [...(x.f.k === "attr" ? [x.f.o] : []), ...x.a].flatMap((a) => this.openParams(a, loops, depth + 1));
    return openIn(x).flatMap((b) => [...(b.param ? [b] : []), ...(b.loop && depth < 6 ? this.openParams(loops?.get(b) ?? b.loop.of, loops, depth + 1) : [])]);
  }

  /** What the loops of a filling run over in a call. */
  private loopsFor({ to, text, loops }: Filling, given: Map<Binding, Expr>): Map<Binding, Expr> | undefined {
    const out = new Map(loops);
    const fillAll = (e: Expr, depth = 0): Expr => (e.k !== "call" || depth > 6 ? this.filledWithin(e, given) : { ...e, f: e.f.k === "attr" ? { ...e.f, o: fillAll(e.f.o, depth + 1) } : e.f, a: e.a.map((a) => fillAll(a, depth + 1)) });
    for (const b of new Set([...this.loopsIn(to), ...text.flatMap(({ x }) => openIn(x))])) if (b.loop && !given.has(b)) out.set(b, fillAll(loops?.get(b) ?? b.loop.of));
    return out.size > 0 ? out : undefined;
  }

  /** The same filling of the same call has to come out as the same one in every pass. */
  private fillingsBy(e: CallExpr, of: object, make: () => Filling): Filling[] {
    const known = this.madeBy.get(e) ?? new Map<object, Filling[]>();
    this.madeBy.set(e, known);
    let fillings = known.get(of);
    if (!fillings) {
      if ((this.fillingsMade += 1) > MAX_JOINED) {
        this.gaveUp = true;
        return [];
      }
      known.set(of, (fillings = this.looped(make())));
      this.fillingsMade += fillings.length;
      const inside = e.f.k === "attr" && e.f.o.k === "name" && e.f.o.b?.id === "this";
      for (const f of fillings) this.noteFilling(f, inside);
    }
    return fillings;
  }

  private readonly followedFrom = new Map<CallExpr, Map<Callee, Followed>>();

  /** Follows what a call hands over into the functions that it reaches. */
  private fillCall(e: CallExpr, depth = 0): void {
    const isIdle = (e as Marked).idle === e.f;
    if (!isIdle && this.fillings.size === 0 && !this.links?.saves && !this.reporting) {
      if (e.f.k === "name" || e.f.k === "attr") this.noteHandedOn(e);
      return;
    }
    if (isIdle) return;
    const callees = this.calleesOf(e.f);
    if (callees.length === 0) (e as Marked).idle = e.f;
    for (const callee of callees) {
      const { fn, elsewhere } = callee;
      if (elsewhere) {
        const c = this.canon(elsewhere);
        if (c && e.f !== elsewhere) this.toOthers(this.derived(e, callee, () => ({ k: "call", f: elsewhere, a: [...callee.before, ...this.argsOf(e)], kw: [...callee.named, ...(e.kw ?? [])], at: e.at })), c);
        continue;
      }
      if (!fn) continue;
      const fillings = this.fillings.get(fn);
      const calls = this.handsOnTo.get(fn);
      if (!fillings && !calls) continue;
      if (this.overfull.has(fn)) this.gaveUp = true;
      const known = this.followedFrom.get(e) ?? new Map<Callee, Followed>();
      this.followedFrom.set(e, known);
      const state = known.get(callee) ?? { given: this.givenBy(e, callee), seen: 0, on: [] };
      known.set(callee, state);
      const { given } = state;
      for (const of of fillings ?? []) {
        const filled = this.fillingsBy(e, of, () => ({ to: this.seenThrough(this.pathFor(of.to, given)), text: this.textFor(of.text, given), depth: of.depth + 1, loops: this.loopsFor(of, given) })).reduce((all, f) => all | this.fill(f), 0);
        if (filled && this.backs.has(of)) this.cameBack.set(e, (this.cameBack.get(e) ?? 0) | filled);
      }
      // `each(save, path, text)`, where `each` calls what it gets.
      if (depth >= 4 || !calls) continue;
      for (; state.seen < calls.length && !this.tooLong(); state.seen++) {
        const call = calls[state.seen];
        const f = this.seenThrough(this.filledWithin(call.f, given));
        const later = openIn(f).some((b) => b.param);
        if (f === call.f || (!later && this.calleesOf(f).length === 0)) continue;
        const next: CallExpr = { ...call, f, a: call.a.map((a) => this.pathFor(a, given)), ...(call.kw ? { kw: call.kw.map(([key, v]): [string | null, Expr] => [key, this.pathFor(v, given)]) } : {}), at: e.at };
        const times = (this.handedOn.get(call) ?? 0) + 1;
        if (!later) state.on.push(next);
        else if (times < MAX_HANDED_ON) {
          // From here on it is a call of the function that stands around this one.
          this.handedOn.set(next, times);
          this.noteHandedOn(next);
        }
      }
      for (const next of state.on) {
        if (this.calleesOf(next.f).some((to) => to.elsewhere || (to.fn && (this.fillings.has(to.fn) || this.handsOnTo.has(to.fn))))) this.fillCall(next, depth + 1);
      }
    }
    this.noteHandedOn(e);
  }

  /** `.then(save.bind(null, path))`, `pairs.forEach(save)` and `map(save, paths, texts)`. */
  private fillLater(e: CallExpr, c: string, method: string, on: number, every: number): void {
    if ((this.fillings.size === 0 && !this.links?.saves && !this.reporting) || e.a.length === 0 || e.a[0].k === "func") return;
    const [f] = e.a;
    const reaches = () => this.calleesOf(f).some((to) => to.elsewhere || (to.fn && this.fillings.has(to.fn)));
    if (method === "then" && e.f.k === "attr") {
      const on = e.f.o;
      if (reaches()) this.fillCall(this.derived(e, f, () => ({ k: "call", f, a: [on], at: e.at })));
    } else if (/^(forEach|map)$/.test(method) && e.f.k === "attr") {
      if (reaches()) for (const item of this.turnsIn(this.itemsOf({ of: e.f.o }) ?? [], on)) this.fillCall(this.derived(e, item, () => ({ k: "call", f, a: [item], at: e.at })));
    } else if (this.lang === "py" && c === "map" && e.a[1] && reaches()) {
      const lists = e.a.slice(1).map((a) => this.itemsOf({ of: a }));
      if (lists.every((l) => l !== undefined)) this.turnsIn(lists[0] ?? [], every).forEach((item, i) => this.fillCall(this.derived(e, item, () => ({ k: "call", f, a: lists.flatMap((l) => l?.[i] ?? []), at: e.at }))));
    }
  }

  private turnsIn(items: Expr[], mask: number): Expr[] {
    if (items.length > MAX_TURNS && mask & (L.REMOTE | L.PAYLOAD)) this.gaveUp = true;
    return items.filter((x) => x !== OPEN).slice(0, MAX_TURNS);
  }

  /** A call that another one leads to. It has to be the same one in every pass. */
  private derived(e: CallExpr, by: object, make: () => CallExpr): CallExpr {
    const known = this.derivedBy.get(e) ?? new Map<object, CallExpr>();
    this.derivedBy.set(e, known);
    let call = known.get(by);
    if (!call) known.set(by, (call = make()));
    return call;
  }
  private readonly derivedBy = new Map<CallExpr, Map<object, CallExpr>>();

  /** Calls of a parameter, as in `done(path, text)`, by the function that gets it. */
  private readonly handsOnTo = new Map<FuncExpr, CallExpr[]>();
  private readonly seenCalls = new Set<CallExpr>();
  /** Through how many functions a callback has come. */
  private readonly handedOn = new Map<CallExpr, number>();

  private noteHandedOn(e: CallExpr): void {
    if (this.seenCalls.has(e) || e.a.length === 0) return;
    this.seenCalls.add(e);
    // `text.trim()` and `list.push(x)` are no calls of what was handed over.
    if (e.f.k === "attr" && e.f.o.k !== "name" && e.f.o.k !== "attr") return;
    const f = this.seenThrough(e.f);
    const owner = openIn(f).find((x) => x.param && !x.loop)?.owner;
    // `this.write(path, text)` with what the constructor got.
    const fn = owner && (this.returns.includes(owner) ? owner : [...this.returns].reverse().find((x) => !x.arrow));
    if (!fn) return;
    const known = this.handsOnTo.get(fn) ?? [];
    if (known.length >= MAX_HANDS_ON) return;
    this.handsOnTo.set(fn, [...known, f === e.f ? e : { ...e, f }]);
    this.touch(fn);
  }

  // ---- Ways to reach a function --------------------------------------------

  /** The functions behind `save`, `new File(path).save`, `save(path)`, `save.bind(null, path)` and `promisify(save)`. */
  private calleesOf(f: Expr, depth = 0): Callee[] {
    if (depth > 5 || f.k === "str" || f.k === "num") return [];
    const known = (f as Marked).callees;
    if (known?.of === f) return known.is;
    (f as Marked).callees = { of: f, is: [] };
    const found = this.findCallees(f, depth).slice(0, 20);
    (f as Marked).callees = { of: f, is: found };
    return found;
  }

  private findCallees(f: Expr, depth: number): Callee[] {
    const plain = { given: new Map<Binding, Expr>(), before: [], named: [] };
    const own = this.localFunctions(f);
    if (own.length > 0) {
      const given = f.k === "attr" || f.k === "index" ? this.givenToObject(f.o) : plain.given;
      return own.map((fn) => ({ ...plain, fn, given }));
    }
    if (f.k === "attr") {
      // `super.save(path, text)`
      const up = f.o.k === "call" ? f.o.f : f.o;
      if (up.k === "name" && up.v === "super") {
        const from = [...this.returns].reverse().flatMap((fn) => this.classes.get(fn) ?? [])[0];
        const above = (from?.bases ?? []).flatMap((b) => this.inherited(this.classOf(b), f.p) ?? []);
        return above.slice(0, 1).map((fn) => ({ ...plain, fn }));
      }
      const inherited = this.inherited(this.classOf(f.o) ?? this.classOf(this.madeIn(f.o)?.f), f.p);
      if (inherited) return [{ ...plain, fn: inherited, given: this.givenToObject(f.o) }];
      // `make(folder).save`, where `make` returns an object with functions.
      const made = this.madeIn(f.o);
      const makers = made ? this.localFunctions(made.f) : [];
      const out = made ? makers.flatMap((fn) => fn.body.flatMap((x) => (x.k === "ret" ? this.membersOf(x.v).flatMap(([key, v]) => (key === f.p ? this.localFunctions(v) : [])) : [])).map((to) => ({ ...plain, fn: to, given: this.givenBy(made, { ...plain, fn }) }))) : [];
      if (out.length > 0) return out;
    }
    const call = f.k === "call" ? f : f.k === "name" && f.b && !f.b.param && f.b.values.length === 1 && f.b.values[0].k === "call" ? f.b.values[0] : undefined;
    if (!call) return this.isElsewhere(f) ? [{ ...plain, elsewhere: f }] : [];
    if (call.f.k === "attr" && call.f.p === "bind") return this.calleesOf(call.f.o, depth + 1).map((to) => ({ ...to, before: [...to.before, ...call.a.slice(1)] }));
    const c = call.f.k === "attr" ? call.f.p : call.f.k === "name" ? call.f.v : "";
    if (call.a[0] && /^(promisify|pify|partial)$/.test(c)) {
      const [to, ...bound] = call.a;
      return this.calleesOf(to, depth + 1).map((x) => ({ ...x, before: [...x.before, ...bound], named: [...x.named, ...(call.kw ?? []).filter((kw): kw is [string, Expr] => kw[0] !== null)] }));
    }
    if (this.isElsewhere(f)) return [{ ...plain, elsewhere: f }];
    return this.calleesOf(call.f, depth + 1).flatMap((to) => (to.fn ? this.returnedBy(to.fn).map((fn) => ({ ...plain, fn, given: new Map([...to.given, ...this.givenBy(call, to)]) })) : []));
  }

  /** Functions that a function returns. */
  private returnedBy(fn: FuncExpr): FuncExpr[] {
    let known = this.returned.get(fn);
    if (!known) this.returned.set(fn, (known = fn.body.flatMap((x) => (x.k === "ret" && !x.yields ? this.localFunctions(x.v) : []))));
    return known;
  }
  private readonly returned = new Map<FuncExpr, FuncExpr[]>();

  /** The call that made the object behind a name, or the function that is called next. */
  private callBefore(f: Expr): CallExpr | undefined {
    return f.k === "attr" || f.k === "index" ? this.madeIn(f.o) : this.madeIn(f);
  }

  private madeIn(o: Expr, depth = 0): CallExpr | undefined {
    if (depth > 4) return undefined;
    if (o.k === "call") return o;
    const values = o.k === "name" && o.b && !o.b.param ? o.b.values : o.k === "attr" ? this.property(o.o, o.p) : [];
    return values.length === 1 ? this.madeIn(values[0], depth + 1) : undefined;
  }

  /** What the constructor of an object got. */
  private givenToObject(o: Expr): Map<Binding, Expr> {
    const made = this.madeIn(o);
    if (!made || (!made.isNew && this.lang === "js")) return new Map();
    const from = this.classOf(made.f);
    if (from) return this.givenToClass(from, made, 0);
    const own = this.localFunctions(made.f);
    return own.length === 1 ? this.givenBy(made, { fn: own[0], given: new Map(), before: [], named: [] }) : new Map();
  }

  /** The classes that have another one above them, by their methods. */
  private readonly classes = new Map<FuncExpr, Class>();

  /** The body of a class, from its name or from `this`. */
  private classOf(e: Expr | undefined, depth = 0): Class | undefined {
    if (!e || depth > 5) return undefined;
    if (e.k === "obj") return e;
    if (e.k === "name") return e.b && !e.b.param && e.b.values.length === 1 ? this.classOf(e.b.values[0], depth + 1) : undefined;
    return e.k === "many" && !e.list && e.p.length > 0 ? this.classOf(e.p[e.p.length - 1], depth + 1) : undefined;
  }

  /** A method that stands in a class further up. */
  private inherited(from: Class | undefined, key: string, depth = 0): FuncExpr | undefined {
    if (!from || depth > 5) return undefined;
    const own = from.p.find(([name]) => name === key)?.[1];
    if (own) return own.k === "func" ? own : undefined;
    for (const b of from.bases ?? []) {
      const found = this.inherited(this.classOf(b), key, depth + 1);
      if (found) return found;
    }
    return undefined;
  }

  /** The arguments of a constructor, and of the ones further up that it calls with `super(...)`. */
  private givenToClass(from: Class, made: CallExpr, depth: number): Map<Binding, Expr> {
    const maker = from.p.find(([key]) => key === "constructor" || key === "__init__")?.[1];
    const fn = maker?.k === "func" ? maker : undefined;
    const given = fn ? this.givenBy(made, { fn, given: new Map(), before: [], named: [] }) : new Map<Binding, Expr>();
    if (depth > 4) return given;
    for (const b of from.bases ?? []) {
      const base = this.classOf(b);
      const up = base && fn ? fn.body.slice(0, 200).find((x): x is CallExpr => x.k === "call" && ((x.f.k === "name" && x.f.v === "super") || (x.f.k === "attr" && x.f.p === "__init__"))) : undefined;
      const call = fn ? up && this.derived(made, up, () => {
        const a = up.f.k === "attr" && up.f.o.k === "name" ? up.a.slice(1) : up.a;
        return { ...up, a: a.map((x) => this.pathFor(x, given)), ...(up.kw ? { kw: up.kw.map(([key, v]): [string | null, Expr] => [key, this.pathFor(v, given)]) } : {}) };
      }) : made;
      if (base && call) for (const [key, x] of this.givenToClass(base, call, depth + 1)) given.set(key, x);
    }
    return given;
  }

  /** The arguments of a call one by one. Of a list that is not known, the first ones are named by their place. */
  private argsOf(e: CallExpr): Expr[] {
    const call = this.oneByOne(e);
    return call.spread ? this.spreadAs(call).a : call.a;
  }

  private spreadAs(e: CallExpr): CallExpr {
    return this.derived(e, this.spreads, () => ({ ...e, spread: undefined, a: [0, 1, 2, 3].map((i): Expr => ({ k: "attr", o: e.a[0], p: String(i), at: e.at })) }));
  }

  /** What each parameter is in this call. */
  private givenBy(e: CallExpr, { fn, given: known, before, named }: Callee): Map<Binding, Expr> {
    const given = new Map(known);
    if (!fn) return given;
    const a = [...before, ...this.argsOf(e)];
    const kw = [...named, ...(e.kw ?? [])].flatMap(([key, v]): [string | null, Expr][] => (key === null ? (this.entriesOf(v) ?? [[null, v]]) : [[key, v]]));
    const list = (from: number): Expr => ({ k: "many", list: true, p: a.slice(from), at: e.at });
    const taken = new Set<string>();
    fn.paramBindings?.forEach((b, i) => {
      if (i === fn.options) return;
      taken.add(b.id);
      const open = kw.find(([key]) => key === null)?.[1];
      const x = b.rest ? list(i) : (a[i] ?? kw.find(([key]) => key === b.id)?.[1] ?? (open && { k: "attr", o: open, p: b.id, at: e.at }));
      if (x) given.set(b, x);
    });
    const options = fn.options !== undefined ? fn.paramBindings?.[fn.options] : undefined;
    if (options) given.set(options, { k: "obj", p: kw.filter(([key]) => key !== null && !taken.has(key)), at: e.at });
    const all = this.allOf.get(fn);
    if (all) given.set(all, list(0));
    return given;
  }
  /** `arguments` of the functions that use it. */
  private readonly allOf = new Map<FuncExpr, Binding>();

  /** The names and values of an object that is written out, when all names are known. */
  private entriesOf(o: Expr): [string, Expr][] | undefined {
    const pairs = this.pairsOf(o);
    if (!pairs) return undefined;
    let named = this.entriesFound.get(pairs);
    if (named === undefined) {
      const all = pairs.map(([key, x]): [string | undefined, Expr] => [key === OPEN ? undefined : this.constant(key), x]);
      this.entriesFound.set(pairs, (named = all.every(([key]) => key !== undefined) ? (all as [string, Expr][]) : null));
    }
    return named ?? undefined;
  }
  private readonly entriesFound = new Map<[Expr, Expr][], [string, Expr][] | null>();

  /** The names and values of an object, also where a name is worked out. What is not known of it stands under `OPEN`. */
  private pairsOf(o: Expr, depth = 0): [Expr, Expr][] | undefined {
    if (depth > 6) return undefined;
    const key = o.k === "name" && o.b ? o.b : o;
    const known = this.pairsFound.get(key);
    // `files = dict(files)` is made of itself.
    if (known || this.pairing.has(key)) return known;
    this.pairing.add(key);
    const pairs = this.findPairs(o, depth + 1);
    this.pairing.delete(key);
    // Objects that are spread into each other can be written to have millions of names.
    if (!pairs || (pairs.length > MAX_ITEMS && this.tooLong(pairs.length))) return undefined;
    this.pairsFound.set(key, pairs);
    return pairs;
  }
  private readonly pairsFound = new Map<object, [Expr, Expr][]>();
  private readonly pairing = new Set<object>();

  /** What `JSON.parse("{...}")` makes of a text that is written out. */
  private parsed(e: CallExpr): Expr | undefined {
    const known = this.fromJson.get(e);
    if (known !== undefined) return known ?? undefined;
    const text = this.constant(e.a[0]);
    const turn = (v: unknown, depth: number): Expr => {
      if (typeof v === "string") return { k: "str", v, at: e.at };
      if (typeof v === "number") return { k: "num", v, at: e.at };
      if (!v || typeof v !== "object" || depth > 20) return NOTHING;
      if (Array.isArray(v)) return { k: "many", list: true, p: v.slice(0, MAX_ITEMS).map((x) => turn(x, depth + 1)), at: e.at };
      return { k: "obj", p: Object.entries(v).slice(0, MAX_ITEMS).map(([key, x]): [string, Expr] => [key, turn(x, depth + 1)]), at: e.at };
    };
    let is: Expr | null = null;
    try {
      is = text === undefined ? null : turn(JSON.parse(text), 0);
    } catch {
      // Not JSON, so nothing is known of it.
    }
    this.fromJson.set(e, is);
    return is ?? undefined;
  }
  private readonly fromJson = new Map<Expr, Expr | null>();

  /** An object with what is put into it later. */
  private withMore(own: [Expr, Expr][] | undefined, { added = [], merged = [] }: Binding, or: (x: Expr) => [Expr, Expr][]): [Expr, Expr][] | undefined {
    if (!own || added.some(([key]) => key === undefined)) return undefined;
    return added.length + merged.length > 0 ? [...own, ...(added as [Expr, Expr][]), ...merged.flatMap(or)] : own;
  }

  private findPairs(o: Expr, depth: number): [Expr, Expr][] | undefined {
    const or = (x: Expr): [Expr, Expr][] => this.pairsOf(x, depth) ?? [[OPEN, x]];
    const all = (parts: Expr[]): [Expr, Expr][] | undefined => {
      const found = parts.map((x) => this.pairsOf(x, depth));
      return found.length > 0 && found.every((x) => x !== undefined) ? (found as [Expr, Expr][][]).flat() : undefined;
    };
    // `new Map([[path, text]])` and `dict([(path, text)])`
    const listed = (x: Expr): [Expr, Expr][] | undefined => this.pairsOf(x, depth) ?? this.itemsOf({ of: x }, 1)?.map((item): [Expr, Expr] => {
      const [key, v] = this.listItems(item) ?? [];
      return key && v ? [key, v] : [OPEN, item];
    });
    switch (o.k) {
      case "name": {
        if (!o.b || o.b.param || o.b.values.length !== 1) return undefined;
        return this.withMore(this.pairsOf(o.b.values[0], depth), o.b, or);
      }
      case "attr": {
        const slot = this.keptAt(o);
        const value = slot && this.onlyValue(o);
        return value && this.withMore(this.pairsOf(value, depth), slot, or);
      }
      case "obj":
        return o.p.flatMap(([key, v, by]): [Expr, Expr][] => (key !== null ? [[{ k: "str", v: key, at: v.at }, v]] : by ? [[by, v]] : or(v)));
      case "many": {
        // `{ ...a } | b` and `options || {}`; what a comprehension makes comes last.
        const parts = o.p.filter((p) => p.k !== "drop");
        return o.list || parts.length > 20 ? undefined : all(parts);
      }
      case "call": {
        const c = this.canon(o.f) ?? "";
        const method = o.f.k === "attr" ? o.f.p : "";
        // `turn.value` for `turn = list.next()`
        const turn = method === "next" ? this.takenBy(o) : undefined;
        if (turn?.k === "obj") return this.pairsOf(turn, depth);
        const built = this.builtBy(o);
        if (built) return this.pairsOf(built, depth);
        if (/^(JSON\.parse|json\.loads)$/.test(c) && o.a[0]) return this.pairsOf(this.parsed(o) ?? NOTHING, depth);
        if (this.lang === "js") {
          if (method === "set" && o.f.k === "attr" && o.a.length === 2) {
            // `new Map().set("a", x).set("b", y)`
            const more: [Expr, Expr][] = [];
            let on: Expr = o;
            while (on.k === "call" && on.f.k === "attr" && on.f.p === "set" && on.a.length === 2) {
              more.unshift([on.a[0], on.a[1]]);
              on = on.f.o;
            }
            const before = this.pairsOf(on, depth);
            return before && [...before, ...more];
          }
          if (/^(Weak)?Map$/.test(c)) return o.a[0] ? listed(o.a[0]) : [];
          if (c === "Object.fromEntries" && o.a[0]) return listed(o.a[0]);
          if (c === "Object.assign" && o.a[0]) return o.a.length === 1 || o.a.some((a) => this.pairsOf(a, depth)) ? o.a.flatMap(or) : undefined;
          return /^(Object\.(freeze|seal)|structuredClone)$/.test(c) && o.a[0] ? this.pairsOf(o.a[0], depth) : undefined;
        }
        if (/^((collections\.)?(dict|OrderedDict)|(types\.)?SimpleNamespace|(argparse\.)?Namespace)$/.test(c)) {
          const named = (o.kw ?? []).flatMap(([key, v]): [Expr, Expr][] => (key === null ? or(v) : [[{ k: "str", v: key, at: v.at }, v]]));
          const own = o.a[0] ? listed(o.a[0]) : [];
          return own && [...own, ...named];
        }
        if (c === "collections.defaultdict") return [];
        return method === "copy" && o.a.length === 0 && o.f.k === "attr" ? this.pairsOf(o.f.o, depth) : undefined;
      }
      default:
        return undefined;
    }
  }

  /** The value behind `this.path` when the constructor put a parameter there, `both.text` and `files["a.sh"]`. */
  private memberOf(e: Expr): Expr | undefined {
    if (e.k !== "attr" && e.k !== "index") return undefined;
    const key = e.k === "attr" ? e.p : e.i.k === "num" ? String(e.i.v) : e.i.k === "name" && e.i.b?.loop ? undefined : this.constant(e.i);
    if (e.k === "attr" && e.o.k === "name" && e.o.b?.id === "this") {
      const [own, ...more] = e.o.b.props?.get(e.p) ?? [];
      return own && more.length === 0 ? own : undefined;
    }
    const pairs = this.pairsOf(e.o);
    if (!pairs) return key !== undefined && /^-?\d+$/.test(key) ? this.listItems(e.o)?.at(Number(key)) : undefined;
    let known = this.valuesByKey.get(pairs);
    if (!known) {
      this.valuesByKey.set(pairs, (known = new Map()));
      // What has two values by the end of the file is left open, and so is everything in an object that is not known as a whole.
      if (!pairs.some(([name]) => name === OPEN)) for (const [name, x] of pairs) {
        const fixed = this.constant(name);
        for (const by of [...(fixed === undefined ? [] : [`=${fixed}`]), this.shape(name)]) known.set(by, known.has(by) ? undefined : x);
      }
    }
    // `files[path]` where the object was given the same `path`
    return (key === undefined ? undefined : known.get(`=${key}`)) ?? (e.k === "index" ? known.get(this.shape(e.i)) : undefined);
  }
  private readonly valuesByKey = new Map<[Expr, Expr][], Map<string, Expr | undefined>>();

  /** `options.get("to")` as `options["to"]`, when it is known to be a place where things are kept by name. */
  private asIndex(e: CallExpr): Expr | undefined {
    if (e.f.k !== "attr" || e.f.p !== "get" || e.a.length === 0 || e.a.length > 2) return undefined;
    const known = (e as Marked).index;
    if (known?.of === e) return known.is;
    const on = e.f.o;
    const isOptions = on.k === "name" && on.b?.owner?.options !== undefined && on.b.owner.paramBindings?.[on.b.owner.options] === on.b;
    const is: Expr | undefined = isOptions || this.pairsOf(on) ? { k: "index", o: on, i: e.a[0], at: e.at } : undefined;
    (e as Marked).index = { of: e, is };
    return is;
  }

  // ---- Lists that are emptied item by item ---------------------------------

  /** The value of a name that has only one. A name that is filled from the same list over and over, as in `let job; while (job = jobs.shift())`, has one as well. */
  private behind(b: Binding): Expr[] {
    if (b.global || b.values.length === 0 || b.values.length > 6) return [];
    if (b.values.length === 1) return extendsItself(b.values[0], b) ? [] : b.values;
    const values = b.values.filter((v) => v.k !== "drop");
    const from = (v: Expr) => (v.k === "call" && v.f.k === "attr" && v.f.o.k === "name" ? v.f.o.b : undefined);
    const list = values[0] && from(values[0]);
    const turning = list && !b.param && values.every((v) => from(v) === list) ? values.find((v) => (v as CallExpr).again === "loop" && this.takenBy(v as CallExpr)) : undefined;
    return turning ? [turning] : [];
  }

  /** For `jobs.shift()`: the item that the call takes. In a loop it stands for each of them in turn, like `job` in `for (const job of jobs)`. */
  private takenBy(e: CallExpr): Expr | undefined {
    const known = (e as Marked).taken;
    if (known?.of === e) return known.is;
    (e as Marked).taken = { of: e, is: undefined };
    const is = this.findTaken(e);
    (e as Marked).taken = { of: e, is };
    return is;
  }

  private findTaken(e: CallExpr): Expr | undefined {
    const method = e.f.k === "attr" ? e.f.p : "";
    const isNext = this.lang === "py" && e.f.k === "name" && e.f.v === "next" && e.f.b?.global === true && e.a[0] !== undefined;
    if (!isNext && !TAKES.test(method)) return undefined;
    let of = isNext ? e.a[0] : (e.f as { o: Expr }).o;
    if (openIn(of).length === 0 && of.k === "name" && (!of.b || of.b.global)) return undefined;
    const first = this.constant(e.a[0] ?? NOTHING);
    let last = false;
    let how: "item" | "value" | "list" = "item";
    if (isNext || method === "next" || method === "__next__") {
      if (method === "next" && (this.lang === "py" || e.a.length > 0)) return undefined;
      if (method === "next") how = "value";
      of = this.iterated(of);
    } else if (this.lang === "js") {
      if (method === "splice") {
        if (first !== "0" || e.a[1] === undefined || this.constant(e.a[1]) !== "1") return undefined;
        how = "list";
      } else if (!/^(shift|pop)$/.test(method) || e.a.length > 0) return undefined;
      last = method === "pop";
    } else if (method === "pop") {
      if (e.a.length > 0 && first !== "0" && first !== "-1") return undefined;
      last = first !== "0";
    } else if (method === "popitem") of = { k: "call", f: { k: "attr", o: of, p: "items", at: e.at }, a: [], at: e.at };
    else if (!/^(popleft|get|get_nowait)$/.test(method) || (e.a.length > 0 && method !== "get") || (e.a.length > 0 && !/^(block|False|True)$/.test(first ?? ""))) return undefined;
    const takes = (of.k === "name" && of.b?.takes) || [e];
    let item: Expr | undefined;
    if (e.again === "loop" || (e.again && takes.length === 1)) {
      if (!this.canLoop(of)) return undefined;
      item = { k: "name", v: "%item", at: e.at, b: { id: "%item", global: false, mask: 0, values: [], loop: { of } } };
    } else {
      const same = takes.filter((t) => (t.f as { p?: string }).p === method);
      const items = this.itemsOf({ of });
      const at = Math.max(0, same.indexOf(e));
      item = items ? items[last ? items.length - 1 - at : at] : undefined;
      if (item === OPEN) item = undefined;
    }
    if (!item) return undefined;
    return how === "item" ? item : how === "list" ? { k: "many", list: true, p: [item], at: e.at } : { k: "obj", p: [["value", item]], at: e.at };
  }

  /** The list behind `list[Symbol.iterator]()`, `list.values()` and `iter(list)`. */
  private iterated(of: Expr): Expr {
    const from = of.k === "name" && of.b && !of.b.param && of.b.values.length === 1 ? of.b.values[0] : of;
    if (from.k !== "call") return of;
    if (this.lang === "py") return this.canon(from.f) === "iter" && from.a[0] ? from.a[0] : from;
    if (from.f.k === "index" && this.canon(from.f.i) === "Symbol.iterator") return from.f.o;
    return from.f.k === "attr" && from.f.p === "values" && this.canon(from.f) !== "Object.values" ? from.f.o : from;
  }

  private noteTaken(e: CallExpr): void {
    const taken = this.takenBy(e);
    const item = taken?.k === "obj" ? taken.p[0][1] : taken?.k === "many" ? taken.p[0] : taken;
    const b = item?.k === "name" ? item.b : undefined;
    if (!b?.loop) return;
    if (this.asked.has(b)) this.giveEach(b, b.loop.of);
    if (this.parts.has(b)) this.noteEach(b, b.loop.of);
  }

  /** A path with such members in their place. */
  private seenThrough(e: Expr): Expr {
    return e.k === "str" ? e : this.look(() => this.seenIn(e, 0));
  }

  private seenIn(e: Expr, depth: number): Expr {
    if (depth > 8 || this.lookedEnough()) return e;
    if (e.k === "name") {
      const [own] = !e.b || e.b.param || e.b.loop ? [] : this.behind(e.b);
      if (!own) return e;
      const value = this.seenIn(own, depth + 1);
      if (e.after) return value.k === "name" && value !== own ? { ...value, after: (value.after ?? 0) + e.after } : e;
      return value === own ? e : value;
    }
    const instead = e.k === "call" ? (this.takenBy(e) ?? this.asIndex(e)) : undefined;
    if (instead) return this.seenIn(instead, depth + 1);
    if (e.k === "attr" || e.k === "index") {
      const own = this.memberOf(e);
      if (own) return this.seenIn(own, depth + 1);
      const o = this.seenIn(e.o, depth + 1);
      return o === e.o ? e : ({ ...e, o } as Expr);
    }
    if (e.k === "cat" || (e.k === "call" && (this.joinsPath(e) || this.reshaped(e)))) {
      const parts = e.k === "cat" ? e.p : e.a;
      const p = parts.map((x) => this.seenIn(x, depth + 1));
      const same = p.every((x, i) => x === parts[i]);
      return same ? e : ((e.k === "cat" ? { ...e, p } : { ...e, a: p }) as Expr);
    }
    return e;
  }

  private pathFor(path: Expr, given: Map<Binding, Expr>): Expr {
    // `files[i].path`
    if (path.k === "attr" || path.k === "index") {
      const own = this.filledWithin(path, given);
      if (own !== path) return own;
    }
    return [...given].reduce((e, [b, x]) => this.put(e, b, x, 0), path);
  }

  /** A part of a text with what the call, or the turn of a loop, says it is. */
  private filledWithin(e: Expr, given: Map<Binding, Expr>): Expr {
    if (e.k === "name") {
      const x = e.b && given.get(e.b);
      const rest = x && e.after ? this.listItems(x)?.slice(e.after) : undefined;
      return rest ? { k: "many", list: true, p: rest, at: e.at } : (x ?? e);
    }
    if (e.k === "call") {
      const index = this.asIndex(e);
      const filled = index && this.filledWithin(index, given);
      return filled === index ? e : (filled as Expr);
    }
    if (e.k !== "attr" && e.k !== "index") return e;
    const o = this.filledWithin(e.o, given);
    const i = e.k === "index" ? this.seenThrough(this.pathFor(e.i, given)) : undefined;
    if (o === e.o && (e.k === "attr" || i === e.i)) return e;
    const filled = (e.k === "attr" ? { ...e, o } : { ...e, o, i }) as Expr;
    return this.memberOf(filled) ?? filled;
  }

  // ---- Loops ---------------------------------------------------------------

  /** What a loop goes through, where it is written out. */
  private itemsOf({ of, keys }: NonNullable<Binding["loop"]>, depth = 0): Expr[] | undefined {
    return this.sameItems(of, keys ? "places" : "items", () => this.findItems({ of, keys }, depth));
  }

  /** Each item has to be the same one in every pass. */
  private sameItems(of: Expr, how: string, find: () => Expr[] | undefined): Expr[] | undefined {
    const known = this.itemsFound.get(of) ?? new Map<string, Expr[]>();
    this.itemsFound.set(of, known);
    const found = known.get(how);
    // `list.push(...list)` is made of itself.
    const by = of.k === "name" && of.b ? of.b : of;
    if (found || this.finding.has(by)) return found;
    this.finding.add(by);
    const items = find();
    this.finding.delete(by);
    if (items && items.length > MAX_ITEMS && this.tooLong(items.length)) return undefined;
    if (items) known.set(how, items);
    return items;
  }
  private readonly finding = new Set<object>();
  private readonly itemsFound = new Map<Expr, Map<string, Expr[]>>();

  private findItems({ of, keys }: NonNullable<Binding["loop"]>, depth: number): Expr[] | undefined {
    if (depth > 4) return undefined;
    if (this.lang === "js" && of.k === "call" && of.f.k === "attr" && of.f.p === "set" && of.a.length === 2 && !keys) return this.partsOfObject(of, "entries");
    const names = (x: Expr) => this.pairsOf(x)?.map(([key]) => key);
    if (keys && this.pairsOf(of)) return names(of);
    const slot = this.keptAt(of);
    const added = slot?.added;
    const more = (v: Expr): Expr[] => (v.k === "many" && !v.list && v.spread ? (this.itemsOf({ of: v.p[0] }, depth + 1) ?? [OPEN]) : [v]);
    const pairs = (x: [Expr | undefined, Expr][]) => x.flatMap(([key, v]): Expr[] => (key ? [{ k: "many", list: true, p: [key, v], at: of.at }] : more(v)));
    const listed = this.withSpread(of, depth) ?? this.listItems(of);
    // In a list, `files[0] = x` puts an item there.
    const list = listed && added ? this.inOrder(listed, added.flatMap(([, v]) => more(v))) : listed;
    const places = (x: Expr[]) => x.map((_, i): Expr => ({ k: "str", v: String(i), at: of.at }));
    if (list) return keys ? places(list) : list;
    if (this.lang === "py" && this.pairsOf(of)) return names(of);
    const value = of.k === "name" && of.b && !of.b.param && of.b.values.length === 1 ? of.b.values[0] : of.k === "attr" && slot ? this.onlyValue(of) : undefined;
    if (value) {
      const own = this.itemsOf({ of: value, keys }, depth + 1);
      return own && added && !keys ? this.inOrder(own, of.k === "attr" && this.listItems(value) ? added.flatMap(([, v]) => more(v)) : pairs(added)) : own;
    }
    if (of.k !== "call" || keys) return undefined;
    const built = this.builtBy(of);
    if (built) return this.itemsOf({ of: built }, depth + 1);
    const c = this.canon(of.f) ?? "";
    const method = of.f.k === "attr" ? of.f.p : "";
    const from = this.lang === "js" && /^Object\.(entries|keys|values)$/.test(c) ? of.a[0] : this.lang === "py" && of.a.length === 0 && of.f.k === "attr" && /^(items|keys|values)$/.test(method) ? of.f.o : undefined;
    if (from) return this.partsOfObject(from, method === "items" ? "entries" : (method as "keys"));
    if (this.lang === "js" && of.f.k === "attr" && of.a.length === 0 && /^(values|keys)$/.test(method)) {
      // `map.values()`; a list and a set have only values.
      const kept = this.partsOfObject(of.f.o, method as "keys") ?? this.itemsOf({ of: of.f.o, keys: method === "keys" && this.listItems(of.f.o) !== undefined }, depth + 1);
      if (kept) return kept;
    }
    if (/^(Map|WeakMap|Set|WeakSet|set|(collections\.)?deque|(queue|asyncio|multiprocessing)\.(Simple|Lifo|Priority|Joinable)?Queue)$/.test(c) && (of.a.length === 0 || this.lang === "py" && c.endsWith("Queue"))) return [];
    if (/^(collections\.)?deque$/.test(c) && of.a[0]) return this.itemsOf({ of: of.a[0] }, depth + 1);
    if (/^(Map|Set|set|frozenset)$/.test(c) && of.a[0]) return this.itemsOf({ of: of.a[0] }, depth + 1);
    if (/^(list|tuple|sorted|Array\.from)$/.test(c) && of.a[0]) return this.itemsOf({ of: of.a[0] }, depth + 1);
    if (of.f.k === "attr" && /^(reverse|toReversed)$/.test(method) && of.a.length === 0) return this.itemsOf({ of: of.f.o }, depth + 1)?.slice().reverse();
    if (this.lang === "js" && of.f.k === "attr" && method === "concat") {
      const own = this.itemsOf({ of: of.f.o }, depth + 1);
      return own && [...own, ...of.a.flatMap((a) => this.itemsOf({ of: a }, depth + 1) ?? [a])];
    }
    if (of.f.k === "attr" && /^(sort|toSorted|slice|copy|filter)$/.test(method) && (of.a.length === 0 || of.a[0].k === "func" || this.canon(of.a[0]) === "Boolean")) return this.itemsOf({ of: of.f.o }, depth + 1);
    if (this.lang === "js" && method === "entries" && of.f.k === "attr" && this.madeIn(of.f.o)?.isNew) return this.itemsOf({ of: of.f.o }, depth + 1);
    if (this.lang === "py" && c === "range" && of.a.length === 1 && of.a[0].k === "call" && this.canon(of.a[0].f) === "len" && of.a[0].a[0]) return this.itemsOf({ of: of.a[0].a[0], keys: true }, depth + 1);
    if (c === "enumerate" && of.a[0]) return this.itemsOf({ of: of.a[0] }, depth + 1)?.map((x, i) => (x === OPEN ? x : { k: "many", list: true, p: [{ k: "str", v: String(i), at: of.at }, x], at: of.at }));
    if (c === "zip") {
      const lists = of.a.map((a) => this.itemsOf({ of: a }, depth + 1));
      return lists.every((l) => l && !l.includes(OPEN)) ? lists[0]?.map((_, i) => ({ k: "many", list: true, p: lists.flatMap((l) => l?.[i] ?? []), at: of.at })) : undefined;
    }
    return undefined;
  }

  /** A list with what is put into it later, at the end or in front. */
  private inOrder(own: Expr[], added: Expr[]): Expr[] {
    const isFirst = (x: Expr) => this.atFront.has(x);
    return added.some(isFirst) ? [...added.filter(isFirst).reverse(), ...own, ...added.filter((x) => !isFirst(x))] : [...own, ...added];
  }

  private keptAt(of: Expr): Binding | undefined {
    return of.k === "name" ? of.b : of.k === "attr" && of.o.k === "name" ? of.o.b?.slots?.get(of.p) : undefined;
  }

  /** Whether this is an object that is made right here: `{}`, `new Object()` or `Object.create(null)`. */
  private startsBlank(e: Expr, depth = 0): boolean {
    if (e.k === "obj") return true;
    if (e.k === "call") return /^Object(\.create)?$/.test(this.canon(e.f) ?? "");
    if (depth > 4) return false;
    if (e.k === "many" && !e.list) return e.p.length > 0 && e.p.every((x) => x.k === "drop" || this.startsBlank(x, depth + 1));
    const values = e.k === "name" ? (e.b?.param ? [] : (e.b?.values ?? [])) : e.k === "attr" ? this.property(e.o, e.p) : [];
    return values.length > 0 && values.every((v) => this.startsBlank(v, depth + 1));
  }

  /** What `this.jobs` is when it is set in one place. */
  private onlyValue(e: Extract<Expr, { k: "attr" }>): Expr | undefined {
    const [own, ...more] = this.property(e.o, e.p);
    return more.length === 0 ? own : undefined;
  }

  /** `[first, ...more]` with the items of `more` in its place. */
  private withSpread(of: Expr, depth: number): Expr[] | undefined {
    if (of.k === "name" && of.b && !of.b.param && of.b.values.length > 1) {
      // `jobs += more`
      const [first, ...rest] = of.b.values;
      const b = of.b;
      if (!rest.every((v) => extendsItself(v, b))) return undefined;
      const own = this.itemsOf({ of: first }, depth + 1);
      return own && [...own, ...rest.flatMap((v) => (v as { p: Expr[] }).p.slice(1).flatMap((x) => this.itemsOf({ of: x }, depth + 1) ?? [OPEN]))];
    }
    const list = of.k === "name" && of.b?.values.length === 1 && !of.b.param && !of.after ? of.b.values[0] : of;
    if (list.k !== "many" || !list.list || !list.spread) return undefined;
    const spread = new Set(list.spread);
    const all: Expr[] = [];
    for (const [i, x] of list.p.entries()) {
      const more = spread.has(i) ? (this.itemsOf({ of: x }, depth + 1) ?? [OPEN]) : [x];
      if (this.tooLong(more.length)) return undefined;
      for (const item of more) all.push(item);
    }
    return all;
  }

  private partsOfObject(from: Expr, how: "entries" | "keys" | "values"): Expr[] | undefined {
    return this.sameItems(from, how, () => this.pairsOf(from)?.map(([key, x]): Expr => (key === OPEN || how === "keys" ? key : how === "values" ? x : { k: "many", list: true, p: [key, x], at: from.at })));
  }

  /** The list or object that a function of this file puts together, as it comes out of this call. */
  private builtBy(e: CallExpr): Expr | undefined {
    const known = (e as Marked).built;
    if (known?.of === e) return known.is;
    (e as Marked).built = { of: e, is: undefined };
    const [fn, ...others] = this.localFunctions(e.f);
    if (!fn || others.length > 0) return undefined;
    const out = this.out(fn);
    if (out.length === 0 || (out.length > 1 && !out[0].turn)) return undefined;
    const given = this.givenBy(e, { fn, given: new Map(), before: [], named: [] });
    const items = out.map((x) => this.filledDeep(x.v, given, 0));
    const is: Expr = out[0].turn ? { k: "many", list: true, p: items, spread: out.flatMap((x, i) => (x.turn === "all" ? [i] : [])), at: e.at } : items[0];
    (e as Marked).built = { of: e, is };
    return is;
  }
  private out(fn: FuncExpr): Extract<Expr, { k: "ret" }>[] {
    let out = this.handsOut.get(fn);
    if (!out) this.handsOut.set(fn, (out = handedOut(fn)));
    return out;
  }
  private readonly handsOut = new Map<FuncExpr, Extract<Expr, { k: "ret" }>[]>();

  private filledDeep(e: Expr, given: Map<Binding, Expr>, depth: number): Expr {
    if (depth > 4 || this.tooLong()) return e;
    const [own] = e.k === "name" && e.b && !e.b.param && !e.b.added && !e.b.merged ? this.behind(e.b) : [];
    if (own && (own.k === "obj" || own.k === "many")) return this.filledDeep(own, given, depth + 1);
    if (e.k === "obj") return { ...e, p: e.p.map(([key, v, by]): [string | null, Expr, Expr?] => [key, this.filledDeep(v, given, depth + 1), by && this.pathFor(by, given)]) };
    if (e.k === "many" && e.list) return { ...e, p: e.p.map((x) => this.filledDeep(x, given, depth + 1)) };
    return given.size > 0 ? this.pathFor(e, given) : e;
  }

  /** Whether the turns of a loop are known, or will be once a function is called. */
  private canLoop(of: Expr): boolean {
    return this.itemsOf({ of }) !== undefined || openIn(of).some((b) => b.param) || (of.k === "call" && /^(Object\.(entries|keys|values)|zip|enumerate|list|sorted|Map)$|(^|\.)(items|keys|values)$/.test(this.canon(of.f) ?? (of.f.k === "attr" ? of.f.p : "")));
  }

  /** One filling for each turn of the loops that it stands in. */
  private looped(filling: Filling): Filling[] {
    const room = { left: MAX_TURNS };
    const turns = this.turnsOf(filling, room, 0);
    if (turns) return turns;
    // A list that is too long to go through is no place to hide a download in.
    if (this.labelsIn({ k: "many", p: this.loopsOf(filling).map((b) => filling.loops?.get(b) ?? b.loop?.of ?? NOTHING), at: 0 }) & (L.REMOTE | L.PAYLOAD)) this.gaveUp = true;
    return [filling];
  }

  private loopsOf({ to, from, text }: Filling): Binding[] {
    return [...this.loopsIn(to), ...(from ? this.loopsIn(from) : []), ...text.flatMap(({ x }) => openIn(x).filter((b) => b.loop))];
  }

  private turnsOf(filling: Filling, room: { left: number }, depth: number): Filling[] | undefined {
    const over = (b: Binding) => ({ keys: b.loop?.keys, of: filling.loops?.get(b) ?? b.loop?.of ?? NOTHING });
    const b = depth < 4 ? this.loopsOf(filling).find((x) => this.itemsOf(over(x))) : undefined;
    const items = b && this.itemsOf(over(b));
    if (!b || !items) return [filling];
    if ((room.left -= items.length) < 0) return undefined;
    const out: Filling[] = [];
    for (const item of items) {
      if (item === OPEN) {
        out.push({ ...filling, item: undefined });
        continue;
      }
      const given = new Map([[b, item]]);
      const { to, from, text } = filling;
      // `job.text = downloaded` in the loop
      const changed: Piece[] = b.added ? text.filter(({ x }) => openIn(x).includes(b)).map(({ x, woven }) => ({ x: { k: "many", p: [x], at: 0 }, woven })) : [];
      const turn = { to: this.seenThrough(this.pathFor(to, given)), ...(from ? { from: this.seenThrough(this.pathFor(from, given)) } : {}), text: [...this.textFor(text, given), ...changed], depth: filling.depth, item: true, loops: this.loopsFor(filling, given) };
      const turns = this.turnsOf(turn, room, depth + 1);
      if (!turns) return undefined;
      out.push(...turns);
    }
    return out;
  }

  private loopsIn(e: Expr): Binding[] {
    return e.k === "str" ? [] : this.look(() => this.loopsWithin(e, 0));
  }

  private loopsWithin(e: Expr, depth: number): Binding[] {
    if (depth > 8 || this.lookedEnough()) return [];
    if (e.k === "name") return e.b?.loop ? [e.b] : e.b ? this.behind(e.b).flatMap((v) => this.loopsWithin(v, depth + 1)) : [];
    if (e.k === "attr" || e.k === "index") return [...this.loopsWithin(e.o, depth + 1), ...(e.k === "index" ? this.loopsWithin(e.i, depth + 1) : [])];
    if (e.k === "cat") return e.p.slice(0, 20).flatMap((p) => this.loopsWithin(p, depth + 1));
    if (e.k !== "call") return [];
    const taken = this.takenBy(e);
    return taken ? this.loopsWithin(taken, depth + 1) : e.a.slice(0, 20).flatMap((p) => this.loopsWithin(p, depth + 1));
  }

  /** Fillings of a function that hands back the path of the file, and what each call got that way. */
  private readonly backs = new Set<Filling>();
  private readonly cameBack = new Map<CallExpr, number>();

  /** `save(name, text)` that returns the path: what is in the file is up to each call. */
  private saidByCalls(x: Expr, fn: FuncExpr, mask: number): number {
    let from = x;
    for (let i = 0; i < 5 && from.k === "name" && from.b && !from.b.param && from.b.values.length === 1 && from.b.values[0].k !== "drop"; i++) from = from.b.values[0];
    const made = from.k === "call" ? this.madeBy.get(from) : undefined;
    if (!made && !this.fillings.has(fn)) return mask;
    const rest = mask & ~(L.DROPPED | L.PLANTED);
    const told = [...(made ?? [])].flatMap(([of, made]) => (this.backs.has(of as Filling) ? made : []));
    if (told.length > 0 && from.k === "call") {
      for (const f of told) this.backs.add(f);
      return this.localFunctions(from.f).reduce((all, to) => all | (to.plainRet ?? 0), rest | this.looseIn(told));
    }
    const own = this.toldOf(x, [fn]);
    for (const f of own) this.backs.add(f);
    return own.length > 0 && !this.keptPlain.has(this.shape(x)) ? rest | this.looseIn(own) : mask;
  }

  /** Whether a call says all that is in the file that it gets the path of. */
  private saysAll(e: CallExpr): boolean {
    const back = [...(this.madeBy.get(e) ?? [])].flatMap(([of, made]) => (this.backs.has(of as Filling) ? made : []));
    return back.length > 0 && !back.some((f) => f.text.some(({ x }) => openIn(x).length > 0));
  }

  /** The fillings that write to this path, in the functions around. */
  private toldOf(path: Expr, around: FuncExpr[]): Filling[] {
    if (this.fillings.size === 0) return [];
    const shape = this.shape(path);
    return around.flatMap((fn) => (this.fillings.get(fn) ?? []).filter((f) => this.shape(f.to) === shape));
  }

  /** What callers that are not known may have put into the file. */
  private looseIn(fillings: Filling[]): number {
    return fillings.reduce((all, f) => all | this.maskOf(f), 0);
  }

  /** Paths to which something is written here that no call says, such as `fs.writeFile(path + ".part", downloaded)`. */
  private readonly keptPlain = new Set<string>();
  private readonly shapes = new Map<Expr, string>();

  /** Two paths of the same shape are the same file. */
  private shape(e: Expr): string {
    let known = this.shapes.get(e);
    if (known === undefined) {
      // `var i = next[i]` is made of itself.
      this.shapes.set(e, `#${this.idOf(e)}`);
      this.shapes.set(e, (known = this.shapeOf(this.seenThrough(e), 0)));
    }
    return known;
  }

  private shapeOf(e: Expr, depth: number): string {
    if (depth < 8) {
      if (e.k === "str") return JSON.stringify(e.v.slice(0, 2000));
      if (e.k === "name" && e.b) return e.b.global ? e.v : `#${this.idOf(e.b)}${e.after ? `+${e.after}` : ""}`;
      if (e.k === "mod") return e.v;
      if (e.k === "attr") return `${this.shapeOf(e.o, depth + 1)}.${e.p}`;
      if (e.k === "cat" && e.p.length < 50) return `[${e.p.map((p) => this.shapeOf(p, depth + 1)).join("+")}]`;
      if (e.k === "call" && e.a.length < 50 && this.joinsPath(e)) return `(${e.a.map((p) => this.shapeOf(p, depth + 1)).join("/")})`;
    }
    return `#${this.idOf(e)}`;
  }

  /** What the file holds after a call of which the text is known. */
  private maskOf({ text, loops }: Filling): number {
    const labels = (x: Expr) => {
      // `for (const line of text)`: what the lines are is what this call handed over.
      const b = loops && openIn(x).find((v) => loops.has(v));
      return b ? this.labelsUnder(loops?.get(b) as Expr) : this.labelsIn(x);
    };
    const content = text.reduce((all, { x, woven }) => all | (labels(x) & (woven ? ~(L.DECODED | L.REMOTE | L.BODY) : ~0)), 0);
    return (content & L.REMOTE ? L.DROPPED : 0) | (content & L.PAYLOAD ? L.PLANTED : 0);
  }

  private labelsUnder(e: Expr, depth = 0): number {
    if (e.k === "call") return depth > 6 ? 0 : [...(e.f.k === "attr" ? [e.f.o] : []), ...e.a].reduce((all, a) => all | this.labelsUnder(a, depth + 1), (e as Marked).m ?? 0);
    return this.textIn(e).reduce((all, { x }) => all | this.labelsIn(x), 0);
  }

  private fill(filling: Filling): number {
    const { to, text } = filling;
    const mask = this.maskOf(filling);
    if (mask === 0) return 0;
    const before = this.writing;
    this.writing = text.length === 1 ? text[0].x : undefined;
    this.label(to, mask);
    this.writing = before;
    return mask;
  }

  /**
   * What a text is made of, without the steps on the way that keep what it says: `text` for `Buffer.from(text.trim())`.
   * Anything that no parameter is part of stays as it is.
   */
  private textIn(e: Expr, woven = false): Piece[] {
    const out = new Map<unknown, Piece>();
    let steps = 0;
    const walk = (e: Expr, woven: boolean, depth: number): Piece[] => {
      if ((steps += 1) > TEXT_STEPS) this.gaveUp = true;
      if (steps > TEXT_STEPS || depth > 12) return [];
      const same: Piece[] = [{ x: e, woven }];
      const through = (of: Expr | undefined): Piece[] => {
        const parts = of ? walk(of, woven, depth + 1) : [];
        return parts.some(({ x }) => openIn(x).length > 0) ? parts : same;
      };
      switch (e.k) {
        case "name":
          if (!e.b || e.b.global || e.b.param) return same;
          if (e.b.loop) return e.b.loop.keys || this.canLoop(e.b.loop.of) ? same : through(e.b.loop.of);
          const [own] = this.behind(e.b);
          const value = e.after && own?.k === "name" ? { ...own, after: (own.after ?? 0) + e.after } : own;
          // `job.text = downloaded` after `const job = jobs.shift()`
          return e.b.added && own?.k === "call" && this.takenBy(own) ? [...through(value), { x: { k: "many", p: [e], at: 0 }, woven }] : through(value);
        case "attr":
        case "index": {
          const own = this.memberOf(e);
          if (own) return walk(own, woven, depth + 1);
          if (e.k === "index" && openIn(e.i).length > 0) return same;
          return walk(e.o, woven, depth + 1).flatMap(({ x }) => (openIn(x).length > 0 ? [{ x: x === e.o ? e : ({ ...e, o: x } as Expr), woven }] : same));
        }
        case "cat":
        case "many": {
          // Code that is mostly written here is not one that was downloaded.
          const own = woven || (e.k === "cat" && this.weaves(e.p));
          return e.p.flatMap((p) => walk(p, own, depth + 1));
        }
        case "call": {
          const instead = this.takenBy(e) ?? this.asIndex(e);
          if (instead) return walk(instead, woven, depth + 1);
          const c = this.canon(e.f) ?? "";
          if (/^(Buffer(\.from)?|String|str|bytes|bytearray|JSON\.(stringify|parse)|json\.(dumps|loads)|TextEncoder\(\)\.encode|io\.(BytesIO|StringIO)|Uint8Array)$/.test(c)) return through(e.a[0]);
          return e.f.k === "attr" && (CARRIES.has(e.f.p) || e.f.p.startsWith("iter_")) ? through(e.f.o) : same;
        }
        default:
          return same;
      }
    };
    for (const piece of walk(e, woven, 0)) {
      const key = piece.x.k === "name" && piece.x.b ? piece.x.b : piece.x;
      if (!out.get(key) || !piece.woven) out.set(key, piece);
    }
    return this.cut([...out.values()]);
  }

  /** Only the parameters are looked at again for each call, so the rest of a long text can stand together. */
  private cut(text: Piece[]): Piece[] {
    if (text.length <= MAX_PIECES) return text;
    const open = text.filter(({ x }) => openIn(x).length > 0);
    const of = (woven: boolean): Piece => ({ x: { k: "many", p: text.filter((t) => t.woven === woven && openIn(t.x).length === 0).map(({ x }) => x), at: 0 }, woven });
    if (open.length > MAX_PIECES) this.gaveUp = true;
    return [...open.slice(0, MAX_PIECES), of(false), of(true)];
  }

  private textFor(text: Piece[], given: Map<Binding, Expr>): Piece[] {
    return this.cut(text.flatMap((piece) => {
      const x = this.filledWithin(piece.x, given);
      return x === piece.x ? [piece] : this.textIn(x, piece.woven);
    }));
  }

  /** Labels of a text in one call. What other calls hand to the same function does not count. */
  private labelsIn(e: Expr): number {
    if (e.k === "name") {
      if (!e.b?.param) return this.name(e);
      let mask = this.loose.get(e.b) ?? 0;
      for (const m of this.propMasks.get(e.b)?.values() ?? []) mask |= m;
      return mask;
    }
    if (e.k === "many" && e.at === 0) return e.p.reduce((all, p) => all | this.labelsIn(p), 0);
    if (e.k === "attr") return this.fromElsewhere(this.canon(e)) | this.member(this.labelsIn(e.o), e.p);
    return e.k === "index" && openIn(e).length > 0 ? this.member(this.labelsIn(e.o), this.constant(e.i)) : ((e as Marked).m ?? 0);
  }

  private label(path: Expr, mask: number): void {
    if (mask === 0) return;
    if (mask & L.DROPPED && !this.downloads) {
      this.downloads = true;
      this.changed = true;
    }
    // The name of the file is still what the caller said.
    this.mark(path, mask, true);
    this.noteWritten(path, mask & (L.DROPPED | L.PLANTED));
    const texts = [...this.texts(path), ...this.besideThis(path)];
    for (const t of texts) this.storeAt(t, mask);
    this.noteHook(texts, mask, path.at);
    if (mask & (L.DROPPED | L.PLANTED | L.FETCHED)) for (const [each, at] of this.inCalls(path)) {
      for (const t of each) this.storeAt(t, mask);
      this.noteHook(each, mask, at);
    }
    if (mask & (L.DROPPED | L.PLANTED)) this.noteSaving({ to: path, mask: mask & (L.DROPPED | L.PLANTED) });
  }

  /** `path.join(__dirname, "a.mjs")` is what `import("./a.mjs")` loads. */
  private besideThis(path: Expr): string[] {
    if (this.lang !== "js") return [];
    const e = this.seenThrough(path);
    const parts = e.k === "cat" ? e.p : e.k === "call" && this.joinsPath(e) ? e.a : [];
    if (parts.length < 2 || !/^(__dirname|import\.meta\.dirname)$/.test(this.canon(parts[0]) ?? "")) return [];
    return this.combine(parts.slice(1), e.k === "cat" ? "" : "/", 0).map((t) => `./${t.replace(/^\/+/, "")}`);
  }

  /** A file is the same one under its new name. In `mv(from, to)` around `fs.rename(from, to)`, that goes for the files of each call. */
  private moved(from: Expr, to: Expr, wanted: number, depth = 0): void {
    if (depth === 0) {
      // `write(to + ".part", text)` and then `rename(to + ".part", to)`: the text ends up in `to`.
      const told = this.toldOf(from, this.returns);
      const known = this.movedOn.get(from) ?? new Map<Filling, Filling>();
      this.movedOn.set(from, known);
      for (const f of told) if (!known.has(f)) {
        const on = { ...f, to: this.seenThrough(to) };
        known.set(f, on);
        // A file that is set aside, written and put back goes round in circles.
        const places = this.placesOf.get(f.text) ?? [f];
        if (places.some((p) => p.loops === on.loops && this.shape(p.to) === this.shape(on.to))) continue;
        this.placesOf.set(f.text, [...places, on]);
        this.noteFilling(on);
      }
      if (told.length > 0 && !this.keptPlain.has(this.shape(from))) {
        this.label(to, this.looseIn(told) & wanted);
        wanted &= ~(L.DROPPED | L.PLANTED);
      } else if (this.loopsIn(from).length > 0 || this.loopsIn(to).length > 0) {
        let turns = this.turnsMoved.get(from);
        if (!turns) this.turnsMoved.set(from, (turns = this.looped({ to: this.seenThrough(to), from: this.seenThrough(from), text: [], depth: 0 })));
        if (turns.length > 0 && turns.every((t) => t.item && this.partsOf(t.to, new Set()).size === 0)) {
          for (const t of turns) if (t.from) this.label(t.to, this.fileLabels(t.from, 0) & wanted);
          return;
        }
      }
    }
    const mask = this.fileLabels(from, (from as Marked).m ?? 0) & wanted;
    this.label(to, mask);
    this.noteSaving({ from, to, mask: 0 });
    if (depth > 3) return;
    const seen = new Set<Map<Binding, Expr>>();
    // Before anything is saved here, only what a function hands on matters: other files may call that function.
    const asked = this.stored.size > 0 || mask ? this.parts : this.handsOn;
    const root = from.k === "attr" ? from.o : from;
    const content = root.k === "name" && root.b ? this.filledWith.get(root.b) : undefined;
    for (const b of this.partsOf(to, this.partsOf(from, new Set()))) {
      if (!asked.has(b)) {
        asked.add(b);
        this.touch(b, b.owner);
      }
      for (const given of this.calls.get(b)?.values() ?? []) {
        if (seen.has(given) || this.isOwnText(content, given) || this.tooLong()) continue;
        seen.add(given);
        if ((this.joined += 1) >= MAX_JOINED) {
          this.gaveUp = true;
          return;
        }
        // What was known of `to + ".part"` in all calls together says nothing about one of them.
        const fill = (path: Expr) => {
          const filled = [...given].reduce((x, [p, value]) => this.put(x, p, value, 0), path);
          return filled === path || [...given.values()].includes(filled) ? filled : Object.assign({ ...filled }, { m: 0 });
        };
        const [source, target] = [fill(from), fill(to)];
        if (source !== from || target !== to) this.moved(source, target, wanted & (L.DROPPED | L.PLANTED | L.FETCHED), depth + 1);
      }
    }
  }

  private readonly turnsMoved = new Map<Expr, Filling[]>();
  private readonly movedOn = new Map<Expr, Map<Filling, Filling>>();
  /** Where a text has been moved to so far. */
  private readonly placesOf = new Map<Piece[], Filling[]>();

  private noteSaving(saving: { from?: Expr; to: Expr; mask: number }): void {
    if (this.partsOf(saving.to, this.partsOf(saving.from, new Set())).size === 0) return;
    if (this.savings.length < MAX_SAVINGS) this.savings.push(saving);
    else this.gaveUp = true;
  }
  /** Where files are saved and moved to, as it is written here. */
  private readonly savings: { from?: Expr; to: Expr; mask: number }[] = [];

  /** The same for the functions that other files can call. */
  private saving(functions: Map<string, FuncExpr[]>): Record<string, Saving[]> {
    const out = byName<Saving[]>();
    const say = (name: string, saving: Saving) => {
      const known = (out[name] ??= []);
      if (known.length < 20 && !known.some((k) => JSON.stringify(k) === JSON.stringify(saving))) known.push(saving);
    };
    const places = (fn: FuncExpr, before = false) => (fn.paramBindings ?? []).map((b, i): [Binding, Given] => [b, [before ? -1 - i : i, b.id]]);
    const sayAll = (name: string, fn: FuncExpr, outer: FuncExpr[]) => {
      const given = new Map([...outer.flatMap((f) => places(f, true)), ...places(fn)]);
      for (const filling of this.fillings.get(fn) ?? []) {
        const each = this.eachIn(filling, given);
        const all = each ? new Map([...given, [each.b, [ITEM, "%item"] as Given]]) : given;
        const text = filling.text.flatMap(({ x, woven }) => (woven ? [] : this.givenParts(x, all)));
        const to = this.outline(filling.to, all);
        const root = filling.to.k === "name" ? filling.to.b : undefined;
        const back = this.backs.has(filling) || (root !== undefined && this.namesBack.has(root));
        if (text.length > 0 && (back || to.some((p) => p !== HOLE))) say(name, { to, mask: 0, text, ...(back ? { back } : {}), ...(each ? { each: { of: each.of, how: each.how } } : {}) });
      }
    };
    if (this.fillings.size > 0) for (const [name, list] of functions) for (const fn of list) {
      // `new File(path).save(text)`
      const made = name.lastIndexOf("().");
      sayAll(name, fn, made < 0 ? [] : (functions.get(name.slice(0, made)) ?? []));
      for (const inner of this.returnedBy(fn)) if (this.fillings.has(inner)) sayAll(`${name}()`, inner, [fn]);
    }
    if (this.savings.length === 0) return out;
    const owners = new Map<Binding, [string, FuncExpr][]>();
    for (const [name, list] of functions) for (const fn of list) for (const b of fn.paramBindings ?? []) if (!owners.get(b)?.push([name, fn])) owners.set(b, [[name, fn]]);
    for (const { from, to, mask } of this.savings) {
      const by = new Set([...this.partsOf(to, this.partsOf(from, new Set()))].flatMap((b) => owners.get(b) ?? []));
      for (const [name, fn] of by) {
        const given = new Map((fn.paramBindings ?? []).map((b, i): [Binding, Given] => [b, [i, b.id]]));
        const target = this.outline(to, given);
        const source = from && this.outline(from, given);
        const isGiven = (p: PathPart) => typeof p !== "string";
        // Where only the target is a parameter as it is, that is said already.
        if (source ? !target.concat(source).some(isGiven) || !source.some((p) => p !== HOLE) : !target.some(isGiven) || (target.length === 1 && target[0].length === 2)) continue;
        say(name, { ...(source ? { from: source } : {}), to: target, mask });
      }
    }
    return out;
  }

  /** `options.text` with the place of `options`. */
  /** The loop that a filling stands in, when it goes through an argument of the function. */
  private eachIn(filling: Filling, given: Map<Binding, Given>): (NonNullable<Saving["each"]> & { b: Binding }) | undefined {
    const [b, ...more] = new Set(this.loopsOf(filling));
    if (!b?.loop || more.length > 0) return undefined;
    let of = filling.loops?.get(b) ?? b.loop.of;
    let how: NonNullable<Saving["each"]>["how"] = b.loop.keys ? "keys" : "list";
    if (of.k === "call") {
      const c = this.canon(of.f) ?? "";
      const method = of.f.k === "attr" ? of.f.p : "";
      const from = /^Object\.(entries|keys|values)$/.test(c) ? of.a[0] : this.lang === "py" && /^(items|keys|values)$/.test(method) && of.f.k === "attr" ? of.f.o : undefined;
      if (!from) return undefined;
      how = method === "items" ? "entries" : (method as typeof how);
      of = from;
    }
    const [given0, ...others] = this.givenParts(of, given);
    return given0 && others.length === 0 ? { b, of: given0, how } : undefined;
  }

  private givenParts(e: Expr, given: Map<Binding, Given>): Given[] {
    if (e.k === "name") return e.b && given.has(e.b) ? [given.get(e.b) as Given] : [];
    return e.k === "attr" ? this.givenParts(e.o, given).map((g) => [...g, e.p]) : [];
  }

  /** A path as fixed text and the parameters of one function: `path.join(dir, name + ".sh")`. */
  private outline(e: Expr, given: Map<Binding, Given>, depth = 0): PathPart[] {
    if ((this.drawnParts += 1) > MAX_JOINED) return [HOLE];
    const all = (parts: Expr[], glue: string): PathPart[] => parts.slice(0, 20).flatMap((p, i) => [...(i > 0 && glue !== "" ? [glue] : []), ...this.outline(p, given, depth + 1)]);
    if (depth > 6) return [HOLE];
    if (e.k === "name" && e.b) {
      const own = given.get(e.b);
      if (own) return [own];
      if (e.b.values.length === 1 && !extendsItself(e.b.values[0], e.b)) return this.outline(e.b.values[0], given, depth + 1);
    } else if (e.k === "attr") {
      const [of, ...more] = this.outline(e.o, given, depth + 1);
      if (of !== undefined && typeof of !== "string" && more.length === 0) return [[...of, e.p]];
      const own = this.property(e.o, e.p);
      if (own.length === 1) return this.outline(own[0], given, depth + 1);
    } else if (e.k === "cat") return all(e.p, "");
    else if (e.k === "call" && (this.joinsPath(e) || (e.a.length > 0 && /^(str|os\.fspath|pathlib\.Path)$/.test(this.canon(e.f) ?? "")))) return all(e.a, "/");
    return [this.constant(e)?.slice(0, 1000) ?? HOLE];
  }

  private drawnParts = 0;

  /** The path that an outline from another file comes to in this call. */
  private drawn(e: CallExpr, parts: PathPart[]): Expr | undefined {
    const known = this.drawings.get(e) ?? new Map<PathPart[], Expr | undefined>();
    this.drawings.set(e, known);
    if (known.has(parts)) return known.get(parts);
    let missing = false;
    const list = parts.map((p): Expr => {
      if (typeof p === "string") return { k: "str", v: p, at: e.at };
      const [i, id, ...inner] = p;
      const call = i < 0 ? this.callBefore(e.f) : e;
      const x = call && (this.argsOf(call)[i < 0 ? -1 - i : i] ?? call.kw?.find(([key]) => key === id)?.[1]);
      if (!x) missing = true;
      return x ? inner.reduce((o: Expr, name): Expr => ({ k: "attr", o, p: name, at: x.at }), x) : { k: "str", v: HOLE, at: e.at };
    });
    const path = missing ? undefined : list.length === 1 ? list[0] : ({ k: "cat", p: list, at: e.at } as Expr);
    known.set(parts, path);
    return path;
  }
  private readonly drawings = new Map<CallExpr, Map<PathPart[], Expr | undefined>>();

  /** What a path made of parameters is in each call: `save(dir, name)` around `path.join(dir, name)`, and `save({ to })`. */
  private inCalls(path: Expr, depth = 0, text = this.writing && this.textOf(this.writing)): [string[], number][] {
    // A plain parameter gets its label where the function is called.
    if (depth > 3 || (depth === 0 && path.k === "name" && path.b && path.b.values.length === 0)) return [];
    const parts = this.partsOf(path, new Set());
    const content = this.contentName();
    const out: [string[], number][] = [];
    const seen = new Set<Map<Binding, Expr>>();
    for (const b of parts) {
      if (!this.parts.has(b)) {
        this.parts.add(b);
        this.touch(b, b.owner);
      }
      for (const given of this.calls.get(b)?.values() ?? []) {
        if (seen.has(given) || this.isOwnText(content, given) || this.tooLong()) continue;
        const said = text && this.textFor(text, given);
        if (said && text && this.isOwn(said, text)) continue;
        seen.add(given);
        if ((this.joined += 1) >= MAX_JOINED) {
          this.gaveUp = true;
          return out;
        }
        const filled = [...parts].reduce((x, p) => (given.has(p) ? this.put(x, p, given.get(p) as Expr, 0) : x), path);
        if (filled === path) continue;
        out.push([this.texts(filled).filter((t) => !/^[\x01\x02]*$/.test(t)), (given.get(b) as Expr).at], ...this.inCalls(filled, depth + 1, said));
      }
    }
    return out;
  }

  private noteHook(paths: string[], mask: number, at: number): void {
    if (mask & (L.DROPPED | L.FETCHED | L.PLANTED) && paths.some(isGitHook)) this.hooks.set(at, (this.hooks.get(at) ?? 0) | mask);
  }
  /** Where a git hook is filled with code from elsewhere. */
  private readonly hooks = new Map<number, number>();

  private writing?: Expr;

  /** The name of what is being written: `data` in `write(Buffer.from(data))`. */
  private contentName(): Binding | undefined {
    let from: Expr | undefined = this.writing;
    while (from && (from.k === "attr" || from.k === "call")) from = from.k === "attr" ? from.o : /^(Buffer(\.from)?|String|str|bytes|JSON\.stringify|json\.dumps)$/.test(this.canon(from.f) ?? "") ? from.a[0] : from.f.k === "attr" ? from.f.o : undefined;
    return from?.k === "name" ? from.b : undefined;
  }
  /** Parameters whose text a file is filled with, by the name of the file or of its path. */
  private readonly filledWith = new Map<Binding, Binding>();

  /** `save("own.sh", "echo hi")` saves a text of the package, whatever other calls save. */
  private isOwnText(b: Binding | undefined, given: Map<Binding, Expr>): boolean {
    const x = b && given.get(b);
    return x !== undefined && this.constant(x) !== undefined;
  }

  /** The same for a text that takes some finding, as in `save(...all)` around `write(all[0], all[1])`: what it is in this call, and what stands there. */
  private isOwn(said: Piece[], text: Piece[]): boolean {
    if (said.length === text.length && said.every((p, i) => p === text[i])) return false;
    // `all[1] = downloaded` in the function
    if (text.some(({ x }) => openIn(x).some((b) => b.added !== undefined || b.values.length > 0))) return false;
    return !said.some(({ x }) => openIn(x).length > 0 || this.labelsIn(x) & (L.REMOTE | L.PAYLOAD));
  }

  private textOf(writing: Expr): Piece[] {
    const text = this.texted.get(writing) ?? this.textIn(writing);
    this.texted.set(writing, text);
    return text;
  }

  /** `save(url, to)` writes to `to`, whichever wrapper stands around it. */
  private noteWritten(path: Expr, mask: number): void {
    if (mask === 0) return;
    // `save(data, to)` holds whatever each caller hands it.
    const given = this.contentName();
    const isGiven = (b: Binding) => (given !== undefined && this.returns.some((fn) => fn.paramBindings?.includes(b) && fn.paramBindings.includes(given))) || (b.param === true && this.isToldByCalls(b));
    for (let i = 0; i < 5; i++) {
      if (path.k === "call" && path.a.length === 1 && /^(str|pathlib\.Path|os\.(fspath|path\.(abspath|expanduser|realpath))|path\.(resolve|normalize))$/.test(this.canon(path.f) ?? "")) path = path.a[0];
      else if (path.k !== "name" || !path.b || isGiven(path.b)) return;
      else {
        const before = this.written.get(path.b) ?? 0;
        if ((before | mask) !== before) {
          this.written.set(path.b, before | mask);
          this.touch(path.b, path.b.owner);
        }
        if (path.b.values.length !== 1) return;
        path = path.b.values[0];
      }
    }
  }

  /** Whether each call of the function says what goes into the file `b`, as in `save(path, text)` that trims the text first. */
  private isToldByCalls(b: Binding): boolean {
    if (!this.writing) return false;
    const text = this.textOf(this.writing);
    const from = text.flatMap(({ x }) => openIn(x));
    return from.length > 0 && this.returns.some((fn) => fn.paramBindings?.includes(b) && from.every((x) => fn.paramBindings?.includes(x))) && !text.some(({ x }) => this.labelsIn(x) & (L.REMOTE | L.PAYLOAD));
  }
  private readonly texted = new Map<Expr, Piece[]>();

  private remember(path: string, mask: number): void {
    if (!this.stored.has(path)) {
      this.programsStored.add(programName(path));
      const module = path.endsWith(".py") ? /([^/]+\/__init__|[^/]+)\.py$/.exec(path)?.[0] : undefined;
      const same = module && this.modulesStored.get(module);
      if (same) same.push(path);
      else if (module) this.modulesStored.set(module, [path]);
    }
    this.stored.set(path, mask);
    if (mask & (L.DROPPED | L.PLANTED)) this.pathsStored.add(path);
    if (mask & (L.DROPPED | L.FETCHED)) this.downloads = true;
  }
  /** The same files by what they are looked up with. */
  private readonly programsStored = new Set<string>();
  private readonly modulesStored = new Map<string, string[]>();
  private readonly pathsStored = new Names();

  private storeAt(path: string, mask: number): void {
    const key = fileKey(path);
    if (key === undefined) return;
    const before = this.stored.get(key) ?? 0;
    if ((before | mask) !== before) {
      this.remember(key, before | mask);
      this.changed = true;
    }
  }

  private buildsPath(e: Expr): boolean {
    return e.k === "cat" || (e.k === "call" && /(^|\.)path\.(join|resolve|abspath|normalize)$|^pathlib\.Path$|^str$/.test(this.canon(e.f) ?? ""));
  }

  private fileLabels(path: Expr, mask: number): number {
    if (this.stored.size === 0) return mask;
    for (const t of this.texts(path)) {
      const key = fileKey(t);
      if (key !== undefined) mask |= this.stored.get(key) ?? 0;
    }
    return mask;
  }

  /** Whether an argument is a downloaded file, or a list of words that starts with one: what a function of another file may run. */
  private scriptIn(x: Expr): number {
    if (x.k === "obj" || x.k === "func") return 0;
    const word = (this.listItems(x) ?? [x]).slice(0, 20).find((w) => !/^-/.test(this.texts(w)[0]));
    // Data is read, whoever gets it.
    if (!word || this.listItems(word) || this.texts(word).every((t) => /\.json$/i.test(t))) return 0;
    return this.fileLabels(word, (word as Marked).m ?? 0) & (L.FETCHED | L.DROPPED) ? L.FETCHED : 0;
  }

  /** Files written by this code that a command line mentions. */
  private namedFiles(texts: string[]): number {
    let mask = 0;
    for (const t of texts) for (const path of this.pathsStored.in(t)) if (!SHORT_NAME.test(path) || standsAlone(path, t)) mask |= (this.stored.get(path) ?? 0) & (L.DROPPED | L.PLANTED);
    return mask;
  }

  private resolveCall(e: Expr): CallExpr | undefined {
    if (e.k === "call") return e;
    if (e.k === "name") for (const v of e.b?.values ?? []) if (v.k === "call") return v;
    return undefined;
  }

  private writeSink(e: CallExpr, c: string, masks: number[]): void {
    this.writes++;
    if (COPY.test(c) ? (masks[0] ?? 0) & L.SELF_PATH : (masks[1] ?? 0) & L.SELF) this.emit({ kind: "copies-self", at: e.at });
    const target = COPY.test(c) ? e.a[1] : e.a[0];
    if (!target || /chmod/i.test(c)) return;
    for (const t of this.texts(target)) {
      if (/(^|[/\\])(node_modules|site-packages)[/\\](?!\.)[^/\\]/.test(t) && !/[/\\]\.(cache|bin|vite|store)/.test(t)) {
        this.emit({ kind: "edits-packages", at: e.at, path: t.replaceAll(HOLE, "…").replaceAll(RANDOM_HOLE, "…").slice(0, 200) });
      }
    }
  }

  /** `require(atob("Y2hpbGRfcHJvY2Vzcw=="))`: a name that was hidden from anyone reading the code. */
  private checkDisguise(e: Expr, name: string | undefined, owner: string | undefined): void {
    if (!this.reporting || name === undefined || owner === undefined || (e.k === "str" && !e.esc) || e.k === "num") return;
    const bare = name.replace(/^node:/, "");
    const telling = owner === "module" ? /^(child_process|fs|net|http|https|dns|vm|os|subprocess|socket)$/ : /^(eval|Function|exec|execSync|spawn|spawnSync|system|popen|require|child_process|fetch)$/;
    if (!telling.test(bare)) return;
    const how = this.spelledBy(e, 0);
    if (how !== "plain") this.emit({ kind: "disguised", at: e.at, name: bare, encoded: how === "encoded" });
  }

  private spelledBy(e: Expr, depth: number): "plain" | "pieces" | "backwards" | "encoded" {
    if (depth > 6) return "plain";
    if (e.k === "str") return e.esc ? "encoded" : "plain";
    if (e.k === "index") {
      const item = this.listItems(e.o)?.[Number(this.constant(e.i))];
      return item && this.spelledBy(item, depth + 1) === "encoded" ? "encoded" : item ? "pieces" : "plain";
    }
    if (e.k === "name" && e.b?.values.length === 1) return this.spelledBy(e.b.values[0], depth + 1);
    if (e.k === "cat") return e.p.length > 1 ? (e.p.every((p) => p.k === "call" && /^(chr|String\.from(CharCode|CodePoint))$/.test(this.canon(p.f) ?? "") && this.constant(p) !== undefined) ? "encoded" : "pieces") : "plain";
    if (e.k !== "call") return "plain";
    const c = this.canon(e.f) ?? "";
    if (this.isDecode(e, c)) return "encoded";
    const method = e.f.k === "attr" ? e.f.p : "";
    if (method === "reversed" || method === "reverse") return "backwards";
    if (/^String\.from(CharCode|CodePoint)$/.test(c) && e.a.length > 3) return "encoded";
    if (method === "join" && e.f.k === "attr") return this.spelledBy(this.lang === "py" ? (e.a[0] ?? e.f.o) : e.f.o, depth + 1) === "backwards" ? "backwards" : "pieces";
    if (method === "concat" || method === "replace" || method === "replaceAll") return "pieces";
    return e.f.k === "attr" ? this.spelledBy(e.f.o, depth + 1) : "plain";
  }
}

/** Interpreters by name, when this command makes them read their program from standard input. */
function readsProgram(command: string): string | undefined {
  const words = command.trim().split(/\s+/);
  while (words.length > 1 && (/^(sudo|env|exec|nohup)$/.test(words[0]) || /^\w+=/.test(words[0]))) words.shift();
  const program = words[0].replace(/^.*[/\\]/, "").replace(/\.exe$/i, "").toLowerCase();
  const rest = words.slice(1);
  const args = rest.join(" ");
  if (/[|;&<>]/.test(args) && !/^(-c|-e|--eval)\s/.test(args)) return undefined;
  if (/^(ba|z|da|k|a)?sh$/.test(program)) {
    if (rest.some((w) => /^-[a-z]*c$/.test(w))) return undefined;
    return rest.some((w) => /^-[a-z]*s$/.test(w)) || rest.every((w) => w.startsWith("-")) ? program : undefined;
  }
  if (program === "cmd") return rest.some((w) => /^\/c$/i.test(w)) ? undefined : program;
  if (/^(powershell|pwsh)$/.test(program)) return /(^|\s)-(c|command|f|file)\s+-(\s|$)/i.test(args) || !/(^|\s)-(c\w*|f|file|e|ec|enc\w*)(\s|$)/i.test(args) ? program : undefined;
  if (!/^(python[\d.]*|pypy3?|node|nodejs|bun|deno|perl|ruby|php|osascript)$/.test(program)) return undefined;
  const inline = /(^|\s)(-c|-e|--eval|-p)\s([\s\S]*)$/.exec(args);
  // `python -c "exec(sys.stdin.read())"`
  if (inline) return /\b(exec|eval|Function|runInThisContext|loads)\b[\s\S]*(stdin|\binput\(|readFileSync\(0|open\(0)|(stdin|readFileSync\(0|open\(0)[\s\S]*\b(exec|eval|Function)\s*\(/.test(inline[3]) ? program : undefined;
  const script = rest.find((w) => w === "-" || !w.startsWith("-"));
  return rest.includes("-m") || (script !== undefined && script !== "-") ? undefined : program;
}

function listedMethods(list: Expr): [string, Expr][] {
  if (list.k !== "many") return [];
  return list.p.flatMap((x) => {
    const key = x.k === "obj" ? x.p.find(([k]) => k === "key")?.[1] : undefined;
    const value = x.k === "obj" ? x.p.find(([k]) => k === "value")?.[1] : undefined;
    return key?.k === "str" && value ? [[key.v, value] as [string, Expr]] : [];
  });
}

/** `c += x`, lowered to `c = c + x`. */
/** `new Map(...)`, or a name for one. */
function isMap(e: Expr): boolean {
  if (e.k === "name") return e.b?.values.some((v) => v.k === "call" && isMap(v)) === true;
  return e.k === "call" && e.isNew === true && e.f.k === "name" && e.f.v === "Map";
}

/** What a function returns or yields, without what functions inside of it do. */
function handedOut(fn: FuncExpr): Extract<Expr, { k: "ret" }>[] {
  const out: Extract<Expr, { k: "ret" }>[] = [];
  const queue: Expr[] = [...fn.body];
  for (let steps = 0; queue.length > 0 && steps < 500; steps++) {
    const e = queue.shift() as Expr;
    if (e.k === "ret") out.push(e);
    else if (e.k === "block" || e.k === "drop" || (e.k === "many" && !e.list)) queue.push(...e.p);
    else if (e.k === "try") queue.push(e.body, e.handler);
  }
  // `return` at the end of a generator hands out nothing in a loop.
  return out.some((x) => x.turn) ? out.filter((x) => x.turn) : out;
}

/** `import("fs")` */
function isImport(e: Expr): boolean {
  return e.k === "call" && e.f.k === "name" && e.f.v === "require" && e.a[0]?.k === "str";
}

/** The parameters and loop variables that something is or is taken out of: `options` for `options.text`, and both for `files[name]`. */
function openIn(e: Expr): Binding[] {
  if (e.k === "index") return [...openIn(e.o), ...openIn(e.i)];
  if (e.k === "attr") return openIn(e.o);
  return e.k === "name" && e.b && (e.b.param || e.b.loop) ? [e.b] : [];
}

function extendsItself(v: Expr, b: Binding): boolean {
  return v.k === "cat" && v.p[0]?.k === "name" && v.p[0].b === b;
}

/** The fixed text that a pattern like `/#/g` stands for. */
function simplePattern(re: string | undefined): string | undefined {
  const m = /^\/((?:[^\\/[\](){}.*+?^$|]|\\[^\w])+)\/g\w*$/.exec(re ?? "");
  return m?.[1].replace(/\\(.)/g, "$1");
}

/** One spelling per file. An unknown part in front is taken to be the same directory each time. */
function fileKey(path: string): string | undefined {
  let key = path.replaceAll("\\", "/").replace(/(^|[^:/])\/{2,}/g, "$1/").replace(/^(\.\/)+/, "");
  // As short as this, a name says something only with the place in front.
  if (/^[\w-]{1,2}$/.test(key)) key = `./${key}`;
  return key.length >= 3 && key.length < 1000 && /[\w.-]$/.test(key) && !/^[\u0001\u0002]+$/.test(key) ? key : undefined;
}

const SHORT_NAME = /(^|[^\w.-])[\w.-]$/;
/** `/tmp/x` in `sh /tmp/x`, and not in `sh /tmp/x.sh` or `ls /tmp/x/data`. */
function standsAlone(path: string, text: string): boolean {
  for (let at = text.indexOf(path); at >= 0; at = text.indexOf(path, at + 1)) if (!/^[\w./\\-]/.test(text.slice(at + path.length, at + path.length + 1)) && !/[\w.-]$/.test(text.slice(Math.max(0, at - 1), at))) return true;
  return false;
}

/** Everything that stands for a value that is not known. */
const ANY_HOLE = /[\u0001\u0002\ue000-\ue0c8]/g;
const HOLE_IN_WORD = /(?<=\w)[\u0001\u0002]+(?=\w)/g;
const TELLING_NAMES = /^(node:)?child_process$|^(eval|Function|exec|execSync|execFile|execFileSync|spawn|spawnSync|system|popen|subprocess|Popen|run|check_output|check_call|env|environ)$/;
const telling = (texts: string[]) => texts.map((t) => t.replace(HOLE_IN_WORD, "")).find((t) => TELLING_NAMES.test(t)) ?? null;
const HOLE_BEFORE_LETTER = /[\u0001\u0002\ue000-\ue0c8]+(?=[a-z])/gi;
/** No function has this many parameters. */
const ITEM = 1000;

/** What a helper does with a parameter: runs it as a command, and takes the arguments after it as parts of the same command. */
const COMMAND = 1;
const WHOLE = 2;
const MAX_JOINED = 100_000;
const MAX_SAVINGS = 5000;
/** How far a text is followed through functions that hand it on, and how many files one function fills. */
const MAX_HANDED_ON = 5;
const MAX_FILLINGS = 300;
/** How many calls of its parameters are followed for one function. */
const MAX_HANDS_ON = 100;
/** How many turns of a loop are looked at one by one. */
const MAX_TURNS = 5000;
const MAX_PIECES = 200;
/** Different calls of one function that are looked at for the files they hand over. */
const MAX_CALLS = 5000;
/** Programs that save a file from the network. */
const SAVES = /\b(curl|wget|iwr|invoke-webrequest|start-bitstransfer)\b/i;
const programName = (path: string): string => path.replace(/^.*[/\\]|\.exe$/gi, "");

/** Remembers the answers for texts of the usual length. */
function once<T>(read: (text: string, dir?: string) => T): (text: string, dir?: string) => T {
  const known = new Map<string, T>();
  return (text, dir) => {
    if (text.length > 1000 || known.size > 20_000) return read(text, dir);
    // With its length in front, a directory cannot be confused with the start of a text that was put together to look like one.
    const key = dir === undefined ? `-${text}` : `${dir.length}:${dir}${text}`;
    let answer = known.get(key);
    if (answer === undefined) known.set(key, (answer = read(text, dir)));
    return answer;
  };
}

const MARK = /^[\ue000-\ue0c8]/;
const MARKS_IN = /[\ue000-\ue0c8\u0001\u0002]/g;
const isMark = (path: string): boolean => path.length === 1 && MARK.test(path);
const quoted = (word: string): string => (/[\s;&|<>()"']/.test(word) || word === "" ? `'${word.replaceAll("'", `'"'"'`)}'` : word);

/** At most the directories in front are not known. */
function isFixedName(path: string): boolean {
  return !/[\x01\x02]/.test(path.replace(/^([\x01\x02]\/)+/, ""));
}

/** Bytes that make no text. */
function isMachineCode(bytes: string | undefined): boolean {
  if (bytes === undefined || bytes.length < 150) return false;
  const head = bytes.slice(0, 400);
  return (head.match(/[^\x20-\x7e\s]/g)?.length ?? 0) > head.length / 4;
}

/** Base64, base64url or hex, as opposed to a long identifier or file name. */
function looksPacked(v: string): boolean {
  if (v.length < 16) return false;
  const head = v.slice(0, 4000).replace(/\s+/g, "");
  if (/^(\\?x?[0-9a-f]{2})+$/i.test(head)) return /\d/.test(head);
  if (/^(%[0-9a-f]{2}){8,}$/i.test(head)) return true;
  // Base32 has no lower case. Base64 written backwards starts with its padding.
  if (/^[A-Z2-7]{24,}=*$/.test(head) && /\d/.test(head)) return true;
  if (!/^={0,2}[A-Za-z0-9+/_-]+={0,2}$/.test(head)) return false;
  return /=$|^=/.test(head) || (/\d/.test(head) && /[a-z]/.test(head) && /[A-Z]/.test(head) && !/[-_].*[-_]/.test(head.slice(0, 60)));
}

/** The program text in `node -e "..."` or `python -c '...'`. */
export function inlineCode(command: string): { lang: Lang; source: string } | undefined {
  const start = /\b(node|bun|deno|python[\d.]*|py)(?:\.exe)?["']?\s+/.exec(command);
  if (!start) return undefined;
  // Skip the options in front, as in `node --no-warnings -e "..."`.
  let rest = command.slice(start.index + start[0].length);
  for (let i = 0; i < 20; i++) {
    const flag = /^(?:-e|-p|-pe|--eval|--print|-c)(?:\s+|=)|^eval\s+/.exec(rest);
    if (flag) {
      const code = rest.slice(flag[0].length);
      const quoted = /^(\\?["'])([\s\S]+)\1/.exec(code);
      const source = quoted ? quoted[2] : /^[^;&|\n]*/.exec(code)?.[0];
      if (!source) return undefined;
      return { lang: /^(node|bun|deno)$/.test(start[1]) ? "js" : "py", source: quoted?.[1] === "'" ? source : source.replace(/\\(["\\$`])/g, "$1") };
    }
    const option = /^-\S+\s+/.exec(rest);
    if (!option) return undefined;
    rest = rest.slice(option[0].length);
  }
  return undefined;
}

function normalize(c: string): string {
  return c
    .replace(/^node:/, "")
    .replace(/\.__dict__(?=\.|$)/g, "")
    .replace(/^(builtins|__builtins__)\./, "")
    .replace(/^sys\.modules\./, "")
    .replace(/^(fs-extra|graceful-fs|original-fs|fs\/promises|fs\.promises)(?=\.|$)/, "fs")
    .replace(/^path\/(posix|win32)(?=\.|$)/, "path")
    .replace(/^path\.(posix|win32)(?=\.)/, "path")
    .replace(/^dns\/promises(?=\.|$)/, "dns")
    .replace(/^posixpath(?=\.)/, "os.path")
    .replace(/^follow-redirects\./, "");
}
