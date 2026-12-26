import { Binding, CallExpr, Expr, FuncExpr, NameExpr, Target } from "./ir.js";
import { credentialKind, isPublicIp, SECRET_ENV, urlsIn } from "./places.js";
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
  NUMBERS: 1 << 18
} as const;

/** Labels that describe a live object and do not survive being passed through a function. */
const HANDLES = L.ENV | L.CONN | L.SOCKET | L.SHELL;

export type FlowEvent =
  | { kind: "eval"; at: number; sink: string; mask: number }
  /** `steered`: the first word is not fixed. `shell`: a shell reads the text. */
  | { kind: "exec"; at: number; sink: string; mask: number; signs: ShellSign[]; steered: boolean; shell: boolean }
  | { kind: "load"; at: number; mask: number }
  /** Code handed to another interpreter, as in `python -c "..."`. */
  | { kind: "nested"; at: number; lang: Lang; source: string }
  | { kind: "send"; at: number; sink: string; mask: number; to: string[]; secrets: string[] }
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
  networkCalls: number;
  /** First place where a file is written or made executable. */
  writes: number;
  /** Commands started that were not spelled out as a plain constant. */
  opensProcess: { at: number }[];
}

export type Lang = "js" | "py";

const EVAL: Record<Lang, RegExp> = {
  js: /^(eval|Function|vm\.(runInThisContext|runInNewContext|runInContext|compileFunction|Script)|.*\._compile)$/,
  py: /^(exec|eval|builtins\.(exec|eval)|__builtins__\.(exec|eval)|code\.InteractiveInterpreter\(\)\.runcode)$/
};
const EXEC: Record<Lang, RegExp> = {
  js: /^(child_process\.(exec|execSync|spawn|spawnSync|execFile|execFileSync|fork)|execa(\.\w+)?|cross-spawn(\.sync)?|shelljs\.exec|Bun\.(spawn|spawnSync))$/,
  py: /^(os\.(system|popen|startfile|exec[lv]p?e?|spawn[lv]p?e?|posix_spawn)|subprocess\.(run|call|Popen|check_call|check_output|getoutput|getstatusoutput)|pty\.spawn|asyncio\.create_subprocess_(shell|exec)|commands\.getoutput)$/
};
const NET: Record<Lang, RegExp> = {
  js: /^(fetch|https?\.(get|request)|http2\.connect|axios(\(\))?(\.(get|post|put|patch|request|create|delete|head))?(\(\)\.(get|post|put|patch|request))?|got(\.\w+)?|node-fetch|undici\.(fetch|request)|request(\.(get|post|put))?|superagent\.(get|post|put)|needle(\.\w+)?|ky(\.\w+)?|phin|bent|navigator\.sendBeacon|XMLHttpRequest|WebSocket|ws(\.WebSocket)?|socket\.io-client(\.\w+)?|dns\.(promises\.)?(lookup|resolve\w*)|nodemailer\.createTransport)$/,
  py: /^(requests\.(get|post|put|patch|request|head)|requests\.(Session|session)\(\)\.(get|post|put|patch|request)|urllib\.request\.(urlopen|urlretrieve)|urllib\.urlopen|urllib2\.urlopen|httpx\.(get|post|put|patch|request|stream)|httpx\.(Async)?Client\(\)\.(get|post|put|request)|http\.client\.HTTPS?Connection|aiohttp\.(request|ClientSession\(\)\.(get|post|put|request))|urllib3\.PoolManager\(\)\.request|urllib3\.request|socket\.(gethostbyname|getaddrinfo)|smtplib\.SMTP(_SSL)?|websocket\.(create_connection|WebSocketApp)|websockets\.connect)$/
};
const SOCKET: Record<Lang, RegExp> = {
  js: /^(net\.(connect|createConnection|Socket)|tls\.connect|dgram\.createSocket)$/,
  py: /^socket\.(socket|create_connection)$/
};
const READ: Record<Lang, RegExp> = {
  js: /^(fs\.(readFile|readFileSync|createReadStream|openSync|open)|Bun\.file|Deno\.(readTextFile|readFile)(Sync)?)$/,
  py: /^(open|io\.open|codecs\.open|pathlib\.Path\(\)\.(read_text|read_bytes|open)|os\.open|sqlite3\.connect)$/
};
const WRITE: Record<Lang, RegExp> = {
  js: /^fs\.(writeFile|writeFileSync|appendFile|appendFileSync|createWriteStream|chmod|chmodSync|copyFile|copyFileSync|cp|cpSync|outputFile|outputFileSync)$/,
  py: /^(shutil\.(copy|copy2|copyfile|move|copyfileobj|copytree)|os\.chmod|pathlib\.Path\(\)\.(write_text|write_bytes|chmod)|urllib\.request\.urlretrieve)$/
};
const COPY = /^(fs\.(copyFile|copyFileSync|cp|cpSync)|shutil\.(copy|copy2|copyfile))$/;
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
const NOT_CONTENT = /^(headers|auth|authorization|agent|httpAgent|httpsAgent|dispatcher|cert|key|ca|cookies|proxy|proxies|verify|timeout|signal)$/i;
const ADDS_TO_RECEIVER = new Set(["push", "unshift", "append", "add", "set", "update", "extend", "insert", "file", "addFile", "addLocalFile", "field", "write", "writestr", "setdefault"]);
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
const SHELL_NAME = /^(\/(usr\/)?bin\/)?((ba|z|da|k)?sh|cmd(\.exe)?|powershell(\.exe)?|pwsh)$/i;

const HOLE = "\u0001";
const RANDOM_HOLE = "\u0002";
const MAX_TEXT = 100_000;
const SETTLE_MS = 30_000;
/** Files over this length are usually many libraries in one. */
export const BUNDLE_SIZE = 300_000;

interface Scope {
  vars: Map<string, Binding>;
  parent?: Scope;
}

/** Labels seen last on a node, kept outside the tree types to keep those plain. */
type Marked = { m?: number; c?: string | null; pm?: Map<string, number> };

export function analyzeFlow(program: FuncExpr, lang: Lang, source: string): FlowResult {
  return new Flow(program, lang, source).run();
}

class Flow {
  private readonly root: Scope = { vars: new Map() };
  private readonly events = new Map<string, FlowEvent>();
  private readonly urls: { url: string; at: number }[] = [];
  private readonly kinds = new Map<string, number>();
  private readonly propMasks = new Map<Binding, Map<string, number>>();
  private readonly funcs: FuncExpr[] = [];
  private readonly caught: number[] = [];
  private readonly opens: { at: number }[] = [];
  private changed = false;
  private reporting = false;
  private net = 0;
  private writes = 0;
  /** Most files never mention a credential path, and those skip the text rebuilding it needs. */
  private readonly mentionsCredentials: boolean;
  private readonly large: boolean;

  constructor(
    private readonly program: FuncExpr,
    private readonly lang: Lang,
    source: string
  ) {
    this.large = source.length > BUNDLE_SIZE;
    this.mentionsCredentials =
      /\.ssh|\.aws|npmrc|pypirc|git-credentials|netrc|credentials|\.azure|\.kube|\.docker|Login Data|Local State|Cookies|cookies\.sqlite|key4|wallet|Exodus|Electrum|Keychains|keychain|shadow|passwd|User Data|solana|nkbihf|bfnael|auth\.json|oauth_creds|hosts\.yml|Ledger|bitcoin|atomic/.test(source);
  }

  run(): FlowResult {
    this.bindFunc(this.program, undefined);
    // Labels travel one call further per pass, so code can be written to need many of them.
    const deadline = Date.now() + SETTLE_MS;
    let settled = false;
    for (let pass = 0; pass < 200 && !settled && Date.now() < deadline; pass++) {
      this.changed = false;
      this.visitFunc(this.program);
      settled = !this.changed;
    }
    this.reporting = true;
    this.net = 0;
    this.writes = 0;
    this.visitFunc(this.program);
    return {
      settled,
      events: [...this.events.values()].sort((a, b) => a.at - b.at),
      urls: this.urls,
      credentialKinds: [...this.kinds].map(([kind, at]) => ({ kind, at })),
      networkCalls: this.net,
      writes: this.writes,
      opensProcess: this.opens
    };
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
    if (!fn.arrow && this.lang === "js") scope.vars.set("this", instance ?? { id: "this", global: false, mask: 0, values: [] });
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
    for (const e of fn.body) this.bind(e, scope);
    if (unpack.length > 0) fn.body = [...unpack, ...fn.body];
  }

  /** `const {a, b: [c]} = v` becomes `a = v.a; c = v.b[0]`, so later steps only see plain assignments. */
  private unpack(target: Target, from: Expr, scope: Scope): Expr[] {
    if (target.k !== "pat") {
      this.bind(target, scope);
      this.recordValue(target, from);
      return [{ k: "set", t: target, v: from, at: target.at }];
    }
    return target.p.flatMap(([key, t]) => this.unpack(t, key === null ? from : { k: "attr", o: from, p: key, at: target.at }, scope));
  }

  private recordValue(target: Target, value: Expr): void {
    if (target.k === "name" && target.b) {
      if (target.b.values.length < 6) target.b.values.push(value);
    } else if (target.k === "attr" && target.o.k === "name" && target.o.b) {
      const props = (target.o.b.props ??= new Map());
      const list = props.get(target.p) ?? [];
      if (list.length < 6) list.push(value);
      props.set(target.p, list);
    }
  }

  private bind(e: Expr, scope: Scope): void {
    switch (e.k) {
      case "name":
        e.b = this.lookup(e.v, scope);
        return;
      case "attr":
        return this.bind(e.o, scope);
      case "index":
        this.bind(e.o, scope);
        return this.bind(e.i, scope);
      case "call":
        this.bind(e.f, scope);
        for (const a of e.a) this.bind(a, scope);
        for (const [, v] of e.kw ?? []) this.bind(v, scope);
        return;
      case "cat":
      case "many":
      case "drop":
        for (const p of e.p) this.bind(p, scope);
        return;
      case "obj": {
        if (!e.p.some(([, v]) => v.k === "func")) {
          for (const [, v] of e.p) this.bind(v, scope);
          return;
        }
        const instance: Binding = { id: "this", global: false, mask: 0, values: [e] };
        for (const [, v] of e.p) v.k === "func" ? this.bindFunc(v, scope, instance) : this.bind(v, scope);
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
        this.bind(e.v, scope);
        if (e.t.k === "pat") {
          const temp: NameExpr = { k: "name", v: "%value", at: e.at, b: { id: "%value", global: false, mask: 0, values: e.k === "set" ? [e.v] : [] } };
          const parts = this.unpack(e.t, temp, scope);
          const first = { ...e, t: temp } as Expr;
          Object.assign(e, { k: "many", p: [first, ...parts], t: undefined, v: undefined });
          return;
        }
        this.bind(e.t, scope);
        if (e.k === "set") this.recordValue(e.t, e.v);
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
      case "name": {
        const b = e.b;
        if (!b) return e.v;
        for (const v of b.values) {
          const c = this.canon(v, depth);
          if (c !== undefined) return c;
        }
        return b.global ? (/^(globalThis|window|global|self|globals)$/.test(e.v) && this.lang === "js" ? "" : e.v) : undefined;
      }
      case "attr": {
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
        const key = this.constant(e.i);
        const o = this.canon(e.o, depth);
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
        if (f !== undefined && (/(^|\.)require$/.test(f) || f === "module.createRequire()" || f === "__import__" || f === "importlib.import_module")) {
          return e.a[0] && this.constant(e.a[0]);
        }
        if (f === "getattr" && e.a[1]) {
          const o = this.canon(e.a[0], depth);
          const p = this.constant(e.a[1]);
          return o !== undefined && p !== undefined ? `${o}.${p}` : undefined;
        }
        if (/promisify|interop|importStar|importDefault|toESM|esModule/i.test(callee) && e.a[0]) return this.canon(e.a[0], depth);
        if (callee === "bind" && e.f.k === "attr") return this.canon(e.f.o, depth);
        return f === undefined ? undefined : `${f}()`;
      }
      default:
        return undefined;
    }
  }

  /** Values known to be stored under `o.p`. */
  private property(o: Expr, p: string): Expr[] {
    if (o.k === "obj") return o.p.filter(([key]) => key === p).map(([, v]) => v);
    if (o.k === "call" && o.isNew && o.f.k === "name") return this.property(o.f, p);
    if (o.k !== "name" || !o.b) return [];
    const out = [...(o.b.props?.get(p) ?? [])];
    for (const v of o.b.values) {
      if (v.k === "obj") out.push(...v.p.filter(([key]) => key === p).map(([, x]) => x));
      // An instance of a class from this file has the methods of that class.
      else if (v.k === "call" && v.f.k === "name" && v.f.b !== o.b) for (const cls of v.f.b?.values ?? []) if (cls.k === "obj") out.push(...cls.p.filter(([key]) => key === p).map(([, x]) => x));
    }
    return out;
  }

  /** Functions written in this file that an expression may refer to. */
  private localFunctions(f: Expr, depth = 0): FuncExpr[] {
    if (depth > 4) return [];
    if (f.k === "func") return [f];
    if (f.k === "name") return (f.b?.values ?? []).flatMap((v) => this.localFunctions(v, depth + 1));
    if (f.k === "attr") {
      if (f.p === "call" || f.p === "apply" || f.p === "bind") return this.localFunctions(f.o, depth + 1);
      return this.property(f.o, f.p).flatMap((v) => this.localFunctions(v, depth + 1));
    }
    if (f.k === "many" && !f.list && f.p.length > 0) return this.localFunctions(f.p[f.p.length - 1], depth + 1);
    return [];
  }

  // ---- What text an expression spells --------------------------------------

  private constant(e: Expr): string | undefined {
    if (e.k === "str") return e.v;
    const t = this.texts(e);
    return t.length === 1 && !t[0].includes(HOLE) && !t[0].includes(RANDOM_HOLE) ? t[0] : undefined;
  }

  /** Every way the text can come out, with a marker where a part is not known. */
  private texts(e: Expr, depth = 0): string[] {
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
        if (!b || b.global || b.values.length === 0 || b.values.length > 4) return hole();
        // `s = s + x` grows by an unknown amount, so its text is unknown.
        const grows = b.values.some((v) => (v.k === "name" && v.b === b) || (v.k === "cat" && v.p.some((p) => p.k === "name" && p.b === b)));
        return grows ? hole() : b.values.flatMap((v) => this.texts(v, depth + 1)).slice(0, 8);
      }
      case "attr": {
        const own = this.property(e.o, e.p);
        return own.length === 1 ? this.texts(own[0], depth + 1) : hole();
      }
      case "many": {
        if (e.list) return hole();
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
    if (method === "join") {
      const list = this.lang === "py" ? e.a[0] : receiver;
      const glue = this.lang === "py" ? receiver : e.a[0];
      const items = list && this.listItems(list);
      const between = glue ? this.constant(glue) : ",";
      return items && between !== undefined ? this.combine(items, between, depth) : undefined;
    }
    if (method === "concat" && receiver) return this.combine([receiver, ...e.a], "", depth);
    if (method === "format" && receiver) return this.combine([receiver, ...e.a, ...(e.kw ?? []).map(([, v]) => v)], " ", depth);
    if (/^String\.from(CharCode|CodePoint)$/.test(c) || c === "chr") {
      const codes = e.a.flatMap((a) => this.listItems(a) ?? [a]);
      return codes.length > 0 && codes.every((n) => n.k === "num" && n.v >= 0 && n.v < 0x110000)
        ? [codes.map((n) => String.fromCodePoint((n as { v: number }).v)).join("")]
        : undefined;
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
    if (PASSES_TEXT.has(method)) return this.texts(receiver ?? e.a[0] ?? e, depth + 1);
    return undefined;
  }

  private listItems(e: Expr): Expr[] | undefined {
    if (e.k === "many" && e.list) return e.p;
    if (e.k === "name" && e.b?.values.length === 1) return this.listItems(e.b.values[0]);
    if (e.k === "call" && e.f.k === "attr" && e.f.p === "reverse") {
      const inner = this.listItems(e.f.o);
      return inner && [...inner].reverse();
    }
    if (e.k === "call" && e.f.k === "attr" && e.f.p === "split" && e.a[0] && this.constant(e.a[0]) === "") {
      const text = this.constant(e.f.o);
      return text === undefined ? undefined : [...text.slice(0, 5000)].map((v) => ({ k: "str", v, at: e.at }));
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

  private add(b: Binding, mask: number): void {
    if ((b.mask | mask) !== b.mask) {
      b.mask |= mask;
      this.changed = true;
    }
  }

  private addProp(b: Binding, p: string, mask: number): void {
    if (mask === 0) return;
    let props = this.propMasks.get(b);
    if (!props) this.propMasks.set(b, (props = new Map()));
    const before = props.get(p) ?? 0;
    if ((before | mask) !== before) {
      props.set(p, before | mask);
      this.changed = true;
    }
  }

  private whole(b: Binding): number {
    let mask = b.mask;
    for (const m of this.propMasks.get(b)?.values() ?? []) mask |= m;
    return mask;
  }

  /** Marks the variable that an expression reads from. */
  private mark(e: Expr, mask: number): void {
    const root = e.k === "attr" ? e.o : e;
    // `Buffer.concat(x)` and the like say nothing about `Buffer`.
    if (root.k === "name" && root.b?.global && root.b.values.length === 0) return;
    if (e.k === "name" && e.b) this.add(e.b, mask);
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
      if (t.o.k === "name" && t.o.b) this.addProp(t.o.b, t.p, mask & ~L.ENV);
      else if (t.o.k === "attr") this.mark(t.o, mask & ~HANDLES);
    } else if (t.k === "index") {
      this.visit(t.o);
      this.visit(t.i);
      this.mark(t.o, mask & ~HANDLES);
    }
  }

  /** True when most of the text is written out here, beyond wrappers like `(function(){` and `return`. */
  private weaves(parts: Expr[]): boolean {
    let own = "";
    for (const p of parts) if (p.k === "str") own += p.v;
    return own.replace(/function|return|async|await|use strict|=>|[^\w$.]/g, "").length >= 6;
  }

  private member(mask: number, p: string | undefined): number {
    if (p !== undefined && NO_VALUE_PROPS.has(p)) return 0;
    if (mask & L.ENV) {
      mask &= ~L.ENV;
      if (p !== undefined && SECRET_ENV.test(p)) mask |= L.SECRET;
    }
    return mask;
  }

  private emit(event: FlowEvent): void {
    if (this.reporting) this.events.set(`${event.kind}:${event.at}`, event);
  }

  private visitFunc(fn: FuncExpr): void {
    this.returns.push(fn);
    for (const e of fn.body) this.visit(e);
    this.returns.pop();
  }
  private readonly returns: FuncExpr[] = [];

  private visit(e: Expr): number {
    const mask = this.visitNode(e);
    (e as Marked).m = mask;
    return mask;
  }

  private visitNode(e: Expr): number {
    switch (e.k) {
      case "str":
        return this.literal(e.v, e.at);
      case "name":
        return this.name(e);
      case "attr": {
        const c = this.canon(e);
        if (this.isEnv(c)) return L.ENV;
        if (c === "import.meta.url" || c === "import.meta.filename") return L.SELF_PATH;
        const base = this.visit(e.o);
        if (e.o.k === "name" && e.o.b) return this.member(e.o.b.mask, e.p) | (this.propMasks.get(e.o.b)?.get(e.p) ?? 0);
        return this.member(base, e.p);
      }
      case "index": {
        const key = this.visit(e.i);
        if (this.isEnv(this.canon(e))) return L.ENV;
        const c = this.canon(e.o);
        const base = this.visit(e.o);
        const name = this.constant(e.i);
        this.checkDisguise(e.i, name, c);
        if ((c === "process.argv" && name === "1") || (c === "sys.argv" && name === "0")) return L.SELF_PATH;
        let mask = this.member(base, name);
        // `process.env[k]` in a loop over names: what counts is which names were listed.
        if (base & L.ENV && name === undefined && key & L.SECRET) mask |= L.SECRET;
        return mask;
      }
      case "cat": {
        let mask = 0;
        for (const p of e.p) mask |= this.visit(p);
        if (mask & L.ENV) mask = (mask & ~L.ENV) | L.DUMP;
        // Code generators work a name or a number from outside into code they write themselves.
        if (!(mask & L.PAYLOAD) && this.weaves(e.p)) mask &= ~(L.DECODED | L.REMOTE);
        return (mask & ~HANDLES) | this.pathLabels(e);
      }
      case "obj": {
        const pm = new Map<string, number>();
        let mask = 0;
        for (const [key, v] of e.p) {
          const m = this.visit(v);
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
        if (e.list && e.p.length >= 12 && e.p.every((p) => p.k === "num")) mask |= L.NUMBERS;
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
        let mask = this.visit(e.v);
        // Walking the environment object means every value gets read.
        if (mask & L.ENV) mask = e.keys ? 0 : (mask & ~L.ENV) | L.DUMP;
        this.assign(e.t, { k: "drop", p: [], at: e.at }, mask & ~HANDLES);
        return 0;
      }
      case "ret": {
        const mask = this.visit(e.v);
        const fn = this.returns[this.returns.length - 1];
        if (((fn.ret as number) | mask) !== fn.ret) {
          fn.ret = (fn.ret as number) | mask;
          this.changed = true;
        }
        return 0;
      }
      case "try": {
        const before = this.net;
        this.visit(e.body);
        this.caught.push(this.net > before ? L.REMOTE : 0);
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

  private isEnv(c: string | undefined): boolean {
    return c === "process.env" || c === "os.environ" || c === "Bun.env" || c === "Deno.env.toObject()";
  }

  private name(e: NameExpr): number {
    if (e.v === "%caught") return this.caught[this.caught.length - 1] ?? 0;
    const b = e.b;
    if (!b) return 0;
    if (b.global && ((this.lang === "js" && e.v === "__filename") || (this.lang === "py" && e.v === "__file__"))) return L.SELF_PATH;
    if (b.values.length > 0 && this.isEnv(this.canon(e))) return L.ENV;
    return this.whole(b);
  }

  private literal(v: string, at: number): number {
    if (this.reporting && v.length < 20_000 && this.urls.length < 500) {
      for (const url of urlsIn(v)) this.urls.push({ url, at });
    }
    let mask = 0;
    if (looksPacked(v)) mask |= L.BLOB;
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

  private call(e: CallExpr): number {
    const c = this.canon(e.f) ?? "";
    const method = e.f.k === "attr" ? e.f.p : e.f.k === "name" ? e.f.v : e.f.k === "index" ? (this.constant(e.f.i) ?? "") : "";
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

    if (/(^|\.)require$|^__import__$|^importlib\.import_module$/.test(c) && e.a[0]) {
      this.checkDisguise(e.a[0], this.constant(e.a[0]), "module");
      if (masks[0] & (L.DROPPED | L.REMOTE)) this.emit({ kind: "load", at: e.at, mask: masks[0] });
    }

    const local = this.localFunctions(e.f);
    this.sinks(e, c, method, on, masks, every);

    let result: number;
    if (local.length > 0) {
      result = 0;
      for (const fn of local) {
        fn.paramBindings?.forEach((b, i) => {
          const last = i === (fn.paramBindings as Binding[]).length - 1;
          const mask = last ? masks.slice(i).reduce((a, m) => a | m, 0) : (masks[i] ?? 0);
          this.add(b, mask);
          // A callback handed to a local function receives whatever that function calls it with.
          if (e.a[i]) for (const cb of this.localFunctions(e.a[i])) for (const p of cb.paramBindings ?? []) this.add(p, this.passed.get(b) ?? 0);
        });
        result |= fn.ret ?? 0;
      }
      if (e.f.k !== "func" && e.isNew) result |= every & ~HANDLES;
    } else {
      result = this.outcome(e, c, method, on, masks, every);
      const forCallback = (result | on) & ~HANDLES;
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
    if (e.f.k === "name" && e.f.b && !e.f.b.global && e.f.b.values.length === 0 && every & ~HANDLES) {
      const before = this.passed.get(e.f.b) ?? 0;
      const after = before | (every & ~HANDLES);
      if (after !== before) {
        this.passed.set(e.f.b, after);
        this.changed = true;
      }
    }
    return result;
  }
  private readonly passed = new Map<Binding, number>();

  /** Labels of the value that a call to something outside this file returns. */
  private outcome(e: CallExpr, c: string, method: string, on: number, masks: number[], every: number): number {
    if (KEEPS_OBJECT.test(c)) return every;
    if (every & L.ENV && SERIALIZES.test(c)) return (every & ~HANDLES) | L.DUMP;
    if (on & L.ENV) {
      if (/^(items|values)$/.test(method)) return L.DUMP;
      if (method === "copy") return L.ENV;
      if (method === "get" || method === "pop") return this.member(L.ENV, e.a[0] && this.constant(e.a[0])) | (masks[0] & L.SECRET);
      return 0;
    }
    if (c === "os.getenv") return this.member(L.ENV, e.a[0] && this.constant(e.a[0])) | (masks[0] & L.SECRET);
    if (SOCKET[this.lang].test(c)) {
      this.net++;
      return L.CONN | L.SOCKET | L.REMOTE;
    }
    if (this.isNet(c)) return L.CONN | L.REMOTE;
    if (MACHINE.test(c)) return L.MACHINE;
    if (RANDOM.test(c)) return L.RANDOM;
    if (EXEC[this.lang].test(c)) return this.execOutcome(e, every);
    if (READ[this.lang].test(c)) {
      const path = masks[0] ?? 0;
      // `open(p, "w")` hands back something to write to, not contents.
      if (this.writesTo(e, c)) return path & (L.SELF_PATH | L.DROPPED);
      let mask = every & (L.REMOTE | L.RANDOM);
      if (path & L.CRED_PATH) mask |= L.CRED;
      else if (path & L.SELF_PATH) mask |= L.SELF;
      else mask |= L.LOCAL_FILE;
      return mask;
    }
    if (this.isDecode(e, c)) {
      const data = (every | on) & ~HANDLES;
      return data | L.DECODED | (data & (L.BLOB | L.NUMBERS | L.SELF) ? L.PAYLOAD : 0);
    }
    // `new URL("x", import.meta.url)` and `dirname(__filename)` name something next to the file, not the file.
    if ((c === "URL" || c === "url.URL") && masks.length > 1) return masks[0] & ~HANDLES;
    if (FORGETS.test(method)) return 0;
    if (/(^|\.)path\.(join|resolve|abspath|realpath|expanduser)$|^pathlib\.Path$/.test(c)) {
      const label = this.pathLabels(e);
      return ((every & ~HANDLES) | label) & (e.a.length > 1 ? ~L.SELF_PATH : ~0);
    }
    if (ADDS_TO_RECEIVER.has(method) && e.f.k === "attr") {
      // A key looks a value up and is not stored with it.
      let mask = method === "set" && masks.length === 2 ? masks[1] : every;
      if (mask & L.ENV) mask = (mask & ~L.ENV) | L.DUMP;
      this.mark(e.f.o, mask & ~HANDLES);
    }
    if (method === "pipe" && e.a[0]) this.mark(e.a[0], on & ~HANDLES);
    const imported = this.isImported(e.f);
    if (!CARRIES.has(method) && !imported) return 0;
    if (PICKS.has(method) && e.f.k === "attr" && !imported) return on & ~HANDLES;
    const kept = /^(on|once|setEncoding|setTimeout|ref|unref|makefile|connect|__enter__)$/.test(method) ? on : on & ~HANDLES;
    return kept | (every & ~HANDLES);
  }

  /** Comes from another module, so what it does with its input is unknown. */
  private isImported(f: Expr, depth = 0): boolean {
    if (depth > 6) return false;
    if (f.k === "mod") return true;
    if (f.k === "attr" || f.k === "index") return this.isImported(f.o, depth + 1);
    if (f.k === "call") return this.isImported(f.f, depth + 1) || (f.f.k === "name" && f.f.v === "require" && f.a[0]?.k === "str" && !f.a[0].v.startsWith("."));
    if (f.k === "name") return (f.b?.values ?? []).some((v) => (v.k === "mod" || v.k === "call" || v.k === "attr") && this.isImported(v, depth + 1));
    return false;
  }

  private isNet(c: string): boolean {
    if (!NET[this.lang].test(c)) return false;
    this.net++;
    return true;
  }

  private isDecode(e: CallExpr, c: string): boolean {
    // One character from its code is everyday work. Characters from a list or through a key are a decoder.
    if (/^String\.from(CharCode|CodePoint)$|^chr$/.test(c)) return e.a.some((a) => (a.k === "many" && a.xor === true) || (((a as Marked).m ?? 0) & L.NUMBERS) !== 0);
    return DECODE[this.lang].test(c) || this.decodesWith(e, c) !== undefined || (this.lang === "py" && /(^|\.)(b64decode|fromhex)$/.test(c));
  }

  private execOutcome(e: CallExpr, every: number): number {
    const texts = this.commandTexts(e);
    // The options are left out: a child process usually gets the environment, and does not print it.
    const command = [e.a[0], e.a[1]?.k === "obj" ? undefined : e.a[1]].reduce((m, a) => m | ((a as Marked | undefined)?.m ?? 0), 0);
    let mask = every & command & (L.CRED | L.DUMP);
    for (const t of texts) {
      if (/(^|[;&|(\s])(cat|type|cp|tar|zip)\s/.test(t) && t.split(/[\s"']+/).some((w) => credentialKind(w) !== undefined)) mask |= L.CRED;
      if (/^\s*(env|printenv|set)\s*$/.test(t)) mask |= L.DUMP;
      if (/^\s*(whoami|hostname|id|uname)\b/.test(t)) mask |= L.MACHINE;
      if (SHELL_NAME.test(t.trim().split(/\s+/)[0] ?? "")) mask |= L.SHELL;
    }
    return mask;
  }

  /** The command line, whether it is one string or a program and a list of arguments. */
  private commandTexts(e: CallExpr): string[] {
    const first = e.a[0] ?? e.kw?.find(([key]) => key === "args")?.[1];
    if (!first) return [];
    const list = this.listItems(first);
    if (list) return this.combine(list, " ", 0);
    const rest = e.a[1] && this.listItems(e.a[1]);
    return rest ? this.combine([first, ...rest], " ", 0) : this.texts(first);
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
        if (((e.o as Marked).m ?? 0) & L.ENV) note(e.p);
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
        mask |= key && NOT_CONTENT.test(key) ? m & ~L.SECRET : m;
      }
      if (x.k === "name" && x.b) mask |= x.b.mask;
    };
    args.forEach(look);
    for (const [key, v] of kw ?? []) {
      if (key && NOT_CONTENT.test(key)) mask |= ((v as Marked).m ?? 0) & ~L.SECRET;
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

  private send(e: CallExpr, sink: string, mask: number, to: string[], content: Expr[], address = 0): void {
    // A client whose config file names both the server and the login is doing its job.
    if (address & L.CRED) mask &= ~L.CRED;
    const LEAVES = L.ENV | L.DUMP | L.CRED | L.SECRET | L.MACHINE | L.SELF;
    if (!(mask & LEAVES)) return;
    const secrets = new Set<string>();
    if (mask & L.SECRET) for (const a of content) this.secretNames(a, new Set(), secrets);
    this.emit({ kind: "send", at: e.at, sink, mask, to, secrets: [...secrets] });
  }

  private sinks(e: CallExpr, c: string, method: string, on: number, masks: number[], every: number): void {
    if (!this.reporting) {
      this.trackDrops(e, c, method, on, masks);
      return;
    }
    const isConstructor = this.lang === "js" && method === "constructor" && this.buildsFunction(e, c);
    if (EVAL[this.lang].test(c) || isConstructor) {
      const mask = this.lang === "py" ? (masks[0] ?? 0) : every;
      if (mask & (L.DECODED | L.REMOTE)) this.emit({ kind: "eval", at: e.at, sink: isConstructor ? "Function" : c, mask });
    }
    if (EXEC[this.lang].test(c)) this.execSink(e, c, every, masks);

    const kw = (e.kw ?? []).map(([, v]) => v);
    if (SOCKET[this.lang].test(c)) {
      // Opening a connection sends nothing but the host name. What follows is written to it later.
      const to = this.destinations(e);
      this.checkHosts(e, to);
      this.send(e, c, this.addressMask(e), to, e.a);
    } else if (NET[this.lang].test(c)) {
      const to = this.destinations(e);
      this.checkHosts(e, to);
      this.send(e, c, this.contentMask(e.a, e.kw), to, [...e.a, ...kw], this.addressMask(e));
    } else if (on & L.CONN && SENDS.has(method) && e.f.k === "attr") {
      const origin = this.originCall(e.f.o);
      this.send(e, method, this.contentMask(e.a, e.kw), origin ? this.destinations(origin) : [], [...e.a, ...kw], origin ? this.addressMask(origin) : 0);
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
  }

  /** `[].filter.constructor("...")` is `Function("...")`. `new x.constructor(y)` is only a copy. */
  private buildsFunction(e: CallExpr, c: string): boolean {
    if (c === "Function.constructor") return true;
    if (e.isNew || e.f.k !== "attr") return false;
    const from = e.f.o;
    return from.k === "func" || (from.k === "attr" && (from.p === "constructor" || from.o.k === "str" || (from.o.k === "many" && from.o.list === true)));
  }

  private touchesSocket(x: Expr | undefined): boolean {
    if (!x) return false;
    if (((x as Marked).m ?? 0) & L.SOCKET) return true;
    if (x.k === "call" && x.f.k === "attr") return this.touchesSocket(x.f.o);
    return x.k === "name" && (x.b?.values ?? []).some((v) => v.k === "call" && this.touchesSocket(v));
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

  private execSink(e: CallExpr, c: string, every: number, masks: number[]): void {
    const texts = this.commandTexts(e);
    const signs = new Map<string, ShellSign>();
    for (const t of texts) for (const s of readShell(t.replaceAll(HOLE, "X").replaceAll(RANDOM_HOLE, "X"))) signs.set(s.kind, s);
    // Whoever controls the first word of a command controls the command.
    const steered = texts.some((t) => t.startsWith(HOLE) || /^\s*(\S*\/)?((ba|z|da)?sh|cmd|powershell)(\.exe)?\s+(-c|\/c|-Command)\s+\u0001/i.test(t));
    const first = masks[0] ?? 0;
    const carried = first | (e.a[1]?.k === "many" ? (masks[1] ?? 0) : 0);
    this.opens.push({ at: e.at });
    this.emit({
      kind: "exec",
      at: e.at,
      sink: c,
      mask: carried,
      signs: [...signs.values()],
      steered,
      shell: this.usesShell(e, c, texts)
    });
    if (every & L.SOCKET) this.emit({ kind: "remote-shell", at: e.at });
    this.nestedCode(e, texts);
    const uploads = texts.some((t) => /\b(curl|wget|nc|ncat|nslookup|dig|Invoke-WebRequest|iwr)\b/i.test(t));
    if (uploads) this.send(e, c, carried, texts, e.a);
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

  /** Follows downloads into the file they are saved as. */
  private trackDrops(e: CallExpr, c: string, method: string, on: number, masks: number[]): void {
    if (WRITE[this.lang].test(c)) {
      if (/urlretrieve$/.test(c) && e.a[1]) this.mark(e.a[1], L.DROPPED);
      if (/write|append|output/i.test(c) && e.a[0] && (masks[1] ?? 0) & L.REMOTE) this.mark(e.a[0], L.DROPPED);
    }
    if (method === "pipe" && on & L.REMOTE && e.a[0]) {
      const out = this.resolveCall(e.a[0]);
      if (out && this.canon(out.f) === "fs.createWriteStream" && out.a[0]) this.mark(out.a[0], L.DROPPED);
    }
    if (this.lang === "py" && method === "write" && e.f.k === "attr" && (masks[0] ?? 0) & L.REMOTE) {
      const out = this.resolveCall(e.f.o);
      if (out && this.writesTo(out, this.canon(out.f) ?? "") && out.a[0]) this.mark(out.a[0], L.DROPPED);
    }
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
    if (!this.reporting || name === undefined || owner === undefined || e.k === "str" || e.k === "num") return;
    const bare = name.replace(/^node:/, "");
    const telling = owner === "module" ? /^(child_process|fs|net|http|https|dns|vm|os|subprocess|socket)$/ : /^(eval|Function|exec|execSync|spawn|spawnSync|system|popen|require|child_process|fetch)$/;
    if (!telling.test(bare)) return;
    const how = this.spelledBy(e, 0);
    if (how !== "plain") this.emit({ kind: "disguised", at: e.at, name: bare, encoded: how === "encoded" });
  }

  private spelledBy(e: Expr, depth: number): "plain" | "pieces" | "encoded" {
    if (depth > 6) return "plain";
    if (e.k === "name" && e.b?.values.length === 1) return this.spelledBy(e.b.values[0], depth + 1);
    if (e.k === "cat") return e.p.length > 1 ? "pieces" : "plain";
    if (e.k !== "call") return "plain";
    const c = this.canon(e.f) ?? "";
    if (this.isDecode(e, c)) return "encoded";
    const method = e.f.k === "attr" ? e.f.p : "";
    if (method === "join" || method === "concat" || method === "reversed") return "pieces";
    return e.f.k === "attr" ? this.spelledBy(e.f.o, depth + 1) : "plain";
  }
}

/** Base64, base64url or hex, as opposed to a long identifier or file name. */
function looksPacked(v: string): boolean {
  if (v.length < 16) return false;
  const head = v.slice(0, 4000).replace(/\s+/g, "");
  if (/^(\\?x?[0-9a-f]{2})+$/i.test(head)) return /\d/.test(head);
  if (!/^[A-Za-z0-9+/_-]+={0,2}$/.test(head)) return false;
  return /=$/.test(head) || (/\d/.test(head) && /[a-z]/.test(head) && /[A-Z]/.test(head) && !/[-_].*[-_]/.test(head.slice(0, 60)));
}

/** The program text in `node -e "..."` or `python -c '...'`. */
export function inlineCode(command: string): { lang: Lang; source: string } | undefined {
  const m = /\b(node|bun|python[\d.]*|py)(?:\.exe)?["']?\s+(?:-(?!e\b|c\b)\S+\s+)*(-e|--eval|-c)\s+(["'])([\s\S]+)\3/.exec(command);
  if (!m) return undefined;
  const source = m[3] === '"' ? m[4].replace(/\\(["\\$`])/g, "$1") : m[4];
  return { lang: /^(node|bun)$/.test(m[1]) ? "js" : "py", source };
}

function normalize(c: string): string {
  return c
    .replace(/^node:/, "")
    .replace(/^(fs-extra|graceful-fs|original-fs|fs\/promises|fs\.promises)(?=\.|$)/, "fs")
    .replace(/^path\/(posix|win32)(?=\.|$)/, "path")
    .replace(/^path\.(posix|win32)(?=\.)/, "path")
    .replace(/^dns\/promises(?=\.|$)/, "dns")
    .replace(/^posixpath(?=\.)/, "os.path")
    .replace(/^follow-redirects\./, "");
}
