/** Signs that are visible in the characters of a file, whatever the code means. */
export type TextSign =
  | { kind: "pushed-out-of-view"; at: number; columns: number }
  | { kind: "invisible-data"; at: number; count: number }
  | { kind: "reordered-text"; at: number }
  | { kind: "obfuscated"; at: number; names: number }
  /** A program written with a handful of punctuation marks, as in `(![]+[])[+[]]`. */
  | { kind: "symbols-only"; at: number; length: number }
  | { kind: "swaps-wallet-address"; at: number }
  | { kind: "hiding-encoding"; at: number; codec: string };

/** An Ethereum, Bitcoin or Tron address, spelled out. */
const WALLET_ADDRESS = /["'`](?:0x[0-9a-fA-F]{40}|bc1[02-9ac-hj-np-z]{25,60}|[13][1-9A-HJ-NP-Za-km-z]{25,34}|T[1-9A-HJ-NP-Za-km-z]{33})["'`]/;

const FAR_RIGHT = 200;

/** The encoding a Python file declares for itself, when that encoding turns readable text into other text. */
export function hidingCodec(source: string): string | undefined {
  for (const line of source.split("\n", 2)) {
    const codec = /^[ \t\f]*#.*?coding[:=][ \t]*([-\w.]+)/.exec(line)?.[1];
    if (codec) return /^(utf[-_]?7|unicode[-_]escape|raw[-_]unicode[-_]escape|rot[-_]?13|hex|base64|punycode|idna|zlib|bz2)([-_]codec)?$/i.test(codec) ? codec : undefined;
    if (!/^[ \t\f]*(#.*)?$/.test(line)) return undefined;
  }
  return undefined;
}

export function readText(source: string, python = false): TextSign[] {
  const signs: TextSign[] = [];
  const codec = python ? hidingCodec(source) : undefined;
  if (codec) signs.push({ kind: "hiding-encoding", at: 0, codec });
  const gap = /\S[ \t]{200,}(?=\S)/g;
  for (let m = gap.exec(source); m; m = gap.exec(source)) {
    const at = m.index + m[0].length;
    const rest = source.slice(at, at + 200).split("\n", 1)[0];
    // Aligned comments and data tables also leave gaps. Only code counts.
    if (m[0].length > FAR_RIGHT && /^[;,)}\]]*\s*[\w$!([]/.test(rest) && /[(=;]/.test(rest) && !/^(\/\/|\/\*|#)/.test(rest)) {
      signs.push({ kind: "pushed-out-of-view", at, columns: m[0].length - 1 });
      break;
    }
  }
  // Variation selectors and tag characters print as nothing and can spell any byte string.
  const invisible = /(?:[\uFE00-\uFE0F]|\uDB40[\uDC00-\uDDEF]|\u200B|\u200C|\u200D|\u2060|\u3164|\uFFA0){16,}/g.exec(source);
  if (invisible) signs.push({ kind: "invisible-data", at: invisible.index, count: [...invisible[0]].length });
  const bidi = /[\u202A-\u202E\u2066-\u2069]/.exec(source);
  if (bidi) signs.push({ kind: "reordered-text", at: bidi.index });
  const names = new Set<string>();
  let first = -1;
  let uses = 0;
  const mangled = /\b_0x[0-9a-f]{4,6}\b/g;
  for (let m = mangled.exec(source); m && uses < 5000; m = mangled.exec(source)) {
    if (first < 0) first = m.index;
    names.add(m[0]);
    uses++;
  }
  if (names.size >= 8 && uses >= 40) signs.push({ kind: "obfuscated", at: first, names: names.size });
  const symbols = /(?:[[\]()!+{}] ?){400,}/.exec(source);
  if (symbols && /!\[\]|\+\[\]|\+!!/.test(symbols[0])) signs.push({ kind: "symbols-only", at: symbols.index, length: symbols[0].length });
  // Reads what was copied, holds an address of its own, and writes back: the shape of a clipper.
  const clipboard = source.search(/clipb/i);
  if (clipboard >= 0) {
    const address = WALLET_ADDRESS.exec(source);
    const reads = /\b(?:read|readSync|readText|readTextSync|paste|get_clipboard\w*|GetClipboardData)\s*\(|\bpbpaste\b/i.test(source);
    const writes = /\b(?:write|writeSync|writeText|writeTextSync|copy|set_clipboard\w*|SetClipboardData)\s*\(|\bpbcopy\b/i.test(source);
    if (address && reads && writes) signs.push({ kind: "swaps-wallet-address", at: address.index });
  }
  return signs;
}
