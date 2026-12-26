/** Signs that are visible in the characters of a file, whatever the code means. */
export type TextSign =
  | { kind: "pushed-out-of-view"; at: number; columns: number }
  | { kind: "invisible-data"; at: number; count: number }
  | { kind: "reordered-text"; at: number }
  | { kind: "obfuscated"; at: number; names: number };

const FAR_RIGHT = 200;

export function readText(source: string): TextSign[] {
  const signs: TextSign[] = [];
  const gap = /\S[ \t]{200,}(?=\S)/g;
  for (let m = gap.exec(source); m; m = gap.exec(source)) {
    const at = m.index + m[0].length;
    const rest = source.slice(at, at + 200);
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
  return signs;
}
