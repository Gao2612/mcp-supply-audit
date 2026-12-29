/**
 * Many names, looked for in one text at a time. Trying them one by one takes
 * longer with every name, so that a file with thousands of commands and
 * thousands of saved files would keep the scanner busy for minutes.
 */
export class Names {
  private readonly byLength = new Map<number, Set<string>>();
  private readonly all: string[] = [];

  add(name: string): void {
    let same = this.byLength.get(name.length);
    if (!same) this.byLength.set(name.length, (same = new Set()));
    if (same.has(name)) return;
    same.add(name);
    this.all.push(name);
  }

  /** The names that stand anywhere in the text, also inside a longer word. */
  in(text: string): string[] {
    // A short text has few places to look at. A long one is searched faster than it is cut up.
    if (text.length * this.byLength.size > this.all.length * (1 + text.length / 500)) return this.all.filter((name) => text.includes(name));
    const found = new Set<string>();
    for (const [length, names] of this.byLength) {
      for (let i = 0; i + length <= text.length; i++) {
        const part = text.slice(i, i + length);
        if (names.has(part)) found.add(part);
      }
    }
    return [...found];
  }
}
