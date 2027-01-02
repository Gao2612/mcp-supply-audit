/**
 * A small language-neutral expression tree. JavaScript and Python are both
 * lowered to it, so the data-flow rules are written once.
 */
export type Expr =
  | NameExpr
  /** `esc`: plain letters written as `\x65` and the like. */
  | { k: "str"; v: string; esc?: boolean; at: number }
  | { k: "num"; v: number; at: number }
  /** A module, or a member of one when imported by name (`fs.readFile`). */
  | { k: "mod"; v: string; at: number }
  | { k: "attr"; o: Expr; p: string; at: number }
  | { k: "index"; o: Expr; i: Expr; taken?: boolean; at: number }
  | CallExpr
  /** String building: `+`, templates, f-strings, `%`. */
  | { k: "cat"; p: Expr[]; at: number }
  /** An object, a dict, or the body of a class. A name that is worked out, as in `{ [path]: text }`, comes third. */
  | { k: "obj"; p: [string | null, Expr, Expr?][]; bases?: Expr[]; at: number }
  /**
   * Any of these values: lists, conditionals, `||`. `xor` marks `a ^ b`. `spread` has the places of `...a` in a list.
   * `cut` marks a part of one list, `a[1:]`, with where it starts and ends, and `step` one that takes every second or third item.
   * `times` marks `"ab" * 3`.
   */
  | { k: "many"; p: Expr[]; list?: boolean; xor?: boolean; times?: boolean; spread?: number[]; cut?: [number, number | null]; step?: number; at: number }
  /** Evaluated, but the result says nothing about the operands (`!x`, `a === b`). `re` holds the source of a regular expression. */
  | { k: "drop"; p: Expr[]; re?: string; at: number }
  | FuncExpr
  | { k: "block"; vars: string[]; p: Expr[]; at: number }
  /** `spare`: the value that counts where there is no other, as in `const { a = v } = b`. */
  | { k: "set"; t: Target; v: Expr; spare?: boolean; at: number }
  /** `for (t of v)` / `for t in v`. `keys` for JavaScript's `for in`. */
  | { k: "each"; t: Target; v: Expr; keys?: boolean; count?: boolean; at: number }
  /** `yields`: hands the value out and gets it back, as `yield` does in code that was `await` before it was compiled down. */
  /** `turn`: one value of a generator, or `all` the values of another list. */
  | { k: "ret"; v: Expr; yields?: boolean; turn?: "one" | "all"; at: number }
  | { k: "try"; body: Expr; param?: Target; handler: Expr; at: number };

export interface NameExpr {
  k: "name";
  v: string;
  at: number;
  /** Filled in when names are bound. */
  b?: Binding;
  /** What is left of this list after so many items: `rest` in `[first, ...rest] = list`. */
  after?: number;
}

export interface CallExpr {
  k: "call";
  f: Expr;
  a: Expr[];
  kw?: [string | null, Expr][];
  isNew?: boolean;
  /** The first argument is a list whose items are the arguments: `run(...list)`. */
  spread?: boolean;
  /** For `list.shift()`: how many items the calls before this one took. Filled in when names are bound. */
  took?: number;
  /** For a call that takes one item out of a list: `loop` when it stands in a loop, `function` when it stands in a function only. */
  again?: "loop" | "function";
  at: number;
}

export interface FuncExpr {
  k: "func";
  name?: string;
  params: Target[];
  vars: string[];
  body: Expr[];
  at: number;
  /** An arrow function, which shares `this` with the code around it. */
  arrow?: boolean;
  /** What a Python method calls the instance. That parameter is left out of `params`. */
  self?: string | null;
  /** The place of the parameter that takes all arguments from there on. */
  rest?: number;
  /** The place of Python's `**options`, which takes all arguments with other names. */
  options?: number;
  /** Filled in when names are bound. */
  paramBindings?: Binding[];
  /** Labels of whatever the function returns. */
  ret?: number;
  /** The same without the files of which each call says what is in them. */
  plainRet?: number;
  /** The function it is written in. */
  around?: FuncExpr;
  /** Functions that call it or hand it on. */
  users?: Set<FuncExpr>;
  /** Something that it uses has got new labels since it was last looked at. */
  stale?: boolean;
  /** On a whole Python file: the first name written in letters that only look like the plain ones. */
  disguised?: { name: string; at: number };
}

/** Something that can be assigned to. */
export type Target = Expr | { k: "pat"; p: [string | null, Target, Expr?][]; at: number };

export interface Binding {
  id: string;
  global: boolean;
  /** A parameter of a function, which can have a value of its own as its default. */
  param?: boolean;
  /** Calls so far that take the first item out of this list. */
  taken?: number;
  /** All calls that take an item out of it. */
  takes?: CallExpr[];
  mask: number;
  values: Expr[];
  /** What it is when nothing else is given, as in `const { a = v } = b`. */
  spare?: Expr[];
  /** Compared with a name or a pattern somewhere, so it stands for chosen items and not for all of them. */
  tested?: boolean;
  /** For `v` in `[k, v]`: the binding of `k`. */
  key?: Binding;
  props?: Map<string, Expr[]>;
  /** A parameter that takes all arguments from its place on. */
  rest?: boolean;
  /** Labels of all its properties together. */
  inside?: number;
  /** The function that this is a parameter of. */
  owner?: FuncExpr;
  /** For the variable of a loop, and the parameter of a function that `forEach` gets: the list it takes its values from. */
  loop?: { of: Expr; keys?: boolean };
  /** What is put into it later, in a list or under a name: `files.push(x)` and `files["a.sh"] = x`. */
  added?: [Expr | undefined, Expr][];
  /** Lists and objects that are kept under a name in it, such as `this.jobs`, with what is put into them. */
  slots?: Map<string, Binding>;
  /** Objects whose contents are put into it: `Object.assign(files, more)`. */
  merged?: Expr[];
  /** Functions that it is written in. */
  users?: Set<FuncExpr>;
  /** JavaScript's `arguments`. */
  all?: boolean;
  /** Methods added from outside the constructor: `A.prototype.go = ...`. */
  methods?: [string, Expr][];
}

export const NOTHING: Expr = { k: "drop", p: [], at: 0 };
