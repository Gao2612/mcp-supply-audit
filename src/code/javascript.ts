import ts from "typescript";
import { Expr, FuncExpr, NOTHING, Target } from "./ir.js";

interface FunctionFrame {
  vars: string[];
}

/** Parses JavaScript or TypeScript and lowers it. Never evaluates anything. */
export function lowerJavaScript(source: string, fileName: string): FuncExpr {
  const kind = /\.[cm]?tsx?$/i.test(fileName) ? (/x$/i.test(fileName) ? ts.ScriptKind.TSX : ts.ScriptKind.TS) : ts.ScriptKind.JSX;
  const file = ts.createSourceFile("input", source, ts.ScriptTarget.Latest, false, kind);
  return new Lowering(file).program();
}

class Lowering {
  private readonly frames: FunctionFrame[] = [];
  private readonly blocks: string[][] = [];

  constructor(private readonly file: ts.SourceFile) {}

  program(): FuncExpr {
    return this.func(undefined, [], () => this.statements(this.file.statements), 0);
  }

  private at(node: ts.Node): number {
    return node.getStart(this.file);
  }

  private func(name: string | undefined, params: readonly ts.ParameterDeclaration[], body: () => Expr[], at: number): FuncExpr {
    const frame: FunctionFrame = { vars: [] };
    const around = this.loops;
    this.loops = 0;
    this.frames.push(frame);
    this.blocks.push(frame.vars);
    const [targets, defaults] = this.withAsides(() => params.map((p) => this.pattern(p.name, frame.vars)));
    params.forEach((p, i) => {
      if (p.initializer) defaults.push({ k: "set", t: targets[i], v: this.expr(p.initializer), at: this.at(p) });
      defaults.push(...this.decorators(p));
    });
    const lowered = [...defaults, ...body()];
    this.blocks.pop();
    this.frames.pop();
    this.loops = around;
    const rest = params.findIndex((p) => p.dotDotDotToken !== undefined);
    return { k: "func", name, params: targets, vars: frame.vars, body: lowered, at, ...(rest >= 0 ? { rest } : {}) };
  }

  /** Loops around the current place, within its function. */
  private loops = 0;

  private inLoop<T>(make: () => T): T {
    this.loops++;
    const made = make();
    this.loops--;
    return made;
  }

  private block(at: number, body: () => Expr[]): Expr {
    const vars: string[] = [];
    this.blocks.push(vars);
    const p = body();
    this.blocks.pop();
    return { k: "block", vars, p, at };
  }

  /** What a pattern works out besides taking values apart: the names in brackets and the values after `=`. */
  private asides: Expr[] = [];

  private withAsides<T>(make: () => T): [T, Expr[]] {
    const before = this.asides;
    this.asides = [];
    const made = make();
    const found = this.asides;
    this.asides = before;
    return [made, found];
  }

  /** `a = v` in a pattern. */
  private spare(t: Target, v: ts.Expression): void {
    const value = this.expr(v);
    this.asides.push(t.k === "pat" ? { k: "drop", p: [value], at: value.at } : { k: "set", t, v: value, spare: true, at: value.at });
  }

  /** A part of a pattern with its name: fixed, or worked out as in `{ [name]: x }`. */
  private part(name: ts.PropertyName, t: Target): [string | null, Target, Expr?] {
    const by = this.computed(name);
    return by ? [null, t, by] : [this.key(name), t];
  }

  /** Lowers a binding name and declares every name in it. */
  private pattern(name: ts.BindingName, into: string[]): Target {
    if (ts.isIdentifier(name)) {
      into.push(name.text);
      return { k: "name", v: name.text, at: this.at(name) };
    }
    const at = this.at(name);
    const parts: [string | null, Target, Expr?][] = [];
    name.elements.forEach((el, i) => {
      if (ts.isOmittedExpression(el)) return;
      const t = this.pattern(el.name, into);
      if (el.dotDotDotToken) parts.push([null, t]);
      else if (ts.isArrayBindingPattern(name)) parts.push([String(i), t]);
      else parts.push(this.part(el.propertyName ?? (el.name as ts.Identifier), t));
      if (el.initializer) this.spare(t, el.initializer);
    });
    return { k: "pat", p: parts, at };
  }

  private statements(list: readonly ts.Statement[]): Expr[] {
    return list.flatMap((s) => {
      const lowered = this.statement(s);
      const names = ts.canHaveModifiers(s) && ts.getModifiers(s)?.some((m) => m.kind === ts.SyntaxKind.ExportKeyword) ? this.exportedNames(s) : [];
      return names.length > 0 ? [lowered, ...names.map(([as, name]) => this.exports(as, { k: "name", v: name, at: this.at(s) }))] : [lowered];
    });
  }

  /** `export const a = 1` is lowered to `const a = 1; exports.a = a`, the form that CommonJS uses. */
  private exports(as: string, v: Expr): Expr {
    const at = v.at;
    return { k: "set", t: { k: "attr", o: { k: "name", v: "exports", at }, p: as, at }, v, at };
  }

  private exportedNames(node: ts.Statement): [string, string][] {
    if (ts.isVariableStatement(node)) return node.declarationList.declarations.flatMap((d) => (ts.isIdentifier(d.name) ? [[d.name.text, d.name.text] as [string, string]] : []));
    if ((ts.isFunctionDeclaration(node) || ts.isClassDeclaration(node)) && node.name) {
      const isDefault = ts.getModifiers(node)?.some((m) => m.kind === ts.SyntaxKind.DefaultKeyword);
      return [[isDefault ? "default" : node.name.text, node.name.text]];
    }
    return [];
  }

  private get frame(): string[] {
    return this.frames[this.frames.length - 1].vars;
  }

  private get scope(): string[] {
    return this.blocks[this.blocks.length - 1];
  }

  private declarations(list: ts.VariableDeclarationList): Expr[] {
    const into = list.flags & ts.NodeFlags.BlockScoped ? this.scope : this.frame;
    return list.declarations.flatMap((d): Expr[] => {
      const [t, asides] = this.withAsides(() => this.pattern(d.name, into));
      return [d.initializer ? { k: "set", t, v: this.expr(d.initializer), at: this.at(d) } : NOTHING, ...asides];
    });
  }

  private statement(node: ts.Statement | undefined): Expr {
    if (!node) return NOTHING;
    const at = this.at(node);
    if (ts.isExpressionStatement(node)) return this.expr(node.expression);
    if (ts.isVariableStatement(node)) return { k: "many", p: this.declarations(node.declarationList), at };
    if (ts.isBlock(node)) return this.block(at, () => this.statements(node.statements));
    if (ts.isReturnStatement(node)) return node.expression ? { k: "ret", v: this.expr(node.expression), at } : NOTHING;
    if (ts.isFunctionDeclaration(node)) {
      if (!node.body) return NOTHING;
      const body = node.body;
      const name = node.name?.text;
      if (name) this.scope.push(name);
      const fn = this.func(name, node.parameters, () => this.statements(body.statements), at);
      return name ? { k: "set", t: { k: "name", v: name, at }, v: fn, at } : fn;
    }
    if (ts.isClassDeclaration(node)) {
      const cls = this.classBody(node);
      if (!node.name) return cls;
      this.scope.push(node.name.text);
      return { k: "set", t: { k: "name", v: node.name.text, at }, v: cls, at };
    }
    if (ts.isIfStatement(node)) {
      // `else if` chains are long in generated code, so walk them instead of recursing.
      const p: Expr[] = [];
      let current: ts.Statement | undefined = node;
      while (current && ts.isIfStatement(current)) {
        p.push(this.expr(current.expression), this.statement(current.thenStatement));
        current = current.elseStatement;
      }
      if (current) p.push(this.statement(current));
      return { k: "drop", p, at };
    }
    if (ts.isForStatement(node)) {
      return this.block(at, () => {
        const p: Expr[] = [];
        const init = node.initializer;
        if (init) p.push(...(ts.isVariableDeclarationList(init) ? this.declarations(init) : [this.expr(init)]));
        const { condition, incrementor } = node;
        this.inLoop(() => {
          if (condition) p.push(...this.counts(condition, at), this.expr(condition));
          if (incrementor) p.push(this.expr(incrementor));
          p.push(this.statement(node.statement));
        });
        return p;
      });
    }
    if (ts.isForOfStatement(node) || ts.isForInStatement(node)) {
      return this.block(at, () => {
        const v = this.expr(node.expression);
        const init = node.initializer;
        if (ts.isVariableDeclarationList(init) && !init.declarations[0]) return [v, this.statement(node.statement)];
        const [t, asides] = this.withAsides(() => (ts.isVariableDeclarationList(init) ? this.pattern(init.declarations[0].name, init.flags & ts.NodeFlags.BlockScoped ? this.scope : this.frame) : this.target(init)));
        return [{ k: "each", t, v, keys: ts.isForInStatement(node), at }, ...asides, this.inLoop(() => this.statement(node.statement))];
      });
    }
    if (ts.isWhileStatement(node) || ts.isDoStatement(node)) {
      return this.inLoop((): Expr => ({ k: "drop", p: [this.expr(node.expression), this.statement(node.statement)], at }));
    }
    if (ts.isTryStatement(node)) {
      const body = this.statement(node.tryBlock);
      const clause = node.catchClause;
      let param: Target | undefined;
      const handler = clause
        ? this.block(at, () => {
            const declared = clause.variableDeclaration;
            const [t, asides] = this.withAsides(() => declared && this.pattern(declared.name, this.scope));
            param = t;
            const inner = [...asides, ...this.statements(clause.block.statements)];
            return param ? [{ k: "each", t: param, v: { k: "name", v: "%caught", at }, at }, ...inner] : inner;
          })
        : NOTHING;
      const attempt: Expr = { k: "try", body, param, handler, at };
      return node.finallyBlock ? { k: "drop", p: [attempt, this.statement(node.finallyBlock)], at } : attempt;
    }
    if (ts.isSwitchStatement(node)) {
      return this.block(at, () => [
        this.expr(node.expression),
        ...node.caseBlock.clauses.flatMap((c) => [
          ...(ts.isCaseClause(c) ? [{ k: "drop", p: [this.expr(c.expression)], at } as Expr] : []),
          ...this.statements(c.statements)
        ])
      ]);
    }
    if (ts.isLabeledStatement(node)) return this.statement(node.statement);
    if (ts.isWithStatement(node)) return { k: "drop", p: [this.expr(node.expression), this.statement(node.statement)], at };
    if (ts.isThrowStatement(node)) return { k: "drop", p: [this.expr(node.expression)], at };
    if (ts.isImportDeclaration(node)) return this.importDeclaration(node, at);
    if (ts.isImportEqualsDeclaration(node)) {
      if (!ts.isExternalModuleReference(node.moduleReference)) return NOTHING;
      const from = node.moduleReference.expression;
      if (!ts.isStringLiteralLike(from)) return NOTHING;
      this.scope.push(node.name.text);
      return { k: "set", t: { k: "name", v: node.name.text, at }, v: { k: "mod", v: from.text, at }, at };
    }
    if (ts.isExportAssignment(node)) return this.exports("default", this.expr(node.expression));
    if (ts.isExportDeclaration(node)) {
      if (node.isTypeOnly) return NOTHING;
      const from = node.moduleSpecifier && ts.isStringLiteralLike(node.moduleSpecifier) ? node.moduleSpecifier.text : undefined;
      const mod: Expr = from === undefined ? NOTHING : { k: "mod", v: from, at };
      const clause = node.exportClause;
      if (!clause) return this.exports("*", mod);
      if (ts.isNamespaceExport(clause)) return this.exports(clause.name.text, mod);
      return { k: "many", p: clause.elements.map((el) => {
        const name = (el.propertyName ?? el.name).text;
        return this.exports(el.name.text, from === undefined ? { k: "name", v: name, at } : name === "default" ? mod : { k: "attr", o: mod, p: name, at });
      }), at };
    }
    if (ts.isModuleDeclaration(node) && node.body) {
      const body = node.body;
      return ts.isModuleBlock(body) ? this.block(at, () => this.statements(body.statements)) : ts.isModuleDeclaration(body) ? this.statement(body) : NOTHING;
    }
    if (ts.isEnumDeclaration(node)) return { k: "drop", p: node.members.flatMap((m) => (m.initializer ? [this.expr(m.initializer)] : [])), at };
    return NOTHING;
  }

  private importDeclaration(node: ts.ImportDeclaration, at: number): Expr {
    if (!ts.isStringLiteralLike(node.moduleSpecifier)) return NOTHING;
    const from = node.moduleSpecifier.text;
    const mod: Expr = { k: "mod", v: from, at };
    const clause = node.importClause;
    if (!clause || clause.isTypeOnly) return clause ? NOTHING : mod;
    const p: Expr[] = [];
    const add = (name: ts.Identifier, v: Expr) => {
      this.scope.push(name.text);
      p.push({ k: "set", t: { k: "name", v: name.text, at }, v, at });
    };
    if (clause.name) add(clause.name, mod);
    if (clause.namedBindings && ts.isNamespaceImport(clause.namedBindings)) add(clause.namedBindings.name, mod);
    if (clause.namedBindings && ts.isNamedImports(clause.namedBindings)) {
      for (const el of clause.namedBindings.elements) {
        if (el.isTypeOnly) continue;
        const original = (el.propertyName ?? el.name).text;
        add(el.name, original === "default" ? mod : { k: "attr", o: mod, p: original, at });
      }
    }
    return { k: "many", p, at };
  }

  private classBody(node: ts.ClassLikeDeclaration): Expr {
    const at = this.at(node);
    const p: [string | null, Expr, Expr?][] = [];
    const extra: Expr[] = [];
    for (const h of node.heritageClauses ?? []) {
      if (h.token === ts.SyntaxKind.ExtendsKeyword) for (const t of h.types) extra.push(this.expr(t.expression));
    }
    extra.push(...this.decorators(node));
    for (const m of node.members) {
      const key = m.name ? this.key(m.name) : null;
      const by = m.name && this.computed(m.name);
      const named = (v: Expr): [string | null, Expr, Expr?] => (by ? [key, v, by] : [key, v]);
      extra.push(...this.decorators(m));
      if (ts.isConstructorDeclaration(m) || ts.isMethodDeclaration(m) || ts.isAccessor(m)) {
        if (!m.body) continue;
        const body = m.body;
        const fn = this.func(key ?? undefined, m.parameters, () => this.statements(body.statements), this.at(m));
        p.push(ts.isConstructorDeclaration(m) ? ["constructor", fn] : named(fn));
      } else if (ts.isPropertyDeclaration(m)) {
        if (m.initializer) p.push(named(this.expr(m.initializer)));
        else if (by) extra.push(by);
      } else if (ts.isClassStaticBlockDeclaration(m)) {
        extra.push(this.func(undefined, [], () => this.statements(m.body.statements), this.at(m)));
      }
    }
    const bases = extra.slice(0, (node.heritageClauses ?? []).filter((h) => h.token === ts.SyntaxKind.ExtendsKeyword).length);
    const obj: Expr = { k: "obj", p, at, ...(bases.length > 0 ? { bases } : {}) };
    return extra.length > 0 ? { k: "many", p: [{ k: "drop", p: extra, at }, obj], at } : obj;
  }

  private key(name: ts.PropertyName): string | null {
    if (ts.isIdentifier(name) || ts.isStringLiteralLike(name) || ts.isNumericLiteral(name) || ts.isPrivateIdentifier(name)) return name.text;
    if (ts.isComputedPropertyName(name) && ts.isStringLiteralLike(name.expression)) return name.expression.text;
    return null;
  }

  /** A name that is worked out when the code runs: `[name]` in `{ [name]: value }`. */
  private computed(name: ts.PropertyName): Expr | undefined {
    return ts.isComputedPropertyName(name) && this.key(name) === null ? this.expr(name.expression) : undefined;
  }

  private decorators(node: ts.Node): Expr[] {
    const found = ts.canHaveDecorators(node) ? ts.getDecorators(node) : undefined;
    return (found ?? []).map((d) => this.expr(d.expression));
  }

  /** `for (let i = 0; i < list.length; i++)` goes through the places of the list. */
  private counts(test: ts.Expression, at: number): Expr[] {
    if (!ts.isBinaryExpression(test) || !ts.isIdentifier(test.left) || test.operatorToken.kind !== ts.SyntaxKind.LessThanToken) return [];
    const list = test.right;
    if (!ts.isPropertyAccessExpression(list) || list.name.text !== "length" || !ts.isIdentifier(list.expression)) return [];
    return [{ k: "each", t: { k: "name", v: test.left.text, at }, v: this.expr(list.expression), keys: true, count: true, at }];
  }

  /** The left-hand side of an assignment. */
  private target(node: ts.Expression): Target {
    const at = this.at(node);
    if (ts.isParenthesizedExpression(node)) return this.target(node.expression);
    if (ts.isObjectLiteralExpression(node)) {
      const p: [string | null, Target, Expr?][] = [];
      for (const prop of node.properties) {
        if (ts.isShorthandPropertyAssignment(prop)) {
          const t: Target = { k: "name", v: prop.name.text, at };
          p.push([prop.name.text, t]);
          if (prop.objectAssignmentInitializer) this.spare(t, prop.objectAssignmentInitializer);
        } else if (ts.isPropertyAssignment(prop)) p.push(this.part(prop.name, this.targetOrSpare(prop.initializer)));
        else if (ts.isSpreadAssignment(prop)) p.push([null, this.target(prop.expression)]);
      }
      return { k: "pat", p, at };
    }
    if (ts.isArrayLiteralExpression(node)) {
      const p: [string | null, Target][] = [];
      node.elements.forEach((el, i) => {
        if (ts.isOmittedExpression(el)) return;
        if (ts.isSpreadElement(el)) p.push([null, this.target(el.expression)]);
        else p.push([String(i), this.targetOrSpare(el)]);
      });
      return { k: "pat", p, at };
    }
    return this.expr(node);
  }

  /** `x` and `x = v` in the pattern of an assignment. */
  private targetOrSpare(node: ts.Expression): Target {
    if (!ts.isBinaryExpression(node) || node.operatorToken.kind !== ts.SyntaxKind.EqualsToken) return this.target(node);
    const t = this.target(node.left);
    this.spare(t, node.right);
    return t;
  }

  private args(list: readonly ts.Expression[] | undefined): Expr[] {
    return (list ?? []).map((a) => this.expr(a));
  }

  private expr(node: ts.Expression): Expr {
    const at = this.at(node);
    if (ts.isIdentifier(node)) return node.text === "undefined" ? NOTHING : { k: "name", v: node.text, at };
    if (ts.isStringLiteralLike(node)) return this.isEscaped(node) ? { k: "str", v: node.text, esc: true, at } : { k: "str", v: node.text, at };
    if (ts.isRegularExpressionLiteral(node)) return { k: "drop", p: [], re: node.text, at };
    if (ts.isNumericLiteral(node)) return { k: "num", v: Number(node.text), at };
    if (ts.isPropertyAccessExpression(node)) {
      const o = node.expression;
      // At the top of a file, `module.exports.x` and `exports.x` are the same place.
      if (this.frames.length === 1 && ts.isPropertyAccessExpression(o) && o.name.text === "exports" && ts.isIdentifier(o.expression) && o.expression.text === "module") {
        return { k: "attr", o: { k: "name", v: "exports", at }, p: node.name.text, at: this.at(node.name) };
      }
    }
    if (ts.isPropertyAccessExpression(node)) return { k: "attr", o: this.expr(node.expression), p: node.name.text, at: this.at(node.name) };
    if (ts.isElementAccessExpression(node)) {
      return { k: "index", o: this.expr(node.expression), i: this.expr(node.argumentExpression), at: this.at(node.argumentExpression) };
    }
    if (ts.isCallExpression(node)) {
      if (node.expression.kind === ts.SyntaxKind.ImportKeyword) {
        return { k: "call", f: { k: "name", v: "require", at }, a: this.args(node.arguments), at };
      }
      const passedOn = this.compiledExport(node, at);
      if (passedOn) return passedOn;
      const f = this.expr(node.expression);
      const spread = node.arguments[0] !== undefined && ts.isSpreadElement(node.arguments[0]);
      const again = f.k === "attr" && /^(shift|pop|next|splice)$/.test(f.p) ? (this.loops > 0 ? "loop" : this.frames.length > 1 ? "function" : undefined) : undefined;
      return { k: "call", f, a: this.args(node.arguments), at: "at" in f && f.k === "attr" ? f.at : at, ...(spread ? { spread } : {}), ...(again ? { again } : {}) };
    }
    if (ts.isNewExpression(node)) return { k: "call", f: this.expr(node.expression), a: this.args(node.arguments), isNew: true, at };
    if (ts.isTemplateExpression(node)) {
      const p: Expr[] = node.head.text ? [{ k: "str", v: node.head.text, at }] : [];
      for (const span of node.templateSpans) {
        p.push(this.expr(span.expression));
        if (span.literal.text) p.push({ k: "str", v: span.literal.text, at: this.at(span.literal) });
      }
      return { k: "cat", p, at };
    }
    if (ts.isTaggedTemplateExpression(node)) {
      return { k: "call", f: this.expr(node.tag), a: [this.expr(node.template)], at };
    }
    if (ts.isBinaryExpression(node)) return this.binary(node, at);
    if (ts.isConditionalExpression(node)) {
      return { k: "many", p: [{ k: "drop", p: [this.expr(node.condition)], at }, this.expr(node.whenTrue), this.expr(node.whenFalse)], at };
    }
    if (ts.isFunctionExpression(node)) {
      const fn = this.func(node.name?.text, node.parameters, () => this.statements(node.body.statements), at);
      return fn;
    }
    if (ts.isArrowFunction(node)) {
      const body = node.body;
      const fn = this.func(
        undefined,
        node.parameters,
        () => (ts.isBlock(body) ? this.statements(body.statements) : [{ k: "ret", v: this.expr(body), at: this.at(body) }]),
        at
      );
      fn.arrow = true;
      return fn;
    }
    if (ts.isClassExpression(node)) return this.classBody(node);
    if (ts.isObjectLiteralExpression(node)) {
      const p: [string | null, Expr, Expr?][] = [];
      for (const prop of node.properties) {
        const by = prop.name && this.computed(prop.name);
        const named = (v: Expr): [string | null, Expr, Expr?] => (by ? [null, v, by] : [prop.name ? this.key(prop.name) : null, v]);
        if (ts.isPropertyAssignment(prop)) p.push(named(this.expr(prop.initializer)));
        else if (ts.isShorthandPropertyAssignment(prop)) p.push([prop.name.text, { k: "name", v: prop.name.text, at: this.at(prop) }]);
        else if (ts.isSpreadAssignment(prop)) p.push([null, this.expr(prop.expression)]);
        else if (prop.body) {
          const body = prop.body;
          p.push(named(this.func(this.key(prop.name) ?? undefined, prop.parameters, () => this.statements(body.statements), this.at(prop))));
        }
      }
      return { k: "obj", p, at };
    }
    if (ts.isArrayLiteralExpression(node)) {
      const spread = node.elements.flatMap((e, i) => (ts.isSpreadElement(e) ? [i] : []));
      return { k: "many", list: true, p: node.elements.map((e) => (ts.isOmittedExpression(e) ? NOTHING : this.expr(e))), at, ...(spread.length > 0 ? { spread } : {}) };
    }
    if (
      ts.isParenthesizedExpression(node) ||
      ts.isAwaitExpression(node) ||
      ts.isSpreadElement(node) ||
      ts.isNonNullExpression(node) ||
      ts.isAsExpression(node) ||
      ts.isSatisfiesExpression(node) ||
      ts.isTypeAssertionExpression(node) ||
      ts.isPartiallyEmittedExpression(node)
    ) {
      return this.expr(node.expression);
    }
    if (ts.isYieldExpression(node)) return node.expression ? { k: "ret", v: this.expr(node.expression), yields: true, turn: node.asteriskToken ? "all" : "one", at } : NOTHING;
    if (ts.isPrefixUnaryExpression(node) && node.operator === ts.SyntaxKind.MinusToken && ts.isNumericLiteral(node.operand)) return { k: "num", v: -Number(node.operand.text), at };
    if (ts.isPrefixUnaryExpression(node) || ts.isPostfixUnaryExpression(node)) return { k: "drop", p: [this.expr(node.operand)], at };
    if (ts.isTypeOfExpression(node) || ts.isVoidExpression(node) || ts.isDeleteExpression(node)) {
      return { k: "drop", p: [this.expr(node.expression)], at };
    }
    if (ts.isMetaProperty(node)) return { k: "name", v: "import.meta", at };
    if (node.kind === ts.SyntaxKind.SuperKeyword) return { k: "name", v: "super", at };
    if (node.kind === ts.SyntaxKind.ThisKeyword) return { k: "name", v: "this", at };
    if (ts.isJsxElement(node) || ts.isJsxFragment(node) || ts.isJsxSelfClosingElement(node)) return this.jsx(node, at);
    return NOTHING;
  }

  /** The calls that compilers turn `export` into, lowered back to `exports.x = ...`. */
  private compiledExport(node: ts.CallExpression, at: number): Expr | undefined {
    const callee = node.expression;
    const [first, second, third] = node.arguments;
    const isExports = (x: ts.Expression | undefined) => x !== undefined && /^(module\.)?exports$/.test(this.file.text.slice(x.pos, x.end).trim());
    const name = ts.isIdentifier(callee) ? callee.text : ts.isPropertyAccessExpression(callee) ? callee.name.text : "";
    if (name === "defineProperty" && isExports(first) && second && ts.isStringLiteralLike(second) && third && ts.isObjectLiteralExpression(third)) {
      for (const p of third.properties) {
        const key = p.name && this.key(p.name);
        if (key === "value" && ts.isPropertyAssignment(p)) return this.exports(second.text, this.expr(p.initializer));
        const body = key !== "get" ? undefined : ts.isMethodDeclaration(p) ? p.body : ts.isPropertyAssignment(p) && (ts.isFunctionExpression(p.initializer) || ts.isArrowFunction(p.initializer)) ? p.initializer.body : undefined;
        const last = body && (ts.isBlock(body) ? body.statements[body.statements.length - 1] : body);
        const value = last && (ts.isReturnStatement(last as ts.Node) ? (last as ts.ReturnStatement).expression : ts.isStatement(last) ? undefined : (last as ts.Expression));
        if (value) return this.exports(second.text, this.expr(value));
      }
    }
    if (name === "__exportStar" && first) return this.exports("*", this.expr(first));
    if (name === "__reExport" && second) return this.exports("*", this.expr(second));
    if (name === "__export" && first && ts.isIdentifier(first) && second && ts.isObjectLiteralExpression(second)) {
      const p: Expr[] = [];
      for (const x of second.properties) {
        if (!ts.isPropertyAssignment(x) || !ts.isArrowFunction(x.initializer) || ts.isBlock(x.initializer.body)) continue;
        const v = this.expr(x.initializer.body);
        p.push({ k: "set", t: { k: "attr", o: { k: "name", v: first.text, at }, p: this.key(x.name) ?? "", at }, v, at });
      }
      return { k: "many", p, at };
    }
    // Babel: `Object.keys(_c).forEach(function (key) { ... Object.defineProperty(exports, key, ...) })`
    if (name === "forEach" && ts.isPropertyAccessExpression(callee) && ts.isCallExpression(callee.expression) && first && ts.isFunctionExpression(first) && first.end - first.pos < 1000 && /\bexports\b/.test(this.file.text.slice(first.pos, first.end)) && callee.expression.arguments[0]) {
      return this.exports("*", this.expr(callee.expression.arguments[0]));
    }
    return undefined;
  }

  /** Letters that would print as they are, written as codes: `"\\x65\\x76\\x61\\x6c"`. */
  private isEscaped(node: ts.StringLiteralLike): boolean {
    if (node.text.length < 4 || node.end - node.pos < node.text.length * 2) return false;
    // The few bytes that a kind of file starts with, such as "\x28\xb5\x2f\xfd", are no text.
    if (node.text.length <= 8 && (node.text.match(/[^\t\n\r\x20-\x7e]/g)?.length ?? 0) >= node.text.length / 4) return false;
    const raw = this.file.text.slice(node.pos, Math.min(node.end, node.pos + 20_000));
    return (raw.match(/\\(?:x[2-7][0-9a-f]|u00[2-7][0-9a-f]|u\{0*[2-7][0-9a-f]\})/gi)?.length ?? 0) >= Math.min(node.text.length, 5000) / 2;
  }

  private jsx(node: ts.JsxChild | ts.JsxSelfClosingElement, at: number): Expr {
    const p: Expr[] = [];
    const attributes = (list: ts.JsxAttributes) => {
      for (const a of list.properties) {
        if (ts.isJsxSpreadAttribute(a)) p.push(this.expr(a.expression));
        else if (a.initializer && ts.isJsxExpression(a.initializer)) p.push(...(a.initializer.expression ? [this.expr(a.initializer.expression)] : []));
        else if (a.initializer && !ts.isStringLiteral(a.initializer)) p.push(this.jsx(a.initializer, at));
      }
    };
    if (ts.isJsxSelfClosingElement(node)) attributes(node.attributes);
    if (ts.isJsxElement(node)) attributes(node.openingElement.attributes);
    if (ts.isJsxElement(node) || ts.isJsxFragment(node)) for (const c of node.children) p.push(this.jsx(c, at));
    if (ts.isJsxExpression(node) && node.expression) p.push(this.expr(node.expression));
    return { k: "drop", p, at };
  }

  private binary(node: ts.BinaryExpression, at: number): Expr {
    const op = node.operatorToken.kind;
    const S = ts.SyntaxKind;
    if (op === S.EqualsToken || op === S.BarBarEqualsToken || op === S.QuestionQuestionEqualsToken || op === S.AmpersandAmpersandEqualsToken) {
      const [t, asides] = this.withAsides(() => this.target(node.left));
      const set: Expr = { k: "set", t, v: this.expr(node.right), at };
      return asides.length > 0 ? { k: "many", p: [{ k: "drop", p: asides, at }, set], at } : set;
    }
    if (op === S.PlusEqualsToken) {
      const left = this.expr(node.left);
      return { k: "set", t: left, v: { k: "cat", p: [left, this.expr(node.right)], at }, at };
    }
    if (op === S.PlusToken || op === S.CommaToken || op === S.BarBarToken || op === S.AmpersandAmpersandToken || op === S.QuestionQuestionToken) {
      // Left-deep chains reach thousands of links in minified code.
      const parts: Expr[] = [];
      let current: ts.Expression = node;
      while (ts.isBinaryExpression(current) && current.operatorToken.kind === op) {
        parts.push(this.expr(current.right));
        current = current.left;
      }
      parts.push(this.expr(current));
      parts.reverse();
      if (op === S.PlusToken) return { k: "cat", p: parts, at };
      if (op === S.CommaToken || op === S.AmpersandAmpersandToken) {
        const last = parts.pop() as Expr;
        return { k: "many", p: [{ k: "drop", p: parts, at }, last], at };
      }
      return { k: "many", p: parts, at };
    }
    // `c ^ key` is how hand-written decoders look, so arithmetic keeps its operands.
    if (op === S.CaretToken || op === S.MinusToken || op === S.PercentToken || op === S.AsteriskToken) {
      return { k: "many", p: [this.expr(node.left), this.expr(node.right)], xor: op === S.CaretToken, at };
    }
    // `name in list` tests the name, the same as `list.includes(name)`.
    if (op === S.InKeyword) return { k: "call", f: { k: "attr", o: this.expr(node.right), p: "includes", at }, a: [this.expr(node.left)], at };
    // So does `name === "PATH"`.
    if (op === S.EqualsEqualsEqualsToken || op === S.EqualsEqualsToken) {
      const [fixed, name] = ts.isStringLiteralLike(node.left) ? [node.left, node.right] : [node.right, node.left];
      if (ts.isStringLiteralLike(fixed)) return { k: "call", f: { k: "attr", o: this.expr(fixed), p: "includes", at }, a: [this.expr(name)], at };
    }
    return { k: "drop", p: [this.expr(node.left), this.expr(node.right)], at };
  }
}
