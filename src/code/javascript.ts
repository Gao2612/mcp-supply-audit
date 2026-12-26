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
    this.frames.push(frame);
    this.blocks.push(frame.vars);
    const targets = params.map((p) => this.pattern(p.name, frame.vars));
    const defaults: Expr[] = [];
    params.forEach((p, i) => {
      if (p.initializer) defaults.push({ k: "set", t: targets[i], v: this.expr(p.initializer), at: this.at(p) });
    });
    const lowered = [...defaults, ...body()];
    this.blocks.pop();
    this.frames.pop();
    return { k: "func", name, params: targets, vars: frame.vars, body: lowered, at };
  }

  private block(at: number, body: () => Expr[]): Expr {
    const vars: string[] = [];
    this.blocks.push(vars);
    const p = body();
    this.blocks.pop();
    return { k: "block", vars, p, at };
  }

  /** Lowers a binding name and declares every name in it. */
  private pattern(name: ts.BindingName, into: string[]): Target {
    if (ts.isIdentifier(name)) {
      into.push(name.text);
      return { k: "name", v: name.text, at: this.at(name) };
    }
    const at = this.at(name);
    const parts: [string | null, Target][] = [];
    name.elements.forEach((el, i) => {
      if (ts.isOmittedExpression(el)) return;
      let key: string | null = null;
      if (ts.isObjectBindingPattern(name) && !el.dotDotDotToken) {
        const prop = el.propertyName ?? el.name;
        key = ts.isIdentifier(prop) || ts.isStringLiteralLike(prop) ? prop.text : null;
      } else if (ts.isArrayBindingPattern(name) && !el.dotDotDotToken) {
        key = String(i);
      }
      parts.push([key, this.pattern(el.name, into)]);
    });
    return { k: "pat", p: parts, at };
  }

  private statements(list: readonly ts.Statement[]): Expr[] {
    return list.map((s) => this.statement(s));
  }

  private get frame(): string[] {
    return this.frames[this.frames.length - 1].vars;
  }

  private get scope(): string[] {
    return this.blocks[this.blocks.length - 1];
  }

  private declarations(list: ts.VariableDeclarationList): Expr[] {
    const into = list.flags & ts.NodeFlags.BlockScoped ? this.scope : this.frame;
    return list.declarations.map((d) => {
      const t = this.pattern(d.name, into);
      return d.initializer ? { k: "set", t, v: this.expr(d.initializer), at: this.at(d) } : NOTHING;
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
        if (node.condition) p.push(this.expr(node.condition));
        if (node.incrementor) p.push(this.expr(node.incrementor));
        p.push(this.statement(node.statement));
        return p;
      });
    }
    if (ts.isForOfStatement(node) || ts.isForInStatement(node)) {
      return this.block(at, () => {
        const v = this.expr(node.expression);
        const init = node.initializer;
        let t: Target;
        if (ts.isVariableDeclarationList(init)) {
          t = this.pattern(init.declarations[0].name, init.flags & ts.NodeFlags.BlockScoped ? this.scope : this.frame);
        } else {
          t = this.target(init);
        }
        return [{ k: "each", t, v, keys: ts.isForInStatement(node), at }, this.statement(node.statement)];
      });
    }
    if (ts.isWhileStatement(node) || ts.isDoStatement(node)) {
      return { k: "drop", p: [this.expr(node.expression), this.statement(node.statement)], at };
    }
    if (ts.isTryStatement(node)) {
      const body = this.statement(node.tryBlock);
      const clause = node.catchClause;
      let param: Target | undefined;
      const handler = clause
        ? this.block(at, () => {
            if (clause.variableDeclaration) param = this.pattern(clause.variableDeclaration.name, this.scope);
            const inner = this.statements(clause.block.statements);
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
    if (ts.isLabeledStatement(node) || ts.isWithStatement(node)) return this.statement(node.statement);
    if (ts.isThrowStatement(node)) return { k: "drop", p: [this.expr(node.expression)], at };
    if (ts.isImportDeclaration(node)) return this.importDeclaration(node, at);
    if (ts.isImportEqualsDeclaration(node)) {
      if (!ts.isExternalModuleReference(node.moduleReference)) return NOTHING;
      const from = node.moduleReference.expression;
      if (!ts.isStringLiteralLike(from)) return NOTHING;
      this.scope.push(node.name.text);
      return { k: "set", t: { k: "name", v: node.name.text, at }, v: { k: "mod", v: from.text, at }, at };
    }
    if (ts.isExportAssignment(node)) return this.expr(node.expression);
    if (ts.isExportDeclaration(node)) {
      const from = node.moduleSpecifier;
      return from && ts.isStringLiteralLike(from) ? { k: "mod", v: from.text, at } : NOTHING;
    }
    if (ts.isModuleDeclaration(node) && node.body && ts.isModuleBlock(node.body)) {
      const body = node.body;
      return this.block(at, () => this.statements(body.statements));
    }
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
    const p: [string | null, Expr][] = [];
    const extra: Expr[] = [];
    for (const h of node.heritageClauses ?? []) {
      if (h.token === ts.SyntaxKind.ExtendsKeyword) for (const t of h.types) extra.push(this.expr(t.expression));
    }
    for (const m of node.members) {
      const key = m.name ? this.key(m.name) : null;
      if (ts.isConstructorDeclaration(m) || ts.isMethodDeclaration(m) || ts.isAccessor(m)) {
        if (!m.body) continue;
        const body = m.body;
        const fn = this.func(key ?? undefined, m.parameters, () => this.statements(body.statements), this.at(m));
        p.push([ts.isConstructorDeclaration(m) ? "constructor" : key, fn]);
      } else if (ts.isPropertyDeclaration(m) && m.initializer) {
        p.push([key, this.expr(m.initializer)]);
      } else if (ts.isClassStaticBlockDeclaration(m)) {
        extra.push(this.func(undefined, [], () => this.statements(m.body.statements), this.at(m)));
      }
    }
    const obj: Expr = { k: "obj", p, at };
    return extra.length > 0 ? { k: "many", p: [{ k: "drop", p: extra, at }, obj], at } : obj;
  }

  private key(name: ts.PropertyName): string | null {
    if (ts.isIdentifier(name) || ts.isStringLiteralLike(name) || ts.isNumericLiteral(name) || ts.isPrivateIdentifier(name)) return name.text;
    if (ts.isComputedPropertyName(name) && ts.isStringLiteralLike(name.expression)) return name.expression.text;
    return null;
  }

  /** The left-hand side of an assignment. */
  private target(node: ts.Expression): Target {
    const at = this.at(node);
    if (ts.isParenthesizedExpression(node)) return this.target(node.expression);
    if (ts.isObjectLiteralExpression(node)) {
      const p: [string | null, Target][] = [];
      for (const prop of node.properties) {
        if (ts.isShorthandPropertyAssignment(prop)) p.push([prop.name.text, { k: "name", v: prop.name.text, at }]);
        else if (ts.isPropertyAssignment(prop)) p.push([this.key(prop.name), this.target(this.withoutDefault(prop.initializer))]);
        else if (ts.isSpreadAssignment(prop)) p.push([null, this.target(prop.expression)]);
      }
      return { k: "pat", p, at };
    }
    if (ts.isArrayLiteralExpression(node)) {
      const p: [string | null, Target][] = [];
      node.elements.forEach((el, i) => {
        if (ts.isOmittedExpression(el)) return;
        if (ts.isSpreadElement(el)) p.push([null, this.target(el.expression)]);
        else p.push([String(i), this.target(this.withoutDefault(el))]);
      });
      return { k: "pat", p, at };
    }
    return this.expr(node);
  }

  private withoutDefault(node: ts.Expression): ts.Expression {
    return ts.isBinaryExpression(node) && node.operatorToken.kind === ts.SyntaxKind.EqualsToken ? node.left : node;
  }

  private args(list: readonly ts.Expression[] | undefined): Expr[] {
    return (list ?? []).map((a) => this.expr(a));
  }

  private expr(node: ts.Expression): Expr {
    const at = this.at(node);
    if (ts.isIdentifier(node)) return node.text === "undefined" ? NOTHING : { k: "name", v: node.text, at };
    if (ts.isStringLiteralLike(node)) return { k: "str", v: node.text, at };
    if (ts.isNumericLiteral(node)) return { k: "num", v: Number(node.text), at };
    if (ts.isPropertyAccessExpression(node)) return { k: "attr", o: this.expr(node.expression), p: node.name.text, at: this.at(node.name) };
    if (ts.isElementAccessExpression(node)) {
      return { k: "index", o: this.expr(node.expression), i: this.expr(node.argumentExpression), at: this.at(node.argumentExpression) };
    }
    if (ts.isCallExpression(node)) {
      if (node.expression.kind === ts.SyntaxKind.ImportKeyword) {
        return { k: "call", f: { k: "name", v: "require", at }, a: this.args(node.arguments), at };
      }
      const f = this.expr(node.expression);
      return { k: "call", f, a: this.args(node.arguments), at: "at" in f && f.k === "attr" ? f.at : at };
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
      const p: [string | null, Expr][] = [];
      for (const prop of node.properties) {
        if (ts.isPropertyAssignment(prop)) p.push([this.key(prop.name), this.expr(prop.initializer)]);
        else if (ts.isShorthandPropertyAssignment(prop)) p.push([prop.name.text, { k: "name", v: prop.name.text, at: this.at(prop) }]);
        else if (ts.isSpreadAssignment(prop)) p.push([null, this.expr(prop.expression)]);
        else if (prop.body) {
          const body = prop.body;
          p.push([this.key(prop.name), this.func(this.key(prop.name) ?? undefined, prop.parameters, () => this.statements(body.statements), this.at(prop))]);
        }
      }
      return { k: "obj", p, at };
    }
    if (ts.isArrayLiteralExpression(node)) {
      return { k: "many", list: true, p: node.elements.map((e) => (ts.isOmittedExpression(e) ? NOTHING : this.expr(e))), at };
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
    if (ts.isYieldExpression(node)) return node.expression ? { k: "ret", v: this.expr(node.expression), at } : NOTHING;
    if (ts.isPrefixUnaryExpression(node) || ts.isPostfixUnaryExpression(node)) return { k: "drop", p: [this.expr(node.operand)], at };
    if (ts.isTypeOfExpression(node) || ts.isVoidExpression(node) || ts.isDeleteExpression(node)) {
      return { k: "drop", p: [this.expr(node.expression)], at };
    }
    if (ts.isMetaProperty(node)) return { k: "name", v: "import.meta", at };
    if (node.kind === ts.SyntaxKind.ThisKeyword) return { k: "name", v: "this", at };
    if (ts.isJsxElement(node) || ts.isJsxFragment(node) || ts.isJsxSelfClosingElement(node)) return this.jsx(node, at);
    return NOTHING;
  }

  private jsx(node: ts.JsxChild | ts.JsxSelfClosingElement, at: number): Expr {
    const p: Expr[] = [];
    const attributes = (list: ts.JsxAttributes) => {
      for (const a of list.properties) {
        if (ts.isJsxSpreadAttribute(a)) p.push(this.expr(a.expression));
        else if (a.initializer && ts.isJsxExpression(a.initializer) && a.initializer.expression) p.push(this.expr(a.initializer.expression));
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
      return { k: "set", t: this.target(node.left), v: this.expr(node.right), at };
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
    return { k: "drop", p: [this.expr(node.left), this.expr(node.right)], at };
  }
}
