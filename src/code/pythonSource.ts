/**
 * Runs under `python3 -I`. Reads one JSON object per line, `{"id", "src"}`,
 * parses each source with the stdlib `ast` module and writes the lowered tree.
 * The sources are only ever parsed: nothing here compiles, imports or runs them.
 */
export const PYTHON_LOWERING = String.raw`
import ast, gc, json, re, sys, warnings
# Syntax trees have no circles, and looking for some takes time.
gc.disable()
warnings.simplefilter("ignore")
sys.setrecursionlimit(6000)

NOTHING = {"k": "drop", "p": [], "at": 0}
# Where a statement keeps the statements in it.
STATEMENTS = ("body", "orelse", "finalbody", "handlers", "cases")
ESCAPE = re.compile(rb"\\(?:x[2-7][0-9a-fA-F]|u00[2-7][0-9a-fA-F]|N\{|0?[4-7][0-7]|1[0-7][0-7])")

class Lower:
    def __init__(self, src):
        self.starts = [0]
        self.lines = src.split("\n")
        # Lines in which the places that Python gives are not those of JavaScript.
        self.wide = set()
        for i, line in enumerate(self.lines):
            if line.isascii():
                self.starts.append(self.starts[-1] + len(line) + 1)
                continue
            self.wide.add(i + 1)
            self.starts.append(self.starts[-1] + len(line.encode("utf-16-le", "surrogatepass")) // 2 + 1)
        self.frames = []
        # Loops around the current place, for each function around it.
        self.loops = []
        self.disguised = None
        self.made, self.keep = set(), []

    def at(self, node):
        line = getattr(node, "lineno", 1)
        col = getattr(node, "col_offset", 0)
        if line in self.wide:
            text = self.lines[line - 1]
            col = len(text.encode("utf-8", "surrogatepass")[:col].decode("utf-8", "ignore").encode("utf-16-le", "surrogatepass")) // 2
        return self.starts[line - 1] + col

    def declare(self, name):
        names, outer = self.frames[-1]
        if name not in outer:
            names[name] = True

    def func(self, name, args, body, at):
        outer = set()
        stack = list(body)
        while stack:
            n = stack.pop()
            if isinstance(n, (ast.Global, ast.Nonlocal)):
                outer.update(n.names)
            elif not isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                for part in STATEMENTS:
                    stack.extend(getattr(n, part, ()))
        self.frames.append(({}, outer))
        self.loops.append(0)
        params, defaults = [], []
        if args is not None:
            every = args.posonlyargs + args.args
            pad = [None] * (len(every) - len(args.defaults)) + list(args.defaults)
            pairs = list(zip(every, pad)) + [(a, None) for a in (args.vararg,) if a] + list(zip(args.kwonlyargs, args.kw_defaults))
            pairs += [(a, None) for a in (args.kwarg,) if a]
            for a, d in pairs:
                self.declare(a.arg)
                t = {"k": "name", "v": a.arg, "at": at}
                params.append(t)
                if d is not None:
                    defaults.append({"k": "set", "t": t, "v": self.e(d), "at": at})
        out = defaults + [self.s(n) for n in body]
        names, _ = self.frames.pop()
        self.loops.pop()
        fn = {"k": "func", "name": name, "params": params, "vars": list(names), "body": out, "at": at}
        if args is not None and args.vararg:
            fn["rest"] = len(args.posonlyargs + args.args)
        if args is not None and args.kwarg:
            fn["options"] = len(params) - 1
        return fn

    def constructor(self, n):
        """The __init__ that @dataclass, @attr.s and NamedTuple make out of the fields of a class."""
        names = [d.func if isinstance(d, ast.Call) else d for d in n.decorator_list] + n.bases
        names = [d.attr if isinstance(d, ast.Attribute) else getattr(d, "id", None) for d in names]
        if not {"dataclass", "NamedTuple", "attrs", "define", "frozen", "s"}.intersection(names) or any(getattr(m, "name", None) == "__init__" for m in n.body):
            return []
        fields = [m for m in n.body if isinstance(m, ast.AnnAssign) and isinstance(m.target, ast.Name)][:200]
        every = [ast.arg(arg=m.target.id, lineno=m.lineno, col_offset=m.col_offset) for m in fields]
        # These names stand nowhere in the file, so how they are spelled there says nothing.
        name = lambda id, m: ast.copy_location(ast.Name(id=id, ctx=ast.Load()), m.target)
        body = [ast.copy_location(ast.Assign(targets=[ast.copy_location(ast.Attribute(value=name("self", m), attr=m.target.id, ctx=ast.Store()), m)], value=name(m.target.id, m)), m) for m in fields]
        self.made.update(id(x) for m in body for x in ast.walk(m))
        self.keep.extend(body)
        args = ast.arguments(posonlyargs=[], args=[ast.arg(arg="self", lineno=n.lineno, col_offset=n.col_offset)] + every, vararg=None, kwonlyargs=[], kw_defaults=[], kwarg=None, defaults=[])
        return [ast.copy_location(ast.FunctionDef(name="__init__", args=args, body=body, decorator_list=[], returns=None, type_comment=None), n)] if fields else []

    def target(self, n):
        at = self.at(n)
        if isinstance(n, ast.Name):
            self.declare(n.id)
            return {"k": "name", "v": n.id, "at": at}
        if isinstance(n, (ast.Tuple, ast.List)):
            return {"k": "pat", "p": [[None if isinstance(x, ast.Starred) else str(i), self.target(x)] for i, x in enumerate(n.elts)], "at": at}
        if isinstance(n, ast.Starred):
            return self.target(n.value)
        return self.e(n)

    def whole(self, n):
        minus = isinstance(n, ast.UnaryOp) and isinstance(n.op, ast.USub)
        n = n.operand if minus else n
        return (-n.value if minus else n.value) if isinstance(n, ast.Constant) and type(n.value) is int else None

    def filled(self, n):
        """The parts of '%s/%s.sh' % (a, b) in the order of the text, like those of an f-string. None where the places are not that plain."""
        left = self.e(n.left) if isinstance(n.left, ast.Constant) and isinstance(n.left.value, str) else None
        if left is None or left["k"] != "str" or len(left["v"]) > 10000:
            return None
        bits = re.split(r"%(?:\((\w+)\))?([sdi%])", left["v"])
        if any("%" in b for b in bits[::3]):
            return None
        named = {k.value: v for k, v in zip(n.right.keys, n.right.values) if isinstance(k, ast.Constant)} if isinstance(n.right, ast.Dict) else None
        values = list(n.right.elts) if isinstance(n.right, ast.Tuple) else [n.right]
        places = [name for name, kind in zip(bits[1::3], bits[2::3]) if kind != "%"]
        if any(isinstance(v, ast.Starred) for v in values) or not places or len(places) > 50:
            return None
        if (any(p not in named for p in places)) if named is not None else (any(p is not None for p in places) or len(places) != len(values)):
            return None
        parts, order = [], iter(places if named is not None else values)
        for text, kind in zip(bits[::3], bits[2::3] + [None]):
            if text != "":
                parts.append({**left, "v": text})
            if kind == "%":
                parts.append({**left, "v": "%"})
            elif kind is not None:
                value = next(order)
                parts.append(self.e(named[value] if named is not None else value))
        return parts

    def formatted(self, n):
        """The same for '{}/{}.sh'.format(a, b)."""
        if not (isinstance(n.func, ast.Attribute) and n.func.attr == "format" and isinstance(n.func.value, ast.Constant) and isinstance(n.func.value.value, str)):
            return None
        left = self.e(n.func.value)
        bits = re.split(r"(\{\{|\}\})|\{(\w*)(?:![rsa])?\}", left["v"]) if len(left["v"]) <= 10000 else []
        if not 3 < len(bits) < 150 or any("{" in b or "}" in b for b in bits[::3]) or any(isinstance(a, ast.Starred) for a in n.args) or any(k.arg is None for k in n.keywords):
            return None
        values = {k.arg: k.value for k in n.keywords}
        values.update((str(i), a) for i, a in enumerate(n.args))
        places = [name for name in bits[2::3] if name is not None]
        if any(p not in values for p in places if p != "") or places.count("") > len(n.args):
            return None
        parts, count = [], 0
        for i in range(0, len(bits), 3):
            if bits[i] != "":
                parts.append({**left, "v": bits[i]})
            if i + 1 == len(bits):
                break
            if bits[i + 1] is not None:
                parts.append({**left, "v": bits[i + 1][0]})
                continue
            name = bits[i + 2]
            if name == "":
                name, count = str(count), count + 1
            parts.append(self.e(values[name]))
        return parts

    def acts(self, *nodes):
        """What is worked out at these places besides plain names and values, which say nothing there."""
        return [self.e(n) for n in nodes if n is not None and any(isinstance(x, (ast.Call, ast.Subscript, ast.BinOp, ast.Await, ast.NamedExpr)) for x in ast.walk(n))]

    def noted(self, args):
        """The annotations of a function, which Python works out when it defines the function."""
        every = args.posonlyargs + args.args + args.kwonlyargs + [a for a in (args.vararg, args.kwarg) if a]
        return [a.annotation for a in every]

    def rest(self, n):
        """Whatever a node that has no form of its own here is made of."""
        p = [self.e(c) if isinstance(c, ast.expr) else self.s(c) for c in ast.iter_child_nodes(n) if isinstance(c, (ast.expr, ast.stmt))]
        return {"k": "drop", "p": p, "at": self.at(n)} if p else NOTHING

    def body(self, nodes, at):
        return [self.s(n) for n in nodes]

    def turning(self, nodes, at):
        self.loops[-1] += 1
        out = [self.e(n) if isinstance(n, ast.expr) else self.s(n) for n in nodes]
        self.loops[-1] -= 1
        return out

    def s(self, n):
        at = self.at(n)
        if isinstance(n, ast.Expr):
            return self.e(n.value)
        if isinstance(n, ast.Assign):
            v = self.e(n.value)
            return {"k": "many", "p": [{"k": "set", "t": self.target(t), "v": v, "at": at} for t in n.targets], "at": at}
        if isinstance(n, ast.AnnAssign):
            noted = self.acts(n.annotation)
            out = {"k": "set", "t": self.target(n.target), "v": self.e(n.value), "at": at} if n.value else NOTHING
            return {"k": "many", "p": noted + [out], "at": at} if noted else out
        if isinstance(n, ast.AugAssign):
            t = self.target(n.target)
            return {"k": "set", "t": t, "v": {"k": "cat", "p": [t, self.e(n.value)], "at": at}, "at": at}
        if isinstance(n, ast.Return):
            return {"k": "ret", "v": self.e(n.value), "at": at} if n.value else NOTHING
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)):
            self.declare(n.name)
            fn = self.func(n.name, n.args, n.body, at)
            out = {"k": "set", "t": {"k": "name", "v": n.name, "at": at}, "v": fn, "at": at}
            return {"k": "many", "p": [self.e(d) for d in n.decorator_list] + self.acts(n.returns, *self.noted(n.args)) + [out], "at": at}
        if isinstance(n, ast.ClassDef):
            self.declare(n.name)
            props, rest = [], [self.e(b) for b in n.bases + [k.value for k in n.keywords]] + self.acts(*n.decorator_list)
            for m in n.body + self.constructor(n):
                if isinstance(m, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    fn = self.func(None, m.args, m.body, self.at(m))
                    static = any(isinstance(d, ast.Name) and d.id == "staticmethod" for d in m.decorator_list)
                    if fn["params"] and not static:
                        fn["self"] = fn["params"].pop(0)["v"]
                        if "rest" in fn:
                            fn["rest"] -= 1
                        if "options" in fn:
                            fn["options"] -= 1
                    props.append([m.name, fn])
                    rest += self.acts(*m.decorator_list, m.returns, *self.noted(m.args))
                elif isinstance(m, ast.Assign) and len(m.targets) == 1 and isinstance(m.targets[0], ast.Name):
                    props.append([m.targets[0].id, self.e(m.value)])
                else:
                    rest.append(self.s(m))
            return {"k": "many", "p": rest + [{"k": "set", "t": {"k": "name", "v": n.name, "at": at}, "v": {"k": "obj", "p": props, "bases": [self.e(b) for b in n.bases], "at": at}, "at": at}], "at": at}
        if isinstance(n, ast.Import):
            p = []
            for a in n.names:
                name = a.asname or a.name.split(".")[0]
                self.declare(name)
                p.append({"k": "set", "t": {"k": "name", "v": name, "at": at}, "v": {"k": "mod", "v": a.name if a.asname else name, "at": at}, "at": at})
                if "." in a.name:
                    p.append({"k": "mod", "v": a.name, "at": at})
            return {"k": "many", "p": p, "at": at}
        if isinstance(n, ast.ImportFrom):
            p = []
            mod = "." * n.level + (n.module or "")
            for a in n.names:
                name = a.asname or a.name
                self.declare(name)
                p.append({"k": "set", "t": {"k": "name", "v": name, "at": at}, "v": {"k": "mod", "v": mod + ("." if n.module else "") + a.name, "at": at}, "at": at})
            return {"k": "many", "p": p, "at": at}
        if isinstance(n, (ast.For, ast.AsyncFor)):
            return {"k": "drop", "p": [{"k": "each", "t": self.target(n.target), "v": self.e(n.iter), "at": at}] + self.turning(n.body, at) + self.body(n.orelse, at), "at": at}
        if isinstance(n, ast.While):
            return {"k": "drop", "p": self.turning([n.test] + n.body, at) + self.body(n.orelse, at), "at": at}
        if isinstance(n, ast.If):
            return {"k": "drop", "p": [self.e(n.test)] + self.body(n.body, at) + self.body(n.orelse, at), "at": at}
        if isinstance(n, (ast.With, ast.AsyncWith)):
            p = []
            for i in n.items:
                v = self.e(i.context_expr)
                p.append({"k": "set", "t": self.target(i.optional_vars), "v": v, "at": at} if i.optional_vars else v)
            return {"k": "drop", "p": p + self.body(n.body, at), "at": at}
        if isinstance(n, ast.Try) or type(n).__name__ == "TryStar":
            body = {"k": "drop", "p": self.body(n.body, at), "at": at}
            rest = []
            for h in n.handlers:
                rest += self.acts(h.type)
                if h.name:
                    self.declare(h.name)
                rest += self.body(h.body, at)
            rest += self.body(n.orelse, at) + self.body(n.finalbody, at)
            return {"k": "try", "body": body, "handler": {"k": "drop", "p": rest, "at": at}, "at": at}
        if type(n).__name__ == "Match":
            p = [self.e(n.subject)]
            for c in n.cases:
                p += [self.e(c.guard)] if c.guard else []
                p += self.body(c.body, at)
            return {"k": "drop", "p": p, "at": at}
        if isinstance(n, ast.Raise):
            return {"k": "drop", "p": [self.e(n.exc)] + self.acts(n.cause), "at": at} if n.exc else NOTHING
        if isinstance(n, ast.Assert):
            return {"k": "drop", "p": [self.e(n.test)] + self.acts(n.msg), "at": at}
        return self.rest(n)

    def letters(self, name, n, at):
        # Python reads fullwidth and "mathematical" letters as the plain ones, so exec can be spelled without the word showing up.
        if self.disguised is None and id(n) not in self.made and len(name) >= 3 and name.isascii():
            line = self.lines[n.lineno - 1]
            if not line.isascii() and line.encode("utf-8", "surrogatepass")[n.col_offset:n.end_col_offset].decode("utf-8", "ignore") != name:
                self.disguised = {"name": name, "at": at}

    def escaped(self, n, v):
        # Letters that would print as they are, written as codes.
        if len(v) < 4 or n.lineno != n.end_lineno or n.end_col_offset - n.col_offset < 2 * len(v):
            return False
        # The few bytes that a kind of file starts with are no text.
        odd = sum(not (32 <= c < 127 or c in (9, 10, 13)) for c in (v if isinstance(v, bytes) else map(ord, v)))
        if len(v) <= 8 and odd >= len(v) / 4:
            return False
        raw = self.lines[n.lineno - 1].encode("utf-8", "surrogatepass")[n.col_offset:n.end_col_offset]
        return len(ESCAPE.findall(raw)) >= len(v) / 2

    def comp(self, n, values):
        # Comprehension names leak into the enclosing frame; harmless for this analysis.
        at = self.at(n)
        p = []
        for g in n.generators:
            p.append({"k": "each", "t": self.target(g.target), "v": self.e(g.iter), "at": at})
            p += [self.e(i) for i in g.ifs]
        return {"k": "many", "p": [{"k": "drop", "p": p, "at": at}] + [self.e(v) for v in values], "at": at}

    def e(self, n):
        if n is None:
            return NOTHING
        at = self.at(n)
        if isinstance(n, ast.Name):
            self.letters(n.id, n, at)
            return {"k": "name", "v": n.id, "at": at}
        if isinstance(n, ast.Constant):
            if isinstance(n.value, (str, bytes)):
                v = n.value.encode("utf-8", "replace").decode("utf-8") if isinstance(n.value, str) else n.value.decode("latin-1")
                out = {"k": "str", "v": v, "at": at}
                if self.escaped(n, v):
                    out["esc"] = True
                return out
            if isinstance(n.value, int) and not isinstance(n.value, bool) and abs(n.value) < 2 ** 53:
                return {"k": "num", "v": n.value, "at": at}
            return NOTHING
        if isinstance(n, ast.Attribute):
            return {"k": "attr", "o": self.e(n.value), "p": n.attr, "at": at}
        if isinstance(n, ast.Subscript):
            if isinstance(n.slice, ast.Slice):
                step = n.slice.step
                if isinstance(step, ast.UnaryOp) and isinstance(step.op, ast.USub):
                    return {"k": "call", "f": {"k": "attr", "o": self.e(n.value), "p": "reversed", "at": at}, "a": [], "at": at}
                # The ends come first, so that the last part is still what the slice is taken from.
                worked = self.acts(n.slice.lower, n.slice.upper, n.slice.step)
                part = {"k": "many", "p": ([{"k": "drop", "p": worked, "at": at}] if worked else []) + [self.e(n.value)], "at": at}
                ends = [0 if n.slice.lower is None else self.whole(n.slice.lower), None if n.slice.upper is None else self.whole(n.slice.upper)]
                if step is None and ends[0] is not None and (n.slice.upper is None or ends[1] is not None):
                    part["cut"] = ends
                elif ends == [0, None] and n.slice.upper is None and (self.whole(step) or 0) > 1:
                    part["step"] = self.whole(step)
                return part
            return {"k": "index", "o": self.e(n.value), "i": self.e(n.slice), "at": at}
        if isinstance(n, ast.Call):
            text = self.formatted(n)
            if text is not None:
                return {"k": "cat", "p": text, "at": at}
            out = {"k": "call", "f": self.e(n.func), "a": [self.e(a) for a in n.args], "kw": [[k.arg, self.e(k.value)] for k in n.keywords], "at": at}
            if n.args and isinstance(n.args[0], ast.Starred):
                out["spread"] = True
            method = n.func.attr if isinstance(n.func, ast.Attribute) else getattr(n.func, "id", "") if n.args else ""
            if method in ("pop", "popleft", "popitem", "get", "get_nowait", "__next__", "next") and (self.loops[-1] or len(self.frames) > 1):
                out["again"] = "loop" if self.loops[-1] else "function"
            return out
        if isinstance(n, ast.JoinedStr):
            made = {"k": "cat", "p": [self.e(v.value if isinstance(v, ast.FormattedValue) else v) for v in n.values], "at": at}
            worked = self.acts(*[v.format_spec for v in n.values if isinstance(v, ast.FormattedValue)])
            return {"k": "many", "p": [{"k": "drop", "p": worked, "at": at}, made], "at": at} if worked else made
        if isinstance(n, ast.BinOp):
            text = self.filled(n) if isinstance(n.op, ast.Mod) else None
            if text is not None:
                return {"k": "cat", "p": text, "at": at}
            if isinstance(n.op, (ast.Add, ast.Mod)):
                parts, cur, op = [], n, type(n.op)
                while isinstance(cur, ast.BinOp) and type(cur.op) is op:
                    parts.append(self.e(cur.right))
                    cur = cur.left
                parts.append(self.e(cur))
                parts.reverse()
                return {"k": "cat", "p": parts, "at": at}
            if isinstance(n.op, ast.Div):
                return {"k": "call", "f": {"k": "mod", "v": "os.path.join", "at": at}, "a": [self.e(n.left), self.e(n.right)], "at": at}
            out = {"k": "many", "p": [self.e(n.left), self.e(n.right)], "xor": isinstance(n.op, ast.BitXor), "at": at}
            if isinstance(n.op, ast.Mult):
                out["times"] = True
            return out
        if isinstance(n, ast.BoolOp):
            return {"k": "many", "p": [self.e(v) for v in n.values], "at": at}
        if isinstance(n, ast.IfExp):
            return {"k": "many", "p": [{"k": "drop", "p": [self.e(n.test)], "at": at}, self.e(n.body), self.e(n.orelse)], "at": at}
        if isinstance(n, (ast.List, ast.Tuple, ast.Set)):
            out = {"k": "many", "list": True, "p": [self.e(x) for x in n.elts], "at": at}
            spread = [i for i, x in enumerate(n.elts) if isinstance(x, ast.Starred)]
            if spread:
                out["spread"] = spread
            return out
        if isinstance(n, ast.Dict):
            p = []
            for k, v in zip(n.keys, n.values):
                fixed = isinstance(k, ast.Constant) and isinstance(k.value, str)
                p.append([k.value, self.e(v)] if fixed else [None, self.e(v)] if k is None else [None, self.e(v), self.e(k)])
            return {"k": "obj", "p": p, "at": at}
        if isinstance(n, (ast.ListComp, ast.SetComp, ast.GeneratorExp)):
            return self.comp(n, [n.elt])
        if isinstance(n, ast.DictComp):
            out = self.comp(n, [n.key])
            out["p"][1] = {"k": "obj", "p": [[None, self.e(n.value), out["p"][1]]], "at": at}
            return out
        if isinstance(n, ast.Lambda):
            return self.func(None, n.args, [ast.copy_location(ast.Return(n.body), n.body)], at)
        if isinstance(n, (ast.Await, ast.Starred)):
            return self.e(n.value)
        if isinstance(n, (ast.Yield, ast.YieldFrom)):
            return {"k": "ret", "v": self.e(n.value), "turn": "one" if isinstance(n, ast.Yield) else "all", "at": at}
        if isinstance(n, ast.NamedExpr):
            return {"k": "set", "t": self.target(n.target), "v": self.e(n.value), "at": at}
        if isinstance(n, ast.UnaryOp):
            if self.whole(n) is not None:
                return {"k": "num", "v": self.whole(n), "at": at}
            return {"k": "drop", "p": [self.e(n.operand)], "at": at}
        if isinstance(n, ast.Compare) and len(n.ops) == 1 and isinstance(n.ops[0], (ast.In, ast.NotIn)):
            return {"k": "call", "f": {"k": "attr", "o": self.e(n.comparators[0]), "p": "includes", "at": at}, "a": [self.e(n.left)], "at": at}
        if isinstance(n, ast.Compare) and len(n.ops) == 1 and isinstance(n.ops[0], ast.Eq) and isinstance(n.comparators[0], ast.Constant) and isinstance(n.comparators[0].value, str):
            return {"k": "call", "f": {"k": "attr", "o": self.e(n.comparators[0]), "p": "includes", "at": at}, "a": [self.e(n.left)], "at": at}
        if isinstance(n, ast.Compare):
            return {"k": "drop", "p": [self.e(n.left)] + [self.e(c) for c in n.comparators], "at": at}
        return self.rest(n)

for line in sys.stdin:
    job = json.loads(line)
    try:
        src = job["src"].replace("\r\n", "\n").replace("\r", "\n")
        if job.get("codec"):
            src = src.encode("latin-1", "replace").decode(job["codec"], "replace").replace("\r", "\n")
        tree = ast.parse(src)
        lower = Lower(src)
        ir = lower.func(None, None, tree.body, 0)
        if lower.disguised:
            ir["disguised"] = lower.disguised
        out = {"id": job["id"], "ir": ir}
        text = json.dumps(out, separators=(",", ":"))
    except (SyntaxError, ValueError, LookupError, RecursionError, MemoryError) as err:
        text = json.dumps({"id": job["id"], "error": type(err).__name__})
    sys.stdout.write(text + "\n")
    sys.stdout.flush()
`;
