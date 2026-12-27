#!/usr/bin/env python3
"""Translates the IL text written by `OracleHost il ...` into Rust.

usage: il2rust.py <il.txt> <reference.rs>

The result is the reference side of the equality proofs: it comes from the compiled C#, not from
somebody's reading of the C# source.  Only the instructions that occur are supported, everything else
stops the translator.  All branches of the translated methods lead forward, so a method becomes one
pass over its basic blocks without any loop.  Rules worth knowing when reviewing it:

* int32 is `i32`, int64 is `i64`, arithmetic wraps (the assembly is compiled without /checked);
* `div` raises for a zero divisor and for MIN / -1; `rem` alike;
* shift counts are asserted to be in range, because CLI leaves other counts unspecified;
* an exception inside a `try` continues at its `catch (Exception)`, otherwise it ends the method;
* `EdiabasNet.IsMinVersion760` is true (the library reports API version 7.7.3);
* methods of `Operand` are the small model in `model.rs`.
"""
import re
import sys

I4, I8 = "i32", "i64"
LOCAL = {"UInt32": I4, "Int32": I4, "Boolean": I4, "RegisterType": I4, "UInt64": I8, "Int64": I8, "Exception": "exc"}
CONV = {"conv.i1": (I4, "({} as i8 as i32)"), "conv.i2": (I4, "({} as i16 as i32)"), "conv.i4": (I4, "({} as i32)"),
        "conv.u1": (I4, "({} as u8 as i32)"), "conv.u2": (I4, "({} as u16 as i32)"), "conv.u4": (I4, "({} as i32)"),
        "conv.i8": (I8, "({} as i64)")}
CMP = {"beq": "==", "bne.un": "!=", "blt": "<", "ble": "<=", "bgt": ">", "bge": ">=",
       "blt.un": "<u", "ble.un": "<=u", "bgt.un": ">u", "bge.un": ">=u", "ceq": "==", "clt": "<", "cgt": ">", "cgt.un": ">u", "clt.un": "<u"}
UNSIGNED = {I4: "u32", I8: "u64"}


def snake(name):
    cls, m = name.split("(")[0].split(".")
    m = re.sub(r"(?<!^)(?=[A-Z])", "_", m).lower()
    return m if cls == "EdiabasNet" else cls.lower() + "_" + m


class Method:
    def __init__(self, lines):
        head = re.match(r"method (\S+) static=(\w+)", lines[0])
        self.name, self.static = head[1], head[2] == "True"
        self.params = [p for p in re.search(r"\((.*)\)", self.name)[1].split(",") if p]
        self.locals = [LOCAL[t] for t in lines[1].split()[1:]]
        self.tries, self.code = [], []
        for l in lines[2:]:
            p = l.split()
            if p[0] == "clause":
                assert p[5] == "Exception", l
                self.tries.append(tuple(map(int, p[1:5])))
            else:
                self.code.append((int(p[0]), p[1], p[2:]))
        self.out, self.n = [], 0

    def arg(self, i):
        if self.static:
            return [("ediabas",), ("opcode",), ("operand", 0), ("operand", 1)][i]
        if i == 0:
            return (self.name.split(".")[0].lower(),)
        return (LOCAL[self.params[i - 1]], f"a{i}")

    def emit(self, text):
        self.out.append("        " + text)

    def value(self, typ, expr):
        self.n += 1
        self.emit(f"let t{self.n}: {typ} = {expr};")
        return (typ, f"t{self.n}")

    def goto(self, target, stack):
        assert target > self.at, "backward branch"
        self.entry.setdefault(target, [x if len(x) == 1 or x[0] not in (I4, I8) else (x[0], f"s{i}") for i, x in enumerate(stack)])
        assert [x[0] for x in self.entry[target]] == [x[0] for x in stack]
        save = "".join(f"s{i} = {x[1]} as i64; " for i, x in enumerate(stack) if x[0] in (I4, I8))
        return f"{save}pc = {target};"

    def throw(self, exc):
        for start, size, handler, _ in self.tries:
            if start <= self.at < start + size:
                self.entry[handler] = [("exc",)]
                return f"pc = {handler};"
        return f"return Err({exc});"

    def compare(self, op, a, b):
        assert a[0] == b[0] and a[0] in (I4, I8), (op, a, b)
        if op.endswith("u"):
            return f"({a[1]} as {UNSIGNED[a[0]]}) {op[:-1]} ({b[1]} as {UNSIGNED[a[0]]})"
        return f"{a[1]} {op} {b[1]}"

    def run(self):
        targets = {0}
        for i, (at, op, arg) in enumerate(self.code):
            if op == "switch" or op.split(".")[0] in ("br", "brtrue", "brfalse", "beq", "bne", "blt", "ble", "bgt", "bge", "leave"):
                targets |= set(map(int, arg))
                targets.add(self.code[i + 1][0] if i + 1 < len(self.code) else -1)
            if op in ("throw", "ret", "div", "rem") and i + 1 < len(self.code):
                targets.add(self.code[i + 1][0])
        targets |= {h for _, _, h, _ in self.tries}
        self.entry = {0: []}
        stack, done = None, True
        for i, (at, op, arg) in enumerate(self.code):
            if at in targets:
                if stack is not None and not done:
                    self.emit(self.goto_from(at, stack))
                if i:
                    self.out.append("    }")
                self.at = at
                self.out.append(f"    if pc == {at} {{")
                stack = []
                for j, x in enumerate(self.entry.get(at, [])):
                    stack.append(self.value(x[0], f"s{j} as {x[0]}") if x[0] in (I4, I8) else x)
                done = at not in self.entry
                if done:
                    self.emit("return Err(Exc::Unmodelled);")
            self.at = at
            if not done:
                done = self.step(op, arg, stack, i)
        self.out.append("    }")
        return self.text()

    def goto_from(self, target, stack):
        return self.goto(target, stack)

    def step(self, op, arg, st, i):
        """Returns True if the basic block has ended."""
        base = op[:-2] if op.endswith(".s") else op
        push = lambda t, e: st.append(self.value(t, e))
        after = self.code[i + 1][0] if i + 1 < len(self.code) else None
        if base.startswith("ldarg"):
            st.append(self.arg(int(base.split(".")[1]) if "." in base else int(arg[0])))
        elif base.startswith("ldloc"):
            k = int(base.split(".")[1]) if "." in base else int(arg[0])
            st.append(("exc",)) if self.locals[k] == "exc" else push(self.locals[k], f"l{k}")
        elif base.startswith("stloc"):
            k = int(base.split(".")[1]) if "." in base else int(arg[0])
            x = st.pop()
            if self.locals[k] != "exc":
                assert x[0] == self.locals[k], (self.name, op, x)
                self.emit(f"l{k} = {x[1]};")
        elif base == "ldc.i8":
            push(I8, arg[0])
        elif base.startswith("ldc.i4"):
            push(I4, arg[0] if arg else {"m1": "-1"}.get(base.split(".")[2], base.split(".")[2]))
        elif base == "ldstr":
            st.append(("str",))
        elif base == "pop":
            st.pop()
        elif base in ("add", "sub", "mul"):
            b, a = st.pop(), st.pop()
            assert a[0] == b[0], (self.name, self.at)
            push(a[0], f"{a[1]}.wrapping_{base}({b[1]})")
        elif base in ("and", "or", "xor"):
            b, a = st.pop(), st.pop()
            assert a[0] == b[0]
            push(a[0], f"{a[1]} {dict(zip(('and', 'or', 'xor'), '&|^'))[base]} {b[1]}")
        elif base in ("shl", "shr", "shr.un"):
            b, a = st.pop(), st.pop()
            assert b[0] == I4
            self.emit(f"assert!({b[1]} >= 0 && {b[1]} < {a[0][1:]});")
            push(a[0], {"shl": f"{a[1]} << {b[1]}", "shr": f"{a[1]} >> {b[1]}",
                        "shr.un": f"(({a[1]} as {UNSIGNED[a[0]]}) >> {b[1]}) as {a[0]}"}[base])
        elif base in ("neg", "not"):
            a = st.pop()
            push(a[0], f"{a[1]}.wrapping_neg()" if base == "neg" else f"!{a[1]}")
        elif base in ("div", "rem"):
            b, a = st.pop(), st.pop()
            assert a[0] == b[0] == I4
            self.n += 1
            self.emit(f"if let Some(v) = {a[1]}.checked_{base}({b[1]}) {{ d = v; {self.goto(after, st + [('i32', 'd')])} }} else {{ {self.throw('Exc::Argument')} }}")
            return True
        elif base == "conv.u8" or base == "conv.u":
            a = st.pop()
            push(I8, f"{a[1]} as u32 as i64" if a[0] == I4 else a[1])
        elif base in CONV:
            t, e = CONV[base]
            push(t, e.format(st.pop()[1]))
        elif base in ("ceq", "cgt.un", "clt", "cgt", "clt.un"):
            b, a = st.pop(), st.pop()
            push(I4, f"({self.compare(CMP[base], a, b)}) as i32")
        elif base == "br" or base == "leave":
            if base == "leave":
                st.clear()
            self.emit(self.goto(int(arg[0]), st))
            return True
        elif base in ("brtrue", "brfalse"):
            a = st.pop()
            c = {"exc": None}.get(a[0], f"{a[1]} {'!=' if base == 'brtrue' else '=='} 0")
            self.emit(f"if {c} {{ {self.goto(int(arg[0]), st)} }} else {{ {self.goto(after, st)} }}")
            return True
        elif base in CMP:
            b, a = st.pop(), st.pop()
            self.emit(f"if {self.compare(CMP[base], a, b)} {{ {self.goto(int(arg[0]), st)} }} else {{ {self.goto(after, st)} }}")
            return True
        elif base == "switch":
            a = st.pop()
            assert a[0] == I4
            arms = " ".join(f"{k} => {{ {self.goto(int(t), st)} }}" for k, t in enumerate(arg))
            self.emit(f"match {a[1]} as u32 {{ {arms} _ => {{ {self.goto(after, st)} }} }}")
            return True
        elif base == "throw":
            assert st.pop() == ("exc",)
            self.emit(self.throw("Exc::Argument"))
            return True
        elif base == "ret":
            self.emit(f"return Ok({st.pop()[1]});" if st else "return Ok(0);")
            assert not st
            return True
        elif base == "box":
            assert arg[0] == "UInt32" or arg[0] == "System.UInt32", arg
        elif base == "newobj":
            assert "Exception..ctor" in arg[0]
            for _ in arg[0].split("(")[1].split(","):
                assert st.pop()[0] in ("str", "exc")
            st.append(("exc",))
        elif base == "ldtoken":
            assert arg[0].endswith(".Register") or arg[0] == "Register", arg
            st.append(("typeof Register",))
        elif base == "ldlen" or base == "ldelem.u1":
            idx = st.pop() if base != "ldlen" else None
            assert st.pop() == ("bytes",)
            push(I4, f"e.regs[{idx[1]} as u32 as usize] as i32")
        elif base == "stelem.i1":
            v, idx = st.pop(), st.pop()
            assert st.pop() == ("bytes",)
            self.emit(f"e.regs[{idx[1]} as u32 as usize] = {v[1]} as u8;")
        elif base == "ldfld":
            return self.load(arg[0], st.pop(), st, push)
        elif base == "stfld":
            v, o = st.pop(), st.pop()
            if arg[0] == "EdiabasNet._pcCounter":
                assert o == ("ediabas",)
                self.emit(f"e.jump = Some({v[1]} as u32);")
            else:
                assert o == ("flags",) and arg[0].startswith("Flags."), (o, arg)
                self.emit(f"e.flags.{arg[0].split('.')[1].lower()} = {v[1]} != 0;")
        elif base in ("call", "callvirt"):
            return self.call(arg[0], st, push)
        else:
            sys.exit(f"{self.name}: unsupported instruction {op}")
        return False

    def load(self, field, o, st, push):
        cls, name = field.split(".")
        if field == "Operand.OpData1":
            st.append(("data1", o[1]))
        elif field == "EdiabasNet._flags":
            st.append(("flags",))
        elif field == "EdiabasNet._byteRegisters":
            st.append(("bytes",))
        elif field == "Register._ediabas":
            st.append(("ediabas",))
        elif field == "EdiabasNet._errorTrapBitNr":
            push(I4, "e.trap_bit")
        elif field in ("Register._regType", "Register._index"):
            push(I4, "e.reg_type" if name == "_regType" else "e.reg_index as i32")
        elif cls == "Flags":
            assert o == ("flags",)
            push(I4, f"e.flags.{name.lower()} as i32")
        else:
            sys.exit(f"{self.name}: unknown field {field}")
        return False

    def call(self, name, st, push):
        short = name.split("(")[0]
        inside = any(s <= self.at < s + n for s, n, _, _ in self.tries)
        if short == "Object.GetType":
            st.append(("type", st.pop()[1]))
        elif short == "Type.GetTypeFromHandle":
            pass
        elif short in ("Type.op_Equality", "Type.op_Inequality"):
            assert st.pop() == ("typeof Register",)
            t = st.pop()
            push(I4, f"({'' if short.endswith('_Equality') else '!'}e.is_register[{t[1]}]) as i32")
        elif short == "EdiabasNet.GetArgsValueLength":
            assert (st.pop(), st.pop()) == (("operand", 1), ("operand", 0))
            push(I4, "e.len as i32")
        elif short == "Operand.GetValueData":
            length = st.pop() if name.endswith("(UInt32)") else None
            push(I4, f"e.get({st.pop()[1]}, {'Some(%s as u32)' % length[1] if length else 'None'}) as i32")
        elif short == "Operand.GetDataLen":
            assert st.pop() == ("operand", 0)
            push(I4, "e.len as i32")
        elif short == "Operand.get_AddrMode":
            push(I4, f"e.addr_mode[{st.pop()[1]}]")
        elif short == "Operand.SetRawData":
            length = st.pop() if name.endswith(",UInt32)") else None
            v, o = st.pop(), st.pop()
            self.emit(f"e.set({o[1]}, {v[1]} as u32, {'Some(%s as u32)' % length[1] if length else 'None'});")
        elif short == "EdiabasNet.get_IsMinVersion760":
            push(I4, "1")
        elif short == "EdiabasNet.RaiseError":
            v = st.pop()
            assert not inside
            self.emit(f"return Err(Exc::Raised({v[1]}));")
            return True
        elif short in ("EdiabasNet.SetError", "Register.GetArrayData"):
            self.emit("return Err(Exc::Unmodelled);")
            return True
        elif short.startswith("Flags."):
            assert not inside
            args = [st.pop()[1] for _ in name.split("(")[1].split(",")][::-1]
            assert st.pop() == ("flags",)
            self.emit(f"{snake(name)}(e, {', '.join(args)})?;")
        else:
            sys.exit(f"{self.name}: unknown method {name}")
        return False

    def text(self):
        params = "" if self.static else "".join(f", a{i + 1}: {LOCAL[t]}" for i, t in enumerate(self.params))
        slots = max((len(x) for x in self.entry.values()), default=0)
        out = [f"/// `{self.name}`", f"pub fn {snake(self.name)}(e: &mut Env{params}) -> Result<i32, Exc> {{", "    let mut pc = 0u32;"]
        out += [f"    let mut l{i}: {t} = 0;" for i, t in enumerate(self.locals) if t != "exc"]
        out += [f"    let mut s{i}: i64 = 0;" for i in range(slots)]
        if any(o in ("div", "rem") for _, o, _ in self.code):
            out.append("    let mut d: i32;")
        return "\n".join(out + self.out + ["    unreachable!()", "}", ""])


def main():
    text = open(sys.argv[1]).read()
    out = ["// Generated by il2rust.py from the IL of the compiled C#.  Do not edit.",
           "#![allow(unused_mut, unused_variables, unused_assignments, unused_parens, clippy::all)]", "use crate::model::{Env, Exc};", ""]
    enum = re.search(r"^enum RegisterType (.*)$", text, re.M)[1]
    for x in enum.split():
        n, v = x.split("=")
        out.append(f"pub const {re.sub(r'(?<!^)(?=[A-Z])', '_', n).upper()}: i32 = {v};")
    out.append("")
    for m in re.findall(r"^method .*?^end$", text, re.M | re.S):
        out.append(Method(m.split("\n")[:-1]).run())
    open(sys.argv[2], "w").write("\n".join(out))


if __name__ == "__main__":
    main()
