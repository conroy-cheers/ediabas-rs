#!/usr/bin/env python3
"""Compares EdSimFile (simulation files) of the original and the port directly.

usage: fuzz_sim.py <seed> <files> <work dir> <OracleHost.dll> <ediabas-host>
"""
import collections
import os
import random
import subprocess
import sys

import compare

OPS = "|&^+-*/"


def byte(r):
    return r.choice([0, 1, 2, 0x12, 0xF1, 0xFF, 0x80, r.getrandbits(8)])


def item(r, request, n):
    b = "%02X" % byte(r)
    if request and r.random() < 0.25:
        b = r.choice(["X" + b[1], b[0] + "X", "XX", "xx"])
    k = r.random()
    if k < 0.55:
        return b
    op = r.choice(OPS)
    if k < 0.75:
        return b + op + r.choice(["%02X" % byte(r), "%X" % r.randrange(16)])
    if k < 0.88:
        return b + op + "[%s]" % r.choice(["%X" % r.randrange(n + 2), "%02X" % r.randrange(n + 2)])
    if k < 0.93:
        return b + op + "#" + r.choice("0012")
    if k < 0.985:
        return b + r.choice("^^++" + OPS) + "$" + r.choice(["0", "0", "1", "2", "3", "7F"])
    return r.choice(["1", "G1", b + op, b + "%11", b + op + "[1", b + op + "100", b + op + "$", b + op + "#", " " + b + " ", ""])


def generate(r):
    lines, asked = [], []
    if r.random() < 0.5:
        lines.append("[POWERSUPPLY]")
        lines += [f"{k}={r.choice(['12500', '-3', '0', 'abc', '', ' 7 ', '0x10', '99999999999'])}" for k in
                  r.sample(["UBatt", "UBATTCURRENT", "UBattHistory", "Other"], 2)]
        lines.append("[Ignition]")
        lines += [f"{k}={r.choice(['0', '11000', '-1', '5.5'])}" for k in r.sample(["Ignition", "IGNITIONCURRENT", "IgnitionHistory"], 2)]
    for prefix in r.sample(["", "12.", "F1.", "0112.", "zz.", "."], r.choice([1, 2, 3])):
        req, res = [], []
        base = None
        for k in range(r.randrange(1, 7)):
            n = r.randrange(1, 7)
            q = [item(r, True, n) for _ in range(n)] if r.random() < 0.7 else ["%02X" % byte(r) for _ in range(n)]
            if base and r.random() < 0.3:
                q = base
            base = q
            asked.append(q)
            tail = [".."] if r.random() < 0.2 else []
            req.append(f"K{k}=" + ",".join(q + tail))
            m = r.randrange(0, 9)
            a = ",".join(item(r, False, n) for _ in range(m)) or r.choice(["_", "_", "", "00"])
            if r.random() < 0.985:
                res.append(f"{r.choice('Kk')}{k}={a}")
        lines += [f"[{prefix}{r.choice(['REQUEST', 'Request'])}]"] + req + [f"[{prefix}RESPONSE]"] + res
        if r.random() < 0.7:
            lines += [f"[{prefix}KEYBYTES]"] + [f"B{k}=" + ",".join(item(r, True, 3) for _ in range(r.randrange(1, 5))) for k in range(r.randrange(1, 4))]
    return lines, asked


def request(r, pattern, ecu):
    out = []
    for p in pattern:
        t = p.strip().upper()[:2]
        try:
            v = int("".join(r.choice("0123456789ABCDEF") if c == "X" else c for c in t), 16)
        except ValueError:
            v = 0
        out.append(v)
    if r.random() < 0.15 and out:
        out[r.randrange(len(out))] = byte(r)
    if r.random() < 0.15:
        out += [byte(r) for _ in range(r.randrange(1, 4))]
    if r.random() < 0.05:
        out = out[:-1]
    return bytes(out)


def main():
    seed, count, work, oracle, port = int(sys.argv[1]), int(sys.argv[2]), os.path.abspath(sys.argv[3]), *sys.argv[4:6]
    os.makedirs(work, exist_ok=True)
    script = []
    for i in range(count):
        r = random.Random(f"{seed}/{i}")
        lines, asked = generate(r)
        path = f"{work}/{seed}_{i}.sim"
        open(path, "w", newline="").write("\r\n".join(lines) + "\r\n")
        script.append(f"file\t{path}")
        addr = lambda: r.choice(["-", "-", "18", "241", "274", "0"]) + "\t" + r.choice(["-", "-", "-", "18", "0"])
        for _ in range(30):
            script.append(f"req\t{request(r, r.choice(asked), None).hex()}\t{addr()}")
        for _ in range(4):
            script.append(f"key\t{addr()}")
    data = "\n".join(script) + "\n"
    out = [subprocess.run(c + ["sim"], input=data, capture_output=True, text=True).stdout.split("\n") for c in (["dotnet", oracle], [port])]
    out = [["EX " + compare.kind(a[3:]) if a.startswith("EX ") else a for a in o] for o in out]
    diff = [i for i in range(len(script)) if out[0][i:i + 1] != out[1][i:i + 1]]
    for i in diff[:8]:
        f = max(k for k in range(i + 1) if script[k].startswith("file"))
        print("DIFF", script[f], script[i], "\n  C#  ", out[0][i:i + 1], "\n  Rust", out[1][i:i + 1])
    kinds = collections.Counter("file " + a.split()[0] if q.startswith("file") else q[:3] + " " + (a[:8] if a[:2] in ("nu", "EX") else "data")
                                for q, a in zip(script, out[0]))
    print(f"seed {seed}: {len(script)} questions, {len(diff)} differences;", dict(kinds))
    sys.exit(bool(diff))


if __name__ == "__main__":
    main()
