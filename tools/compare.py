#!/usr/bin/env python3
"""Runs job lists on the original C# library and on the Rust port and compares every line.

usage: compare.py <OracleHost.dll> <ediabas-host> <case file>

Differences that are ignored on purpose (docs/EQUIVALENCE.md): the text of exceptions thrown by the
.NET runtime itself, i.e. everything after the first line of a non-EDIABAS exception, and the sign
and payload of NaN results.
"""
import os, re, subprocess, sys, time
from concurrent.futures import ThreadPoolExecutor

NAN = re.compile(r"F[7F]FF([0-9A-F]{13})$")


def normalise(line):
    m = re.match(r'((?:JOB|RESOLVE|CASE)-EX (?:False )?")(.*)"$', line)
    if m:
        return m.group(1) + m.group(2).split("\\u000D\\u000A")[0]
    m = NAN.search(line)
    if line.startswith("R ") and m and int(m.group(1), 16):
        return line[: m.start()] + "FNAN"
    return line


TIMEOUT = float(os.environ.get("COMPARE_TIMEOUT", "50"))


def run(cmd, data):
    """Output lines, exit code and stderr; a process that takes too long is killed (code -9)."""
    p = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        out, err = p.communicate(data, timeout=TIMEOUT)
    except subprocess.TimeoutExpired:
        p.kill()
        out, err = p.communicate()
    return out.decode("utf-8", "replace").splitlines(), p.returncode, err.decode("utf-8", "replace")


def split(lines):
    cases, cur = {}, None
    for l in lines:
        if l.startswith("CASE "):
            cur = cases.setdefault(l[5:], [])
        if cur is not None:
            cur.append(normalise(l))
    return cases


def compare_chunk(oracle, rust, data):
    t = time.time()
    a, ra, ea = run(["dotnet", oracle, "run"], data)
    t1 = time.time()
    b, rb, eb = run([rust, "run"], data)
    t2 = time.time()
    notes = []
    for who, code, err in (("C#", ra, ea), ("Rust", rb, eb)):
        if code:
            notes.append(f"{who} exit code {code} {err[-600:]}")
    return split(a), split(b), notes, t1 - t, t2 - t1


def compare(oracle, rust, data, limit=40, jobs=os.cpu_count() or 1):
    """Compares all cases, spread over `jobs` processes.  Returns (cases, lines, differing names)."""
    lines = [l for l in data.splitlines() if l]
    size = max(1, min(40, len(lines) // jobs + 1))
    chunks = [b"\n".join(lines[i : i + size]) + b"\n" for i in range(0, len(lines), size)]
    bad, count, total, times = [], 0, 0, [0.0, 0.0]
    with ThreadPoolExecutor(jobs) as pool:
        for ca, cb, notes, ta, tb in pool.map(lambda c: compare_chunk(oracle, rust, c), chunks):
            times[0] += ta
            times[1] += tb
            for n in notes:
                print(n, "after case", list(ca)[-1:], list(cb)[-1:])
            count += len(ca)
            for name in dict.fromkeys(list(ca) + list(cb)):
                x, y = ca.get(name, []), cb.get(name, [])
                total += len(x)
                if x == y:
                    continue
                bad.append(name)
                if len(bad) <= limit:
                    i = next((i for i, (p, q) in enumerate(zip(x, y)) if p != q), min(len(x), len(y)))
                    job = next((l for l in reversed(x[: i + 1]) if l.startswith("JOB ")), "")
                    print(f"DIFF {name} line {i} {job}\n  C#   {x[i:i+3]}\n  Rust {y[i:i+3]}")
    print(f"process time C# {times[0]:.1f} s, Rust {times[1]:.1f} s")
    if count != len(lines):
        print(f"only {count} of {len(lines)} cases were executed")
        bad.append("<incomplete>")
    return count, total, bad


if __name__ == "__main__":
    data = open(sys.argv[3], "rb").read()
    n, lines, bad = compare(sys.argv[1], sys.argv[2], data)
    print(f"{n} cases, {lines} lines compared, {len(bad)} cases differ")
    sys.exit(bool(bad))
