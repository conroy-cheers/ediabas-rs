#!/usr/bin/env python3
"""Runs job lists on the original C# library and on the Rust port and compares every line.

usage: compare.py <OracleHost.dll> <ediabas-host> <case file>

Differences that are ignored on purpose (docs/EQUIVALENCE.md): the sign and payload of NaN results,
and the wording of errors without an EDIABAS code.  For these the kind is compared, see `KINDS`.
"""
import os, re, subprocess, sys, time
from concurrent.futures import ThreadPoolExecutor

NAN = re.compile(r"F[7F]FF([0-9A-F]{13})$")


# kind of an error: text of the original, text of the port
KINDS = [
    ("operand type", r"Invalid (input )?(data )?type|Invalid (address )?mode|Unable to cast", "operand of the wrong type"),
    ("operand length", r"Invalid (data )?length", "operand of the wrong length"),
    ("missing", r"Object reference not set", "missing operand|Initialization has failed|No results of job"),
    (
        "range",
        r"Index was outside the bounds|(Source|Destination) array was not long|destinationIndex|^length \('|Index was out of range.*'index'",
        "access outside of a buffer|malformed telegram or communication parameters|Malformed telegram",
    ),
    ("too short", r"array starting from the specified index|Index was out of range.*'startIndex'", "data too short for a number"),
    ("digits", r"Rounding digits", "invalid number of digits"),
    ("register", r"GetRegister: Opcode out of range", "invalid register"),
    ("opcode", r"executeJob: Opcode out of range", "unknown opcode"),
    ("unsupported", r"Function not implemented", "unsupported instruction"),
    ("end of file", r"ReadAndDecryptBytes|ReadInt32|ReadAll\w+|GetJobList|Read(VersionInfos|Descriptions)|Unable to read file|^GetFileType$", "unexpected end of file"),
    ("same name", r"item with the same key", "duplicate name|occurs twice"),
    ("count", r"resulted in an overflow", "invalid number of entries"),
    ("table size", r"Array dimensions exceeded", "table too large"),
    ("time", r"Number must be either", "invalid waiting time"),
    ("no interface", r"No communication class", "no interface"),
    ("locked", r"Job is running", "setting is locked"),
    ("aborted", r"executeJob aborted", "Job aborted"),
    ("no file", r"File not found|Open SGBD failed", ": file not found"),
    ("no variant", r"No variant found", "No variant found"),
]
# the original hides every error in an inherited job behind this one, except in the trace
HIDDEN = re.compile(r"SGBD not found: |of base file '|Job aborted|executeJob aborted|base file not found")
WRAPPER = re.compile(r"(executeJob|executeVJob|executeIdentJob|ExecuteExitJob|executeInitJob|opAddrMode|Actual value was .*|OpMult mult failure.*)$")


def kind(text, hidden=True):
    """Kind of an error with its text"""
    if "Error occurred: EDIABAS_" in text:
        return "Error occurred: EDIABAS_" + text.split("Error occurred: EDIABAS_")[1][:8]
    if hidden and HIDDEN.search(text):
        return "aborted or in a base file"
    for name, theirs, ours in KINDS:
        if re.search(f"{theirs}|{ours}", text, re.M):
            return name
    return text


# there are no negative times in the port
NEGATIVE = re.compile(r"((?:UDS P2|P2Ext)=)-\d+")


def kinds(lines):
    """Lines of a trace with the kind of the errors.  The original writes several lines for one."""
    out = []
    error = None
    for l in lines:
        if error is not None:
            if WRAPPER.match(l) or any(re.search(k[1], l) for k in KINDS) and not re.match(r"[<>]| \(|executeJob\(|ResolveSgbdFile", l):
                error += "\n" + l
                continue
            out.append(head + kind(error, False))
            error = None
        m = re.match(r"((?:\w+ )*[Ee]xception: '?)(.*)", l)
        if m:
            head, error = m.groups()
        else:
            out.append(NEGATIVE.sub(r"\g<1>0", l))
    return out + ([head + kind(error, False)] if error is not None else [])


def normalise(line):
    m = re.match(r'((?:JOB|RESOLVE|CASE)-EX (?:False |True )?")(.*)"$', line)
    if m:
        return m.group(1) + kind(m.group(2).replace("\\u000D\\u000A", "\n").replace("\\u000A", "\n"))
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
