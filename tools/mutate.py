#!/usr/bin/env python3
"""Mutation check of the fuzzer: does it notice small random changes of the Rust sources?

usage: mutate.py <seed> <number> <work dir> <OracleHost.dll> [file name filter]

Each mutant is built in a copy of the workspace and compared with the original by `fuzz_vm.py`
(trace mode, then more seeds without trace), then by `fuzz_sim.py` and `fuzz_num.py`.  Survivors are printed for inspection: they are either
equivalent changes or gaps of the fuzzer.
"""
import os
import random
import re
import shutil
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FILES = ["crates/ediabas-kernel/src/lib.rs"] + ["crates/ediabas/src/" + f for f in ("ops.rs", "vm.rs", "format.rs", "program.rs", "traps.rs", "config.rs", "simfile.rs", "ini.rs", "ediabas.rs", "iface/obd.rs", "iface/params.rs", "iface/mod.rs")]
RULES = [
    (r" < ", " <= "), (r" <= ", " < "), (r" > ", " >= "), (r" >= ", " > "), (r" == ", " != "), (r" != ", " == "),
    (r" \+ ", " - "), (r" - ", " + "), (r" && ", " || "), (r" \|\| ", " && "), (r"\btrue\b", "false"), (r"\bfalse\b", "true"),
    (r"wrapping_add", "wrapping_sub"), (r"wrapping_sub", "wrapping_add"), (r" & ", " | "), (r" \| ", " & "),
    (r"\b1\b", "2"), (r"\b0\b", "1"), (r"\b2\b", "1"), (r"\b4\b", "3"), (r"\bas i16\b", "as u16"), (r"\bas i8\b", "as u8"),
]


def candidates():
    out = []
    for f in FILES:
        text = open(f"{ROOT}/{f}").read().split("#[cfg(test)]")[0]
        for n, line in enumerate(text.split("\n")):
            code = line.split("//")[0]
            if re.match(r"\s*(#|use |pub use|mod )", code) or "=>" in code and '"' in code:
                continue
            for a, b in RULES:
                for m in re.finditer(a, code):
                    out.append((f, n, m.start(), m.end(), b))
    return out


def main():
    seed, number, work, oracle = int(sys.argv[1]), int(sys.argv[2]), os.path.abspath(sys.argv[3]), sys.argv[4]
    todo = random.Random(seed).sample([c for c in candidates() if (sys.argv[5:] or [""])[0] in c[0]], number)
    workers = 2
    for w in range(workers):
        os.makedirs(f"{work}/w{w}", exist_ok=True)
        for f in ("crates", "proofs"):
            shutil.copytree(f"{ROOT}/{f}", f"{work}/w{w}/{f}", dirs_exist_ok=True)
        for f in ("Cargo.toml", "Cargo.lock"):
            shutil.copy(f"{ROOT}/{f}", f"{work}/w{w}/{f}")

    def run(w):
        result = []
        d = f"{work}/w{w}"
        for f, n, a, b, new in todo[w::workers]:
            path = f"{d}/{f}"
            text = open(f"{ROOT}/{f}").read()
            lines = text.split("\n")
            old = lines[n]
            lines[n] = old[:a] + new + old[b:]
            open(path, "w").write("\n".join(lines))
            state = "invalid"
            if not subprocess.run(["cargo", "build", "--release", "-q"], cwd=d, capture_output=True).returncode:
                state = "SURVIVED"
                for tool, *args in (["vm", "1", "80", f"{work}/t{w}", "trace"], ["vm", "100000", "240", f"{work}/n{w}"],
                                    ["sim", "1", "3000", f"{work}/s{w}"], ["num", "1", "100000"]):
                    env = dict(os.environ, COMPARE_TIMEOUT="15")
                    cmd = [sys.executable, f"{ROOT}/tools/fuzz_{tool}.py", *args[:3], oracle, d + "/target/release/ediabas-host", *args[3:]]
                    try:
                        found = subprocess.run(cmd, env=env, capture_output=True, timeout=120).returncode != 0
                    except subprocess.TimeoutExpired:
                        found = True
                    if found:
                        state = f"found ({tool}{' trace' if len(args) > 3 else ''})"
                        break
            open(path, "w").write(text)
            print(f"{state:16} {f}:{n + 1}: {old.strip()}  ==>  {lines[n].strip()}", flush=True)
            result.append(state)
        return result

    with ThreadPoolExecutor(workers) as pool:
        states = sum(pool.map(run, range(workers)), [])
    valid = [s for s in states if s != "invalid"]
    print(f"{len(valid)} mutants, {valid.count('SURVIVED')} survived")


if __name__ == "__main__":
    main()
