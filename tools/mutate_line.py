#!/usr/bin/env python3
"""Mutation check of the serial and adapter tests: do they notice small random changes of the Rust sources?

usage: mutate_line.py <seed> <number> <work dir> <reference dir>...

A reference dir is the work dir of a finished run of serial_test.py or adapter_test.py without
differences; its cases are run again with each mutant and compared with the recorded trace, results
and bytes of the original.  Prints the mutants that nobody notices.
"""
import os
import pickle
import random
import re
import shutil
import subprocess
import sys
import threading
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor

import adapter_test
import mutate
import serial_test

FILES = [f"crates/ediabas/src/iface/{f}.rs" for f in ("comm", "adapter", "elm", "line", "obd", "params", "vehicle", "worker")]


FAST = dict(os.environ, CARGO_PROFILE_RELEASE_OPT_LEVEL="1", CARGO_PROFILE_RELEASE_LTO="off", CARGO_PROFILE_RELEASE_CODEGEN_UNITS="16", CARGO_PROFILE_RELEASE_INCREMENTAL="true")


def main():
    seed, number, work = int(sys.argv[1]), int(sys.argv[2]), os.path.abspath(sys.argv[3])
    mutate.FILES = FILES
    # only mutants in code, not in the text of messages
    todo = random.Random(seed).sample([c for c in mutate.candidates()], number)
    os.makedirs(work, exist_ok=True)
    root = mutate.ROOT
    d = work + "/src"
    for f in ("crates", "proofs"):
        shutil.copytree(f"{root}/{f}", f"{d}/{f}", dirs_exist_ok=True)
    for f in ("Cargo.toml", "Cargo.lock"):
        shutil.copy(f"{root}/{f}", f"{d}/{f}")
    subprocess.run(["cargo", "build", "--release", "--bin", "ediabas-host"], cwd=d, capture_output=True, env=FAST, check=True)
    shutil.copy(f"{d}/target/release/ediabas-host", f"{work}/m-1")
    mutants = [(-1, "CONTROL")]  # without a change: has to survive, otherwise the comparison is wrong
    for k, (f, n, a, b, new) in enumerate(todo):
        text = open(f"{root}/{f}").read()
        lines = text.split("\n")
        old = lines[n]
        lines[n] = old[:a] + new + old[b:]
        open(f"{d}/{f}", "w").write("\n".join(lines))
        p = subprocess.run(["cargo", "build", "--release", "--bin", "ediabas-host"], cwd=d, capture_output=True, env=FAST)
        if p.returncode == 0:
            shutil.copy(f"{d}/target/release/ediabas-host", f"{work}/m{k}")
            mutants.append((k, f"{f}:{n + 1}: {old.strip()}  ->  {lines[n].strip()}"))
        open(f"{d}/{f}", "w").write(text)
    print(f"{len(mutants) - 1} of {number} mutants compile", flush=True)
    refs = []
    for r in sys.argv[4:]:
        record = pickle.load(open(r + "/seen.pickle", "rb"))
        mod = serial_test if any("line" in seen[0] for seen in record.values()) else adapter_test
        for c in sorted(os.listdir(r + "/cs")):
            s, i = map(int, c[1:].split("_"))
            refs.append((mod, os.path.abspath(r), s, i))

    os.environ.setdefault("LIMIT", "45")  # for mutants that hang

    def reaches(mod, s, i, f):
        """The case uses this source file"""
        port = "serial" if mod is serial_test else mod.make_case(s, i)[0]
        return {"elm": port == "elm", "adapter": port in ("bt", "wifi"), "line": port == "serial", "comm": port != "elm"}.get(f, True)

    def noticed(m, text):
        """Runs cases until one differs three times from the recorded ones"""
        f = re.match(r".*/(\w+)\.rs", text)
        order = [x for x in refs if reaches(x[0], x[2], x[3], f and f[1])]
        random.Random(m).shuffle(order)
        for mod, r, s, i in order[: int(os.environ.get("CASES", 60))]:
            case = mod.make_case(s, i)
            with LOCKS[r, i]:  # the address of the adapter belongs to the case
                good = any(mod_run(mod, case, i, s, r, m) for _ in range(3))
                # a case that differs without a change as well says nothing
                if not good and m >= 0 and not any(mod_run(mod, case, i, s, r, -1) for _ in range(3)):
                    print(f"left out, varies: {mod.__name__} {s}/{i}", flush=True)
                    good = True
            if not good:
                return f"{mod.__name__} {s}/{i}"
        return None

    def mod_run(mod, case, i, s, r, m):
        o = mod.run_one(case, i, s, r, r + "/serial.prg", f"mut{m}", [f"{work}/m{m}", "run"])
        o = o[0] if isinstance(o, tuple) else o
        want = REF[r, i]
        return o in want

    REF, LOCKS = {}, defaultdict(threading.Lock)

    for r in sys.argv[4:]:
        for i, seen in pickle.load(open(r + "/seen.pickle", "rb")).items():
            REF[os.path.abspath(r), i] = seen
    refs = [x for x in refs if (x[1], x[3]) in REF]
    left = 0
    with ThreadPoolExecutor(int(os.environ.get("JOBS", 10))) as pool:
        for (k, text), r in zip(mutants, pool.map(lambda m: noticed(*m), mutants)):
            if k < 0:
                print("control: " + (f"WRONG, differs in {r}" if r else "no difference"), flush=True)
            elif r is None:
                left += 1
                print("SURVIVED", text, flush=True)
    print(f"{len(mutants) - 1 - left} of {len(mutants) - 1} mutants noticed")


if __name__ == "__main__":
    main()
