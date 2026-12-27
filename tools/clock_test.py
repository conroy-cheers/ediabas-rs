#!/usr/bin/env python3
"""Compares the opcodes `date`, `time` and `ticks`, which read the clock.

usage: clock_test.py <work dir> <OracleHost.dll> <ediabas-host>

Both programs start at the same moment; `ticks` (local time in milliseconds) may differ by
the start-up time, `date` and `time` have to agree in one of a few attempts.
"""
import os
import random
import re
import sys
from concurrent.futures import ThreadPoolExecutor

import compare
import fuzz_vm


def main():
    work, oracle, rust = os.path.abspath(sys.argv[1]), sys.argv[2], sys.argv[3]
    os.makedirs(work, exist_ok=True)
    p = fuzz_vm.Prg(random.Random(1), "clock", work)
    p.requests = []
    j = fuzz_vm.Job(random.Random(1), p)
    j.emit("date", (1, b"\x1c"))
    j.emit("time", (1, b"\x1d"))
    j.emit("ticks", (4, b"\x18"))
    j.emit("ergy", j.immstr(b"D\0"), (1, b"\x1c"))
    j.emit("ergy", j.immstr(b"T\0"), (1, b"\x1d"))
    j.emit("ergd", j.immstr(b"N\0"), (4, b"\x18"))
    j.emit("eoj")
    init = fuzz_vm.Job(random.Random(1), p)
    init.emit("ergw", init.immstr(b"DONE\0"), (6, b"\1\0"))
    init.emit("eoj")
    fuzz_vm.write(work + "/clock.prg", p.pack([("INITIALISIERUNG", bytes(init.code)), ("CLOCK", bytes(j.code))], 64))
    line = fuzz_vm.line(["c", "", "STD:OBD", "1000", "0", work + "/clock.prg", "CLOCK"])
    for _ in range(5):
        with ThreadPoolExecutor(2) as pool:
            run = list(pool.map(lambda c: compare.run(c + ["run"], line), (["dotnet", oracle], [rust])))
        out = ["\n".join(r[0]) for r in run]
        found = [dict(re.findall(r'^R 1 "(\w)" "\w" \w+ (\S+)$', o, re.M)) for o in out]
        print(found if any(found) else out[1][:600])
        a, b = found
        if a and a["D"] == b["D"] and a["T"] == b["T"] and abs(int(a["N"][1:]) - int(b["N"][1:])) < 2000:
            print("0 differences")
            return
    sys.exit("different")


if __name__ == "__main__":
    main()
