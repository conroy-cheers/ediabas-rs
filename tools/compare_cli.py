#!/usr/bin/env python3
"""Runs the original EdiabasTest and the Rust tool with the same command lines and compares output
file, standard output and exit code.

usage: compare_cli.py <seed> <cases> <work dir> <EdiabasTest.dll> <ediabastest> <upstream EdiabasLib dir>

Stack traces (lines starting with "   at ") are removed from the output of the original.
"""
import glob
import os
import random
import re
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor

import compare


def jobs_of(path):
    data = bytes(b ^ 0xF7 for b in open(path, "rb").read())
    raw = open(path, "rb").read()
    at = int.from_bytes(raw[0x88:0x8C], "little")
    n = int.from_bytes(raw[at:at + 4], "little")
    return [data[at + 4 + i * 0x44:at + 4 + i * 0x44 + 0x40].split(b"\0")[0].decode("latin1") for i in range(n)]


def case(r, sgbds, sims):
    sgbd = r.choice(sgbds)
    jobs = jobs_of(sgbd)
    args = []
    style = lambda short, name, v: r.choice([["-" + short, v], ["-" + short + v] if v[:1] not in "=:" else ["-" + short, v], ["--" + name + "=" + v], ["--" + name, v], ["/" + name + ":" + v]])
    if r.random() < 0.97:
        args += style("s", "sgbd", sgbd)
    names = []
    for _ in range(r.randrange(0, 5) if r.random() < 0.1 else r.randrange(1, 5)):
        job = r.choice(jobs) if r.random() < 0.9 else r.choice(["_JOBS", "_VERSIONINFO", "_TABLES", "FEHLT", "", "#x", "_ARGUMENTS#" + r.choice(jobs)])
        k = r.random()
        a = r.choice(["", "1", "0x12", "abc;def", "3.25;-7;0x1F", "|12345678", "|A3C2", "STAT;1;2", "ä€", "1;2;3;4;5"])
        if k < 0.5 and "#" not in job:
            job += "#" + a
            if r.random() < 0.4:
                job += "#" + r.choice(["", "JOB_STATUS", "job_status;VARIANTE", "A;A"])
                if r.random() < 0.4:
                    job += "#" + r.choice(["", "x", "|01"])
                    if r.random() < 0.3:
                        job += "#" + r.choice(sgbds)
        names.append(job)
        args += style("j", "job", job)
    if r.random() < 0.9:
        args += ["--ifh=" + r.choice(["STD:OBD", "STD:OBD", "EDIC", "ADS", "ENET", "RPLUS:ICOM_P:RemoteHost=127.0.0.1", "XXX"])] if r.random() < 0.8 else []
    # a simulation directory always, so that nothing touches a real device
    cfg = "Simulation=1;SimulationPath=" + r.choice(sims)
    if r.random() < 0.2:
        cfg += ";" + r.choice(["IgnitionSimulation=1", "Interface=ENET", "Interface=ADS", "RetryComm=0", "UbattHandling=1"])
    args += [r.choice(["--cfg=", "-cfg:", "/cfg="]) + cfg]
    for o, p in (("--store", .15), ("--compare", .2), ("-c", .1), ("--alltypes", .4), ("--continue", .5), ("--continue-", .05), ("--alltypes+", .05), ("--hidelastrespbyte", .3), ("-ca", .05), ("--unknown", .05), ("-p", 0)):
        if r.random() < p:
            args.append(o)
    if r.random() < 0.1:
        args += ["--port=" + r.choice(["COM3", "127.0.0.1"])]
    for _ in range(r.choice([0, 0, 1, 3])):
        args += style("f", "format", r.choice(["JOB_STATUS=20t", "VARIANTE=L", "variante=-12t", "JOB_STATUS=", "nothing", "SAETZE=5.2r", "saetze=X", "SAETZE=03d"]))
    if r.random() < 0.02:
        args.append(r.choice(["-s", "--job", "-ax"]))
    return args


def run(cmd, out, to_file):
    if os.path.exists(out):
        os.remove(out)
    p = subprocess.run(cmd + (["-o", out] if to_file else []), stdin=subprocess.DEVNULL, capture_output=True, timeout=60)
    text = open(out, "rb").read() if os.path.exists(out) else b""
    program = os.path.dirname(os.path.abspath(next(c for c in cmd if c.endswith((".dll", "ediabastest")))))
    clean = lambda b: re.sub(rb"\r?\n   at [^\n]*(?=\n|$)", b"", b.replace(b"\xef\xbb\xbf", b"").replace(program.encode(), b"<program>"))
    # errors without an EDIABAS code are compared by their kind, the original has several lines for one
    kinds = lambda b: "\n".join(compare.kind(l) for l in b.decode("latin-1").split("\n") if not compare.WRAPPER.match(l.rstrip("\r"))).encode()
    return kinds(clean(text)), kinds(clean(p.stdout)).replace(b"EdiabasTest", b"ediabastest"), p.returncode


def main():
    seed, count, work, oracle, port, up = int(sys.argv[1]), int(sys.argv[2]), os.path.abspath(sys.argv[3]), *sys.argv[4:7]
    os.makedirs(work, exist_ok=True)
    ecu = up + "/Test/Ecu/"
    sgbds = [os.path.abspath(p) for p in glob.glob(ecu + "*.prg") + glob.glob(ecu + "*.grp")]
    sims = [os.path.abspath(d) for d in glob.glob(up + "/../BmwDeepObd/Xml/*") + glob.glob(up + "/BmwDeepObd/Xml/*") if glob.glob(d + "/*.sim")] + [work]

    def one(i):
        r = random.Random(f"{seed}/{i}")
        args = case(r, sgbds, sims)
        to_file = r.random() < 0.8
        try:
            a, b = (run(c + args, f"{work}/{n}{i}.txt", to_file) for c, n in ((["dotnet", oracle], "c"), ([port], "r")))
        except subprocess.TimeoutExpired as e:
            return args, None, str(e.cmd[0])
        return args, a, b

    lines = bad = 0
    with ThreadPoolExecutor(3) as pool:
        for i, (args, a, b) in enumerate(pool.map(one, range(count))):
            if a is not None:
                lines += (a[0] + a[1]).count(b"\n")
            if a != b:
                bad += 1
                if bad <= 6:
                    print("DIFF", i, " ".join(repr(x) for x in args))
                    if a is None:
                        print("   timeout", b)
                        continue
                    for x, y in zip(a, b):
                        if x != y:
                            if isinstance(x, int):
                                print("   exit", x, y)
                                continue
                            x, y = x.split(b"\n"), y.split(b"\n")
                            k = next((k for k in range(min(len(x), len(y))) if x[k] != y[k]), min(len(x), len(y)))
                            print("   C#  ", x[k:k + 2], "\n   Rust", y[k:k + 2])
    print(f"seed {seed}: {count} command lines, {lines} output lines, {bad} differences")
    sys.exit(bad != 0)


if __name__ == "__main__":
    main()
