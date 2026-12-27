#!/usr/bin/env python3
"""Writes the SGBD and the simulation used by `cargo test` (crates/ediabas/tests/data).

usage: make_fixture.py <directory>
"""
import os
import random
import struct
import sys

import fuzz_vm


def main():
    work = os.path.abspath(sys.argv[1])
    p = fuzz_vm.Prg(random.Random(1), "fixture", work)
    p.tables = []
    S, F = (lambda i: (1, bytes([i]))), (lambda i: (1, bytes([i])))
    byte, word, long = (lambda v: (5, bytes([v]))), (lambda v: (6, struct.pack("<H", v))), (lambda v: (7, struct.pack("<I", v)))
    jobs = []

    def job(name, *steps):
        j = fuzz_vm.Job(random.Random(1), p)
        for s in steps:
            j.emit(s[0], *[j.immstr(o) if isinstance(o, bytes) else o for o in s[1:]])
        j.emit("eoj")
        jobs.append((name, bytes(j.code)))

    arg = ("pary", S(0x1C))
    job("INITIALISIERUNG", ("ergw", b"DONE\0", word(1)))
    job("VALUES", ("ergb", b"BYTE\0", byte(200)), ("ergc", b"CHAR\0", byte(0xFE)), ("ergd", b"DWORD\0", long(0xFFFFFFFF)),
        ("ergl", b"LONG\0", long(0xFFFFFFFF)), ("a2flt", F(0x24), b"1.5\0"), ("ergr", b"REAL\0", F(0x24)), ("ergs", b"TEXT\0", b"\xe4bc\0"))
    job("ECHO", arg, ("ergy", b"DATA\0", S(0x1C)))
    job("SETS", ("ergb", b"N\0", byte(1)), ("enewset",), ("ergb", b"N\0", byte(2)), ("ergb", b"LAST\0", byte(1)))
    # one result only if it is requested: `etag` skips the next instruction (2 bytes, name, value)
    skip = lambda name: ("etag", long(2 + 2 + len(name) + 1), name)
    job("WANTED", skip(b"A\0"), ("ergb", b"A\0", byte(1)), skip(b"B\0"), ("ergb", b"B\0", byte(2)))
    concept = struct.pack("<7I", 0x10F, 115200, 300, 0, 20, 2, 200)  # BMW-FAST
    job("SEND", arg, ("xconnect",), ("xsetpar", concept), ("xsend", S(0x1D), S(0x1C)), ("ergy", b"ANSWER\0", S(0x1D)))
    fuzz_vm.write(work + "/fixture.prg", p.pack(jobs, 64))
    with open(work + "/fixture.sim", "w", newline="\r\n") as f:
        f.write("[REQUEST]\nA=83,12,F1,22,10,00\n[RESPONSE]\nA=84,F1,12,62,10,00,2A,00+$00\n")


if __name__ == "__main__":
    main()
