#!/usr/bin/env python3
"""Which trace messages of the serial code have been written by the C# side in the tests?

usage: serial_coverage.py <work dir>... (as given to serial_test.py or adapter_test.py)
"""
import collections
import glob
import os
import re
import sys

src = os.path.join(os.path.dirname(os.path.abspath(__file__)), "../crates/ediabas/src/iface")
messages = {}
for f in ("comm", "obd", "params", "vehicle", "line", "adapter", "elm"):
    text = open(f"{src}/{f}.rs").read()
    for m in re.finditer(r'"((?:[^"\\]|\\.)*)"', text):
        s = m[1]
        before = text[max(0, m.start() - 160) : m.start()]
        if len(s) < 6 or not re.search(r"(log|ifh|line|trace|string|format)\w*!?\((?:[^;]*)$", before) or not re.search(r"[A-Za-z]{3}", s) or s[0] == ".":
            continue
        parts = [re.escape(p) for p in re.split(r"\{[^}]*\}", s.replace('\\"', '"').replace("'{", "{").replace("}'", "}"))]
        messages.setdefault((f, s), re.compile(".*?".join(parts)))
count = collections.Counter()
for d in sys.argv[1:]:
    for t in glob.glob(d + "/cs/*/ifh.trc"):
        text = "\n".join(l for l in open(t, encoding="utf-8-sig", errors="replace").read().splitlines() if l[:1] not in "<>")
        for k, r in messages.items():
            count[k] += bool(r.search(text))
for f in ("comm", "obd", "params", "vehicle", "line", "adapter", "elm"):
    keys = [k for k in messages if k[0] == f]
    print(f"{f}: {sum(count[k] > 0 for k in keys)} of {len(keys)} messages")
    for k in keys:
        if not count[k]:
            print("   never:", k[1][:110])
