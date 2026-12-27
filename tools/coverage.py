#!/usr/bin/env python3
"""Opcode coverage of the traces written by `fuzz_vm.py ... trace`.

usage: coverage.py <work dir> <EdiabasNet.cs>

An opcode counts as completed if the original wrote its result line, as attempted if it only failed.
Some log messages are counted as well, because "no differences" means nothing for code that was not
reached (a generator that damages every simulation file looks perfect otherwise).
"""
import collections
import glob
import re
import sys


MESSAGES = """Rec sim SGBD|Rec sim interface|No simulation data|BMW FAST sim rec|BMW FAST simulation queue empty|KeyBytes sim
No KeyBytes simulation|EDIC UDS P2=|EDIC CAN:|EDIC W1-W5|EDIC Wake|EDIC transport unsupported|EDIC CommParameter ignored
Overriding UDS DTC|Overriding UDS ECU|Resp Raw): 0B 00|Resp Raw): 00 00 FF|Resp Raw): 05 03 00|Frequent not supported
No frequent send data|SetError: EDIABAS_IFH_0010|SetError: EDIABAS_IFH_0026|Concept not implemented|No timeout specified
executeJob base job|executeJob aborted|EDIABAS_BIP_0005|EDIABAS_BIP_0007|EDIABAS_BIP_0010""".replace("\n", "|").split("|")


def main():
    names = re.findall(r'new OpCode\(0x[0-9A-Fa-f]+, "([^"]+)"', open(sys.argv[2], encoding="utf-8-sig").read())
    count = {">": collections.Counter(), "<": collections.Counter()}
    seen = collections.Counter()
    for f in glob.glob(sys.argv[1] + "/s*/cs*/*.trc"):
        data = open(f, "rb").read()
        for m in MESSAGES:
            seen[m] += data.count(m.encode())
        for kind, name in re.findall(rb"^(?:[0-9.]+ [0-9:.]+ )?([<>])[0-9A-F]{8}: ([a-z0-9_]+)", data, re.M):
            count[kind.decode()][name.decode()] += 1
    done = [n for n in names if count["<"][n]]
    print(f"{len(done)} of {len(names)} opcodes completed")
    print("only failed:", " ".join(n for n in names if count[">"][n] and not count["<"][n]) or "-")
    print("never executed:", " ".join(n for n in names if not count[">"][n]) or "-")
    print("fewer than 20 times:", " ".join(f"{n}:{count['<'][n]}" for n in done if count["<"][n] < 20) or "-")
    print("messages:", ", ".join(f"{m!r} {seen[m]}" for m in sorted(MESSAGES, key=seen.get)))


if __name__ == "__main__":
    main()
