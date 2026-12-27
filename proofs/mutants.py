#!/usr/bin/env python3
"""Do the proofs notice errors?  Applies single changes to a copy of the kernel, every one must fail.

usage: mutants.py <work dir> [part/parts]
"""
import os
import shutil
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MUTANTS = [  # harness, original text, changed text
    ("adds", "1 => 0x1_00,", "1 => 0x1_01,"),
    ("addc", "v1.wrapping_add(1)", "v1.saturating_add(1)"),
    ("subb", "self.set_overflow(v0, v1.wrapping_neg(), wide as u32, len)?;", "self.set_overflow(v0, !v1, wide as u32, len)?;"),
    ("comp", "if op != AluOp::Comp {", "if op != AluOp::Subc {"),
    ("lsl", "flags.carry = s <= bits && value & 1u32.wrapping_shl(len", "flags.carry = s < bits && value & 1u32.wrapping_shl(len"),
    ("lsr", "if s >= bits {\n        0\n    } else {\n        value.wrapping_shr(s)", "if s > bits {\n        0\n    } else {\n        value.wrapping_shr(s)"),
    ("asr", "let probe = if s > bits {\n        sign", "let probe = if s > bits {\n        0"),
    ("divs", "a.checked_rem(b)? as u32", "a.wrapping_rem_euclid(b) as u32"),
    ("mult_16", "2 => (v1 as i16 as i32, v2 as i16 as i32),", "2 => (v1 as u16 as i32, v2 as i16 as i32),"),
    ("conditional_jumps", "Cond::Ge => f.zero || f.sign == f.overflow", "Cond::Ge => f.sign == f.overflow"),
    ("trap_jumps", "None if is_jnt => trap_bit >= TRAP_ANY,", "None if is_jnt => trap_bit >= 0,"),
    ("registers", "IntReg::L(i) => (i & 7) as usize * 4,", "IntReg::L(i) => (i & 3) as usize * 4,"),
]


def main():
    work = os.path.abspath(sys.argv[1])
    part, parts = map(int, (sys.argv[2] if len(sys.argv) > 2 else "0/1").split("/"))
    bad = 0
    for i, (harness, old, new) in enumerate(MUTANTS):
        if i % parts != part:
            continue
        d = f"{work}/m{part}"
        shutil.rmtree(d + "/src", ignore_errors=True)
        shutil.copytree(ROOT, d + "/src", ignore=shutil.ignore_patterns("target", "obj", "bin", "oracle", "tests"))
        f = d + "/src/crates/ediabas-kernel/src/lib.rs"
        s = open(f).read()
        assert s.count(old) == 1, old
        open(f, "w").write(s.replace(old, new))
        p = subprocess.run(["cargo", "kani", "--exact", "--harness", "proofs::" + harness, "--target-dir", d + "/target"],
                           cwd=d + "/src/proofs", capture_output=True, text=True)
        found = "VERIFICATION:- FAILED" in p.stdout
        bad += not found
        print(f"{'found   ' if found else 'NOT FOUND'} {harness}: {new}", flush=True)
    sys.exit(bad != 0)


if __name__ == "__main__":
    main()
