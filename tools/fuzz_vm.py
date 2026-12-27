#!/usr/bin/env python3
"""Differential fuzzing of the interpreter with generated SGBDs.

usage: fuzz_vm.py <seed> <files> <work dir> <OracleHost.dll> <ediabas-host> [trace]

Every generated file contains jobs made of random instructions, tables, descriptions, a base file and
simulation files.  All registers and flags are emitted as results at several points of each job.
With `trace` the complete instruction trace written by both implementations is compared as well.
"""
import glob, os, random, re, struct, subprocess, sys
from concurrent.futures import ThreadPoolExecutor

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import compare

SRC = open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "../crates/ediabas/src/ops.rs")).read()
M = SRC[SRC.index("const MNEMONICS"):]
M = M[M.index("= [") + 2 : M.index("];")]
NAMES = re.findall(r'"\*?([^"]+)"', M)
OP = {n: i for i, n in enumerate(NAMES)}
NEAR = {i for i, n in enumerate(re.findall(r'"([^"]+)"', M)) if n[0] == "*"}

# operand kinds: I int register, V int value, S string register, T string source, F float register,
# N name, H file handle, E editable index, - none, * anything
SPEC = """
move IV move IV move ST move ST move IT move EV move ET clear I clear S clear F comp IV subb IV adds IV mult IV mult II divs IV
divs II and IV or IV xor IV not I asr IW lsl IW lsr IW asl IW nop -- push V pop I popf -- pushf -- atsp IW
scmp ST scat ST scat ST scut SW slen IT spaste ET serase EV ergb NV ergw NV ergd NV ergi NV ergr NF ergs NT ergy NT
ergc NV ergl NV ergsysi NV enewset -- a2flt FT a2fix IT fix2flt FV fix2hex SV fix2dez SV ufix2dez SV flt2a SF flt2fix IF
fadd FF fsub FF fmul FF fdiv FF fcomp FF setflt W addc IV subc IV clrc -- setc -- clrv -- test IV gettmr I settmr V
sett V clrt -- swap X setspc TW srevrs S stoken ST stoken ST parb IW parw IW parl IW pars SW parr FW pary S parn I
fopen IP fclose H fread IH freadln SH fseek HW fseekln HW ftell IH ftellln IH
tabset U tabset U tabsetex UB tabseek CT tabseek CK tabseeku CV tabget SC tabget SC tabline W tabcols I tabrows I
strcat ST strcmp TT strcmp ST strlen IT hex2y ST a2y ST a2y ST y2bcd ST y2hex ST
shmset NT shmget SN cfgig IG cfgsg SG cfgis GV ssize I flt2y4 EF flt2y8 EF y42flt FT y82flt FT
iupdate T irange V iincpos W plink T plinkv TV ppush V ppop I ppushflt F ppopflt F ppushy T ppopy S pjtsr T
eerr -- break -- generr V wait 0 waitex 0 eoj -- eoj T
xconnect -- xhangup -- xsetpar Q xsetpar Q xawlen A xawlen A xsend SR xsend SR xsend SR xsendf R xrequf S xstopf --
xkeyb S xstate S xboot -- xreset -- xtype S xvers I xbatt I xignit I xloopt I xprog V xraw SR xsetport TV xgetport IV
xsireset V xreps V
jump J jc J jae J jz J jnz J jv J jnv J jmi J jpl J jg J jge J jl J jle J ja J jbe J jt JV jt J jnt JV jnt J etag JN
""".split()
SPEC = [(SPEC[i], SPEC[i + 1]) for i in range(0, len(SPEC), 2)]
IFACE = {n for n in NAMES if n.startswith("x") and n != "xor"}
FATAL = {"eerr", "break", "generr", "eoj"}
TEXTS = ["", "0", "1", "12", "-7", "0x1F", "0y1011", "255", "256", "65536", "4294967295", "4294967296", "-2147483649", "1.5",
         "-0.001", "1e10", "1E-5", "3,14", "abc", "ABC", "aBc", " 42 ", "12 34 56", "A0;B1,C2;;D", "12xyz", "0102AB", "0102A",
         "1;2;3", "a b c", "ä", "ÄÖÜß", "ÿ€", "NAME", "WERT", "KEY", "default", "--", "9999999999999999999", ".5", "5.", "+3", "nan",
         "0x", "0xFFFFFFFF", "0x100000000", "- 5", "1 000", "\t9", "inf", "1.7976931348623157E308", "4.9E-324", "0.1", "123456.789"]
NAMELIST = ["A", "a", "RES1", "Res1", "X_Y", "STAT_WERT", "!INITIALISIERUNG", "UBATTCURRENT", "VARIANTE", "DONE", "ä", ""]
CONFIGS = ["CompatMode", "UbattHandling", "MyValue", "myvalue", "Simulation", "BipEcuFile", "Missing", "EdiabasVersion", "RetryComm",
           "Interface", "IfhVersion", "SystemResults", "EdiabasIniPath", "simulationpath", "FZ0_CompatMode"]
COLS = ["KEY", "key", "NAME", "WERT", "NOPE", "", "C\xe4"]


def xor(b):
    return bytes(x ^ 0xF7 for x in b)


class Job:
    def __init__(self, r, prg):
        self.r, self.prg = r, prg
        self.wild = r.random() < 0.2
        self.code, self.starts, self.jumps = bytearray(), [], []

    def ireg(self, size=None):
        r = self.r
        size = size or r.choice([1, 1, 2, 4, 4])
        n = 6 if not self.wild else 16
        if size == 1:
            return r.randrange(n) + r.choice([0, 0, 0x80])
        if size == 2:
            return 0x10 + r.randrange(min(n, 8)) + r.choice([0, 0, 0x80])
        return 0x18 + r.randrange(4) + r.choice([0, 0, 0x80])

    def sreg(self):
        return self.r.choice([0x1C, 0x1D, 0x1E, 0x1F, 0x20, 0x2C, 0x33])

    def freg(self):
        return self.r.choice([0x24, 0x25, 0x26, 0x2B])

    def intop(self):
        c = self.ireg()
        return (2 if c & 0x7F < 0x10 else 3 if c & 0x7F < 0x18 else 4), bytes([c])

    def imm(self, small=False):
        r = self.r
        if small:
            v = r.choice([0, 1, 1, 2, 2, 3, 4, 5, 7, 8, 9, 15, 16, 31, 32, 33, 63, 64, 255])
        else:
            v = r.choice([0, 1, 2, 0x7F, 0x80, 0xFF, 0x7FFF, 0x8000, 0xFFFF, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFF,
                          r.getrandbits(8), r.getrandbits(16), r.getrandbits(32)])
        size = r.choice([n for n in (1, 2, 4) if v < 1 << 8 * n] + [1])
        return {1: 5, 2: 6, 4: 7}[size], (v & (1 << 8 * size) - 1).to_bytes(size, "little")

    def text(self):
        r = self.r
        c = r.random()
        if c < 0.75:
            b = r.choice(TEXTS).encode("cp1252")
        elif c < 0.85:
            b = r.choice(self.prg.words).encode("cp1252")
        else:
            b = bytes(r.getrandbits(8) for _ in range(r.randrange(12)))
        if r.random() < 0.05:
            b *= r.randrange(1, 30)
        return b if r.random() < 0.15 else b + b"\0"

    def immstr(self, b):
        return 8, struct.pack("<H", len(b)) + b

    def index(self, source):
        """indexed string operand"""
        r = self.r
        m = r.choice([9, 9, 10, 11, 12, 12, 13, 14, 15])
        i16 = lambda: struct.pack("<H", r.choice([0, 1, 2, 3, 4, 5, 8, 20, 63, 64, 100, r.getrandbits(16)] if source else [0, 1, 2, 3, 5, 8, 40, 63, 64, 1000]))
        s, x, y = bytes([self.sreg()]), bytes([self.ireg()]), bytes([self.ireg()])
        return m, {9: s + i16(), 10: s + x, 11: s + x + i16(), 12: s + i16() + i16(), 13: s + i16() + x, 14: s + x + i16(), 15: s + x + y}[m]

    def name(self, l):
        b = self.r.choice(l).encode("cp1252")
        return self.immstr(b + b"\0")

    def operand(self, k):
        r = self.r
        if self.wild and k not in "0J" and r.random() < 0.12:
            k = r.choice("IVSTFWE-")
        if k == "-":
            return 0, b""
        if k == "0":
            return 5, b"\0"
        if k == "I":
            return self.intop()
        if k == "V":
            c = r.random()
            return self.intop() if c < 0.5 else self.index(True) if c < 0.6 else self.imm()
        if k == "W":
            return self.intop() if r.random() < 0.2 else self.imm(True)
        if k == "S":
            return 1, bytes([self.sreg()])
        if k == "F":
            return 1, bytes([self.freg()])
        if k in "TK":
            c = r.random()
            if k == "K":
                return self.name(self.prg.words)
            return self.immstr(self.text()) if c < 0.5 else (1, bytes([self.sreg()])) if c < 0.8 else self.index(True)
        if k == "E":
            return (1, bytes([self.sreg()])) if r.random() < 0.05 else self.index(False)
        if k == "X":
            return 12, bytes([self.sreg()]) + struct.pack("<HH", r.choice([0, 1, 2, 5, 60]), r.choice([0, 1, 2, 3, 4, 8, 70]))
        if k == "H":
            return 5, bytes([r.choice([0, 0, 0, 1, 1, 2, 4, 5, 255])])
        lists = {"N": NAMELIST, "G": CONFIGS, "C": COLS, "U": self.prg.tabnames, "P": self.prg.files, "B": self.prg.tabfiles}
        if k in lists:
            return self.name(lists[k]) if r.random() < 0.9 else (1, bytes([self.sreg()]))
        if k == "J":
            return 7, None
        if k == "Q":
            return self.immstr(self.comm_parameter())
        if k == "A":
            v = [r.choice([0, 0, 1, 5, -1, -2, 52, 0x82, 0x91, 2, 4, 1000, -5]) for _ in range(r.choice([1, 2, 2, 2, 3]))]
            return self.immstr(struct.pack(f"<{len(v)}h", *v) + (b"x" if r.random() < 0.05 else b""))
        if k == "R" and r.random() < 0.2:
            return self.immstr(r.choice([b"\xf1\x07", b"\x2e\0", b"\x24\0\x80", b"\x24\0", b"\x3e", b"\x19\x02\x0c", b""]))
        if k == "R":
            return self.immstr(self.prg.request()) if r.random() < 0.85 else (1, bytes([self.sreg()]))
        raise KeyError(k)

    def edic_session(self):
        """Parameters and commands that select one of the protocols of an EDIC"""
        r = self.r
        protocol, commands, length = r.choice([(0x81, [1, 2], 89), (0xA4, [4], 74), (0xA5, [4], 74), (0xAA, [0x91], 100), (0x55, [1], 74)])
        size = r.choice([1, 2])  # 4 byte values cannot select concept 0
        v = [r.choice([0, 1, 2, 8, 0x12, 0x55, 0xF1, r.getrandbits(8)]) for _ in range(length)]
        v[0], v[4], v[5] = 0, protocol, r.choice([0x12, 0x12, r.getrandbits(8)])
        if length > 76:
            v[47], v[76] = (r.choice([0, 1, 5, 11, 12, 30]) for _ in range(2))
        else:
            v[70:72] = r.choice([0xF1, r.getrandbits(8)]), r.choice([0x12, r.getrandbits(8)])
        if r.random() < 0.15:
            v = v[: r.choice([5, 6, 73, 74, 85, 86, 88])]
        b = b"".join(x.to_bytes(size, "little") for x in v)
        if size == 1:
            b = b[:1] + b"\xff" + b[2:]
        self.emit("xsetpar", self.immstr(b))
        answer = lambda x: self.emit("xawlen", self.immstr(struct.pack("<2h", r.choice([0, 1, -1]), x)))
        for c in commands:
            answer(c)
            t = bytearray(r.getrandbits(8) for _ in range(r.choice([14, 15, 16, 20])))
            t[1] = r.choice([0xAA, 0xAA, 0xAA, 0])
            t[10:12] = r.choice([b"\x12\0", b"\x12\6"])
            self.emit("xsend", (1, bytes([0x1D])), self.immstr(bytes(t)))
        answer(r.choice([0x82, 0x82, 0x82, 0x84, 0x90]))
        for _ in range(r.randrange(1, 5)):
            name = r.choice(["xsend", "xsend", "xsend", "xsendf", "xrequf", "xkeyb", "xraw", "xstopf"])
            ops = {"xsendf": "R", "xrequf": "S", "xkeyb": "S", "xstopf": "-"}.get(name, "SR")
            self.emit(name, *[self.operand(k) for k in ops])
            if r.random() < 0.3:
                self.snapshot()

    def comm_parameter(self):
        r = self.r
        concept = r.choice([0, 1, 2, 3, 5, 6, 0x10B, 0x10C, 0x10D, 0x10F, 0x110, 0x111, 0x112, 0x113, 7, r.getrandbits(16)])
        n = r.choice([1, 5, 7, 8, 9, 10, 22, 30, 33, 34, 74, 86, 89, 100])
        size = r.choice([1, 2, 2, 2, 4, 4])
        v = [r.choice([0, 1, 2, 3, 9, 11, 12, 100, 500, 9600]) for _ in range(n)]
        if concept == 0 and n > 5:
            v[4] = r.choice([0x81, 0xA4, 0xA5, 0xAA, 1])
            v[5] = r.getrandbits(8)
        v[0] = concept
        b = b"".join((x & (1 << 8 * size) - 1).to_bytes(size, "little") for x in v)
        if size == 1:
            b = b[:1] + b"\xff" + b[2:]
        return b if r.random() < 0.95 else b[:-1]

    def emit(self, name, *ops):
        self.starts.append(len(self.code))
        ops = list(ops) + [(0, b"")] * (2 - len(ops))
        self.code += bytes([OP[name], ops[0][0] << 4 | ops[1][0]])
        for m, d in ops:
            if d is None:
                self.jumps.append(len(self.code))
                d = b"\0\0\0\0"
            self.code += d

    def snapshot(self):
        L = lambda i: (4, bytes([i]))
        S = lambda i: (1, bytes([i]))
        n = lambda t: self.immstr(t.encode() + b"\0")
        self.emit("pushf")
        self.emit("enewset")
        self.emit("ergd", n("L0"), L(0x18))
        self.emit("pop", L(0x18))
        self.emit("ergd", n("FLAGS"), L(0x18))
        for i in (0x19, 0x1A, 0x1B, 0x98, 0x99, 0x9A, 0x9B):
            self.emit("ergd", n("L%02X" % i), L(i))
        for i in (0x1C, 0x1D, 0x1E, 0x1F, 0x20, 0x2C, 0x33):
            self.emit("ergy", n("S%02X" % i), S(i))
        for i in (0x24, 0x25, 0x26, 0x2B):
            self.emit("ergr", n("F%02X" % i), S(i))
        self.emit("gettmr", L(0x18))
        self.emit("ergd", n("MASK"), L(0x18))
        self.emit("enewset")

    def build(self, endless=True):
        """`endless=False`: no backward jumps, ENDE is executed without step limit on close"""
        r = self.r
        n = r.choice([3, 8, 15, 30])
        iface = r.random() < 0.3
        if r.random() < 0.7:
            self.emit("settmr", (7, struct.pack("<I", r.choice([0xFFFFFFFF, 0xFFFFFFFF, 0x7FFFFFFF, 1 << 10, r.getrandbits(32)]))))
        for s in (0x1C, 0x1D, 0x1E):
            if r.random() < 0.7:
                self.emit("move", (1, bytes([s])), self.immstr(self.text()))
        for f in (0x24, 0x25):
            if r.random() < 0.6:
                self.emit("a2flt", (1, bytes([f])), self.immstr(r.choice(TEXTS).encode("cp1252") + b"\0"))
        if iface:
            self.emit("xconnect")
            if r.random() < 0.4:
                self.edic_session()
            elif r.random() < 0.3:  # BMW-FAST and DS2 are the protocols with answers in most cases
                size = r.choice([2, 4])
                v = r.choice([[0x10F, 0, 500, 0, 0, 3, 900], [0x110] + [5] * 29, [6, 9600, 500, 0, 0, 0, 0, 0, 0, 0]])
                self.emit("xsetpar", self.immstr(b"".join(x.to_bytes(size, "little") for x in v)) if v[0] >= 0x100 or size == 2 else self.operand("Q"))
                for _ in range(r.randrange(1, 5)):
                    self.emit("xsend", (1, bytes([0x1D])), self.operand("R"))
                    self.snapshot()
            self.emit("xsetpar", self.operand("Q"))
            if r.random() < 0.6:
                self.emit("xawlen", self.operand("A"))
        focus = r.sample(SPEC, 12) if r.random() < 0.5 else SPEC
        if iface:
            focus = focus + [s for s in SPEC if s[0] in IFACE] * 2
        if r.random() < 0.2:
            focus = [s for s in SPEC if s[0].startswith("tab") or s[0] in ("move", "a2fix")]
        elif r.random() < 0.15:
            focus = [s for s in SPEC if s[0] in ("fopen", "fclose", "fread", "freadln", "fseek", "fseekln", "ftell", "ftellln", "move")]
            self.emit("fopen", self.intop(), self.name(self.prg.files))
        for i in range(n):
            while True:
                name, kinds = r.choice(focus)
                if name in FATAL and r.random() < 0.8 or name in IFACE and not iface and r.random() < 0.9:
                    continue
                break
            if self.wild and r.random() < 0.01:
                name = r.choice([x for x in NAMES if x not in ("wait", "waitex", "date", "time", "ticks")])
            self.emit(name, *[self.operand(k) for k in kinds.replace("--", "-")])
            if r.random() < 0.15:
                self.snapshot()
        self.starts.append(len(self.code))
        self.snapshot()
        self.emit("eoj")
        for at in self.jumps:
            nxt = min((s for s in self.starts if s > at), default=len(self.code))
            later = [s for s in self.starts if s >= nxt] or [nxt]
            target = r.choice(later[:12]) if not endless or r.random() < 0.9 else r.choice(self.starts)
            self.code[at : at + 4] = struct.pack("<i", target - nxt)
        if endless and self.wild and r.random() < 0.15:
            # damage outside of the first operand of wait instructions cannot create long sleeps by chance alone
            at = r.randrange(len(self.code))
            if not any(self.code[s] in (OP["wait"], OP["waitex"]) for s in self.starts if s < len(self.code)):
                new = r.getrandbits(8)
                if new not in (OP["wait"], OP["waitex"], OP["date"], OP["time"], OP["ticks"]):
                    self.code[at] = new
        return bytes(self.code)


class Prg:
    def __init__(self, r, stem, work, base=None):
        self.r, self.stem, self.work, self.base = r, stem, work, base
        self.requests = [bytes(r.getrandbits(8) for _ in range(r.choice([1, 2, 3, 5]))) for _ in range(6)]
        for t in range(3):
            d = bytes(r.getrandbits(8) for _ in range(r.randrange(1, 6)))
            self.requests.append(bytes([0x80 | len(d), 0x12, 0xF1]) + d)
        self.words = ["1", "0x10", "abc", "ABC", "17", "xyz", "", "Ende", "0", "-1", "\xe4", "\xc4"]
        self.tables = [(r.choice(["TAB", "Tab_", "BASE", "\xe4T"]) + str(i), self.table()) for i in range(r.randrange(4))]
        self.tabnames = [t[0] for t in self.tables] * 3 + [t[0].lower() for t in self.tables] + ["TAB0", "NIX", "BASE1", ""]
        self.files = [work + "/f%d.txt" % i for i in range(3)] + [work + "/missing.txt", ""]
        self.tabfiles = ["", "", stem, stem + "b", stem.upper(), "nofile", "f0.txt"]

    def request(self):
        r = self.r
        b = bytearray(r.choice(self.requests))
        if r.random() < 0.3:
            b[r.randrange(len(b))] = r.getrandbits(8)
        return bytes(b)

    def table(self):
        r = self.r
        cols = r.sample(["KEY", "Name", "WERT", "c\xe4", "X"], r.randrange(1, 5))
        return [cols] + [[r.choice(self.words) for _ in cols] for _ in range(r.randrange(5))]

    def simfile(self, ecu):
        r = self.r
        out = ["[POWERSUPPLY]", f"UBatt = {r.choice([12500, 'x', 0, -1])}", "UBATTCURRENT=1", "[IGNITION]", "Ignition=11000"]
        damaged = ["XX", "X3"] if r.random() < 0.1 else []  # one of these makes the whole file invalid
        sections = [""] + ([f"{r.getrandbits(8):02X}.", "12."] if ecu else [])
        for s in sections:
            q, a = [], []
            for i in range(r.randrange(1, 12)):
                b = r.choice(self.requests)
                items = ["%02X" % x for x in b]
                if r.random() < 0.4:
                    items[r.randrange(len(items))] = r.choice(["XX", "X1", "1X", "00|01", "XX&F0"])
                if r.random() < 0.2:
                    items = items[: r.randrange(1, len(items) + 1)] + [".."]
                q.append(f"K{i}=" + ",".join(items))
                d = [r.choice(["%02X" % r.getrandbits(8)] * 8 + ["7E"] + damaged + ["01+[02]", "00|[00]", "FF^[1]", "00+$00", "00^$02", "05-#0", "10*02", "80/[03]"])
                     for _ in range(r.choice([0, 1, 3, 4, 8, 12]))]
                if r.random() < 0.5 and d:
                    d = ["%02X" % (0x80 + len(d)), "F1", "12"] + d + ["00+$00"]
                a.append(f"K{i}=" + (",".join(d) or "_"))
            out += [f"[{s}REQUEST]"] + q + [f"[{s}RESPONSE]"] + a
            if r.random() < 0.6:
                out += [f"[{s}KEYBYTES]", "A=" + r.choice(["01,02,03", "XX,11", "_", "08"])]
        return "\r\n".join(out) + "\r\n"

    def build(self, njobs):
        r = self.r
        jobs = []
        done = Job(r, self)
        done.emit("ergw", done.immstr(b"DONE\0"), (6, struct.pack("<H", 1 if r.random() < 0.9 else 0)))
        done.emit("eoj")
        if r.random() < 0.95:
            jobs.append(("INITIALISIERUNG", bytes(done.code)))
        if r.random() < 0.3:
            jobs.append(("ENDE", Job(r, self).build(False)))
        prefix = "J" if self.base else "B"
        for i in range(njobs):
            jobs.append((f"{prefix}{i}", Job(r, self).build()))
        if self.base is None:
            jobs.append(("J1", Job(r, self).build()))
        return self.pack(jobs, r.choice([0, 64, 64, 64, 256]))

    def pack(self, jobs, size):
        """The SGBD file with these (name, code) jobs"""
        self.jobs = [j[0] for j in jobs]
        head = bytearray(0xA0)
        body = bytearray()
        at = lambda: 0xA0 + len(body)
        head[:16] = b"@EDIABAS OBJECT\0"
        struct.pack_into("<I", head, 0x10, 1)
        struct.pack_into("<I", head, 0x18, size)
        for o in (0x7C, 0x84, 0x88, 0x90, 0x94):
            struct.pack_into("<i", head, o, -1)
        offs = []
        for n, c in jobs:
            offs.append(at())
            body += xor(c)
        struct.pack_into("<i", head, 0x88, at())
        body += struct.pack("<i", len(jobs))
        for (n, c), o in zip(jobs, offs):
            body += xor(n.encode().ljust(0x40, b"\0") + struct.pack("<I", o))
        if self.base:
            struct.pack_into("<i", head, 0x7C, at())
            body += struct.pack("<i", 1) + xor(self.base.encode().ljust(0x100, b"\0"))
        if self.tables:
            datas = []
            for n, t in self.tables:
                datas.append(at())
                body += xor(b"".join(c.encode("cp1252") + b"\0" for row in t for c in row))
            struct.pack_into("<i", head, 0x84, at())
            body += xor(struct.pack("<i", len(self.tables)))
            for (n, t), o in zip(self.tables, datas):
                body += xor(n.encode("cp1252").ljust(0x40, b"\0") + struct.pack("<IIII", o, 0, len(t[0]), len(t) - 1))
        struct.pack_into("<i", head, 0x94, at())
        body += xor(struct.pack("<I", 0x070703) + struct.pack("<hh", 3, 1) + b"FUZZ".ljust(0x40, b"\0") + b"today".ljust(0x20, b"\0") + struct.pack("<I", 5))
        text = "ECUCOMMENT:c1\nECU:x\nUSES:b\nECUCOMMENT:c2\n" + "".join(
            f"JOBNAME:{n}\nJOBCOMMENT:k\nARG:a\nARGTYPE:int\nARGCOMMENT:q:w\nRESULT:r\nRESULTTYPE:s\nResultComment:u\nRESULTCOMMENT:v\n" for n in self.jobs)
        struct.pack_into("<i", head, 0x90, at())
        body += struct.pack("<i", len(text)) + xor(text.encode())
        return bytes(head) + bytes(body)


def write(path, data):
    with open(path, "wb") as f:
        f.write(data)


def generate(seed, work, trace):
    r = random.Random(seed)
    d = f"{work}/s{seed}"
    os.makedirs(d, exist_ok=True)
    for i in range(3):
        lines = b"".join(bytes(r.choice(b"abc \xe4\x80\x81 019") for _ in range(r.randrange(6))) + r.choice([b"\n", b"\r\n", b"\r", b"\r\n"]) for _ in range(r.randrange(8)))
        write(f"{d}/f{i}.txt", lines + r.choice([b"", b"tail"]))
    base = Prg(r, "fz0b", d)
    main = Prg(r, "fz0", d, base="FZ0B")
    write(d + "/fz0b.prg", base.build(4))
    write(d + "/fz0.prg", main.build(24))
    for n in ("obd", "enet", "edic", "ads", "rplus") + (("fz0",) if r.random() < 0.3 else ()):
        write(f"{d}/{n}.sim", main.simfile(True).encode())
    cases = []
    args = ["", "", "#1", "#1;2;3", "#0x12;;abc;1.5;-7", "#|01023004FF", "##A;RES1", "#JA##5;6", "#|FF#A#|0102"]
    names = [j for j in main.jobs + base.jobs if j not in ("INITIALISIERUNG", "ENDE")]
    for c in range(3):
        ifh = r.choice(["", "STD:OBD", "STD:OBD", "EDIC", "EDIC", "EDIC", "ADS", "ENET", "RPLUS:ICOM_P"])
        cfg = f"Simulation={0 if ifh == '' and r.random() < 0.3 else 1};SimulationPath={d};CompatMode={r.choice([0, 1])}"
        if r.random() < 0.15:
            cfg += r.choice([";ObdUdsDtcStatusOverride=0x2C", ";ObdUdsEcuCanIdOverride=0x12", ";ObdUdsEcuCanIdOverride=0x7E0"])
        if trace:
            tr = ";IfhTrace=3;ApiTrace=0;TraceBuffering=1;TracePath="
        jobs = [n + r.choice(args) for n in names] + ["_JOBS#ALL", "_TABLE#" + r.choice(main.tabnames), "_RESULTS#J1", "_VERSIONINFO", "FEHLT"]
        w = [f"s{seed}.{c}", cfg, ifh, "2500", r.choice("01"), d + "/fz0.prg"] + jobs
        if trace:
            for who in ("cs", "rs"):
                os.makedirs(f"{d}/{who}{c}", exist_ok=True)
                for old in glob.glob(f"{d}/{who}{c}/*.trc*"):  # traces are appended
                    os.remove(old)
        cases.append((w, f"{tr}{d}/%s{c}" if trace else "", d))
    return cases


def esc(s):
    return "".join(c if 32 <= ord(c) < 127 and c != "\\" else "\\u%04X" % ord(c) for c in s)


def line(w, extra=""):
    return "\t".join(esc(x) for x in [w[0], w[1] + extra] + w[2:]).encode() + b"\n"


STAMP = re.compile(rb"^\d\d\.\d\d\.\d\d \d\d:\d\d:\d\d\.\d\d\d ?:? ?", re.M)


HEADER = re.compile(rb"\xef\xbb\xbfDate: |EDIABAS (assembly path|config file): |   at ")


def trace_lines(d):
    out = []
    for f in sorted(glob.glob(d + "/*")):
        lines = STAMP.sub(b"", open(f, "rb").read()).splitlines()
        out += [l for l in lines if not HEADER.match(l)]
    return out


def drop_sleepers(cases, rust):
    """Damaged code can contain long waits; such cases are left out."""
    data = b"".join(line(w) for w, _, _ in cases)
    env = dict(os.environ, HOST_REPORT_SLEEP="1")
    err = subprocess.run([rust, "run"], input=data, capture_output=True, env=env, timeout=60).stderr.decode()
    slow = {l.split()[1] for l in err.splitlines() if l.startswith("SLEEP") and int(l.split()[2]) > 5}
    chunk.dropped += len(slow)
    return [c for c in cases if c[0][0] not in slow]


def chunk(cases, oracle, rust, trace):
    if not trace:
        data = b"".join(line(w) for w, _, _ in cases)
        a, ra, ea = compare.run(["dotnet", oracle, "run"], data)
        b, rb, eb = compare.run([rust, "run"], data)
        diff = []
    else:
        a, ra, ea = compare.run(["dotnet", oracle, "run"], b"".join(line(w, x % "cs") for w, x, _ in cases))
        b, rb, eb = compare.run([rust, "run"], b"".join(line(w, x % "rs") for w, x, _ in cases))
        diff = []
        for i, (w, x, d) in enumerate(cases):
            p, q = (trace_lines((x % who).split("TracePath=")[1]) for who in ("cs", "rs"))
            p, q = (compare.kinds(l.decode("latin-1") for l in x) for x in (p, [l.replace(b"/rs", b"/cs") for l in q]))
            n = next((k for k, (l, m) in enumerate(zip(p, q)) if l != m), min(len(p), len(q)))
            chunk.lines += len(p)
            if n < max(len(p), len(q)):
                at = next((k for k, (l, m) in enumerate(zip(p[n], q[n])) if l != m), 0) if n < min(len(p), len(q)) else 0
                show = lambda x: [l[:90] for l in x[max(0, n - 2) : n]] + [l[max(0, at - 40) : at + 90] for l in x[n : n + 1]] + [l[:90] for l in x[n + 1 : n + 3]]
                diff.append((w[0] + " trace", show(p), show(q)))
    return a, b, ra, rb, ea, eb, diff


chunk.lines = chunk.dropped = 0


def main():
    seed, count, work, oracle, rust = int(sys.argv[1]), int(sys.argv[2]), sys.argv[3], sys.argv[4], sys.argv[5]
    trace = len(sys.argv) > 6
    os.makedirs(work, exist_ok=True)
    size = 8
    jobs = os.cpu_count() or 1
    bad, cases, lines = [], 0, 0

    def work_item(s):
        cs = [c for k in range(s, min(s + size, seed + count)) for c in generate(k, work, trace)]
        cs = drop_sleepers(cs, rust)
        return cs, chunk(cs, oracle, rust, trace)

    with ThreadPoolExecutor(jobs) as pool:
        for cs, (a, b, ra, rb, ea, eb, diff) in pool.map(work_item, range(seed, seed + count, size)):
            ca, cb = compare.split(a), compare.split(b)
            cases += len(ca)
            if ra or rb or len(ca) != len(cs):
                print("exit codes", ra, rb, "last", list(ca)[-1:], list(cb)[-1:], ea[-500:], eb[-500:])
                bad.append("<exit>")
            for n in dict.fromkeys(list(ca) + list(cb)):
                x, y = ca.get(n, []), cb.get(n, [])
                lines += len(x)
                if x != y:
                    i = next((i for i, (p, q) in enumerate(zip(x, y)) if p != q), min(len(x), len(y)))
                    job = next((l for l in reversed(x[: i + 1]) if l.startswith("JOB ")), "")
                    diff.append((f"{n} line {i} {job}", x[i : i + 3], y[i : i + 3]))
            for d in diff:
                bad.append(d[0])
                if len(bad) <= 25:
                    print("DIFF", d[0], "\n  C#  ", d[1], "\n  Rust", d[2])
    print(f"{cases} cases, {lines} result lines, {chunk.lines} trace lines compared, {chunk.dropped} cases with waits left out, {len(bad)} differences")
    sys.exit(bool(bad))


if __name__ == "__main__":
    main()
