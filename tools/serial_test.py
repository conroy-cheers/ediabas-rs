#!/usr/bin/env python3
"""Serial transport test: both implementations talk to the same scripted ECU over a pseudo terminal.

usage: serial_test.py <seed> <cases> <work dir> <OracleHost.dll> <ediabas-host> [case]

A pseudo terminal has no modem lines, parity and breaks; tools/serial_shim.c (built with gcc into the
work dir) adds them and records every use of the port.  The ECU echoes the telegrams like a K-line
cable, answers them according to the seed (wrong or missing echo, checksum errors, negative
responses, truncated answers, ...) and handles 5 baud initializations with KWP2000, KWP1281 and
concept 3.  Compared are the job results, the interface trace, the bytes on the line, the changes of
baud rate, parity, DTR and RTS, the addresses sent with 5 baud and the length of the DTR pulses.
Cases whose outcome depends on timing are repeated like in enet_test.py.
"""
import os
import pickle
import pty
import random
import re
import select
import struct
import subprocess
import sys
import threading
import time
import tty
from concurrent.futures import ThreadPoolExecutor, as_completed

import compare
import fuzz_vm

STAMP = re.compile(r"^\d\d\.\d\d\.\d\d \d\d:\d\d:\d\d\.\d\d\d ?:? ?", re.M)
SKIP = re.compile(r"Date: |EDIABAS (assembly path|config file)|   at |---|System\.")


def make_prg(path):
    p = fuzz_vm.Prg(random.Random(1), "serial", os.path.dirname(path))
    S, L = (lambda i: (1, bytes([i]))), (lambda i: (4, bytes([i])))
    imm = lambda v: (7, struct.pack("<I", v))
    jobs = []

    def job(name, *steps, mask=True):
        j = fuzz_vm.Job(random.Random(1), p)
        j.prg.requests = []
        for s in ([("settmr", imm(0xFFFFFFFF))] if mask else []) + list(steps) + (["snapshot"] if mask else []):
            j.snapshot() if s == "snapshot" else j.emit(s[0], *[j.immstr(o) if isinstance(o, bytes) else o for o in s[1:]])
        j.emit("eoj")
        jobs.append((name, bytes(j.code)))

    arg, res = ("pary", S(0x1C)), ("ergy", b"ANT\0", S(0x1D))
    job("INITIALISIERUNG", ("ergw", b"DONE\0", (6, struct.pack("<H", 1))), mask=False)
    job("CONN", ("xconnect",))
    job("PAR", arg, ("xsetpar", S(0x1C)))
    job("LEN", arg, ("xawlen", S(0x1C)))
    job("SEND", arg, ("xsend", S(0x1D), S(0x1C)), res)
    job("RAISE", arg, ("xsend", S(0x1D), S(0x1C)), res, mask=False)
    job("FREQ", arg, ("xsendf", S(0x1C)))
    job("REQF", ("xrequf", S(0x1D)), res)
    job("STOPF", ("xstopf",))
    job("KEYB", ("xkeyb", S(0x1D)), res)
    job("STATE", ("xstate", S(0x1D)), res, ("xloopt", L(0x19)))
    job("VOLT", ("xignit", L(0x19)), ("xbatt", L(0x1A)))
    job("RAW", arg, ("xraw", S(0x1D), S(0x1C)), res)
    for i in range(4):
        job(f"REPS{i}", ("xreps", imm(i)))
    job("HANGUP", ("xhangup",))
    job("BOOT", ("xboot",))
    job("RESET", ("xreset",))
    fuzz_vm.write(path, p.pack(jobs, 64))


def cs_sum(b):
    return bytes([sum(b) & 0xFF])


def cs_xor(b):
    x = 0
    for v in b:
        x ^= v
    return bytes([x])


class Gone(Exception):
    pass


class Ecu:
    """The other end of the cable"""

    def __init__(self, master, log, script):
        self.fd, self.log, self.s = master, log, script
        self.buf = b""
        self.count = 0
        self.pos = 0
        self.stop = False
        self.last = self.last_step = None
        self.error = None
        self.thread = threading.Thread(target=self.run, daemon=True)
        self.thread.start()

    def poll_breaks(self):
        """Start of the next 5 baud initialization in the log of the shim"""
        try:
            with open(self.log) as f:
                f.seek(self.pos)
                text = f.read()
        except OSError:
            return None
        end = text.rfind("\n") + 1
        self.pos += end
        for l in text[:end].splitlines():
            t, ev, v = l.split(" ", 2)
            if ev == "BREAK" and v == "1":
                return int(t) / 1e6
        return None

    def read(self, timeout):
        """Next data or nothing"""
        if self.stop:
            raise Gone
        if not select.select([self.fd], [], [], timeout)[0]:
            return b""
        try:
            return os.read(self.fd, 4096)
        except OSError:
            raise Gone from None

    def recv(self, n, timeout):
        end = time.monotonic() + timeout
        while len(self.buf) < n:
            rest = end - time.monotonic()
            if rest <= 0:
                return None
            self.buf += self.read(min(rest, 0.05))
        r, self.buf = self.buf[:n], self.buf[n:]
        return r

    def write(self, data):
        if data:
            os.write(self.fd, data)

    def run(self):
        try:
            while True:
                self.session()
        except (Gone, OSError):
            pass
        except Exception as e:  # shown with the result
            self.error = repr(e)

    def session(self):
        """Telegrams that end with a pause"""
        s = self.s
        tel, echoed, step = b"", b"", None
        while True:
            d = self.buf or self.read(0.002 if not tel else s["gap"])
            self.buf = b""
            start = self.poll_breaks() if s["wake"] else None
            if start is not None:
                if s["wake"][0] == "fast":
                    continue
                self.wake(start)
                return
            if d:
                if step is None:
                    step = s["steps"][self.count % len(s["steps"])]
                tel += d
                if s["echo"]:
                    e = d
                    if step[0] == "echo-bad":
                        e = bytes([d[0] ^ 0x10]) + d[1:] if not echoed else d
                    elif step[0] == "echo-none":
                        e = b""
                    elif step[0] == "echo-short":
                        e = d[:-1]
                    echoed += d
                    self.write(e)
            elif tel:
                # in frequent mode the number of telegrams depends on the timing
                if s["sticky"] and tel == self.last and answered(self.last_step):
                    step = self.last_step
                else:
                    self.count += 1
                self.last, self.last_step = tel, step
                for op in step[1:]:
                    if op[0] == "wait":
                        time.sleep(op[1])
                    else:
                        self.write(op[1](tel))
                tel, echoed, step = b"", b"", None

    # ---- 5 baud initialization ---------------------------------------------------------------

    def wake(self, start):
        s = self.s
        kind, w = s["wake"][0], s["wake"][1]
        time.sleep(max(0, start + 2.15 - time.monotonic()))
        self.poll_breaks()
        self.buf = b""
        if w["sync"] is None:
            return
        self.write(w["sync"])
        if kind == "c3":
            time.sleep(0.02)
            self.write(w["keys"])
            time.sleep(0.05)
            return self.concept3(w)
        time.sleep(0.03)
        if w["keys"] is None:
            return
        self.write(w["keys"])
        if not w["auto"]:
            b = self.recv(1, 1)
            if b is None:
                return
        else:
            time.sleep(0.03)
        if kind == "kwp2000":
            time.sleep(0.02)
            self.write(w["address"])
            return
        time.sleep(0.04)
        self.kwp1281(w)

    def concept3(self, w):
        i = 0
        while not self.recv(1, 0.25):  # longer than the end of a telegram with ObdAddRecTimeout
            f = w["frames"][i % len(w["frames"])]
            self.write(f)
            i += 1

    def kwp1281(self, w):
        idents, queue = list(w["idents"]), []
        auto = w["auto"] and not w.get("concept2")  # which never uses the KWP1281 support of an adapter
        counter = [1]

        def send(title, data, fault):
            """A block from the ECU"""
            b = bytes([len(data) + 3, counter[0], title]) + data + (b"\x55" if fault == "end" else b"\x03")
            counter[0] = (counter[0] + 1) & 0xFF
            if auto:
                if fault == "restart":
                    for v in b[:2]:
                        self.write(bytes([v, 1]))
                    self.write(bytes([b[0], 0x81]))
                    b = b[1:]
                for v in b[: 2 if fault == "cut" else None]:
                    self.write(bytes([v, 2]))
                return fault != "cut"
            for i, v in enumerate(b):
                self.write(bytes([v]))
                if fault == "cut" and i == 1:
                    return False
                if i + 1 < len(b) and self.recv(1, 0.5) is None:
                    return False
            return True

        def receive(fault):
            """A block from the tester"""
            for _ in range(5):
                b = b""
                n = 1
                while len(b) < n + 0:
                    v = self.recv(1, 1.5)
                    if v is None:
                        return None
                    if not b:
                        n = v[0] + 1
                    b += v
                    if len(b) < n:
                        if fault == "ack" and len(b) == 2:
                            self.write(v)  # not inverted
                            fault = None
                            if auto:
                                self.recv(n - 2, 0.5)
                            b = None
                            break
                        if fault == "noack" and len(b) == 2:
                            return None
                        if not auto:
                            time.sleep(0.001)
                            self.write(bytes([v[0] ^ 0xFF]))
                        else:
                            self.write(bytes([v[0] ^ 0xFF]))
                if b is not None:
                    counter[0] = (b[1] + 1) & 0xFF
                    return b
            return None

        title, data = idents.pop(0) if idents else (0x09, b"")
        faults = iter(w["faults"])
        while True:
            time.sleep(0.005)
            if not send(title, data, next(faults, None)):
                return
            b = receive(next(faults, None))
            if b is None or b[2] == 0x06:
                return
            if b[2] == 0x0A:
                continue  # repeat
            if idents:
                title, data = idents.pop(0)
            elif b[2] == 0x09:
                title, data = queue.pop(0) if queue else (0x09, b"")
            else:
                queue = list(w["answers"])
                title, data = queue.pop(0) if queue else (0x09, b"")

    def close(self):
        self.stop = True
        self.thread.join(4)


# ---- cases -------------------------------------------------------------------------------------


def words(*v):
    """The second byte tells the type of the parameters: 16 bit below concept 0x100, otherwise 32 bit"""
    return struct.pack(f"<{len(v)}H" if v[0] < 0x100 else f"<{len(v)}I", *v)


def bmw_answer(r, n=None):
    """Answer builder for telegrams with BMW-FAST format"""
    body = b"\x61" + r.randbytes(r.choice([0, 1, 5, 0x3D, 0x3E, 0x3F, 0x40, 0xFE, 0xFF, 0x100, 400]) if n is None else n)
    return lambda src=None, data=body: lambda t: frame(data, src if src is not None else t[1], t[2] if len(t) > 2 else 0xF1)


def frame(data, src, dst=0xF1):
    n = len(data)
    head = bytes([0x80 | n, dst, src]) if 0 < n < 0x40 else bytes([0x80, dst, src, n]) if n < 0x100 else bytes([0x80, dst, src, 0]) + struct.pack(">H", n)
    return head + data + cs_sum(head + data)


def damage(r, f, kinds=("cs", "cut", "head", "none", "junk")):
    k = r.choice(kinds)

    def g(t):
        b = f(t)
        return {"cs": b[:-1] + bytes([b[-1] ^ 1]), "cut": b[: r2.randrange(1, max(2, len(b)))], "head": bytes([b[0] & 0x3F]) + b[1:], "none": b"", "junk": b + b"\x99"}[k]

    r2 = random.Random(r.random())
    fixed = {}
    return unusable(lambda t: fixed.setdefault(t, g(t)))


def unusable(f):
    f.bad = True
    return f


def answered(step):
    """The step leads to an answer, otherwise the frequent mode waits for one without a limit"""
    tx = [op[1] for op in step[1:] if op[0] == "tx"]
    return step[0] == "ok" and tx and not any(hasattr(f, "bad") for f in tx)


def steps_bmw(r, echo):
    def one():
        ans = bmw_answer(r)
        nr = lambda code, src=None: ans(src, bytes([0x7F, 0x21, code]))
        k = r.choice(["ok"] * 6 + ["damage", "damage", "nr78", "nr78", "nr78many", "two", "nr21", "nr23", "split", "echo"])
        if k == "echo" and echo:
            return [r.choice(["echo-bad", "echo-none", "echo-short"]), ("tx", ans())]
        seq = {
            "ok": [("tx", ans())], "damage": [("tx", damage(r, ans()))], "nr78": [("tx", nr(0x78)), ("wait", 0.06), ("tx", ans())],
            "nr78many": [("tx", nr(0x78)), ("wait", 0.05)] * 5 + [("tx", ans())],
            "two": [("tx", nr(0x78, 0x12)), ("tx", nr(0x78, 0x18)), ("wait", 0.05), ("tx", ans(0x12)), ("tx", ans(0x18))],
            "nr21": [("tx", nr(0x21))], "nr23": [("tx", nr(0x23))],
            "split": [("tx", lambda t, f=ans(): f(t)[:3]), ("wait", 0.01), ("tx", lambda t, f=ans(): f(t)[3:])],
        }.get(k, [("tx", ans())])
        return ["ok"] + seq

    return [one() for _ in range(7)]


def steps_length(r, echo, build):
    def one():
        k = r.choice(["ok"] * 5 + ["damage", "damage", "nr78", "echo", "none"])
        f = build(r)
        if k == "echo" and echo:
            return [r.choice(["echo-bad", "echo-none", "echo-short"]), ("tx", f)]
        if k == "nr78":
            return ["ok", ("tx", build(r, b"\x7f\x21\x78")), ("wait", 0.015), ("tx", f)]  # before the next request
        return ["ok"] + {"damage": [("tx", damage(r, f, ("cs", "cut", "junk")))], "none": []}.get(k, [("tx", f)])

    return [one() for _ in range(7)]


def ds2(at, plus):
    """Answers with the length at an offset"""

    def build(r, body=None):
        n = r.choice([3, 4, 9, 30, 100, 200]) if at else r.choice([3, 8, 20])
        b = bytearray(r.randbytes(n - 1))
        if at:
            b[min(at, n - 2)] = (n - plus) & 0xFF
        b = bytes(b)
        return lambda t: b + cs_xor(b)

    return build


def kwp_star(r, body=None):
    d = body or r.randbytes(r.choice([1, 2, 8, 60, 200]))
    return lambda t: (lambda b: b + cs_xor(b))(bytes([0xB8, 0xF1, t[1] if len(t) > 1 else 0x12, len(d)]) + d)


def arg(name, data):
    return f"{name}#|{data.hex().upper()}"


def bmw_tel(r, ecu=None):
    d = r.randbytes(r.choice([1, 2, 3, 6, 20, 0x3F, 0x40, 0xFF, 0x120]))
    ecu = r.choice([0x12, 0x18, 0x40]) if ecu is None else ecu
    return frame(d, 0xF1, ecu)[:-1]


def edic_par(kind, r, w):
    p = [0] * 90
    p[4], p[5] = 0x81, w["wake"]
    p[88] = 0xF1
    for i, v in zip(range(23, 43, 2), [w.get("w1", 400), 200, 100, 30, 100, 300, 30, 300, 0, r.choice([0, 0, 3])]):
        p[i], p[i + 1] = v & 0xFF, v >> 8
    tp = r.choice([b"", b"\x81\x01\xf1\x3e"])
    p[47] = len(tp)
    for i, v in enumerate(tp):
        p[49 + i] = v
    p[60], p[61] = 0x20, 0x03
    return words(*p)


def settle(jobs):
    """A pause after the start of the frequent mode: the first answer races with the next job"""
    return [x for j in jobs for x in ([j, "!250"] if j.startswith("FREQ") else [j])]


def tp_par(r):
    """TP2.0 and ISO-TP of the EDIC: a serial port cannot do it, the error is compared"""
    p = [0] * 100
    p[4] = r.choice([0xA5, 0xA5, 0xAA, 0xAD])
    p[5:9] = [0x01, 0, 0xF1, 0x81]
    for i in range(9, r.choice([20, 60, 100])):
        p[i] = r.choice([0, 1, 7, 0x32, 0xE0])
    return p[: r.choice([100, 100, 30, 12])]


def make_wake(r, kind, plain):
    auto = not plain
    good = r.random() < 0.85
    baud = r.choice([9600, 10400, 10400] if plain else [9600, 10400, 4800])
    sync = {9600: b"\x55", 10400: b"\x85"}.get(baud, b"\x85") if plain or kind == "c3" else struct.pack(">H", baud // 2)
    if kind == "c3":
        sync = b"\x55"
    addr = r.choice([0x01, 0x11, 0x17, 0x44, 0x7F, 0x00])
    par = addr | (0x80 if bin(addr).count("1") % 2 == 0 else 0)
    w = {"auto": auto, "sync": sync, "wake": addr, "faults": [None] * 4 + [r.choice([None] * 12 + ["ack", "noack", "end", "cut", "restart"]) for _ in range(12)]}
    w["keys"] = {"kwp2000": b"\x6b\x8f", "kwp1281": b"\x01\x8a", "c3": b"\xba\x03\x07"}[kind]
    w["address"] = bytes([par ^ 0xFF])
    w["idents"] = [(0xF6, r.randbytes(r.choice([1, 5, 12]))) for _ in range(r.randrange(0, 4))]
    w["answers"] = [(r.choice([0xFC, 0xE7]), r.randbytes(r.choice([0, 3, 12, 30]))) for _ in range(r.randrange(0, 4))]
    size = r.choice([52, 52, 20])
    w["frames"] = [(lambda b: b + cs_xor(b))(r.randbytes(size - 1)) for _ in range(3)]
    w["size"] = size
    if r.random() < 0.15:
        w["frames"][2] = w["frames"][2][:-1] + b"\0"
    if not good:
        k = r.choice(["sync", "nosync", "keys", "address"])
        if k == "sync":
            w["sync"] = b"\x12" if plain or kind == "c3" else b"\0\0"
        elif k == "nosync":
            w["sync"] = None
        elif k == "keys":
            w["keys"] = None if kind != "c3" else b"\x01"
        else:
            w["address"] = r.choice([b"", b"\x33"])
    return w


def make_case(seed, i):
    r = random.Random(f"serial/{seed}/{i}")
    kind = r.choice(["ds2", "ds2", "ds1", "c1", "bmw10c", "bmw10c", "kwp*", "kwp*", "fast", "fast", "fast", "dcan", "k1281", "k1281", "c3", "e2000", "e2000", "e1281", "e1281", "misc"])
    ifh = {"k1281": "ADS", "c3": "ADS", "c1": "ADS", "e2000": "EDIC", "e1281": "EDIC"}.get(kind) or r.choice(["STD:OBD"] * 3 + ["ADS"])
    echo = ifh != "ADS"
    env = {"KLINE_PLAIN": r.choice("01"), "SERIAL_SHIM_DSR": r.choice("1110")}
    plain = env["KLINE_PLAIN"] == "1"
    script = {"echo": echo, "gap": 0.02, "wake": None, "steps": [["ok"]]}
    ib = r.choice([0, 0, 0, 2])
    chk = [r.choice([0, 1, 2, 3])] if r.random() < 0.3 else []
    jobs, tel, more = ["CONN"], lambda: b"", []
    if kind in ("ds2", "ds1", "c1"):
        c = {"ds2": 6, "ds1": 5, "c1": 1}[kind]
        par = [c, r.choice([9600, 9600, 4800, 19200]), 0, 0, 0, r.choice([250, 300]), r.choice([0, 0, 30]), 20, ib] + chk
        at, plus = (2, 0) if kind == "c1" else (1, 0)
        if r.random() < 0.25:
            at, plus = r.choice([(0, 0), (3, 5), (2, -1)])
            n = 8
            more = [arg("LEN", struct.pack("<2h", -at if at else n, plus))]
        script["steps"] = steps_length(r, echo, ds2(at, plus))
        cs_user = bool(chk) and not chk[0] & 1
        tel = lambda: (lambda b: b + (cs_xor(b) if cs_user else b""))(r.randbytes(r.choice([1, 3, 5, 12, 60])))
    elif kind == "kwp*":
        par = [0x10D, 9600, 300, r.choice([0, 30]), 20, ib, 2, 200] + ([0] * 13 + chk if chk else [])
        script["steps"] = steps_length(r, echo, kwp_star)
        tel = lambda: (lambda d: bytes([0xB8, 0x12, 0xF1, len(d)]) + d + b"\0")(r.randbytes(r.choice([1, 4, 60])))[: None if chk and not chk[0] & 1 else -1]
    elif kind in ("fast", "dcan", "bmw10c"):
        if kind == "fast":
            par = [0x10F, r.choice([115200, 115200, 10400, 9600]), 300, r.choice([0, 30]), 20, 2, 200] + chk
        elif kind == "dcan":
            par = [0x110] + [0] * 6 + [300, 0, 200, 2] + [0] * 19
        else:
            tp, st = r.choice([b"", b"\x81\x12\xf1\x3e"]), r.choice([b"", b"\x81\x12\xf1\x81"])
            par = [0x10C, r.choice([9600, 10400]), 300, 0, 20, ib, 2, 200, 400, len(tp), *tp, *[0] * (11 - len(tp)), len(st), *st, *[0] * (11 - len(st))] + chk
        script["steps"] = steps_bmw(r, echo)
        script["wake"] = ("fast",)
        tel = lambda: bmw_tel(r)
    elif kind in ("k1281", "c3"):
        w = make_wake(r, "kwp1281" if kind == "k1281" else "c3", plain)
        w["concept2"] = kind == "k1281"
        script["wake"] = (("kwp1281" if kind == "k1281" else "c3"), w)
        script["echo"] = False
        par = [2 if kind == "k1281" else 3, 9600, w["wake"] | 0x80, 0, 0, 400, 0, 20, 0] + chk
        more = [arg("LEN", struct.pack("<2h", r.choice([1, 1, 2, 4]) if kind == "k1281" else r.choice([w["size"]] * 5 + [0, 30]), 0))] if kind == "c3" or r.random() < 0.5 else []
        tel = lambda: (lambda d: bytes([len(d) + 3, 0, 0x29]) + d)(r.randbytes(r.choice([0, 1, 5])))
    elif kind in ("e2000", "e1281"):
        w = make_wake(r, "kwp2000" if kind == "e2000" else "kwp1281", plain)
        script["wake"] = ("kwp2000" if kind == "e2000" else "kwp1281", w)
        script["echo"] = kind == "e2000"
        script["steps"] = steps_bmw(r, True)
        jobs += [arg("PAR", edic_par(kind, r, w)), arg("LEN", struct.pack("<2h", 0, 1)), arg("SEND", b"")]
        jobs += [arg("LEN", struct.pack("<2h", 0, 2)), arg("SEND", b""), arg("LEN", struct.pack("<2h", 0, r.choice([0x10, 0x82, 0x84])))]
        tel = (lambda: r.randbytes(r.choice([1, 3, 20, 0x3F, 0x40]))) if kind == "e2000" else (lambda: (lambda d: bytes([len(d) + 3, 0, 0x29]) + d)(r.randbytes(r.choice([0, 1, 5]))))
        par = None
    else:
        par = r.choice([[0, 0, 0, 0, 0xA5], [0, 0, 0, 0, 0xAA], [0x10F, 9600, 300, 0, 20, 2], [0x10B], [7], [1, 9600, 0, 0, 0, 1, 1, 1], [0], [0, 0, 0, 0, 0xA4], [0x10C, 9600, 250, 0, 20, 0, 0, 0, 0, 12] + [0] * 24, [0x10D, 9600, 0, 0, 20, 0, 0, 0], [3, 9600, 0x80, 0, 0, 0, 0, 20], *[tp_par(r) for _ in range(6)], [6, 9600, 0, 0, 0, 0, 0, 20], [2]])
        ifh = r.choice(["STD:OBD", "EDIC", "ADS"])
        script["echo"] = ifh != "ADS"
        tel = lambda: bmw_tel(r)
    if par is not None:
        jobs += [arg("PAR", words(*par))] + more
    if r.random() < 0.3:
        jobs.insert(1, f"REPS{r.randrange(4)}")
    slow = script["wake"] and script["wake"][0] != "fast"
    for _ in range(r.randrange(2, 5)):
        k = r.choice(["SEND"] * 6 + ["RAISE", "KEYB", "STATE", "VOLT", "RAW", "FREQ", "FREQ", "BOOT", "RESET", "PAUSE", "AGAIN", "ODD"])
        if k in ("SEND", "RAISE"):
            t = tel()
            if r.random() < 0.05:
                t = b""
            jobs.append(arg(k, t))
        elif k == "FREQ":
            jobs += [arg("FREQ", tel()), "REQF", "!60", "REQF"] + r.choice([["STOPF"], [arg("SEND", tel())], ["BOOT", "STOPF"], []])
        elif k == "ODD":
            jobs += r.choice([[arg("FREQ", tel()), arg("FREQ", tel()), "REQF"], ["STOPF"], ["REQF"], [arg("PAR", b"")], [arg("PAR", b"\x06\0")], [arg("LEN", b"\x05\0")], [arg("FREQ", tel()), "KEYB", "RESET", "REQF"]])
        elif k == "RAW":
            jobs.append(arg("RAW", r.choice([b"\xf1\x07", b"\x2e\0", b"\x24\0\x80", b"\1"])))
        elif k == "PAUSE":
            jobs.append("!900" if r.random() < 0.7 else "!30")
        elif k == "AGAIN":
            jobs += r.choice([["HANGUP"], ["HANGUP", "CONN"], ["CONN"]])
            if par is not None:
                jobs += [arg("PAR", words(*par))] + more
        else:
            jobs.append(k)
    if slow:
        del jobs[11:]  # every initialization takes seconds
    script["sticky"] = any(j.startswith("FREQ") for j in jobs)
    jobs = settle(jobs)
    cfg = {"Simulation": 0}
    if r.random() < 0.15:
        cfg.update(r.choice([{"RetryComm": 0}, {"ObdDisabledConcepts": "0x10F:6:0x81"}, {"ObdAddRecTimeout": 60}, {"ObdBatteryVoltage": 11000, "ObdIgnitionVoltage": 9000}, {"ObdDtrTimeCorrCom": "2.5"}, {"ObdDisabledConcepts": "0x10F:6"}, {"ObdUdsDtcStatusOverride": "0x2C", "ObdUdsEcuCanIdOverride": "0x7E8", "ObdUdsTesterCanIdOverride": "0x7E0"}]))
    return kind, ifh, env, script, cfg, jobs


def trace(path):
    try:
        text = open(path, encoding="utf-8-sig", errors="replace").read()
    except OSError:
        return []
    lines, frequent, starting = [], False, False
    for l in compare.kinds(STAMP.sub("", text).splitlines()):
        if SKIP.match(l.lstrip("\ufeff")):
            continue
        if l.startswith(" (Send Frequent)"):
            frequent = starting = True
        elif l.startswith("executeJob("):
            starting = False
        elif l in ("Frequent mode stopped", "Stopping frequent mode") or starting and l.startswith("SetError"):
            frequent = False
        # the thread of the frequent mode writes all the time
        if not (frequent and re.match(r" \((Send|Echo|Resp|\*\*\* Rec|Rec )\)|\*\*\* |NR78|Create|Valid CAN|ELM |Send |Rec |Received |Wait |BS=|', |>'|$|\(R|\(A|Transmission|UpdateAdapter| \(Ad|Functional", l)):
            lines.append(l)
    return [re.sub(r"(?i)((?:exception|failure): ).*", r"\1", re.sub(r"Port=[^,]*,", "Port,", l)) for l in lines]


def line_events(path):
    """Changes of the line, telegrams of the tester and lengths of the DTR pulses"""
    events, pulses, wake, dtr = [], [], None, None
    try:
        rows = [l.rstrip("\n").split(" ", 2) for l in open(path)]
    except OSError:
        return [], []
    for t, ev, v in rows:
        t = int(t)
        if ev == "BAUD" and v == "38400 none" and not events:
            continue  # speed of a new pseudo terminal, set again when the port is opened
        if ev == "BREAK":
            if v == "1":
                if wake is None or t - wake[0] > 2_000_000:
                    wake = (t, [])
                    events.append(["WAKE", wake[1]])
                wake[1].append(round((t - wake[0]) / 200_000) if t - wake[0] > 50_000 or not wake[1] else 0)
            continue
        if ev == "WRITE" and events and events[-1][0] == "WRITE":
            events[-1][1] += v
        elif ev == "BAUD" and events and events[-1][0] == ev:
            events[-1][1] = v  # the ways to the setting differ
        else:
            events.append([ev, v])
        if ev == "DTR":
            if v == "1":
                dtr = t
            elif dtr:
                pulses.append((t - dtr) / 1000)
    out = []
    for e in events:
        if e[0] == "WAKE" and len(e[1]) < 3:
            e[1] = "pulse"  # of the fast initialization, two of them can come close together
        if e[0] == "WRITE":  # the number of telegrams in idle times and in frequent mode depends on the timing
            e[1] = re.sub(r"((?:..){1,90}?)\1+", r"\1", e[1])
        e = f"{e[0]} {e[1]}"
        out.append(e)
        for n in (1, 3, 2, 4, 6):
            if len(out) >= 2 * n and out[-n:] == out[-2 * n : -n]:
                del out[-n:]
                break
    return out, pulses


def run_one(case, i, seed, work, prg, who, cmd):
    kind, ifh, env, script, cfg, jobs = case
    d = f"{work}/{who}/c{seed}_{i}"
    os.makedirs(d, exist_ok=True)
    for f in ("ifh.trc", "line.log"):
        if os.path.exists(f"{d}/{f}"):
            os.remove(f"{d}/{f}")
    m, s = pty.openpty()
    tty.setraw(s)
    name = os.ttyname(s)
    conf = dict(cfg, ObdComPort=name, IfhTrace=3, TracePath=d)
    w = [f"c{i}", ";".join(f"{k}={v}" for k, v in conf.items()), ifh, "100000", "0", prg] + jobs
    ecu = Ecu(m, d + "/line.log", script)
    e = dict(os.environ, **env, LD_PRELOAD=work + "/serial_shim.so", SERIAL_SHIM_PORT=name, SERIAL_SHIM_LOG=d + "/line.log")
    begin = time.monotonic()
    p = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=e)
    try:
        p.stdout_data, p.stderr_data = p.communicate(fuzz_vm.line(w), timeout=int(os.environ.get("LIMIT", 180)))
    except subprocess.TimeoutExpired:
        p.kill()
        p.stdout_data, p.stderr_data = p.communicate()
    if os.environ.get("TIMES"):
        print(f"time {i} {kind} {who} {time.monotonic() - begin:.1f} s, exit {p.returncode}", flush=True)
    ecu.close()
    os.close(m)
    os.close(s)
    res = [compare.normalise(l) for l in p.stdout_data.decode("utf-8", "replace").splitlines()] + ([f"exit {p.returncode} {(p.stderr_data[:20] + p.stderr_data[-300:])}"] if p.returncode else [])
    events, pulses = line_events(d + "/line.log")
    return {"results": res, "line": events, "trace": trace(d + "/ifh.trc"), "ecu": [ecu.error] if ecu.error else []}, pulses


def with_pauses(case, ms):
    """The same case with a pause after every job"""
    jobs = [k for j in case[-1] for k in ([j] if j.startswith("!") else [j, f"!{ms}"])]
    return (*case[:-1], jobs)


def run_case(seed, i, work, prg, cmds, retries, pause=0):
    case = make_case(seed, i)
    if pause:
        case = with_pauses(case, pause)
    seen, pulses = [[], []], [[], []]
    for _ in range(retries + 1):
        for k, (who, cmd) in enumerate(cmds):
            o, q = run_one(case, i, seed, work, prg, who, cmd)
            pulses[k] = q
            if o not in seen[k]:
                seen[k].append(o)
        if all("exit -9" in str(x[-1]["results"][-1:]) for x in seen):
            return i, "hang", seen, case, pulses
        if "Unhandled exception" in str(seen[0][-1]["results"][-1:]) and "exit" not in str(seen[1][-1]["results"][-1:]):
            return i, None, seen, case, pulses
        if any(x in seen[1] for x in seen[0]):
            return i, [], seen, case, pulses
    unordered = lambda o: dict(o, trace=sorted(o["trace"]))
    if any(unordered(x) == unordered(y) for x in seen[0] for y in seen[1]):
        return i, "order", seen, case, pulses
    bad = []
    for part, x in seen[0][-1].items():
        y = seen[1][-1][part]
        if x != y:
            n = next((k for k, (p, q) in enumerate(zip(x, y)) if p != q), min(len(x), len(y)))
            bad.append((part, n, x[max(0, n - 3) : n + 3], y[max(0, n - 3) : n + 3]))
    if not pause:
        # .NET needs longer from the end of a job to the next one, in which late bytes arrive and idle telegrams are sent
        for ms in (40, 100, 170):
            if run_case(seed, i, work, prg, cmds, retries, ms)[1] in ([], "order"):
                return i, "pause", seen, case, pulses
    return i, bad or [("order", 0, [], [])], seen, case, pulses


def main():
    seed, count, work, oracle, rust = int(sys.argv[1]), int(sys.argv[2]), os.path.abspath(sys.argv[3]), sys.argv[4], sys.argv[5]
    os.makedirs(work, exist_ok=True)
    here = os.path.dirname(os.path.abspath(__file__))
    subprocess.run(["gcc", "-shared", "-fPIC", "-O2", "-o", work + "/serial_shim.so", here + "/serial_shim.c", "-ldl"], check=True)
    prg = work + "/serial.prg"
    make_prg(prg)
    cmds = [("cs", ["dotnet", oracle, "run"]), ("rs", [rust, "run"])]
    only = range(count) if len(sys.argv) < 7 else [int(sys.argv[6])]
    total, telegrams, failed, repeated, crashed, order, hung, kinds, deltas = 0, 0, 0, 0, 0, 0, 0, {}, []
    if os.environ.get("KIND"):  # only the cases of some protocols
        only = [i for i in only if re.search(os.environ["KIND"], make_case(seed, i)[0])]
    record, answers, paused = {}, 0, 0
    with ThreadPoolExecutor(int(os.environ.get("JOBS", 6))) as pool:
        for i, bad, seen, (kind, ifh, env, script, cfg, jobs), pulses in (f.result() for f in as_completed([pool.submit(run_case, seed, i, work, prg, cmds, int(os.environ.get("RETRIES", 4))) for i in only])):
            total += 1
            if bad == []:
                record[i] = seen[0] + seen[1]
            crashed += bad is None
            answers += any(re.match(r" \((Resp|Rec|Frequent)\): \w", l) or l.startswith("ELM CMD rec: ") for l in seen[0][0]["trace"])
            repeated += len(seen[0]) + len(seen[1]) > 2
            telegrams += sum(l.startswith("WRITE") for l in seen[0][0]["line"])
            order += bad == "order"  # lines of two threads
            hung += bad == "hang"
            if bad == "hang":
                print(f"time limit: case {i} {kind}", flush=True)
            paused += bad == "pause"
            if bad == "pause":
                print(f"equal only with a pause between the jobs: case {i} {kind}", flush=True)
            bad = [] if bad in ("order", "hang", "pause") else bad
            failed += bool(bad)
            k = kinds.setdefault(kind, [0, 0])
            k[0] += 1
            k[1] += bool(bad)
            if not bad and len(pulses[0]) == len(pulses[1]):
                deltas += [b - a for a, b in zip(*pulses)]
            if bad and failed <= 12:
                print(f"DIFF case {i}: {kind} {ifh} {env} {cfg}\n  jobs {[j[:60] for j in jobs]}")
                for part, n, x, y in bad:
                    print(f"  {part} {n}\n    C#   {[l[:150] for l in x]}\n    Rust {[l[:150] for l in y]}", flush=True)
    pickle.dump(record, open(work + "/seen.pickle", "wb"))  # for mutate_line.py
    print("cases, differences:", " ".join(f"{k}:{a},{b}" for k, (a, b) in sorted(kinds.items())))
    if deltas:
        deltas.sort()
        print(f"DTR pulses: {len(deltas)}, Rust - C#: median {deltas[len(deltas) // 2]:.2f} ms, 5%..95% {deltas[len(deltas) // 20]:.2f}..{deltas[-1 - len(deltas) // 20]:.2f} ms")
    print(f"{total} cases, {answers} with answers, {telegrams} telegrams, {repeated} cases with several outcomes, {crashed} cases that crash the original, {order} cases with the same trace lines in another order, {hung} cases where both reach the time limit, {paused} cases that need a pause between the jobs, {failed} cases differ")
    sys.exit(bool(failed))


if __name__ == "__main__":
    main()
