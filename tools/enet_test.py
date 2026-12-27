#!/usr/bin/env python3
"""Ethernet transport test: both implementations talk to the same scripted ECU over real sockets.

usage: enet_test.py <seed> <cases> <work dir> <OracleHost.dll> <ediabas-host>

Every case has its own loopback address with an ECU that speaks HSFZ or DoIP and misbehaves in ways
chosen by the seed (missing or wrong acknowledges, negative responses 78, split or late telegrams,
closed connections, ...).  The bytes received by the ECU, the job results and the interface trace
have to be the same.  Cases whose outcome depends on timing are repeated, see `run_case`.  Texts of socket exceptions are not compared.
"""
import os
import random
import re
import select
import socket
import struct
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor

import compare
import fuzz_vm

TESTER = {False: 0xF4, True: 0x0EF3}


def make_prg(path):
    p = fuzz_vm.Prg(random.Random(1), "enet", os.path.dirname(path))
    S, L = (lambda i: (1, bytes([i]))), (lambda i: (4, bytes([i])))
    imm = lambda v: (7, struct.pack("<I", v))
    jobs = []

    def job(name, *steps):
        j = fuzz_vm.Job(random.Random(1), p)
        j.prg.requests = []
        for s in steps:
            if s == "snapshot":
                j.snapshot()
            else:
                j.emit(s[0], *[j.immstr(o) if isinstance(o, bytes) else o for o in s[1:]])
        j.emit("eoj")
        jobs.append((name, bytes(j.code)))

    par10f = struct.pack("<7I", 0x10F, 0, 500, 0, 0, 3, 900)
    par110 = struct.pack("<30I", *[{0: 0x110, 7: 400, 9: 800, 10: 1}.get(i, 0) for i in range(30)])
    send = [("pary", S(0x1C)), ("xsend", S(0x1D), S(0x1C)), ("ergy", b"ANT\0", S(0x1D))]
    mask = ("settmr", imm(0xFFFFFFFF))
    done = ("ergw", b"DONE\0", (6, struct.pack("<H", 1)))
    job("INITIALISIERUNG", done)
    job("SEND", ("xconnect",), ("xsetpar", par10f), *send)
    job("SEND110", ("xconnect",), ("xsetpar", par110), *send)
    job("PLAIN", *send)
    job("REPEAT", mask, ("xconnect",), ("xsetpar", par10f), ("xreps", imm(2)), *send, "snapshot")
    job("TRY", mask, ("xconnect",), ("xsetpar", par10f), *send, "snapshot")
    job("IGN", mask, ("xconnect",), ("xignit", L(0x19)), ("xbatt", L(0x1A)), "snapshot")
    job("STATE", mask, ("xstate", S(0x1C)), ("xloopt", L(0x19)), ("xvers", L(0x1A)), ("xtype", S(0x1D)), "snapshot")
    job("HANGUP", mask, ("xhangup",), "snapshot")
    job("RESET", mask, ("xreset",), "snapshot")
    fuzz_vm.write(path, p.pack(jobs, 64))


class Ecu:
    """One vehicle: diagnostic, control and identification ports on one address."""

    def __init__(self, ip, script):
        self.ip, self.s = ip, script
        self.log, self.alive, self.datagrams = [], [], []
        self.count = 0
        self.stop = False
        self.conns = []
        self.threads = []
        self.lock = threading.Lock()
        self.socks = []
        if script["tcp"]:
            self.listen(6801, lambda c: self.diag(c, False))
            self.listen(13400, lambda c: self.diag(c, True))
            self.listen(6811, self.control)
        self.udp(6811, self.ident)
        self.udp(13400, self.doip_ident)
        self.udp(427, lambda data: self.s["icom"])

    def thread(self, f, *a):
        t = threading.Thread(target=f, args=a, daemon=True)
        t.start()
        self.threads.append(t)

    def note(self, text):
        with self.lock:
            self.log.append(text)

    def listen(self, port, f):
        s = socket.socket()
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind((self.ip, port))
        s.listen()
        self.socks.append(s)

        def accept():
            while True:
                try:
                    c, _ = s.accept()
                except OSError:
                    return
                if self.stop:
                    return
                c.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                self.note(f"connect {port}")
                self.conns.append(c)
                self.thread(f, c)

        self.thread(accept)

    def udp(self, port, f):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.bind((self.ip, port))
        self.socks.append(s)

        def loop():
            while True:
                try:
                    data, addr = s.recvfrom(2000)
                except OSError:
                    return
                if self.stop:
                    return
                self.datagrams.append(f"{port} {data.hex()}")
                answer = f(data)
                if answer:
                    s.sendto(answer, addr)

        self.thread(loop)

    def close(self):
        self.stop = True
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            for port in (6811, 13400, 427):  # ends the blocking calls
                s.sendto(b"", (self.ip, port))
        for s in self.socks + self.conns:
            try:
                s.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            s.close()
        for t in self.threads:
            t.join(3)

    def ident(self, data):
        return b"\0\0\0\x32\0\x11" + b"DIAGADR10BMWMAC001A37000001BMWVINWBA00000000000001" if self.s["ident"] else None

    def doip_ident(self, data):
        gw = self.s["gateway"]
        if gw is None:
            return None
        body = b"WBA00000000000001" + struct.pack(">H", gw) + bytes(6) + bytes(6) + b"\0\0"
        return b"\x03\xfc\0\x04" + struct.pack(">I", len(body)) + body

    def recv(self, c, n):
        b = b""
        while len(b) < n:
            d = c.recv(n - len(b))
            if not d:
                raise OSError
            b += d
        return b

    def control(self, c):
        try:
            while True:
                self.note("control " + self.recv(c, 6).hex())
                if self.s["ignition"] is None:
                    time.sleep(0.01)
                    continue
                c.sendall(b"\0\0\0\1\0" + self.s["ignition"])
        except OSError:
            pass

    def diag(self, c, doip):
        try:
            while True:
                h = self.recv(c, 8 if doip else 6)
                n = struct.unpack(">I", h[4:] if doip else h[:4])[0]
                tel = h + self.recv(c, n)
                if (tel[2:4] == b"\0\x08") if doip else tel[5] == 0x13:
                    with self.lock:
                        self.alive.append(tel.hex())
                    continue
                self.note(self.describe(tel, doip))
                if doip and tel[2:4] == b"\0\5":
                    self.routing(c, tel)
                    continue
                if self.special(c, tel, doip):
                    continue
                steps = self.s["steps"][self.count % len(self.s["steps"])]
                self.count += 1
                for st in steps:
                    self.step(c, tel, doip, st)
        except OSError:
            pass
        self.note("closed")
        c.close()

    # hooks for `secure_test.py`
    def describe(self, tel, doip):
        return "rec " + tel.hex()

    def special(self, c, tel, doip):
        return False

    def routing(self, c, tel):
        kind = self.s["routing"]
        body = {"ok": tel[8:10] + b"\0\x10\x10", "no": tel[8:10] + b"\0\x10\x06", "other": b"\x0e\0\0\x10\x10", "short": b"\1"}.get(kind)
        if body:
            body += bytes(4) if kind != "short" else b""
            c.sendall(b"\x03\xfc\0\6" + struct.pack(">I", len(body)) + body)

    def frame(self, doip, kind, src, dst, data):
        if doip:
            return b"\x03\xfc" + struct.pack(">HIHH", {1: 0x8001, 2: 0x8002, 0xFF: 0x8003}.get(kind, kind), len(data) + 4, src, dst) + data
        return struct.pack(">IBBBB", len(data) + 2, 0, kind & 0xFF, src & 0xFF, dst & 0xFF) + data

    def step(self, c, tel, doip, st):
        op, *a = st
        if op != "wait":
            time.sleep(0.02)  # separate segments: otherwise both sides depend on how the reads fall
        src, dst = struct.unpack(">HH", tel[8:12]) if doip else (tel[6], tel[7])
        data = tel[12:] if doip else tel[8:]
        if op == "ack":
            limit = 5 if doip else 5  # 13 bytes of the HSFZ telegram in total
            echo = data[: a[0] if a else limit]
            c.sendall(self.frame(doip, 2, dst, src, b"\0" + echo) if doip else self.frame(False, 2, src, dst, echo))
        elif op == "badack":
            c.sendall(self.frame(doip, 2, dst, src, b"\0" + b"\xEE") if doip else self.frame(False, 2, src, dst, b"\xEE\xEE"))
        elif op == "ackaddr":
            c.sendall(self.frame(doip, 2, dst ^ 1, src, b"\0") if doip else self.frame(False, 2, src, dst ^ 1, b""))
        elif op == "nack":
            c.sendall(self.frame(True, 0xFF, dst, src, bytes([a[0]])) if doip else b"\0\0\0\0\0\xff")
        elif op == "gateway":
            c.sendall(b"\0\0\0\0\0" + bytes([a[0]]))
        elif op == "type":
            c.sendall(self.frame(doip, a[0], dst, src, b"\1\2\3"))
        elif op == "raw":
            c.sendall(a[0])
        elif op == "wait":
            time.sleep(a[0])
        elif op == "close":
            c.shutdown(socket.SHUT_RDWR)
            raise OSError
        elif op == "answer":
            source, body, split = a
            f = self.frame(doip, 1, dst if source is None else source, src, body)
            if split is None:
                c.sendall(f)
            else:
                at, pause = split
                at = max(1, min(at, len(f) - 1))
                c.sendall(f[:at])
                time.sleep(pause)
                c.sendall(f[at:])


def make_steps(r, doip):
    ack = ("ack",)
    pos = lambda n=None: bytes([0x62]) + r.randbytes((r.choice([0, 1, 5, 0x3E, 0x3F, 0x40, 0xFE, 0xFF, 0x100, 0x1234]) if n is None else n))
    ans = lambda src=None, body=None, split=None: ("answer", src, body or pos(), split)
    nr78 = lambda src=None: ("answer", src, b"\x7f\x22\x78", None)
    noise = ("raw", bytes.fromhex("03fc000700000000" if doip else "000000020012" + "00f4"))
    k = r.choice(["ok"] * 8 + ["short", "none", "noack", "nack", "badack", "ackaddr", "gateway", "type", "split", "late", "close", "closelate",
                  "nr78", "nr78", "nr78many", "nr78two", "noise", "noise", "unknown", "twoans", "longack", "nr21", "datafirst", "badlen", "dup", "error"])
    return {
        "ok": [ack, ans()], "short": [("ack", r.randrange(5)), ans()], "none": [ack], "noack": [], "nack": [("nack", r.choice([0, 0, 2, 6]))],
        "badack": [("badack",)], "ackaddr": [("ackaddr",), ans()],
        "gateway": [("gateway", r.choice([0x40, 0x42, 0x4F]))] if not doip else [("nack", 3)],
        "type": [ack, ("type", 0x8009 if doip else 0x55), ans()],
        "split": [ack, ans(None, pos(20), (r.randrange(1, 30), 0.03))], "late": [ack, ans(None, pos(20), (r.randrange(9, 25), 0.38))],
        "close": [("close",)], "closelate": [ack, ("close",)],
        "nr78": [ack] + [nr78()] * r.randrange(1, 4) + [ans()], "nr78many": [ack] + [nr78()] * 5 + [ans()],
        "nr78two": [ack, nr78(0x12), nr78(0x40), ans(0x12), ans(0x40)] + ([] if r.random() < 0.5 else [ans(0x29)]),
        "noise": [noise, ack, noise, ans()],
        "unknown": [("raw", bytes.fromhex("000000040010" + "00000000" if not doip else "03fc0011000000021234")), ack, ans()],
        "twoans": [ack, ans(0x12), ans(0x40)], "longack": [("ack", 12), ans()], "nr21": [ack, ans(None, b"\x7f\x22\x21")],
        "datafirst": [ans(None, pos(3)), ack, ans()], "badlen": [ack, ("raw", bytes.fromhex("000200000001f110" if not doip else "03fc800100020000"))],
        "dup": [ack, ack, ans()], "error": [ack, ("raw", bytes.fromhex("03fc00000000000101" if doip else "0000000000ff"))],
    }[k]


def make_case(seed, i):
    r = random.Random(f"{seed}/{i}")
    ip = f"127.{1 + seed % 250}.{i >> 8}.{1 + i % 250}"
    doip = r.random() < 0.5
    jobs = []
    for _ in range(r.randrange(2, 6)):
        n = r.choice(["SEND"] * 3 + ["SEND110", "PLAIN", "REPEAT", "TRY", "TRY", "IGN", "STATE", "HANGUP", "RESET"])
        if n in ("SEND", "SEND110", "PLAIN", "REPEAT", "TRY"):
            data = r.randbytes(r.choice([1, 2, 3, 6, 0x3F, 0x40, 0xFF, 0x100, 2000]))
            head = bytes([0x80 | (len(data) if len(data) < 0x40 else 0), r.choice([0x10, 0x12, 0x40]), r.choice([0xF1] * 5 + [0xF4])])
            head += b"" if len(data) < 0x40 else bytes([len(data)]) if len(data) < 0x100 else b"\0" + struct.pack(">H", len(data))
            n += "#|" + (head + data).hex().upper()
            if r.random() < 0.03:
                n = n.split("#")[0] + "#|" + head.hex().upper()
        jobs.append(n)
    script = {
        "steps": [make_steps(r, doip) for _ in range(8)],
        "tcp": r.random() < 0.96,
        "gateway": r.choice([0x10] * 12 + [0x11, None]) if doip else r.choice([0x10, None]),
        "ident": r.random() < 0.9,
        "ignition": r.choice([b"\x10\x05", b"\x10\x05", b"\x10\x0D", b"\x10\x01", b"\x11\x05", None]),
        "routing": r.choice(["ok"] * 12 + ["no", "other", "short", "none"]),
        "icom": None,
    }
    cfg = {"Simulation": 0, "EnetTimeoutConnect": 1000, "TimeoutAcknowledge": 300, "EnetAddRecTimeout": 300, "EnetHostIdentService": ip}
    cfg["EnetVehicleProtocol"] = r.choice(["DoIP"] * 3 + ["DoIP,HSFZ"] if doip else ["HSFZ"] * 3 + ["HSFZ,DoIP"])
    cfg["EnetRemoteHost"] = r.choice([ip] * 3 + ["auto", f"{ip}:DoIP" if doip else f"{ip}:HSFZ", f"{ip}:DoIP:13400" if doip else f"{ip}:HSFZ:6801:6811",
                                                  f"{ip}:6801" if not doip else ip])
    if r.random() < 0.1:
        cfg["RetryComm"] = r.choice([0, 1])
    if r.random() < 0.1:
        cfg.update({"EnetTesterAddress": "0xF5", "DoIPTesterAddress": "0EF4", "EnetIgnitionVoltage": 11000, "EnetBatteryVoltage": 13000})
    if cfg["EnetRemoteHost"] == "auto" and "," in cfg["EnetVehicleProtocol"]:
        script["ident"] = not doip  # the first answer wins, so there must be only one
        script["gateway"] = script["gateway"] if doip else None
    return ip, script, ";".join(f"{k}={v}" for k, v in cfg.items()), jobs


STAMP = re.compile(r"^\d\d\.\d\d\.\d\d \d\d:\d\d:\d\d\.\d\d\d ?:? ?", re.M)
SKIP = re.compile(r"Date: |EDIABAS (assembly path|config file)|   at |---|System\.|Connection re|Broken pipe|Unable to|An invalid IP|Cannot access|Object name")
ASYNC = re.compile(r"Ignoring|\*\*\* (Ignoring|Error response|Protocol|DoIp routing rejected)|Alive|Nr78|TcpControl")


def trace(path):
    try:
        text = open(path, encoding="utf-8-sig", errors="replace").read()
    except OSError:
        return [], []
    lines = [re.sub(r"(?i)((?:exception|failed, exception):).*", r"\1", l) for l in compare.kinds(STAMP.sub("", text).splitlines()) if not SKIP.match(l.lstrip("\ufeff"))]
    return [l for l in lines if not ASYNC.match(l.strip(" ("))], sorted(l for l in lines if ASYNC.match(l.strip(" (")))


def run_one(case, i, seed, work, prg, who, cmd):
    ip, script, cfg, jobs = case
    d = f"{work}/{who}/c{seed}_{i}"
    os.makedirs(d, exist_ok=True)
    if os.path.exists(d + "/ifh.trc"):
        os.remove(d + "/ifh.trc")
    w = [f"c{i}", cfg + f";IfhTrace=2;TracePath={d}", "ENET", "100000", "0", prg] + [x for j in jobs for x in (j, "!70")]
    ecu = Ecu(ip, script)
    a, code, err = compare.run(cmd, fuzz_vm.line(w))
    time.sleep(0.02)
    ecu.close()
    res = [compare.normalise(l) for l in a] + ([f"exit {code} {err[-400:]}"] if code else [])
    main, other = trace(d + "/ifh.trc")
    with ecu.lock:
        wire = sorted((l for l in ecu.log if l != "closed"), key=lambda l: "6811" in l or "control" in l)
        return {"results": res, "wire": wire, "alive": ecu.alive, "udp": sorted(ecu.datagrams), "trace": main, "async": other}


def run_case(seed, i, work, prg, cmds, retries):
    """A send discards what has been received so far, so telegrams left over from the last answer race
    with it (the pause "!70" between the jobs lets most of them arrive) and one case can have several correct outcomes.  Therefore a case that differs is repeated
    on both sides; it counts as different unless one outcome of the port equals one of the original."""
    case = make_case(seed, i)
    seen = [[], []]
    for _ in range(retries + 1):
        for k, (who, cmd) in enumerate(cmds):
            o = run_one(case, i, seed, work, prg, who, cmd)
            if o not in seen[k]:
                seen[k].append(o)
        if any(x in seen[1] for x in seen[0]):
            return i, [], seen, case
    bad = []
    for part, x in seen[0][0].items():
        y = seen[1][0][part]
        if x != y:
            n = next((k for k, (p, q) in enumerate(zip(x, y)) if p != q), min(len(x), len(y)))
            bad.append((part, n, x[max(0, n - 2) : n + 3], y[max(0, n - 2) : n + 3]))
    return i, bad, seen, case


def main():
    seed, count, work, oracle, rust = int(sys.argv[1]), int(sys.argv[2]), os.path.abspath(sys.argv[3]), sys.argv[4], sys.argv[5]
    os.makedirs(work, exist_ok=True)
    prg = work + "/enet.prg"
    make_prg(prg)
    cmds = [("cs", ["dotnet", oracle, "run"]), ("rs", [rust, "run"])]
    only = range(count) if len(sys.argv) < 7 else [int(sys.argv[6])]
    total, telegrams, failed, repeated = 0, 0, 0, 0
    with ThreadPoolExecutor(6) as pool:
        for i, bad, seen, (_, script, cfg, jobs) in pool.map(lambda i: run_case(seed, i, work, prg, cmds, 5), only):
            total += 1
            repeated += len(seen[0]) + len(seen[1]) > 2
            telegrams += sum(l.startswith("rec") for l in seen[0][0]["wire"])
            failed += bool(bad)
            if bad and failed <= 12:
                print(f"DIFF case {i}: {cfg}\n  jobs {[j[:40] for j in jobs]}\n  routing={script['routing']} gateway={script['gateway']} ident={script['ident']} tcp={script['tcp']}")
                for part, n, x, y in bad:
                    print(f"  {part} {n}\n    C#   {[l[:150] for l in x]}\n    Rust {[l[:150] for l in y]}")
    print(f"{total} cases, {telegrams} telegrams received by the ECU, {repeated} cases with several outcomes, {failed} cases differ")
    sys.exit(bool(failed))


if __name__ == "__main__":
    main()
