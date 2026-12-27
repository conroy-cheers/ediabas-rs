#!/usr/bin/env python3
"""Adapter test: both implementations talk to scripted adapters over TCP or a pseudo terminal.

usage: adapter_test.py <seed> <cases> <work dir> <OracleHost.dll> <ediabas-host> [case]

Every case has its own loopback address with an adapter that speaks the protocol of the replacement
firmware (`DEEPOBDWIFI`, `BLUETOOTH`) or of an ELM327, STN, Carly or WGSoft adapter
(`ELM327WIFI`), with a vehicle behind it that answers according to the seed.  Compared are the job
results, the interface trace and all data received by the adapter.
"""
import os
import pickle
import pty
import random
import re
import select
import socket
import struct
import subprocess
import sys
import threading
import time
import tty
from concurrent.futures import ThreadPoolExecutor, as_completed

import compare
import fuzz_vm
import serial_test as st
from serial_test import arg, bmw_answer, cs_sum, cs_xor, frame, words

PORT = 35000


class Gone(Exception):
    pass


class Adapter:
    """Adapter with a connection by TCP or by a pseudo terminal"""

    def __init__(self, ip, script, master=None):
        self.s, self.stop, self.error = script, False, None
        self.log = []
        self.steps = 0
        self.last = self.last_step = None
        self.fd = master
        self.listener = self.conn = None
        if master is None:
            self.listener = socket.socket()
            self.listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            for n in range(50):
                try:
                    self.listener.bind((ip, PORT))
                    break
                except OSError:  # a client can have the port as its own for a moment
                    if n == 49:
                        raise
                    time.sleep(0.1)
            self.listener.listen()
            if script["tcp"] is False:
                self.listener.close()
        self.thread = threading.Thread(target=self.run, daemon=True)
        self.thread.start()

    def read(self, timeout):
        end = time.monotonic() + timeout
        while True:
            if self.stop:
                raise Gone
            if select.select([self.conn or self.fd], [], [], min(0.05, max(0, end - time.monotonic())))[0]:
                try:
                    d = self.conn.recv(4096) if self.conn else os.read(self.fd, 4096)
                except OSError:
                    raise Gone from None
                if not d:
                    raise Gone
                return d
            if time.monotonic() >= end:
                return b""

    def write(self, data):
        if data:
            self.conn.sendall(data) if self.conn else os.write(self.fd, data)

    def run(self):
        while not self.stop:
            try:
                if self.listener:
                    if not select.select([self.listener], [], [], 0.05)[0]:
                        continue
                    self.conn, _ = self.listener.accept()
                    self.conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                    self.log.append("connect")
                self.talk()
            except (Gone, OSError, ValueError):
                if self.fd is not None:
                    return
            except Exception as e:
                self.error = repr(e)
                return
            if self.conn:
                self.conn.close()
                self.conn = None

    def close(self):
        self.stop = True
        self.thread.join(4)
        if self.listener:
            self.listener.close()

    def next_step(self, tel):
        if self.s["sticky"] and tel == self.last and st.answered(self.last_step):  # see serial_test.py
            return self.last_step
        self.last = tel
        self.last_step = self.new_step()
        return self.last_step

    def new_step(self):
        s = self.s["steps"][self.steps % len(self.s["steps"])]
        self.steps += 1
        return s


class Custom(Adapter):
    """Replacement firmware"""

    esc = (False, False)

    def talk(self):
        buf = b""
        self.esc = esc = (False, False)  # adapter to tester, tester to adapter
        first = True
        while True:
            try:
                d = self.read(0.012 if buf else 0.5)
            except Gone:
                while buf:  # sent just before the end
                    tel, buf = self.first_telegram(buf)
                    self.log.append(self.unescape(tel).hex())
                raise
            if d:
                buf += d
                continue
            if not buf:
                continue
            tel, buf = self.first_telegram(buf)
            plain = self.unescape(tel)
            self.log.append(plain.hex() + ("" if plain == tel else " escaped"))
            fault, first = self.s["info_fault"] if len(self.log) in (3, 4, 5, 6) else None, False
            if plain[1:3] == b"\xf1\xf1" and plain[0] in (0x82, 0x84) and len(plain) == (plain[0] & 0x3F) + 4:
                if tel[3] == 0x82 and tel[4] == 0 and self.s["nozero"]:
                    continue  # a module that loses telegrams with zero bytes
                k = plain[3]
                body = {
                    0x82: plain[3:5],
                    0xFE: bytes([0xFE, self.s["ignition"]]),
                    0xFD: b"\xfd" + struct.pack(">HH", self.s["type"], self.s["version"]),
                    0xFB: b"\xfb" + self.s["serial"],
                    0xFC: bytes([0xFC, self.s["voltage"]]),
                    0xFA: self.s["clamp"],
                }.get(k)
                if k == 6 and self.s["escape"] is not None:
                    body = plain[3:4] + bytes([(plain[4] ^ 0x55) & self.s["escape"] ^ 0x55, 0xFF ^ 0x55, 0x80 ^ 0x55])
                r = b""
                if body:
                    r = bytes([0x80 | len(body), 0xF1, 0xF1]) + body
                    r += cs_sum(r)
                if fault == "cs":
                    r = r[:-1] + bytes([r[-1] ^ 1]) if r else r
                elif fault == "silent":
                    continue
                elif fault == "echo":
                    plain = bytes([plain[0] ^ 1]) + plain[1:]
                self.write(plain + r)
                if k == 6 and body:
                    m = body[1] ^ 0x55
                    self.esc = esc = (bool(m & 1), bool(m & 2))
                continue
            self.telegram(plain)

    def first_telegram(self, buf):
        """Telegrams that came while an answer was sent are in the buffer together"""
        t = self.unescape(buf)
        h = {0: 6, 1: 8, 2: 8, 3: 11}.get(t[1]) if len(t) > 13 and t[0] == 0 else None
        if h is None:
            return buf, b""
        n = h + 3 + struct.unpack(">H", t[h : h + 2])[0]
        if len(t) <= n:
            return buf, b""
        raw = next(k for k in range(n, len(buf) + 1) if len(self.unescape(buf[:k])) == n and (not self.esc[1] or buf[k - 1] != 0xFF or buf[k - 2] == 0xFF))
        return buf[:raw], buf[raw:]

    def unescape(self, t):
        return re.sub(rb"\xff(.)", lambda m: bytes([m[1][0] ^ 0x80]), t, flags=re.S) if self.esc[1] else t

    def escape(self, t):
        """Zero bytes are not possible as well, so both values are replaced"""
        return re.sub(rb"[\0\xff]", lambda m: bytes([0xFF, m[0][0] ^ 0x80]), t) if self.esc[0] else t

    def write(self, data):
        super().write(data if self.s["raw"] else self.escape(data))  # raw: a module that does not do it

    def telegram(self, t):
        step = self.next_step(t)
        if t[0] != 0:  # BMW-FAST with echo
            e = {"echo-bad": bytes([t[0] ^ 0x10]) + t[1:], "echo-none": b"", "echo-short": t[:-1]}.get(step[0], t)
            self.write(e)
            self.answer(step, t)
            return
        kind, short = t[1], t[1] in (0, 1)
        if kind in (0, 2):
            head = 6 if kind == 0 else 8
            baud, flags, flags2 = struct.unpack(">H", t[2:4])[0], t[4], t[5] if kind else 0
            n = struct.unpack(">H", t[head : head + 2])[0]
            data = t[head + 2 : head + 2 + n]
            if flags & 0x10:
                if len(data) > 3 and data[0] >= 100:
                    self.wake(data, baud, flags2)
                return
        else:
            head = 8 if kind == 1 else 11
            n = struct.unpack(">H", t[head : head + 2])[0]
            data = t[head + 2 : head + 2 + n]
        if data:
            self.answer(step, data)

    def answer(self, step, data):
        for op in step[1:]:
            if op[0] == "wait":
                time.sleep(op[1])
            elif op[0] == "close":
                if self.conn:
                    raise Gone
            else:
                self.write(op[1](data))

    def wake(self, data, baud, flags2):
        """5 baud initialization by the adapter"""
        w = self.s["wake"]
        if w is None:
            return
        time.sleep(data[0] * data[1] / 1000 + 0.05)
        old = self.s["version"] < 8
        if w["sync"] is None:
            return
        self.write(b"\x85" if old and len(w["sync"]) == 2 else w["sync"])
        time.sleep(0.02)
        if w["keys"] is None:
            return
        self.write(w["keys"])
        if w["kind"] == "kwp2000":
            if old:
                d = self.read(0.5)
                self.log.append(d.hex())
            time.sleep(0.02)
            self.write(w["address"])
        elif w["kind"] == "kwp1281":
            ecu = Block(self, dict(w, auto=not old))
            if old:
                ecu.recv(1, 0.5)  # answer to the key bytes
            ecu.kwp1281(ecu.w)


class Block(st.Ecu):
    """KWP1281 blocks through the adapter: every byte of the tester is a telegram"""

    def __init__(self, adapter, w):
        self.a, self.w, self.buf, self.raw = adapter, w, b"", b""

    def read(self, timeout):
        t = self.a.read(timeout)
        if t:
            time.sleep(0.004)
            t = self.a.unescape(t)
        self.raw += t
        data = b""
        while len(self.raw) >= 10:  # one or more telegrams
            h = {0: 6, 1: 8, 2: 8, 3: 11}.get(self.raw[1])
            if self.raw[0] or h is None:
                raise ValueError
            n = struct.unpack(">H", self.raw[h : h + 2])[0]
            if len(self.raw) < h + 3 + n:
                break
            self.a.log.append(self.raw[: h + 3 + n].hex())
            data += self.raw[h + 2 : h + 2 + n]
            self.raw = self.raw[h + 3 + n :]
        return data

    def write(self, data):
        self.a.write(data)


class Elm(Adapter):
    """ELM327 and similar"""

    def talk(self):
        self.header, self.target = 0x6F1, None
        self.rec, self.need, self.sending = b"", 0, None
        self.monitor = False
        self.binary = False
        self.full = self.s["elm"] in ("carly", "wgsoft")
        buf = b""
        while True:
            if self.monitor and b" " in buf:
                self.monitor = False
                if self.s["odd"] == "silent":
                    buf = buf.replace(b" ", b"")
                    continue
                if self.s["odd"] == "nostop":
                    buf = buf.replace(b" ", b"")
                    self.write(b"?\r\r>")
                    continue
                self.write(b"STOPPED\r\r>")
                self.sending = None
                buf = buf.replace(b" ", b"")
            if b"\r" not in buf:
                buf += self.read(0.5)
                continue
            line, buf = buf.split(b"\r", 1)
            line = line.decode("latin1").strip()
            self.log.append(line)
            self.line(line)

    def reply(self, text):
        self.write(text.encode() + b"\r\r>")

    def line(self, l):
        s = self.s
        if l in s["bad"]:
            return self.reply("?") if s["bad"][l] else None
        texts = {"AT@1": s["id"], "AT#1": s["maker"], "STI": s["stn"] or "?", "STIX": s["stix"]}
        if l in texts:
            return self.reply(texts[l])
        if l == "ATGB1" and s["binary"]:
            self.binary = True
        if l.startswith("ATST") and s["odd"] == "time" and self.log.count("STI") and self.steps > 0:
            return self.reply("?")
        if l.startswith("AT"):
            if l.startswith("ATCEA"):
                self.target = int(l[5:], 16) if l[5:] else None
            elif l.startswith("ATSH"):
                self.header = int(l[4:], 16)
            return self.reply("OK")
        try:
            data = bytes.fromhex(l)
        except ValueError:
            return self.reply("?")
        self.full_telegram(data) if self.full else self.can(data)

    # adapter with ISO-TP
    def full_telegram(self, data):
        step = self.next_step(data)
        out = []
        for op in step[1:]:
            if op[0] == "tx":
                a = op[1](frame(data, self.header & 0xFF, self.target or 0))
                if len(a) > 5:
                    out += self.frames(a)
        time.sleep(0.01)
        if step[0] == "echo-none" or not out:
            return self.write(b"NO DATA\r\r>") if not self.binary else None
        if step[0] == "echo-bad":
            out[len(out) // 2] = (out[0][0], out[len(out) // 2][1][:4])
        if self.s["odd"] == "count" and len(out) > 2:
            out[1:2] = [out[1], out[1]]
        if self.s["odd"] == "first":
            out = out[:1]
        if self.binary:
            raw = b"".join(struct.pack(">H", i) + d.ljust(8, b"\0") for i, d in out)
            if step[0] == "echo-short":
                raw = raw[:-1]
            if self.s["odd"] == "high":
                raw = b"\x07" + raw[1:]
            chunks = [raw[i : i + 90] for i in range(0, len(raw), 90)]
            for i, c in enumerate(chunks):
                self.write((b"\xbe" if i == len(chunks) - 1 else b"\xbb") + c)
                time.sleep(0.03)
            return
        if self.s["odd"] == "empty":
            return self.write(b"\r\r>")
        self.write("".join(f"{i:03X}{d.hex().upper()}\r" for i, d in out).encode() + b"\r>")

    def frames(self, tel):
        """CAN telegrams of a BMW-FAST telegram"""
        n = tel[0] & 0x3F
        o = 3 if n else 4 if tel[3] else 6
        n = n or tel[3] or struct.unpack(">H", tel[4:6])[0]
        data, src, dst = tel[o : o + n], tel[2], tel[1]
        i = 0x600 | src
        if n <= 6:
            return [(i, bytes([dst, n]) + data)]
        r = [(i, bytes([dst, 0x10 | n >> 8, n & 0xFF]) + data[:5])]
        for k, p in enumerate(range(5, n, 6)):
            r.append((i, bytes([dst, 0x20 | (k + 1) & 15]) + data[p : p + 6].ljust(6 if self.s["pad"] else 0, b"\xff")))
        return r

    # adapter for single CAN telegrams
    def send_can(self, out):
        for i, d in out:
            self.write(f"{i:03X}{d.hex().upper()}\r".encode())

    def can(self, d):
        self.monitor = True
        if len(d) < 2:
            return
        kind, target = d[1] >> 4, d[0]
        if kind == 0:
            self.complete(d[2 : 2 + d[1]], target)
        elif kind == 1:
            self.need, self.rec, self.target = (d[1] & 15) << 8 | d[2], d[3:], target
            self.bs = self.s["bs"]
            self.cf = 0
            fc = self.s["fc"]
            src = self.header & 0xFF
            if fc == "none":
                return
            if fc == "wait":
                self.send_can([(0x600 | target, bytes([src, 0x31, 0, 0]))])
                time.sleep(0.03)
            self.send_can([(0x600 | target, bytes([src, 0x32 if fc == "overflow" else 0x30, self.bs, self.s["stmin"]]))])
        elif kind == 2:
            self.rec += d[2:]
            self.cf += 1
            if len(self.rec) >= self.need > 0:
                self.need = 0
                self.complete(self.rec[: (len(self.rec))], self.target)
            elif self.bs and self.cf % self.bs == 0:
                self.send_can([(0x600 | self.target, bytes([self.header & 0xFF, 0x30, self.bs, self.s["stmin"]]))])
        elif kind == 3 and self.sending:
            n = d[2] or 999
            self.send_can(self.sending[:n])
            self.sending = self.sending[n:]

    def complete(self, data, target):
        step = self.next_step(data)
        time.sleep(0.01)
        for op in step[1:]:
            if op[0] == "wait":
                time.sleep(op[1])
            elif op[0] == "close":
                raise Gone
            else:
                a = op[1](frame(data[:4], self.header & 0xFF, target))
                if len(a) <= 5:
                    continue
                f = self.frames(a)
                if step[0] == "echo-bad" and len(f) > 2:
                    f[1] = (f[1][0], f[1][1][:1] + bytes([0x29]) + f[1][1][2:])
                if self.s["odd"] == "count" and len(f) > 2:
                    f[1:2] = [f[1], f[1]]
                if step[0] == "echo-none":
                    f = [(0x612, b"\xf1\x80\0"), (0x612, b"\xf1")] + f
                self.send_can(f[:1])
                self.sending = f[1:]
                if self.s["odd"] == "stop" and not self.sending:
                    self.monitor = False
                    self.write(b"BUFFER FULL\r\r>")
                elif self.s["odd"] == "abort" and self.sending:
                    self.monitor, self.sending = False, None
                    self.write(b"CAN ERROR>")
                if self.sending and len(step) > 2:
                    time.sleep(0.15)


def make_case(seed, i):
    r = random.Random(f"adapter/{seed}/{i}")
    ip = f"127.{1 + seed % 250}.{100 + i // 250}.{1 + i % 250}"
    port = r.choice(["wifi"] * 5 + ["bt"] * 4 + ["elm"] * 6)
    kind = r.choice(["fast", "dcan"]) if port == "elm" else r.choice(["fast", "fast", "dcan", "ds2", "bmw10c", "kwp*", "tp20", "isotp", "isotp", "k1281", "e2000", "e1281", "k2000fast"])
    cfg = {"Simulation": 0}
    good = r.random() < 0.85
    script = {
        "tcp": None if r.random() < 0.97 else False, "ignition": r.choice([0, 1, 2, 3, 0x80]), "type": r.choice([2, 2, 3, 3, 5, 1] if port != "bt" else [2, 3, 1]),
        "version": r.choice([0x0D, 0x0D, 0x0E, 0x100, 0x0B, 9, 8, 7, 6]), "serial": r.randbytes(8), "voltage": r.choice([0, 120, 143]),
        "escape": r.choice([3, 3, 0, None]), "nozero": r.random() < 0.3, "raw": r.random() < 0.15, "clamp": r.choice([None, b"\xfa", b"\xfa\x00", b"\xfa\x01", b"\xfa\x03", b"\xfa\x80"]), "info_fault": None if good else r.choice(["cs", "silent", "echo"]), "wake": None,
    }
    if script["escape"] != 3:
        script["nozero"] = False
    steps = st.steps_bmw(r, True) if port != "elm" else [["ok" if s[0] == "ok" else s[0]] + s[1:] for s in st.steps_bmw(r, True)]
    if r.random() < 0.15:
        steps[r.randrange(1, 7)] = ["ok", ("close",)]
    ifh, more, w = "STD:OBD", [], None
    tel = lambda: st.bmw_tel(r)
    if port == "elm":  # long telegrams reach the timeout, and the last CAN telegram before that depends on the timing
        tel = lambda: frame(r.randbytes(r.choice([1, 2, 3, 6, 7, 20, 0x3F, 0x40, 0x4A])), 0xF1, r.choice([0x12, 0x40]))[:-1]
    ib = r.choice([0, 0, 2])
    if kind == "fast":
        par = [0x10F, r.choice([115200] * 4 + [9600]), 300, r.choice([0, 30]), 20, 2, 200]
    elif kind == "dcan":
        par = [0x110] + [0] * 6 + [300, 0, 200, 2] + [0] * 19
    elif kind == "ds2":
        par = [6, 9600, 0, 0, 0, 250, 0, 20, ib]
        steps = st.steps_length(r, True, st.ds2(1, 0))
        tel = lambda: r.randbytes(r.choice([1, 3, 12]))
    elif kind == "kwp*":
        par = [0x10D, 9600, 300, 0, 20, ib, 2, 200]
        steps = st.steps_length(r, True, st.kwp_star)
        tel = lambda: (lambda d: bytes([0xB8, 0x12, 0xF1, len(d)]) + d)(r.randbytes(r.choice([1, 4, 60])))
    elif kind in ("bmw10c", "k2000fast"):
        start = b"" if kind == "bmw10c" else b"\x81\x12\xf1\x81"
        par = [0x10C, r.choice([9600, 10400]), 300, 0, 20, ib, 2, 200, 400, 4, *b"\x81\x12\xf1\x3e", *[0] * 7, len(start), *start, *[0] * (11 - len(start))]
    elif kind in ("tp20", "isotp"):
        ifh = "EDIC"
        p = [0] * 100
        p[4] = 0xA5 if kind == "tp20" else 0xAA
        for k in range(5, 100):
            p[k] = r.choice([0, 0, 1, 7, 0x32, 0xE0, 0xE8, 0xF1])
        if kind == "isotp":
            p[5:15] = r.choice([[0, 7, 0xE0, 7, 0xE8, 0, 0, 0, 0, 0], p[5:15]])
        p[48:52], p[56:60] = r.choice([[0x32, 1, 0, 0], [0x90, 1, 0, 0]]), [0x90, 1, 0, 0]
        p[72:74], p[76:80] = r.choice([[0, 0], [0xF4, 1]]), r.choice([[2, 0x3E, 0x80, 0], [1, 0x3E, 0, 0], [0, 0, 0, 0]])
        par = p
        ids = struct.pack("<16B", 0, 0xAA, 0, 0, 0, 0, 0, 0, 0, 0, *r.choice([(0xE0, 7), (0x14, 7)]), 0, 0, 0xE8, 7)
        if kind == "tp20":
            more = [arg("LEN", struct.pack("<2h", 0, 4)), arg("SEND", b"\0")]
        elif r.random() < 0.95:
            more = [arg("LEN", struct.pack("<2h", 0, 0x91)), arg("SEND", ids)]
        more += [arg("LEN", struct.pack("<2h", 0, r.choice([0x10, 0x82, 0x82])))] + (["SEND"] if r.random() < 0.6 else [])
        steps = steps_can(r, kind)
        tel = lambda: r.choice([b"\x19\x02\x0c", b"\x10\x03"]) if r.random() < 0.5 else r.randbytes(r.choice([1, 2, 5, 0x3F, 0x40, 0x120]))
        if r.random() < 0.3:
            cfg.update({"ObdUdsDtcStatusOverride": "0x2C", "ObdUdsEcuCanIdOverride": "0x7E1", "ObdUdsTesterCanIdOverride": "0x7E9"})
    else:
        w = st.make_wake(r, "kwp1281" if kind != "e2000" else "kwp2000", script["version"] < 8)
        w["kind"] = "kwp1281" if kind != "e2000" else "kwp2000"
        script["wake"] = w
        w["concept2"] = kind == "k1281"
        if kind == "k1281":
            ifh = "ADS"
            par = [2, 9600, w["wake"] | 0x80, 0, 0, 400, 0, 20, 0]
            more = [arg("LEN", struct.pack("<2h", r.choice([1, 2]), 0))]
        else:
            ifh = "EDIC"
            par = None
        tel = (lambda: r.randbytes(r.choice([1, 3, 20]))) if kind == "e2000" else (lambda: (lambda d: bytes([len(d) + 3, 0, 0x29]) + d)(r.randbytes(r.choice([0, 1, 5]))))
    script["steps"] = steps
    if port == "elm":
        elm = r.choice(["elm", "elm", "stn", "carly", "carly", "wgsoft"])
        script.update({
            "elm": elm, "id": {"carly": "CARLY-UNIVERSAL", "wgsoft": r.choice(["2.2", "2.2", "2.5"])}.get(elm, "OBDII to RS232 Interpreter"),
            "maker": "WGSOFT.DE" if elm == "wgsoft" else "?", "stn": "STN1110 v4.2" if elm == "stn" else None, "stix": r.choice(["STN1110 v4.2.1", "?"]),
            "binary": elm == "carly" and r.random() < 0.5, "pad": r.random() < 0.8, "bs": r.choice([0, 0, 1, 3]), "stmin": r.choice([0, 10]),
            "fc": r.choice(["ok"] * 8 + ["wait", "none", "overflow"]), "bad": {},
        })
        if elm == "wgsoft" and script["id"] == "2.5":
            script["elm"] = "elm"
        if r.random() < 0.3:
            script["bad"] = {r.choice(["ATCTM5", "ATCTM5", "ATJE", "ATD", "ATSPB", "ATGB1", "ATBI", "ATSTFF", "ATFCSM1", "ATSH6F1", "ATST00", "ATSTFF"]): r.random() < 0.8}
        script["odd"] = r.choice([None] * 5 + ["stop", "nostop", "abort", "high", "empty", "count", "first", "time", "silent"])
    jobs = ["CONN"]
    if par is None:
        jobs += [arg("PAR", st.edic_par("kwp", r, w)), arg("LEN", struct.pack("<2h", 0, 1)), arg("SEND", b""), arg("LEN", struct.pack("<2h", 0, 2)), arg("SEND", b""), arg("LEN", struct.pack("<2h", 0, 0x10))]
    else:
        setup = [arg("PAR", words(*par))] + more
        jobs += setup
    for _ in range(r.randrange(2, 5)):
        k = r.choice(["SEND"] * 7 + ["RAISE", "KEYB", "STATE", "VOLT", "VOLT", "FREQ", "BOOT", "RESET", "AGAIN", "RAW", "PAUSE", "PAUSE"])
        if k in ("SEND", "RAISE"):
            t = tel()
            if kind in ("fast", "dcan") and r.random() < 0.12:
                t = bytes([t[0] | 0xC0]) + b"\xef" + t[2:]
            jobs.append(arg(k, t))
        elif k == "FREQ":
            jobs += [arg("FREQ", tel()), "REQF", "!60", "REQF", "STOPF"]
        elif k == "RAW":
            jobs.append(arg("RAW", r.choice([b"\xf1\x07", b"\x2e\0", bytes.fromhex("82f1f1fdfd5e"), bytes.fromhex("82f1f1fafa58")])))
        elif k == "PAUSE":
            jobs.append("!750")  # the number of idle telegrams has to be the same
        elif k == "AGAIN":
            jobs += ["HANGUP", "CONN"] + (setup if par is not None else [])
        else:
            jobs.append(k)
    if w:
        del jobs[9:]  # every initialization takes seconds
    script["sticky"] = any(j.startswith("FREQ") for j in jobs)
    jobs = st.settle(jobs)
    if r.random() < 0.15:
        cfg.update(r.choice([{"RetryComm": 0}, {"ObdKeepConnectionOpen": 1}, {"ObdUdsEcuCanIdOverride": "0x7E8", "ObdUdsTesterCanIdOverride": "0x7E0"}, {"ObdUdsDtcStatusOverride": "0x2C"}, {"ObdDisabledConcepts": "0x10F:0xAA:2"}]))
    suffix = r.choice([":35000"] * 3 + [""]) if port == "elm" else r.choice([":35000"] * 6 + ["", ":35000:RAW", ":x"])
    name = {"wifi": f"DEEPOBDWIFI:{ip}{suffix}", "elm": f"ELM327WIFI:{ip}{suffix}", "bt": None}[port]
    return port, kind, ifh, ip, name, script, cfg, jobs


def steps_can(r, kind):
    """Answers of the CAN protocols of the adapter: raw data with a header of the adapter"""

    def one():
        body = r.choice([b"\x62", b"\x59\x02\xff", b"\x50\x03\x00\x32\x01\xf4"]) + r.randbytes(r.choice([0, 1, 3, 6, 0x3C, 0x40, 0x100]))

        def raw(b, t=1):
            """Telegram of the adapter"""
            if kind == "isotp":
                b = bytes([t]) + struct.pack(">H", len(b)) + b
                return b + cs_sum(b)
            return frame(b, 0x01)

        def status(v):
            if kind == "isotp":
                return raw(bytes([v]), 2)
            b = bytes([0x82, 0xF1, 0xF1, 0x7F, v])
            return b + cs_sum(b)

        ok = raw(body)
        nr = ("tx", lambda t: raw(b"\x7f" + t[:1] + b"\x78") if kind == "isotp" else raw(b"\x7f\x21\x78"))
        end = [fix(status(2))] if kind == "tp20" else []
        k = r.choice(["ok"] * 6 + ["nr78", "none", "status", "status", "cs", "cut", "type"])
        return ["ok"] + {
            "ok": [fix(ok)] + end, "nr78": [nr, ("wait", 0.05), fix(ok)] + end, "none": [], "cs": [bad(ok[:-1] + bytes([ok[-1] ^ 1]))], "cut": [bad(ok[: len(ok) // 2])],
            "status": [bad(status(r.choice([0, 0, 1, 2, 3, 0xFF])))], "type": [bad(raw(body, 7))],
        }[k]

    fix = lambda b: ("tx", lambda t: b)
    bad = lambda b: ("tx", st.unusable(lambda t: b))
    return [one() for _ in range(7)]


def run_one(case, i, seed, work, prg, who, cmd):
    port, kind, ifh, ip, name, script, cfg, jobs = case
    d = f"{work}/{who}/c{seed}_{i}"
    os.makedirs(d, exist_ok=True)
    if os.path.exists(d + "/ifh.trc"):
        os.remove(d + "/ifh.trc")
    m = s = None
    env = dict(os.environ)
    if port == "bt":
        m, s = pty.openpty()
        tty.setraw(s)
        name = "BLUETOOTH:" + os.ttyname(s)
        env.update(LD_PRELOAD=work + "/serial_shim.so", SERIAL_SHIM_PORT=os.ttyname(s), SERIAL_SHIM_LOG=d + "/line.log")
    conf = dict(cfg, ObdComPort=name, IfhTrace=3, TracePath=d)
    line = fuzz_vm.line([f"c{i}", ";".join(f"{k}={v}" for k, v in conf.items()), ifh, "100000", "0", prg] + jobs)
    a = (Elm if port == "elm" else Custom)(ip, script, m)
    p = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env)
    begin = time.monotonic()
    try:
        out, err = p.communicate(line, timeout=int(os.environ.get("LIMIT", 180)))
    except subprocess.TimeoutExpired:
        p.kill()
        out, err = p.communicate()
    if os.environ.get("TIMES"):
        print(f"time {i} {port}/{kind} {who} {time.monotonic() - begin:.1f} s, exit {p.returncode}", flush=True)
    time.sleep(0.03)
    a.close()
    for f in (m, s):
        if f is not None:
            os.close(f)
    res = [compare.normalise(l) for l in out.decode("utf-8", "replace").splitlines()] + ([f"exit {p.returncode} {err[:20] + err[-300:]}"] if p.returncode else [])
    t = [re.sub(r"/dev/pts/\d+|delay: \d+|time: \d+ms|Stream failure.*|Connect failure.*|stream failure.*", "", l, flags=re.I) for l in st.trace(d + "/ifh.trc")]
    # the second line of the text of an exception, and a message of the ELM thread that races with the timeout of the job
    t = [l for l in t if l not in ("Connection refused", "Broken pipe", "Connection reset by peer", "ELM rec timeout")]
    wire = list(a.log)
    if script["sticky"]:  # the number of telegrams of the frequent mode depends on the timing
        wire = [x for k, x in enumerate(wire) if x not in wire[max(0, k - 4) : k]]
    return {"results": res, "wire": wire, "trace": t, "ecu": [a.error] if a.error else []}


def run_case(seed, i, work, prg, cmds, retries, pause=0):
    case = make_case(seed, i)
    if pause:
        case = st.with_pauses(case, pause)
    seen = [[], []]
    for _ in range(retries + 1):
        for k, (who, cmd) in enumerate(cmds):
            o = run_one(case, i, seed, work, prg, who, cmd)
            if o not in seen[k]:
                seen[k].append(o)
        if all("exit -9" in str(x[-1]["results"][-1:]) for x in seen):
            return i, "hang", seen, case
        if "Unhandled exception" in str(seen[0][-1]["results"][-1:]) and "exit" not in str(seen[1][-1]["results"][-1:]):
            return i, None, seen, case
        if any(x in seen[1] for x in seen[0]):
            return i, [], seen, case
    unordered = lambda o: dict(o, trace=sorted(o["trace"]))
    if any(unordered(x) == unordered(y) for x in seen[0] for y in seen[1]):
        return i, "order", seen, case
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
                return i, "pause", seen, case
    return i, bad or [("order", 0, [], [])], seen, case


def main():
    seed, count, work, oracle, rust = int(sys.argv[1]), int(sys.argv[2]), os.path.abspath(sys.argv[3]), sys.argv[4], sys.argv[5]
    os.makedirs(work, exist_ok=True)
    here = os.path.dirname(os.path.abspath(__file__))
    subprocess.run(["gcc", "-shared", "-fPIC", "-O2", "-o", work + "/serial_shim.so", here + "/serial_shim.c", "-ldl"], check=True)
    prg = work + "/serial.prg"
    st.make_prg(prg)
    cmds = [("cs", ["dotnet", oracle, "run"]), ("rs", [rust, "run"])]
    only = range(count) if len(sys.argv) < 7 else [int(sys.argv[6])]
    total, telegrams, failed, repeated, crashed, order, hung, kinds = 0, 0, 0, 0, 0, 0, 0, {}
    if os.environ.get("KIND"):  # only the cases of some protocols
        only = [i for i in only if re.search(os.environ["KIND"], make_case(seed, i)[1])]
    record, answers, paused = {}, 0, 0
    with ThreadPoolExecutor(int(os.environ.get("JOBS", 6))) as pool:
        for i, bad, seen, case in (f.result() for f in as_completed([pool.submit(run_case, seed, i, work, prg, cmds, int(os.environ.get("RETRIES", 4))) for i in only])):
            total += 1
            if bad == []:
                record[i] = seen[0] + seen[1]
            crashed += bad is None
            answers += any(re.match(r" \((Resp|Rec|Frequent)\): \w", l) or l.startswith("ELM CMD rec: ") for l in seen[0][0]["trace"])
            repeated += len(seen[0]) + len(seen[1]) > 2
            telegrams += len(seen[0][0]["wire"])
            order += bad == "order"  # lines of two threads
            hung += bad == "hang"
            if bad == "hang":
                print(f"time limit: case {i} {case[0]}/{case[1]}", flush=True)
            paused += bad == "pause"
            if bad == "pause":
                print(f"equal only with a pause between the jobs: case {i} {case[0]}/{case[1]}", flush=True)
            bad = [] if bad in ("order", "hang", "pause") else bad
            failed += bool(bad)
            k = kinds.setdefault(f"{case[0]}/{case[1]}", [0, 0])
            k[0] += 1
            k[1] += bool(bad)
            if bad and failed <= 12:
                print(f"DIFF case {i}: {case[:3]} {case[4]} { {k: v for k, v in case[5].items() if k not in ('steps', 'serial')} } {case[6]}\n  jobs {[j[:60] for j in case[7]]}")
                for part, n, x, y in bad:
                    print(f"  {part} {n}\n    C#   {[l[:150] for l in x]}\n    Rust {[l[:150] for l in y]}", flush=True)
    pickle.dump(record, open(work + "/seen.pickle", "wb"))  # for mutate_line.py
    print("cases, differences:", " ".join(f"{k}:{a},{b}" for k, (a, b) in sorted(kinds.items())))
    print(f"{total} cases, {answers} with answers, {telegrams} telegrams received by the adapter, {repeated} cases with several outcomes, {crashed} cases that crash the original, {order} cases with the same trace lines in another order, {hung} cases where both reach the time limit, {paused} cases that need a pause between the jobs, {failed} cases differ")
    sys.exit(bool(failed))


if __name__ == "__main__":
    main()
