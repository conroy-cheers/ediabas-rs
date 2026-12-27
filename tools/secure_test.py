#!/usr/bin/env python3
"""DoIP over TLS, S29 authentication and ICOM allocation: both implementations against one scripted peer.

usage: secure_test.py <seed> <cases> <work dir> <OracleHost.dll> <ediabas-host> [case]

Extends the vehicle of `enet_test.py` by a TLS port, control unit side of the authentication
(service 29) and the web service of an ICOM.  The peer checks the certificates and the signature it
receives, so random parts (proof of ownership, boundaries) are reduced to "valid"/"invalid" before
the comparison.  All keys and certificates are made with openssl for each run and thrown away.
"""
import base64
import hashlib
import json
import os
import random
import re
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor

import compare
import enet_test
import fuzz_vm

VIN = "WBA00000000000001"
HOST = socket.gethostname()


# ---- certificates ------------------------------------------------------------------------------

def openssl(*a, data=None):
    r = subprocess.run(["openssl", *a], input=data, capture_output=True)
    if r.returncode:
        raise RuntimeError(f"openssl {a}: {r.stderr.decode()}")
    return r.stdout


class Pki:
    """Root, intermediate and leaf certificates in the variants needed by the cases."""

    def __init__(self, d):
        self.d = d
        shutil.rmtree(d, ignore_errors=True)
        os.makedirs(d)
        self.key("root", "ec")
        self.cert("root", "root", None, "/C=DE/O=Test/CN=Test Root", ca=True)
        self.key("rootrsa", "rsa")
        self.cert("rootrsa", "rootrsa", None, "/C=DE/O=Test/OU=A+OU=B/CN=Test Root, RSA", ca=True)
        self.key("other", "ec")
        self.cert("other", "other", None, "/CN=Other Root", ca=True)
        self.key("sub", "ec")
        self.cert("sub", "sub", "root", "/ST=Production/O=Test/OU=PKI-SubCA/CN=Test subCA", ca=True, path=0, critical=True)
        for kind in ("ec", "rsa", "ec521"):
            self.key(f"srv_{kind}", kind)
            root = "rootrsa" if kind == "rsa" else "root"
            self.cert(f"srv_{kind}", f"srv_{kind}", root, f"/O=Test/CN=gateway {kind}")
            self.cert(f"srv_{kind}_old", f"srv_{kind}", root, f"/O=Test/CN=gateway old {kind}", start="200101000000Z", end="210101000000Z")
            self.cert(f"srv_{kind}_other", f"srv_{kind}", "other", f"/O=Test/CN=gateway other {kind}")
        self.cert("srv_ec_sub", "srv_ec", "sub", "/O=Test/CN=gateway sub/emailAddress=a@b.c")

    def p(self, n):
        return f"{self.d}/{n}"

    def key(self, n, kind):
        alg = ["-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048"] if kind == "rsa" else [
            "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:" + {"ec": "P-384", "ec521": "P-521"}[kind]]
        openssl("genpkey", *alg, "-out", self.p(n + ".key"))

    def cert(self, name, key, issuer, subject, ca=False, path=None, critical=False, start="250101000000Z", end="450101000000Z", pub=None, digest="sha512"):
        """`openssl ca` is the only command of version 3.0 which takes a start date"""
        ext = ["basicConstraints=critical,CA:" + ("TRUE" + (f",pathlen:{path}" if path is not None else "") if ca else "FALSE")]
        ext.append("keyUsage=critical," + ("keyCertSign,cRLSign,digitalSignature" if ca else "digitalSignature"))
        if critical:
            ext.append("1.3.6.1.4.1.513.29.60=critical,DER:00")
        with tempfile.TemporaryDirectory() as t:
            with open(t + "/ca.cnf", "w") as f:
                f.write("[ca]\ndefault_ca=d\n[d]\ndatabase=%s/index\nnew_certs_dir=%s\nserial=%s/serial\npolicy=p\nunique_subject=no\n"
                        "[p]\ncountryName=optional\nstateOrProvinceName=optional\norganizationName=optional\norganizationalUnitName=optional\n"
                        "commonName=optional\nemailAddress=optional\ngivenName=optional\n[req]\ndistinguished_name=dn\n[dn]\n[x]\n%s\n" % (t, t, t, "\n".join(ext)))
            open(t + "/index", "w").close()
            with open(t + "/serial", "w") as f:
                f.write("%016x" % random.getrandbits(60))
            openssl("req", "-new", "-config", t + "/ca.cnf", "-key", self.p(key + ".key"), "-subj", subject, "-out", t + "/r", "-multivalue-rdn")
            who = ["-selfsign", "-keyfile", self.p(key + ".key")] if issuer is None else ["-cert", self.p(issuer + ".pem"), "-keyfile", self.p(issuer + ".key")]
            if pub:  # the subject key comes from elsewhere
                openssl("x509", "-new", "-force_pubkey", pub, "-subj", subject, "-CA", self.p(issuer + ".pem"), "-CAkey", self.p(issuer + ".key"),
                        "-extfile", t + "/ca.cnf", "-extensions", "x", "-days", "3650", "-" + digest, "-out", self.p(name + ".pem"))
                return
            openssl("ca", "-config", t + "/ca.cnf", "-batch", "-notext", "-in", t + "/r", *who, "-startdate", start, "-enddate", end, "-md", digest,
                    "-preserveDN", "-extensions", "x", "-out", self.p(name + ".pem"))

    def chain(self, names):
        p = self.p("chain_" + "_".join(names))
        if not os.path.exists(p):
            with open(f"{p}.{threading.get_ident()}", "w") as f:
                f.write(self.read(*names))
            os.replace(f.name, p)
        return p

    def read(self, *names):
        return "".join(open(self.p(n + ".pem")).read() for n in names)


# ---- the peer ----------------------------------------------------------------------------------

def verify(pub, digest, message, der):
    with tempfile.TemporaryDirectory() as t:
        for n, b in (("s", der), ("m", message)):
            with open(f"{t}/{n}", "wb") as f:
                f.write(b)
        return subprocess.run(["openssl", "dgst", digest, "-verify", pub, "-signature", t + "/s", t + "/m"], capture_output=True).returncode == 0


def der_signature(raw):
    n = len(raw) // 2
    ints = b""
    for x in (raw[:n], raw[n:]):
        x = x.lstrip(b"\0") or b"\0"
        x = (b"\0" if x[0] & 0x80 else b"") + x
        ints += bytes([2, len(x)]) + x
    return b"\x30" + bytes([len(ints)]) + ints


class Peer(enet_test.Ecu):
    """The vehicle of the Ethernet test with TLS, authentication and the web service of an ICOM."""

    def __init__(self, ip, script, pub, chain):
        self.pub, self.chain = pub, chain  # what the client has to present
        self.challenge = b""
        super().__init__(ip, script)
        tls = script["tls"]
        if tls:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(tls["chain"], tls["key"])
            ctx.minimum_version = ctx.maximum_version = tls["version"]
            if tls["ciphers"] and tls["version"] == ssl.TLSVersion.TLSv1_2:
                ctx.set_ciphers(tls["ciphers"])
            if tls["request_cert"]:
                ctx.verify_mode = ssl.CERT_OPTIONAL
                ctx.load_verify_locations(tls["request_cert"])
            self.ctx = ctx
            for port in (3496, 50163):
                self.listen(port, self.tls)
        if script["icom"]:
            self.listen(50162, lambda c: self.diag(c, True))
            self.listen(50160, lambda c: self.diag(c, False))
            self.listen(50161, self.control)
        if script["web"]:
            self.listen(5302, self.web)

    def tls(self, c):
        kind = self.s["tls"]["kind"]
        if kind == "close":
            c.recv(4000)  # otherwise it depends on the timing if this is an error
            c.close()
            return
        if kind == "silent":
            try:
                c.recv(1)
                time.sleep(7)
            except OSError:
                pass
            return
        if kind == "plain":
            c.recv(1000)
            c.sendall(b"HTTP/1.0 400 Bad Request\r\n\r\n")
            c.close()
            return
        try:
            c.settimeout(8)
            t = self.ctx.wrap_socket(c, server_side=True)
            t.settimeout(None)
        except (OSError, ssl.SSLError):
            self.note("tls failed")
            c.close()
            return
        self.conns.append(t)
        self.note(f"tls {t.version()} client certificate={bool(t.getpeercert(True))}")
        self.diag(t, True)

    def describe(self, tel, doip):
        if doip and tel[2:4] == b"\x80\1" and tel[12] == 0x29:
            return "auth " + self.auth_text(tel[12:])
        return super().describe(tel, doip)

    def special(self, c, tel, doip):
        if not doip or tel[12] != 0x29:
            return False
        kind = {8: "auth_config", 1: "auth_cert", 3: "auth_proof"}[tel[13]]
        self.auth(c, tel, self.s[kind])
        return True

    def auth_text(self, d):
        if d[1] == 1:
            n = struct.unpack(">H", d[3:5])[0]
            block, rest, certs = d[5:5 + n], d[5 + n:], []
            while block:
                k = struct.unpack(">H", block[:2])[0]
                certs.append(block[2:2 + k])
                block = block[2 + k:]
            return f"certificates type={d[2]} known={certs == self.chain} rest={rest.hex()}"
        if d[1] == 3:
            n = struct.unpack(">H", d[2:4])[0]
            proof, rest = d[4:4 + n], d[4 + n:]
            message = b"S29UNIPOO" + proof[:16] + self.challenge + b"\0\x10"
            ok = verify(self.pub, "-sha512", message, der_signature(proof[16:]))
            return f"proof valid={ok} rest={rest.hex()}"
        return d.hex()

    def auth(self, c, tel, what):
        """Answer of the control unit to a request of service 29"""
        src, dst = struct.unpack(">HH", tel[8:12])
        d = tel[12:]
        c.sendall(self.frame(True, 2, dst, src, b"\0" + d[:5]))
        if what == "none":
            return
        if what == "pending":
            time.sleep(0.02)
            c.sendall(self.frame(True, 1, dst, src, b"\x7f\x29\x78"))
        time.sleep(0.02)
        if what == "refuse":
            r = b"\x7f\x29\x22"
        elif d[1] == 8:
            r = b"\x69\x08" + (b"" if what == "short" else b"\x02")
        elif d[1] == 1:
            self.challenge = hashlib.sha256(f"{self.ip} {sum(l.startswith('auth') for l in self.log)}".encode()).digest()[: 15 if what == "few" else 32]
            r = b"\x69\x01" + (b"\x10" if what == "type" else b"\x11") + struct.pack(">H", 32 if what != "few" else 15) + self.challenge + b"\0\0"
            if what == "short":
                r = r[:12]
        else:
            r = b"\x69\x03" + (b"\x13" if what == "type" else b"" if what == "short" else b"\x12\0\0")
        c.sendall(self.frame(True, 1, dst, src, r))

    # The web service of the ICOM
    def web(self, c):
        s = self.s["web"]
        if s == "close":
            c.close()
            return
        try:
            while True:
                b = b""
                while b"\r\n\r\n" not in b:
                    d = c.recv(4000)
                    if not d:
                        return
                    b += d
                head, body = b.split(b"\r\n\r\n", 1)
                n = int(re.search(rb"(?i)content-length: *(\d+)", head)[1])
                while len(body) < n:
                    body += c.recv(4000)
                text = (head + b"\r\n\r\n" + body).decode()
                edge = re.search(r'boundary="?([^"\r\n]+)', text)[1]
                # .NET sends the name of the program twice with the second request
                text = re.sub(r"(Jakarta \S+)( \1)+", r"\1", text)
                super().note("web " + repr(text.replace(edge, "EDGE")))
                if s == "silent":
                    continue
                code = {"code": 5, "text": "x"}.get(s, 0)
                xml = ("<?xml version='1.0'?><!DOCTYPE wddxPacket SYSTEM 'http://www.openwddx.org/downloads/dtd/wddx_dtd_10.txt'>"
                       "<wddxPacket version='1.0'><header/><data><struct><var name='a'/><var name=' status'><struct><var name='Text'><string>\xfc</string></var>"
                       f"<var name='Code'><number> {code} </number></var></struct></var></struct></data></wddxPacket>")
                xml = {"nostatus": xml.replace("status", "stat"), "nodata": "<a/>", "bad": xml[:-5], "empty": ""}.get(s, xml).encode("latin-1")
                kind = "" if s == "notype" else "Content-Type: text/xml\r\n"
                status = {"error": "500 Internal Server Error", "created": "201 Created", "missing": "404 Not Found"}.get(s, "200 OK")
                if s == "chunked":
                    chunks = b"".join(b"%x\r\n%s\r\n" % (len(p), p) for p in (xml[:100], xml[100:])) + b"0\r\n\r\n"
                    c.sendall(f"HTTP/1.1 {status}\r\n{kind}Transfer-Encoding: chunked\r\n\r\n".encode() + chunks)
                elif s == "old":
                    c.sendall(f"HTTP/1.0 {status}\r\n{kind}\r\n".encode() + xml)
                    c.close()
                    return
                else:
                    c.sendall(f"HTTP/1.1 {status}\r\n{kind}Content-Length: {len(xml)}\r\n\r\n".encode() + xml)
        except OSError:
            pass


# ---- cases -------------------------------------------------------------------------------------

PASSWORD = bytes.fromhex("683723553b7e6d6f392d497249323c5038734166787b6d574042233b527d675b73222a717329" "63565c2e396057555e5f4046").decode()
V12, V13 = ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3


def icom_reply(ip, **a):
    attrs = {"DevType": "ICOM", "IPAddress": ip, "Serial": "1", "VIN": VIN, "Gateway": "0x10", "VciChannels": "[0*;1*;3+]", "Owner": "", "DoIP": "No"}
    attrs.update(a)
    text = ",".join(f"({k}={v})" for k, v in attrs.items()).encode()
    body = struct.pack(">HH", 0xABCD, 2) + b"en" + struct.pack(">HH", 0, len(text)) + text + b"\0"
    n = len(body) + 10
    return b"\2\7" + struct.pack(">I", n)[1:] + bytes(5) + body


def make_case(seed, i, pki, machine):
    r = random.Random(f"{seed}/{i}")
    ip = f"127.{1 + seed % 250}.{i >> 8}.{1 + i % 250}"
    icom = r.random() < 0.3
    tls = r.random() < (0.6 if icom else 0.95)
    doip = tls or r.random() < 0.5
    s29 = doip and r.random() < 0.75
    data = lambda: bytes([0x83, 0x10, 0xF1, 0x22]) + r.randbytes(2)
    jobs = [n + "#|" + data().hex().upper() if n[0] in "SRT" and n != "STATE" else n
            for n in ["TRY"] * (r.random() < 0.5) + [r.choice(["SEND", "SEND", "TRY", "REPEAT", "STATE", "HANGUP", "IGN"]) for _ in range(r.randrange(1, 4))]]
    ok = lambda *bad: r.choice(["ok"] * 10 + ["pending"] * 2 + list(bad))
    kind = r.choice(["rsa", "rsa", "ec", "ec521"])
    variant = r.choice([""] * 14 + ["_old", "_other"])
    version = r.choice([V12, V13]) if kind == "rsa" else V13  # Bouncy Castle has no ECDSA suites for TLS 1.2
    chain = [f"srv_{kind}{variant}"]
    if kind == "ec" and r.random() < 0.5:
        chain, variant = r.choice([["srv_ec_sub", "sub"], ["srv_ec_sub", "sub", "root"], ["srv_ec_sub"]]), ""
    script = {
        "steps": [enet_test.make_steps(r, doip) if r.random() < 0.3 else [("ack",), ("answer", None, b"\x62" + r.randbytes(9), None)] for _ in range(8)],
        "tcp": True, "ident": not icom, "gateway": None if icom else 0x10, "ignition": b"\x10\x05",
        "routing": r.choice(["ok"] * 12 + ["no"]),
        "icom": None,
        "tls": {"chain": pki.chain(chain), "key": pki.p(f"srv_{kind}.key"), "version": version, "kind": r.choice(["ok"] * 24 + ["close", "plain", "silent"]),
                "ciphers": r.choice([None, "ECDHE-RSA-AES128-GCM-SHA256", "ECDHE-RSA-CHACHA20-POLY1305", "ECDHE-RSA-AES256-GCM-SHA384"]),
                "request_cert": pki.p("root.pem") if r.random() < 0.3 else None} if tls else None,
        "auth_config": ok("refuse", "none", "short"), "auth_cert": ok("refuse", "none", "type", "short", "few"),
        "auth_proof": ok("refuse", "none", "type", "short"),
        "web": r.choice(["ok"] * 4 + ["code", "nostatus", "nodata", "bad", "empty", "notype", "error", "created", "missing", "chunked", "old", "close", "silent", None]) if icom else None,
    }
    files = {}  # relative to the directory of the run
    cfg = {"Simulation": 0, "EnetTimeoutConnect": 1000, "TimeoutAcknowledge": 300, "EnetAddRecTimeout": 300, "EnetHostIdentService": ip,
           "EnetVehicleProtocol": "DoIP" if doip else "HSFZ", "EnetRemoteHost": r.choice([ip, ip, "auto"])}
    if icom:
        script["icom"] = icom_reply(ip, DoIP="Yes" if doip else "No", Owner=r.choice(["", "", "EXPERT", "expert", "SOMEONE"]))
        cfg["EnetAddRecTimeoutIcom"] = 300
        if r.random() < 0.85:
            cfg["EnetIcomAllocate"] = 1
        if r.random() < 0.2:
            cfg["EnetKeepIcomAllocated"] = 1
        if not doip and cfg["EnetRemoteHost"] != "auto" and r.random() < 0.8:
            cfg["EnetRemoteHost"] += ":50160:50161"
    if tls:
        cfg["NetworkProtocol"] = r.choice(["SSL", "ssl"])
        cfg["SslSecurityPath"] = "@/sec/trust"
        if r.random() < 0.03:
            cfg["SslSecurityPath"] = r.choice(["@/none", ""])
        for k, names in enumerate(r.choice([[["root"], ["rootrsa"]]] * 6 + [[["other"], ["root"], ["rootrsa"]], [["rootrsa", "other"], ["root"]], [["other"]], []])):
            files[f"sec/trust/{k:08x}.{r.randrange(12)}"] = pki.read(*names)
        files["sec/trust/readme.pem"] = "ignored"
        if r.random() < 0.05:
            files["sec/trust/broken.1"] = "no certificate"
        p12 = r.choice(["cs", "rs"] * 4 + ["none", "broken", "public"])
        base = "sec/S29/Certificates/"
        files[base + "readme.txt"] = ""
        m = machine[p12 if p12 in machine else "cs"]
        if p12 != "none":
            files[base + HOST + ".p12"] = m["p12"] if p12 != "broken" else b"broken"
            files[base + HOST + "_public.pem"] = m["pub"] if p12 != "public" else machine["rs"]["pub"]
        if s29:
            sel = r.choice(["client"] * 14 + ["wrongroot", "old", "single", "garbage", "missing", None])
            if sel:
                cfg["selectCertificate"] = sel
                text = {"wrongroot": m["wrongroot"], "old": m["old"], "single": m["client"].split("-----END")[0] + "-----END CERTIFICATE-----\n", "garbage": "x"}.get(sel, m["client"])
                if sel != "missing":
                    files[base + sel + ".pem"] = text
        if r.random() < 0.4:
            cfg["JSONRequestPath"] = r.choice(["@/req", "@/req", "@/none"])
            files["req/readme.txt"] = ""
        if r.random() < 0.4:
            cfg["JSONResponsePath"] = r.choice(["@/resp", "@/resp", "@/none"])
            files["resp/readme.txt"] = ""
            certs = [base64.b64encode(ssl.PEM_cert_to_DER_cert(c)).decode() for c in re.findall("-----BEGIN.*?-----END CERTIFICATE-----\n?", m["client"], re.S)]
            for k in range(r.randrange(1, 3)):
                j = {"vin17": r.choice([VIN, VIN.lower(), "WBA00000000000002"]), "certificate": certs[0], "certificateChain": certs[1:], "more": [1, {"a": None}]}
                bad = r.random()
                if bad < 0.1:
                    j.pop(r.choice(["vin17", "certificate", "certificateChain"]))
                elif bad < 0.15:
                    j["certificate"] = "AAAA"
                elif bad < 0.2:
                    j["certificate"] = base64.b64encode(ssl.PEM_cert_to_DER_cert(m["old"].split("\n\n")[0])).decode()
                files[f"resp/{k}.json"] = json.dumps(j) if not 0.2 < bad < 0.25 else "{"
        if r.random() < 0.15:
            cfg["SslBC"] = 0
            if len(chain) > 1:  # .NET ignores the intermediate certificates of the peer
                script["tls"]["chain"] = pki.chain([f"srv_{kind}"])
            if kind == "ec" and r.random() < 0.5:  # rustls has no P-521 for TLS 1.2
                script["tls"]["version"] = V12
            if "CHACHA20" in (script["tls"]["ciphers"] or ""):
                script["tls"]["ciphers"] = None  # not offered by .NET with TLS 1.2
    if s29:
        cfg["Authentication"] = "S29"
    if doip and not icom and r.random() < 0.2:
        cfg["EnetVehicleProtocol"] = "DoIP,HSFZ"
    return ip, script, cfg, files, jobs, (m if tls else None)


def write_files(d, files):
    shutil.rmtree(d, ignore_errors=True)
    for k, (n, text) in enumerate(files.items()):
        p = f"{d}/{n}"
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "wb") as f:
            f.write(text if isinstance(text, bytes) else text.encode())
        os.utime(p, (1.7e9 + k, 1.7e9 + k))


def p12_state(p):
    """Checks that a key file and its public key belong together"""
    base = ["pkcs12", "-legacy", "-in", p, "-passin", "pass:" + PASSWORD]
    try:
        cert = openssl(*base, "-nokeys")
        key = openssl("pkey", "-pubout", data=openssl(*base, "-nocerts", "-nodes"))
    except RuntimeError:
        return "unreadable"
    text = openssl("x509", "-noout", "-subject", "-issuer", "-serial", "-ext", "basicConstraints,keyUsage", data=cert).decode()
    text += str(re.findall(r"Version.*|Signature Algorithm.*|ASN1 OID.*", openssl("x509", "-noout", "-text", data=cert).decode()))
    days = subprocess.run(["openssl", "x509", "-noout", "-checkend", str(3649 * 86400)], input=cert, capture_output=True).returncode
    with open(p[:-4] + "_public.pem", "rb") as f:
        pub = f.read()
    return f"{text} ten years={days == 0} same key={key == openssl('x509', '-noout', '-pubkey', data=cert)} same file={key.split() == pub.split()} {len(pub)}"


def state(d, files):
    """Files after the run, as far as they were created, changed or removed"""
    out = []
    for root, _, names in os.walk(d):
        for n in names:
            p = os.path.join(root, n)
            rel = os.path.relpath(p, d)
            if n == "ifh.trc":
                continue
            with open(p, "rb") as f:
                b = f.read()
            old = files.get(rel)
            if old is not None and (old if isinstance(old, bytes) else old.encode()) == b:
                continue
            if n.endswith(".p12"):
                b = p12_state(p)
            elif n.startswith("RequestContainer"):
                j = json.loads(b)
                with open(f"{d}/{n}.pub", "w") as f:
                    f.write("-----BEGIN PUBLIC KEY-----\n" + j["publicKey"] + "\n-----END PUBLIC KEY-----\n")
                sig = j["proofOfPossession"]["signature"]
                good = verify(f"{d}/{n}.pub", "-sha512", (j["vin17"] + j["certReqProfile"]).encode(), base64.b64decode(sig))
                os.remove(f"{d}/{n}.pub")
                machine = f"{d}/sec/S29/Certificates/{HOST}_public.pem"
                same = "".join(open(machine).read().split("-----")[2].split()) == j["publicKey"]
                b = b.decode().replace(sig, f"valid={good}").replace(j["publicKey"], f"machine={same}")
            elif n.endswith("_public.pem"):
                b = "public key"
            out.append(f"{rel}: {b}")
    out += [f"{n} removed" for n in files if not os.path.exists(f"{d}/{n}")]
    return sorted(out)


# the telegram with the certificates is the same on both sides, the proof is random
PROOF = re.compile(r"(: \S\S 10 F1 00 00 \S\S 29 03 ).*")
# details behind the name of an alert come from the TLS implementation
ALERT = re.compile(r"(exception: \w+\(\d+\)); .*")


def masked(line, d, own_tls):
    """The trace without random parts and without those that depend on the TLS implementation"""
    line = PROOF.sub(r"\1...", line.replace(d, "@"))
    if own_tls:
        return ALERT.sub(r"\1", line)
    return re.sub(r"^(InterfaceConnect exception: )(?!Error occurred).*", r"\1...", line)


def run_one(case, i, seed, work, prg, who, cmd):
    ip, script, cfg, files, jobs, m = case
    d = f"{work}/{who}/c{seed}_{i}"
    os.makedirs(work + "/pki", exist_ok=True)
    write_files(d, files)
    os.makedirs(d, exist_ok=True)
    text = ";".join(f"{k}={v}".replace("@", d) for k, v in cfg.items() if v != "")
    w = [f"c{i}", text + f";IfhTrace=2;TracePath={d}", "ENET", "100000", "0", prg] + [x for j in jobs for x in (j, "!70")]
    peer = Peer(ip, script, m and m["pubfile"], m and m["chain"])
    a, code, err = compare.run(cmd, fuzz_vm.line(w))
    time.sleep(0.05)
    peer.close()
    res = [compare.normalise(l) for l in a] + ([f"exit {code} {err[-400:]}"] if code else [])
    main_, other = enet_test.trace(d + "/ifh.trc")
    # the port cannot tell the "Finished" message of TLS 1.2
    if cfg.get("SslBC") == 0:
        # the text of these errors has several lines
        main_ = re.sub(r"(?m)^(InterfaceConnect exception:)\n(?:(?!Disconnect).*\n)*", r"\1\n", "\n".join(main_)).split("\n")
    main_ = [masked(l, d, cfg.get("SslBC") != 0) for l in main_ if not l.startswith(("tls-unique", "*** CreateSslStream", "CreateSslStream", "Client certificate request"))]
    with peer.lock:
        wire = sorted((l for l in peer.log if l not in ("closed", "connect 5302") and not (cfg.get("SslBC") == 0 and l.startswith("tls "))), key=lambda l: (l.startswith("web"), "6811" in l or "control" in l))
        return {"results": res, "wire": wire, "alive": peer.alive, "udp": sorted(peer.datagrams), "trace": main_, "async": other, "files": state(d, files)}


def run_case(seed, i, work, prg, cmds, pki, machine, retries=3):
    """Cases with a timing dependent outcome are repeated like in the Ethernet test"""
    case = make_case(seed, i, pki, machine)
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
            bad.append((part, n, x[max(0, n - 2): n + 3], y[max(0, n - 2): n + 3]))
    return i, bad, seen, case


def make_machine(work, who, cmd, pki, prg):
    """Lets one side create its key file and issues certificates for the key"""
    d = f"{work}/{who}/machine"
    write_files(d, {"sec/trust/readme": "", "sec/S29/Certificates/readme": ""})
    cfg = f"Simulation=0;EnetRemoteHost=127.0.0.1;NetworkProtocol=SSL;SslSecurityPath={d}/sec/trust"
    compare.run(cmd, fuzz_vm.line(["m", cfg, "ENET", "100000", "0", prg]))
    base = f"{d}/sec/S29/Certificates/{HOST}"
    print(who, p12_state(base + ".p12"))
    pub = base + "_public.pem"
    m = {"p12": open(base + ".p12", "rb").read(), "pub": open(pub).read(), "pubfile": pub}
    pki.cert("sub_other_" + who, "sub", "other", "/O=Test/CN=Test subCA", ca=True, path=0)
    for name, issuer, days in ((f"client_{who}", "sub", None), (f"client_{who}_old", "sub", 1)):
        pki.cert(name, "sub", issuer, "/O=Test/CN=Client", pub=pub)
    m["client"] = pki.read(f"client_{who}", "sub")
    m["wrongroot"] = pki.read(f"client_{who}", "sub_other_" + who)
    m["old"] = pki.read("srv_ec_old") + "\n" + pki.read("sub")
    m["chain"] = [ssl.PEM_cert_to_DER_cert(c) for c in re.findall("-----BEGIN.*?-----END CERTIFICATE-----\n?", m["client"], re.S)]
    return m


def main():
    seed, count, work, oracle, rust = int(sys.argv[1]), int(sys.argv[2]), os.path.abspath(sys.argv[3]), sys.argv[4], sys.argv[5]
    os.makedirs(work, exist_ok=True)
    prg = work + "/enet.prg"
    enet_test.make_prg(prg)
    cmds = [("cs", ["dotnet", oracle, "run"]), ("rs", [rust, "run"])]
    pki = Pki(work + "/pki")
    machine = {who: make_machine(work, who, cmd, pki, prg) for who, cmd in cmds}
    only = range(count) if len(sys.argv) < 7 else [int(sys.argv[6])]
    total = failed = repeated = auths = secure = web = 0
    with ThreadPoolExecutor(6) as pool:
        for i, bad, seen, (_, script, cfg, files, jobs, _) in pool.map(lambda i: run_case(seed, i, work, prg, cmds, pki, machine), only):
            total += 1
            repeated += len(seen[0]) + len(seen[1]) > 2
            wire = seen[0][0]["wire"]
            auths += any("proof valid=True" in l for l in wire)
            secure += any(l.startswith("tls TLS") for l in wire)
            web += sum(l.startswith("web") for l in wire)
            failed += bool(bad)
            if len(sys.argv) > 6:
                for k, v in seen[0][0].items():
                    print(k, *v, sep="\n    ")
            if bad and failed <= 12:
                print(f"DIFF case {i}: {cfg}\n  jobs {[j[:40] for j in jobs]}\n  " + str({k: v for k, v in script.items() if k not in ("steps", "icom")}))
                for part, n, x, y in bad:
                    print(f"  {part} {n}\n    C#   {[l[:190] for l in x]}\n    Rust {[l[:190] for l in y]}")
    print(f"{total} cases, {secure} with TLS, {auths} with a valid proof, {web} ICOM requests, {repeated} with several outcomes, {failed} cases differ")
    sys.exit(bool(failed))


if __name__ == "__main__":
    main()
