# -*- coding: utf-8 -*-
"""
Autorite de certification interne (openssl) pour IPsec :
  - certificat du routeur avec ses noms publics (SAN) : les clients nomades
    verifient qu'ils parlent bien au routeur avant de donner leur mot de passe EAP
  - certificats des pairs et des nomades (PKCS#12), revocation et liste CRL
Cles EC P-384, signatures SHA-384. Rien ne sort de ETC/pki/ipsec sauf les fichiers
publics copies vers /etc/swanctl.
"""

import base64
import os
import re
import secrets
import shutil
import subprocess

from .model import ETC

PKI = os.path.join(ETC, "pki", "ipsec")
SWANCTL = "/etc/swanctl"
CA_DAYS = 3650
CERT_DAYS = 825        # limite acceptee par Apple et Microsoft

CNF = """[ca]
default_ca = tlr
[tlr]
dir = {d}
database = $dir/index.txt
new_certs_dir = $dir/certs
certificate = $dir/ca.crt
private_key = $dir/ca.key
serial = $dir/serial
crlnumber = $dir/crlnumber
default_md = sha384
default_days = {days}
default_crl_days = 3650
policy = pol
unique_subject = no
copy_extensions = none
[pol]
commonName = supplied
"""


class PkiError(Exception):
    pass


def _ssl(args, input=None):
    r = subprocess.run(["openssl"] + args, capture_output=True, text=input is None or isinstance(input, str),
                       input=input)
    if r.returncode != 0:
        raise PkiError("openssl %s : %s" % (args[0], (r.stderr or "").strip()))
    return r.stdout


def _p(*a):
    return os.path.join(PKI, *a)


def safe_name(name):
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._@-]{0,63}", name or ""):
        raise PkiError("nom invalide : lettres, chiffres, . _ @ - (64 caracteres max)")
    return name


def ensure_ca():
    if os.path.exists(_p("ca.crt")):
        return
    os.makedirs(_p("certs"), exist_ok=True)
    os.makedirs(_p("issued"), exist_ok=True)
    os.chmod(PKI, 0o700)
    with open(_p("openssl.cnf"), "w") as f:
        f.write(CNF.format(d=PKI, days=CERT_DAYS))
    open(_p("index.txt"), "a").close()
    with open(_p("serial"), "w") as f:
        f.write(secrets.token_hex(8).upper() + "\n")
    with open(_p("crlnumber"), "w") as f:
        f.write("1000\n")
    _ssl(["ecparam", "-name", "secp384r1", "-genkey", "-noout", "-out", _p("ca.key")])
    os.chmod(_p("ca.key"), 0o600)
    _ssl(["req", "-x509", "-new", "-key", _p("ca.key"), "-sha384", "-days", str(CA_DAYS),
          "-subj", "/O=TL-RouterOS/CN=TL-RouterOS IPsec CA", "-out", _p("ca.crt"),
          "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign"])
    gen_crl()


def _san(names):
    out = []
    for n in names:
        if re.fullmatch(r"\d+\.\d+\.\d+\.\d+", n):
            out.append("IP:" + n)
        elif "@" in n:
            out.append("email:" + n)
        else:
            out.append("DNS:" + n)
    return ",".join(out)


def _issue(cn, names, kind, key_path, crt_path):
    """kind = server | client"""
    ensure_ca()
    req = _p("issued", cn + ".csr")
    if not os.path.exists(key_path):
        _ssl(["ecparam", "-name", "secp384r1", "-genkey", "-noout", "-out", key_path])
        os.chmod(key_path, 0o600)
    _ssl(["req", "-new", "-key", key_path, "-subj", "/O=TL-RouterOS/CN=%s" % cn, "-out", req])
    eku = "serverAuth,1.3.6.1.5.5.8.2.2" if kind == "server" else "clientAuth"
    ext = _p("issued", cn + ".ext")
    with open(ext, "w") as f:
        f.write("basicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=%s\n" % eku)
        f.write("subjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n")
        if names:
            f.write("subjectAltName=%s\n" % _san(names))
    _ssl(["ca", "-batch", "-config", _p("openssl.cnf"), "-extfile", ext, "-in", req, "-out", crt_path,
          "-notext"])
    os.unlink(req)


def server_cert(names):
    """certificat du routeur ; refait si ses noms changent. Renvoie True s'il a change."""
    names = list(names)
    cur = ""
    try:
        with open(_p("server.names")) as f:
            cur = f.read()
    except OSError:
        pass
    want = "\n".join(names)
    if cur == want and os.path.exists(_p("server.crt")):
        return False
    _issue(names[0] if names else "tl-router", names, "server", _p("server.key"), _p("server.crt"))
    with open(_p("server.names"), "w") as f:
        f.write(want)
    return True


def install_swanctl(root=""):
    """copie CA, certificat et cle du routeur, CRL, la ou charon les lit"""
    d = root + SWANCTL
    for sub, mode in (("x509ca", 0o755), ("x509", 0o755), ("private", 0o700), ("x509crl", 0o755)):
        os.makedirs(os.path.join(d, sub), exist_ok=True)
        os.chmod(os.path.join(d, sub), mode)
    shutil.copyfile(_p("ca.crt"), os.path.join(d, "x509ca", "tlr-ca.crt"))
    if os.path.exists(_p("server.crt")):
        shutil.copyfile(_p("server.crt"), os.path.join(d, "x509", "tlr-server.crt"))
        dst = os.path.join(d, "private", "tlr-server.key")
        shutil.copyfile(_p("server.key"), dst)
        os.chmod(dst, 0o600)
    if os.path.exists(_p("crl.pem")):
        shutil.copyfile(_p("crl.pem"), os.path.join(d, "x509crl", "tlr.crl"))


def client_p12(name):
    """certificat d'un pair ou d'un nomade : (p12 en base64, mot de passe d'export)"""
    safe_name(name)
    ensure_ca()
    key, crt = _p("issued", name + ".key"), _p("issued", name + ".crt")
    if not os.path.exists(crt) or name in revoked():
        if os.path.exists(key):
            os.unlink(key)
        _issue(name, [name], "client", key, crt)
    pw = secrets.token_urlsafe(12)
    data = subprocess.run(["openssl", "pkcs12", "-export", "-inkey", key, "-in", crt, "-certfile", _p("ca.crt"),
                           "-name", name, "-passout", "pass:" + pw], capture_output=True)
    if data.returncode != 0:
        raise PkiError("pkcs12 : " + data.stderr.decode(errors="replace").strip())
    return base64.b64encode(data.stdout).decode(), pw


def revoked():
    out = set()
    try:
        with open(_p("index.txt")) as f:
            for line in f:
                parts = line.rstrip("\n").split("\t")
                if parts and parts[0] == "R":
                    m = re.search(r"CN=([^/]+)", parts[-1])
                    if m:
                        out.add(m.group(1))
    except OSError:
        pass
    return out


def revoke(name):
    safe_name(name)
    crt = _p("issued", name + ".crt")
    if not os.path.exists(crt):
        raise PkiError("aucun certificat emis pour %s" % name)
    _ssl(["ca", "-config", _p("openssl.cnf"), "-revoke", crt])
    os.rename(crt, crt + ".revoque")
    gen_crl()


def gen_crl():
    _ssl(["ca", "-config", _p("openssl.cnf"), "-gencrl", "-out", _p("crl.pem")])


def ca_pem():
    ensure_ca()
    with open(_p("ca.crt")) as f:
        return f.read()
