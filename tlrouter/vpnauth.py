# -*- coding: utf-8 -*-
"""
Authentification des clients OpenVPN / VPN SSL (auth-user-pass-verify via-file).

OpenVPN abandonne les droits root au demarrage (user/group nobody) : le script ne
peut donc pas lire la config. TL-RouterOS lui prepare une base par serveur,
/etc/openvpn/tlr-auth-<serveur>.json (lisible par le groupe nobody seulement),
avec des empreintes PBKDF2-SHA256 des mots de passe des membres autorises.

Anti force brute : 5 echecs en 15 minutes bloquent l'IP et le compte pendant 15 minutes.
"""

import hashlib
import hmac
import json
import os
import secrets
import subprocess
import time

DB_DIR = "/etc/openvpn"
FAILS_DIR = "/run/tlrouter-vpnauth"
ITER = 100000
MAX_FAILS = 5
WINDOW = 900
LOCKOUT = 900


def db_path(server):
    return os.path.join(DB_DIR, "tlr-auth-%s.json" % server)


def hash_pw(pw, salt=None):
    salt = salt or secrets.token_hex(16)
    h = hashlib.pbkdf2_hmac("sha256", pw.encode(), bytes.fromhex(salt), ITER).hex()
    return "pbkdf2-sha256$%d$%s$%s" % (ITER, salt, h)


def verify_pw(pw, stored):
    try:
        algo, it, salt, h = stored.split("$")
        if algo != "pbkdf2-sha256":
            return False
        got = hashlib.pbkdf2_hmac("sha256", pw.encode(), bytes.fromhex(salt), int(it)).hex()
    except (ValueError, TypeError):
        return False
    return hmac.compare_digest(got, h)


def allowed_users(c, server):
    if server == "ssl":
        groups = c.get("vpn ssl settings")["groups"]
    else:
        s = c.get("vpn openvpn server", server)
        groups = s["groups"] if s else []
    users = set()
    for g in groups:
        gr = c.get("user group", g)
        if gr:
            users.update(gr["member"])
    return users


def check(c, server, user, password):
    """controle direct sur la config (tests, outils root)"""
    from .model import dec
    if user not in allowed_users(c, server):
        return False
    u = c.get("user local", user)
    if not u or u["status"] != "enable" or u["type"] != "password":
        return False
    return hmac.compare_digest(dec(u["passwd"]).encode(), password.encode())


def build_db(c, server, cache):
    """base des comptes autorises ; cache = {user: [empreinte de la valeur chiffree, hash]} (root seul)"""
    from .model import dec
    users = {}
    for name in sorted(allowed_users(c, server)):
        u = c.get("user local", name)
        if not u or u["status"] != "enable" or u["type"] != "password" or not u["passwd"]:
            continue
        fp = hashlib.sha256(("tlr:" + u["passwd"]).encode()).hexdigest()
        old = cache.get(name)
        if old and old[0] == fp:
            users[name] = old[1]
        else:
            users[name] = hash_pw(dec(u["passwd"]))
            cache[name] = [fp, users[name]]
    return {"users": users}


# ---------------------------------------------------------------- compteurs d'echecs

def _key_file(kind, value):
    return os.path.join(FAILS_DIR, "%s-%s" % (kind, hashlib.sha256(value.encode()).hexdigest()[:24]))


def _read(path):
    try:
        with open(path) as f:
            return json.load(f)
    except (OSError, ValueError):
        return {"n": 0, "since": 0, "until": 0}


def _write(path, d):
    try:
        tmp = path + ".%d" % os.getpid()
        with open(tmp, "w") as f:
            json.dump(d, f)
        os.replace(tmp, path)
    except OSError:
        pass


def locked(keys, now=None):
    now = now or time.time()
    return any(_read(k)["until"] > now for k in keys)


def record(keys, ok, now=None):
    now = now or time.time()
    for k in keys:
        if ok:
            try:
                os.unlink(k)
            except OSError:
                pass
            continue
        d = _read(k)
        if now - d["since"] > WINDOW:
            d = {"n": 0, "since": now, "until": 0}
        d["n"] += 1
        if d["n"] >= MAX_FAILS:
            d["until"] = now + LOCKOUT
        _write(k, d)


def log(msg):
    try:
        subprocess.run(["logger", "-t", "tlrouter-vpn", msg], capture_output=True)
    except OSError:
        pass


def check_file(server, path, env=os.environ, db=None):
    try:
        with open(path) as f:
            user = f.readline().rstrip("\n")
            pw = f.readline().rstrip("\n")
    except OSError:
        return False
    ip = env.get("untrusted_ip", "?")
    keys = [_key_file("ip", ip), _key_file("user", user)]
    if locked(keys):
        log("vpn %s : %s depuis %s refuse (bloque apres trop d'echecs)" % (server, user, ip))
        return False
    try:
        with open(db or db_path(server)) as f:
            users = json.load(f)["users"]
    except (OSError, ValueError, KeyError):
        log("vpn %s : base des comptes illisible" % server)
        return False
    ok = user in users and verify_pw(pw, users[user])
    if not ok:
        time.sleep(1)
    record(keys, ok)
    log("vpn %s : connexion de %s depuis %s %s" % (server, user, ip, "acceptee" if ok else "refusee"))
    return ok
