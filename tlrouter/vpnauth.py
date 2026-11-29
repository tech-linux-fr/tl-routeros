# -*- coding: utf-8 -*-
"""Authentification des clients OpenVPN / VPN SSL (auth-user-pass-verify via-file)."""

import hmac

from . import txn
from .model import dec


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
    if user not in allowed_users(c, server):
        return False
    u = c.get("user local", user)
    if not u or u["status"] != "enable" or u["type"] != "password":
        return False
    return hmac.compare_digest(dec(u["passwd"]).encode(), password.encode())


def check_file(server, path):
    try:
        with open(path) as f:
            user = f.readline().rstrip("\n")
            pw = f.readline().rstrip("\n")
    except OSError:
        return False
    ok = check(txn.running(), server, user, pw)
    txn.log("vpn %s : connexion de %s %s" % (server, user, "acceptee" if ok else "refusee"))
    return ok
