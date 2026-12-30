# -*- coding: utf-8 -*-
"""
Interface web HTTPS (port admin-sport) et portail captif (HTTP 8008).

Toute modification passe par la CLI : le navigateur envoie des lignes de
commande, exactement celles qu'un administrateur taperait. L'interface les
affiche, et le retour arriere automatique s'applique comme en SSH.
"""

import hashlib
import hmac
import html
import ipaddress
import json
import os
import secrets
import ssl
import subprocess
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from . import render as R
from . import schema as SC
from . import status, txn
from .model import ETC, RUN, check_password, dec, load_ports

STATIC = os.path.join(os.path.dirname(__file__), "web")
TYPES = {".html": "text/html; charset=utf-8", ".js": "text/javascript; charset=utf-8",
         ".css": "text/css; charset=utf-8", ".svg": "image/svg+xml", ".png": "image/png"}
SESSIONS = {}          # sid -> {user, profile, csrf, seen, pending}
FAILS = {}             # ip ou "user:<nom>" -> [nb, depuis]
_DUMMY_HASH = "$6$tlrfictif$" + "x" * 86    # empreinte qui ne correspond a aucun mot de passe
LOCK = threading.Lock()
MASK = "********"


def cert_paths():
    crt, key = os.path.join(ETC, "https.crt"), os.path.join(ETC, "https.key")
    if not (os.path.exists(crt) and os.path.exists(key)):
        host = txn.running().get("system global")["hostname"]
        subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
                        "-nodes", "-days", "3650", "-subj", "/CN=%s/O=TL-RouterOS" % host,
                        "-keyout", key, "-out", crt], capture_output=True, check=True)
        os.chmod(key, 0o600)
    return crt, key


def masked_config(c):
    """config pour le navigateur : secrets remplaces par ********"""
    def walk(spec, e):
        out = {}
        for k, v in e.items():
            fs = spec["fields"].get(k)
            if fs is None:
                continue
            if fs.get("kind") == SC.T:
                out[k] = {kk: walk(fs, vv) for kk, vv in v.items()}
            elif fs["type"] == "secret":
                out[k] = MASK if v else ""
            else:
                out[k] = v
        return out
    data = {}
    for path, spec in SC.SCHEMA.items():
        d = c.data.get(path)
        if d is None:
            continue
        data[path] = {k: walk(spec, e) for k, e in d.items()} if spec["kind"] == SC.T else walk(spec, d)
    return data


def iface_stats():
    out = {}
    try:
        with open("/proc/net/dev") as f:
            for line in list(f)[2:]:
                name, rest = line.split(":", 1)
                v = rest.split()
                out[name.strip()] = {"rx": int(v[0]), "tx": int(v[8]), "rxerr": int(v[2]), "txerr": int(v[10])}
    except OSError:
        pass
    for n in out:
        try:
            with open("/sys/class/net/%s/carrier" % n) as f:
                out[n]["link"] = f.read().strip() == "1"
            with open("/sys/class/net/%s/speed" % n) as f:
                out[n]["speed"] = int(f.read().strip())
        except (OSError, ValueError):
            pass
    return out


_SLOW = {"t": 0, "data": {}}


def _cpu():
    try:
        with open("/proc/stat") as f:
            v = [int(x) for x in f.readline().split()[1:8]]
        return [sum(v) - v[3] - v[4], sum(v)]
    except (OSError, ValueError):
        return None


def slow_status(c):
    """Securite et VPN : plus couteux, recalcule au plus toutes les 15 s."""
    now = time.time()
    if now - _SLOW["t"] < 15 and _SLOW.get("cfg") == id(c):
        return _SLOW["data"]
    from . import security as S
    d = {"banned": 0, "feeds": [], "ips": None, "dnsfilter": c.get("system dns-filter")["status"] == "enable",
         "wg": [], "ipsec": [], "ssl": [], "vrrp": []}
    ban = status._json(["nft", "-j", "list", "set", "inet", "tlr", "dos_ban"])
    for item in (ban.get("nftables", []) if isinstance(ban, dict) else []):
        if item.get("set"):
            d["banned"] += len(item["set"].get("elem", []))
    for n, f in c.items("firewall threat-feed"):
        d["feeds"].append({"name": n, "type": f["type"], "count": len(S.cached_feed(n)), "age": S.feed_age(n),
                           "status": f["status"]})
    ips = c.get("ips settings")
    if ips["status"] == "enable":
        run = False
        try:
            with open(S.IPS_PID) as f:
                os.kill(int(f.read().strip()), 0)
            run = True
        except (OSError, ValueError):
            pass
        alerts = 0
        try:
            with open(os.path.join(S.IPS_LOG, "eve.json")) as f:
                alerts = sum(1 for l in f.readlines()[-2000:] if '"alert"' in l)
        except OSError:
            pass
        d["ips"] = {"running": run, "mode": ips["mode"], "alerts": alerts}
    if c.keys("vpn wireguard"):
        r = subprocess.run(["wg", "show", "all", "latest-handshakes"], capture_output=True, text=True)
        for l in r.stdout.splitlines():
            p = l.split()
            if len(p) == 3:
                d["wg"].append({"if": p[0], "peer": p[1][:10], "age": (int(now) - int(p[2])) if p[2] != "0" else None})
    if c.keys("vpn ipsec phase1-interface"):
        r = subprocess.run(["swanctl", "--list-sas", "--noblock"], capture_output=True, text=True)
        for l in r.stdout.splitlines():
            if not l.startswith(" ") and ":" in l and "#" in l:
                name, rest = l.split(":", 1)
                d["ipsec"].append({"name": name.strip(), "state": rest.split(",")[0].strip()})
    for n in list(c.keys("vpn openvpn server")) + (["ssl"] if c.get("vpn ssl settings")["status"] == "enable" else []):
        try:
            with open(os.path.join(RUN, "ovpn-%s.status" % n)) as f:
                for l in f:
                    if l.startswith("CLIENT_LIST,"):
                        p = l.strip().split(",")
                        d["ssl"].append({"server": n, "user": p[9] if len(p) > 9 and p[9] != "UNDEF" else p[1],
                                         "from": p[2], "vip": p[3], "since": p[7] if len(p) > 7 else ""})
        except OSError:
            pass
    d["vrrp"] = status.get_vrrp(c) if c.keys("system vrrp") else []
    _SLOW.update(t=now, data=d, cfg=id(c))
    return d


def status_json(c):
    st = R.runtime_state()
    addrs = {}
    r = subprocess.run(["ip", "-j", "-4", "addr", "show"], capture_output=True, text=True)
    try:
        for l in json.loads(r.stdout or "[]"):
            addrs[l["ifname"]] = ["%s/%d" % (a["local"], a["prefixlen"]) for a in l.get("addr_info", [])]
    except ValueError:
        pass
    stats = iface_stats()
    ifs = []
    for n, i in c.items("system interface"):
        dev = R.l3dev(n, i)
        s = stats.get(dev, {})
        ifs.append({"name": n, "dev": dev, "type": i["type"], "role": i["role"], "alias": i["alias"],
                    "mode": i["mode"], "status": i["status"], "addr": addrs.get(dev, []), **s})
    for n in c.keys("vpn wireguard") + c.keys("vpn ipsec phase1-interface"):
        s = stats.get(n, {})
        ifs.append({"name": n, "dev": n, "type": "tunnel", "role": "vpn", "addr": addrs.get(n, []), **s})
    p = txn.pending()
    ddns = []
    for k, d in c.items("system ddns"):
        try:
            with open(os.path.join(RUN, "ddns-%s.json" % k)) as f:
                ddns.append(dict(json.load(f), domain=d["ddns-domain"]))
        except (OSError, ValueError):
            ddns.append({"domain": d["ddns-domain"], "ok": None})
    leases = status.get_leases(c)[1:]
    try:
        with open("/proc/sys/net/netfilter/nf_conntrack_count") as f:
            sessions = int(f.read())
    except (OSError, ValueError):
        sessions = None
    try:
        with open("/proc/loadavg") as f:
            load = f.read().split()[0]
        with open("/proc/uptime") as f:
            up = int(float(f.read().split()[0]))
        mem = {}
        with open("/proc/meminfo") as f:
            for l in f:
                k, v = l.split(":")
                mem[k] = int(v.split()[0])
    except OSError:
        load, up, mem = "?", 0, {}
    return {
        "hostname": c.get("system global")["hostname"], "time": int(time.time()),
        "uptime": up, "load": load, "mem_total": mem.get("MemTotal", 0), "mem_free": mem.get("MemAvailable", 0),
        "interfaces": ifs, "routes": status.get_routes(c)[2:], "leases": leases, "linkmon": st["linkmon"],
        "sessions": sessions, "ddns": ddns, "cpu": _cpu(), "slow": slow_status(c),
        "pending": max(0, int(p["deadline"] - time.time())) if p else None,
        "wan": {n: st["lease"].get(n) for n, i in c.items("system interface") if i["role"] == "wan"},
    }


def read_log(c, kind, n=300):
    """Journaux pour la page Journal : systeme, pare-feu, VPN, IPS, administration."""
    lines = []
    for p in ("/var/log/messages",):
        try:
            with open(p, errors="replace") as f:
                lines = f.readlines()[-5000:]
        except OSError:
            pass
    if not lines:
        r = subprocess.run(["logread"], capture_output=True, text=True)
        lines = r.stdout.splitlines(True)[-5000:]
    keys = {"firewall": (" pol", "kernel: tlr", "dos ", "ban "), "vpn": ("charon", "openvpn", "tlrouter-vpn", "wireguard"),
            "admin": ("tlrouter-web", "tlrouter-cli", "sshd", "login"), "dhcp": ("dnsmasq-dhcp", "DHCP")}
    if kind == "ips":
        from . import security as S
        return status.get_ips(c)
    if kind in keys:
        lines = [l for l in lines if any(k in l for k in keys[kind])]
    return [l.rstrip("\n") for l in lines[-n:]] or ["(journal vide)"]


class Admin(BaseHTTPRequestHandler):
    server_version = "TL-RouterOS"
    sys_version = ""
    timeout = 30            # client muet ou trop lent : connexion coupee

    def setup(self):
        # poignee de main TLS dans le fil du client (pas dans accept : un client muet bloquerait tout le monde)
        self.request.settimeout(self.timeout)
        if hasattr(self.request, "do_handshake"):
            self.request.do_handshake()
        super().setup()

    def log_message(self, fmt, *args):
        pass

    # -- reponses
    def send(self, code, body, ctype="application/json", headers=None):
        if isinstance(body, (dict, list)):
            body = json.dumps(body, ensure_ascii=False)
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Strict-Transport-Security", "max-age=31536000")
        self.send_header("Content-Security-Policy",
                         "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; frame-ancestors 'none'")
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def body(self):
        try:
            n = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            raise ValueError("Content-Length invalide")
        if n < 0 or n > 2_000_000:
            raise ValueError("requete trop grosse")
        raw = self.rfile.read(n) if n else b"{}"
        return json.loads(raw or b"{}")

    def session(self):
        ck = self.headers.get("Cookie", "")
        sid = None
        for part in ck.split(";"):
            k, _, v = part.strip().partition("=")
            if k == "tlr_sid":
                sid = v
        with LOCK:
            s = SESSIONS.get(sid) if sid else None
            if not s:
                return None, None
            timeout = txn.running().get("system global")["admintimeout"] * 60
            if time.time() - s["seen"] > timeout:
                SESSIONS.pop(sid, None)
                return None, None
            s["seen"] = time.time()
        # pas de confirmation implicite : une modification faite par le web n'est gardee que par le
        # bouton « Confirmer » (en haut a droite) ; sinon retour arriere a la fin du delai
        return sid, s

    def need(self, write=False):
        sid, s = self.session()
        if not s:
            self.send(401, {"error": "non connecte"})
            return None
        if self.command == "POST" and not hmac.compare_digest(self.headers.get("X-CSRF", ""), s["csrf"]):
            self.send(403, {"error": "jeton CSRF invalide"})
            return None
        if write and s["profile"] != "super_admin":
            self.send(403, {"error": "profil en lecture seule"})
            return None
        return s

    # -- GET
    def do_GET(self):
        path = urllib.parse.urlparse(self.path).path
        if path in ("/", "/index.html"):
            return self.static("index.html")
        if path in ("/app.js", "/app.css", "/logo.svg", "/favicon.png"):
            return self.static(path[1:])
        if path == "/api/me":
            _, s = self.session()
            host = txn.running().get("system global")["hostname"]
            if not s:
                return self.send(200, {"user": None, "hostname": host})
            from .cli import VERSION
            return self.send(200, {"user": s["user"], "profile": s["profile"], "csrf": s["csrf"],
                                   "hostname": host, "version": VERSION})
        s = self.need()
        if not s:
            return
        c = txn.running()
        if path == "/api/schema":
            from .modules import installed
            return self.send(200, {"schema": SC.SCHEMA, "order": SC.ORDER, "modules": SC.MODULES,
                                   "installed": installed(), "services": list(SC.BUILTIN_SERVICES),
                                   "addresses": list(SC.BUILTIN_ADDRESSES), "ports": sorted(load_ports())})
        if path == "/api/config":
            return self.send(200, masked_config(c))
        if path == "/api/status":
            return self.send(200, status_json(c))
        if path == "/api/show":
            from .cli import show_config
            return self.send(200, "\n".join(show_config(c)) + "\n", "text/plain; charset=utf-8")
        if path == "/api/log":
            kind = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query).get("k", ["system"])[0]
            return self.send(200, "\n".join(read_log(c, kind)) + "\n", "text/plain; charset=utf-8")
        if path == "/api/backup":
            name = "%s-%s.json" % (c.get("system global")["hostname"], time.strftime("%Y%m%d-%H%M"))
            return self.send(200, c.to_json(), "application/json",
                             {"Content-Disposition": 'attachment; filename="%s"' % name})
        self.send(404, {"error": "introuvable"})

    def static(self, name):
        p = os.path.join(STATIC, name)
        try:
            with open(p, "rb") as f:
                data = f.read()
        except OSError:
            return self.send(404, "introuvable", "text/plain")
        self.send(200, data, TYPES.get(os.path.splitext(name)[1], "application/octet-stream"))

    # -- POST
    def do_POST(self):
        path = urllib.parse.urlparse(self.path).path
        try:
            data = self.body()
        except ValueError as e:
            return self.send(400, {"error": str(e)})
        if path == "/api/login":
            return self.login(data)
        if path == "/api/logout":
            sid, _ = self.session()
            with LOCK:
                SESSIONS.pop(sid, None)
            return self.send(200, {"ok": True}, headers={"Set-Cookie": "tlr_sid=; Max-Age=0; Path=/; Secure; HttpOnly"})
        if path == "/api/cli":
            s = self.need(write=False)
            if not s:
                return
            return self.cli(s, data.get("lines") or [])
        s = self.need(write=True)
        if not s:
            return
        if path == "/api/confirm":
            txn.confirm()
            return self.send(200, {"ok": True})
        if path == "/api/rollback":
            txn.rollback("web")
            return self.send(200, {"ok": True})
        if path == "/api/restore":
            from .model import Config
            try:
                cfg = Config.from_json(json.dumps(data))
                res = txn.commit(cfg, remote=True, out=lambda m: None)
            except Exception as e:
                return self.send(400, {"error": str(e)})
            p = txn.pending()
            s["pending"] = p and p.get("token")
            return self.send(200, {"ok": True, "result": res})
        self.send(404, {"error": "introuvable"})

    def login(self, data):
        ip = self.client_address[0]
        c = txn.running()
        g = c.get("system global")
        user = str(data.get("user", ""))[:64]
        pw = str(data.get("pass", ""))[:256]
        keys = (ip, "user:" + user)
        with LOCK:
            for k in [k for k, (_, t) in FAILS.items() if time.time() - t > 300]:
                FAILS.pop(k, None)          # oublier les vieux echecs (et borner la table)
            for k in keys:
                nb, since = FAILS.get(k, [0, time.time()])
                if nb >= g["admin-lockout-threshold"] and time.time() - since < 300:
                    txn.log("web : connexion refusee (verrouillage) pour %s depuis %s" % (user, ip))
                    return self.send(429, {"error": "trop d'essais, attendre 5 minutes"})
        a = c.get("system admin", user)
        # meme cout de calcul que le compte existe ou non (pas de devinette des noms par le temps de reponse)
        ok = check_password(pw, a["password"] if a else _DUMMY_HASH) and bool(a) and _trusted(a, ip)
        if not ok:
            time.sleep(1)
            with LOCK:
                if len(FAILS) < 10000:
                    for k in keys:
                        nb, since = FAILS.get(k, [0, time.time()])
                        FAILS[k] = [nb + 1, since if nb else time.time()]
            txn.log("web : echec de connexion de %s depuis %s" % (user, ip))
            return self.send(403, {"error": "identifiants incorrects"})
        with LOCK:
            FAILS.pop(ip, None)
            FAILS.pop("user:" + user, None)
            # pas plus de 20 sessions ouvertes : les plus anciennes sont fermees
            for old in sorted(SESSIONS, key=lambda k: SESSIONS[k]["seen"])[:max(0, len(SESSIONS) - 19)]:
                SESSIONS.pop(old, None)
            sid = secrets.token_urlsafe(32)
            SESSIONS[sid] = {"user": user, "profile": a["accprofile"], "csrf": secrets.token_urlsafe(24),
                             "seen": time.time(), "pending": None}
        txn.log("web : connexion de %s depuis %s" % (user, ip))
        weak = check_password("admin", a["password"])
        return self.send(200, {"ok": True, "csrf": SESSIONS[sid]["csrf"], "weak": weak},
                         headers={"Set-Cookie": "tlr_sid=%s; Path=/; Secure; HttpOnly; SameSite=Strict" % sid})

    def cli(self, s, lines):
        from .cli import Session, CliError
        from .model import ConfError
        out = []
        sess = Session(user=s["user"], profile=s["profile"], out=out.append, remote=True)
        errors = []
        for n, line in enumerate(lines, 1):
            if str(line).strip().split(" ")[0:1] in (["exit"], ["quit"]):
                continue
            try:
                sess.run_line(str(line))
            except (CliError, ConfError) as e:
                errors.append("ligne %d (%s) : %s" % (n, line, e))
                break
        if sess.frames:
            if not errors:
                why = getattr(sess, "refused", None)
                errors.extend(["modification refusee : " + e for e in why] if why
                              else ["bloc non ferme (end manquant)"])
            sess.frames = []
        p = txn.pending()
        if sess.my_pending:
            s["pending"] = sess.my_pending
        out = ["Applique, a confirmer en haut a droite (sinon retour arriere dans %d s)." % max(0, int(p["deadline"] - time.time()))
               if str(l).startswith("Applique. Confirme automatiquement") and p else l for l in out]
        return self.send(200, {"out": out, "errors": errors,
                               "pending": max(0, int(p["deadline"] - time.time())) if p else None})


def _trusted(a, ip):
    if not a["trusthost"]:
        return True
    try:
        addr = ipaddress.ip_address(ip)
        return any(addr in ipaddress.ip_network(n) for n in a["trusthost"])
    except ValueError:
        return False


# ---------------------------------------------------------------- portail captif

PORTAL = """<!doctype html><html lang="fr"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1"><title>Connexion au reseau</title>
<style>body{margin:0;font:15px system-ui,sans-serif;background:#0a0f1a;color:#e7edf7;display:flex;min-height:100vh;
align-items:center;justify-content:center}form{background:#121b2d;border:1px solid #223150;border-radius:14px;padding:28px;
width:min(360px,92vw)}h1{font-size:20px;margin:0 0 6px}p{color:#8a9bb8;margin:0 0 16px}input{width:100%;box-sizing:border-box;
padding:10px;margin:6px 0 12px;border-radius:8px;border:1px solid #2c3d60;background:#0b1222;color:#e7edf7;font:inherit}
button{width:100%;padding:11px;border:0;border-radius:8px;background:#3b82f6;color:#fff;font:inherit;font-weight:600}
.e{color:#ef4444;min-height:1.2em}</style></head><body><form method="post" action="/login">
<h1>Connexion au reseau</h1><p>{{host}}</p><input name="u" placeholder="Utilisateur" autocomplete="username" required>
<input name="p" type="password" placeholder="Mot de passe" autocomplete="current-password" required>
<input type="hidden" name="r" value="{{redir}}"><div class="e">{{err}}</div><button>Se connecter</button></form></body></html>"""

OKPAGE = """<!doctype html><html lang="fr"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width">
<title>Connecte</title></head><body style="font:16px system-ui;background:#0a0f1a;color:#e7edf7;text-align:center;padding:15vh 1em">
<h1>Vous etes connecte</h1><p>Acces ouvert pour {{dur}}.</p><p><a style="color:#60a5fa" href="{{redir}}">Continuer</a></p></body></html>"""


def fill(tpl, **kw):
    for k, v in kw.items():
        tpl = tpl.replace("{{%s}}" % k, v)
    return tpl


def portal_iface(c, ip):
    addr = ipaddress.ip_address(ip)
    for n, i in c.items("system interface"):
        if i["security-mode"] == "captive-portal" and i["ip"] != "0.0.0.0/0":
            if addr in ipaddress.IPv4Interface(i["ip"]).network:
                return n, i
    return None, None


def mac_of(ip):
    r = subprocess.run(["ip", "-j", "neigh", "show", ip], capture_output=True, text=True)
    try:
        for n in json.loads(r.stdout or "[]"):
            if n.get("lladdr"):
                return n["lladdr"]
    except ValueError:
        pass
    return None


class Portal(BaseHTTPRequestHandler):
    server_version = "TL-RouterOS"
    sys_version = ""

    def log_message(self, fmt, *args):
        pass

    def page(self, code, text):
        body = text.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        c = txn.running()
        host = self.headers.get("Host", "")
        redir = "http://%s%s" % (host, self.path) if host and not host.startswith("10.") else "/"
        self.page(200, fill(PORTAL, host=html.escape(c.get("system global")["hostname"]),
                            redir=html.escape(redir, quote=True), err=""))

    def do_POST(self):
        c = txn.running()
        n = int(self.headers.get("Content-Length") or 0)
        form = urllib.parse.parse_qs(self.rfile.read(min(n, 4096)).decode(errors="replace"))
        user = (form.get("u") or [""])[0]
        pw = (form.get("p") or [""])[0]
        redir = (form.get("r") or ["/"])[0]
        if not redir.startswith(("http://", "https://", "/")):
            redir = "/"
        ip = self.client_address[0]
        name, iface = portal_iface(c, ip)
        ok = False
        if iface:
            from .vpnauth import check
            members = set()
            for g in iface["security-groups"]:
                gr = c.get("user group", g)
                if gr:
                    members.update(gr["member"])
            u = c.get("user local", user)
            ok = user in members and u and u["status"] == "enable" and \
                hmac.compare_digest(dec(u["passwd"]).encode(), pw.encode())
        mac = mac_of(ip) if ok else None
        if not (ok and mac):
            time.sleep(1)
            txn.log("portail %s : refus de %s (%s)" % (name, user, ip))
            return self.page(403, fill(PORTAL, host=html.escape(c.get("system global")["hostname"]),
                                       redir=html.escape(redir, quote=True), err="Identifiants incorrects"))
        t = iface["security-timeout"]
        subprocess.run(["nft", "add", "element", "inet", "tlr", R.setname("cp", name),
                        "{ %s timeout %ds }" % (mac, t)], capture_output=True)
        subprocess.run(["conntrack", "-D", "-s", ip], capture_output=True)
        txn.log("portail %s : %s connecte (%s %s) pour %d s" % (name, user, ip, mac, t))
        dur = "%d h" % (t // 3600) if t >= 3600 else "%d min" % (t // 60)
        self.page(200, fill(OKPAGE, dur=dur, redir=html.escape(redir, quote=True)))


# ---------------------------------------------------------------- lancement

class Redirect(BaseHTTPRequestHandler):
    """http://routeur/... -> https://routeur[:port]/... (aucune page servie en clair)"""
    server_version = "TL-RouterOS"
    sys_version = ""

    def log_message(self, fmt, *args):
        pass

    def do_GET(self):
        port = txn.running().get("system global")["admin-sport"]
        host = (self.headers.get("Host") or "").strip()
        if host.startswith("["):
            host = host.split("]")[0] + "]"
        else:
            host = host.split(":")[0]
        if not host or not all(ch.isalnum() or ch in ".-[]:" for ch in host):
            host = self.server.server_address[0]
        path = self.path if self.path.startswith("/") else "/"
        loc = "https://%s%s%s" % (host, "" if port == 443 else ":%d" % port, path)
        self.send_response(301)
        self.send_header("Location", loc)
        self.send_header("Content-Length", "0")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()

    do_HEAD = do_GET
    do_POST = do_GET


def serve():
    c = txn.running()
    port = c.get("system global")["admin-sport"]
    crt, key = cert_paths()
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.set_ciphers("ECDHE+AESGCM:ECDHE+CHACHA20")      # TLS 1.2 : PFS et AEAD seulement (TLS 1.3 n'a que des suites sures)
    ctx.options |= ssl.OP_NO_COMPRESSION | getattr(ssl, "OP_NO_RENEGOTIATION", 0) | ssl.OP_CIPHER_SERVER_PREFERENCE
    ctx.load_cert_chain(crt, key)
    admin = ThreadingHTTPServer(("0.0.0.0", port), Admin)
    admin.daemon_threads = True
    admin.socket = ctx.wrap_socket(admin.socket, server_side=True, do_handshake_on_connect=False)
    admin.handle_error = lambda request, addr: None    # poignee de main ratee, client parti : rien a journaliser
    portal = ThreadingHTTPServer(("0.0.0.0", R.CAPTIVE_PORT), Portal)
    portal.daemon_threads = True
    threading.Thread(target=portal.serve_forever, daemon=True).start()
    if port != 80:
        try:
            redir = ThreadingHTTPServer(("0.0.0.0", 80), Redirect)
            redir.daemon_threads = True
            threading.Thread(target=redir.serve_forever, daemon=True).start()
        except OSError:
            pass   # port 80 deja pris : pas de redirection
    # gestion centrale (TL-Manager)
    from . import central
    def cm_key(cfg):
        cm = cfg.get("system central-management")
        return (cm["status"], cm["port"], tuple(cm["allow"]))
    cm0 = cm_key(c)
    try:
        central.start(c)
    except Exception as e:
        txn.log("central : service non demarre (%s)" % e)
    # redemarrer si le port d'administration ou la gestion centrale change
    def watch():
        while True:
            time.sleep(5)
            cur = txn.running()
            if cur.get("system global")["admin-sport"] != port or cm_key(cur) != cm0:
                os._exit(0)
    threading.Thread(target=watch, daemon=True).start()
    admin.serve_forever()
