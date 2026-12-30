"""
Gestion centrale par TL-Manager (protocole « central v1 », le meme que TL-SwitchOS).

Le routeur ecoute en HTTPS sur un port dedie (2507 par defaut) seulement si
'config system central-management' > 'set status enable', et seulement sur les
interfaces dont l'acces administratif comprend « central » (pare-feu).
  1. sans certificat client, TL-Manager lit l'identite (/hello) et demande
     l'appairage (/pair) avec son autorite et son certificat ;
  2. l'admin tape 'execute central accept <code>' avec le code a 6 chiffres
     affiche par TL-Manager (calcule sur les deux empreintes : un intermediaire
     obtiendrait un autre code) ;
  3. ensuite seul ce TL-Manager (certificat client epingle) pilote le routeur.
"""

import hashlib
import hmac
import http.server
import ipaddress
import json
import os
import re
import socket
import socketserver
import ssl
import subprocess
import sys
import tempfile
import threading
import time

from . import txn
from .model import ETC, RUN

DIR = os.path.join(ETC, "central")
KEY = os.path.join(DIR, "routeur.key")
CRT = os.path.join(DIR, "routeur.crt")
MGR = os.path.join(DIR, "manager.json")          # TL-Manager appaire
MGR_CA = os.path.join(DIR, "manager-ca.crt")
CRUN = os.path.join(RUN, "central")
PENDING = os.path.join(CRUN, "attente.json")     # demandes d'appairage (10 min)
CONTACT = os.path.join(CRUN, "contact.json")
MAJ = os.path.join(CRUN, "maj.json")
PENDING_TTL = 600


# ---------------------------------------------------------------- outils

def read_json(path, default):
    try:
        with open(path) as f:
            return json.load(f)
    except (OSError, ValueError):
        return default


def write_json(path, data):
    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(data, f, indent=1)
    os.replace(tmp, path)


def fp_pem(pem):
    return hashlib.sha256(ssl.PEM_cert_to_DER_cert(pem)).hexdigest()


def pair_code(device_fp, manager_fp):
    """Code a 6 chiffres lie aux deux certificats (meme calcul cote TL-Manager)."""
    h = hashlib.sha256(("tl-central|%s|%s" % (device_fp, manager_fp)).encode()).digest()
    return "%06d" % (int.from_bytes(h[:8], "big") % 1000000)


def fmt_fp(fp):
    return ":".join(fp[i:i + 2] for i in range(0, 32, 2)).upper() + "..." if fp else ""


def ensure_cert(hostname):
    if os.path.exists(KEY) and os.path.exists(CRT):
        return
    os.makedirs(DIR, mode=0o700, exist_ok=True)
    cn = re.sub(r"[^A-Za-z0-9.-]", "-", hostname)[:60] or "tl-router"
    r = subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
                        "-nodes", "-days", "3650", "-subj", "/CN=%s/O=TL-RouterOS central" % cn,
                        "-addext", "basicConstraints=critical,CA:FALSE",
                        "-addext", "keyUsage=critical,digitalSignature",
                        "-addext", "extendedKeyUsage=serverAuth",
                        "-keyout", KEY + ".tmp", "-out", CRT + ".tmp"], capture_output=True, text=True)
    if r.returncode:
        raise RuntimeError("openssl : " + r.stderr.strip()[-200:])
    os.chmod(KEY + ".tmp", 0o600)
    os.replace(KEY + ".tmp", KEY)
    os.replace(CRT + ".tmp", CRT)
    txn.persist()


def pending_list():
    now = time.time()
    return [p for p in read_json(PENDING, []) if now - p.get("ts", 0) < PENDING_TTL]


def manager():
    return read_json(MGR, None)


def accept(code, user):
    """Valide la demande d'appairage dont le code correspond. ValueError sinon."""
    code = str(code).strip()
    if not re.fullmatch(r"\d{6}", code):
        raise ValueError("le code fait 6 chiffres")
    for d in pending_list():
        if hmac.compare_digest(d["code"], code):
            os.makedirs(DIR, mode=0o700, exist_ok=True)
            fd = os.open(MGR_CA + ".tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w") as f:
                f.write(d["ca"])
            os.replace(MGR_CA + ".tmp", MGR_CA)
            write_json(MGR, {"nom": d.get("nom", "TL-Manager"), "ip": d["ip"], "fp": d["fp"],
                             "depuis": time.strftime("%d/%m/%Y %H:%M")})
            write_json(PENDING, [])
            txn.persist()
            txn.log("central : TL-Manager %s (%s) appaire par %s" % (d.get("nom", ""), d["ip"], user))
            return d
    raise ValueError("aucune demande avec ce code (expiree apres 10 min ? voir 'execute central status')")


def forget(user):
    for f in (MGR, MGR_CA):
        try:
            os.remove(f)
        except OSError:
            pass
    txn.persist()
    txn.log("central : appairage supprime par %s" % user)


def status_lines(c):
    cm = c.get("system central-management")
    out = ["Gestion centrale : %s (port %d)" % ("activee" if cm["status"] == "enable" else "desactivee", cm["port"]),
           "Adresses autorisees : %s" % (", ".join(cm["allow"]) or "toutes (limiter avec 'set allow')")]
    ifs = [n for n, i in c.items("system interface") if "central" in i["allowaccess"]]
    out.append("Interfaces ouvertes : %s" % (", ".join(ifs) or "aucune (ajouter « central » a l'acces administratif)"))
    if os.path.exists(CRT):
        out.append("Empreinte du routeur : %s" % fmt_fp(fp_pem(open(CRT).read())))
    m = manager()
    if m:
        last = read_json(CONTACT, {})
        out.append("TL-Manager appaire : %s (%s) depuis le %s" % (m.get("nom", "?"), m.get("ip", "?"), m.get("depuis", "?")))
        if last.get("ts"):
            out.append("  dernier contact : %s depuis %s" % (time.strftime("%d/%m %H:%M:%S", time.localtime(last["ts"])), last.get("ip", "?")))
    else:
        out.append("TL-Manager appaire : aucun")
    for d in pending_list():
        out.append("En attente : %s  %s  %s  (valider avec 'execute central accept <code>')"
                   % (time.strftime("%H:%M:%S", time.localtime(d["ts"])), d["ip"], d.get("nom", "")))
    return out


# ---------------------------------------------------------------- etat pour TL-Manager

def maj_etat():
    m = read_json(MAJ, {})
    if m.get("etat") == "en_cours" and m.get("pid"):
        try:
            os.kill(m["pid"], 0)
        except OSError:
            m["etat"] = "echec" if not os.path.exists(MAJ + ".ok") else "ok"
    return {"etat": m.get("etat", "ok"), "depuis": m.get("ts")}


def maj_lancer(user):
    """apk update + upgrade en arriere-plan ; l'etat se lit dans /etat (maj)."""
    os.makedirs(CRUN, mode=0o700, exist_ok=True)
    try:
        os.remove(MAJ + ".ok")
    except OSError:
        pass
    sh = "apk update -q && apk upgrade --no-progress && lbu commit -d; r=$?; [ $r = 0 ] && touch %s.ok; exit $r" % MAJ
    p = subprocess.Popen(["sh", "-c", sh], start_new_session=True, stdin=subprocess.DEVNULL,
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, cwd="/")
    write_json(MAJ, {"etat": "en_cours", "pid": p.pid, "ts": time.time()})
    txn.log("central : mise a jour du systeme lancee par TL-Manager (%s)" % user)


def etat():
    from .web import status_json
    from .cli import VERSION
    c = txn.running()
    st = status_json(c)
    p = txn.pending()
    ifs = [{"name": i["name"], "type": i.get("type"), "role": i.get("role"), "alias": i.get("alias", ""),
            "status": "connected" if (i.get("link") or (i.get("type") == "tunnel" and i.get("addr"))) and i.get("status") != "down" else "down",
            "addr": i.get("addr", []), "rx": i.get("rx", 0), "tx": i.get("tx", 0),
            "speed": i.get("speed")} for i in st["interfaces"]]
    wan = []
    for n, lease in (st.get("wan") or {}).items():
        i = next((x for x in st["interfaces"] if x["name"] == n), {})
        wan.append({"name": n, "ip": (i.get("addr") or [""])[0], "etat": "up" if i.get("link") and i.get("addr") else "down"})
    vpn = []
    sas = ""
    if c.keys("vpn ipsec phase1-interface"):
        try:
            sas = subprocess.run(["swanctl", "--list-sas"], capture_output=True, text=True, timeout=10).stdout
        except (OSError, subprocess.TimeoutExpired):
            pass
    for n in c.keys("vpn ipsec phase1-interface"):
        up = bool(re.search(r"^%s(-\d+)?: #\d+, ESTABLISHED" % re.escape(n), sas, re.M))
        vpn.append({"nom": n, "type": "ipsec", "etat": "up" if up else "down"})
    for n in c.keys("vpn wireguard"):
        up = False
        try:
            r = subprocess.run(["wg", "show", n, "latest-handshakes"], capture_output=True, text=True, timeout=10)
            up = any(l.split()[-1].isdigit() and 0 < time.time() - int(l.split()[-1]) < 180 for l in r.stdout.splitlines() if l.strip())
        except (OSError, subprocess.TimeoutExpired):
            pass
        vpn.append({"nom": n, "type": "wireguard", "etat": "up" if up else "down"})
    from .cli import show_config
    return {
        "produit": "TL-RouterOS", "hostname": st["hostname"], "version": VERSION, "uptime": st["uptime"],
        "load": st["load"], "unsaved": False, "rollback": max(0, int(p["deadline"] - time.time())) if p else None,
        "maj": maj_etat(), "config_sha": hashlib.sha256("\n".join(show_config(c)).encode()).hexdigest(),
        "interfaces": ifs, "wan": wan, "vpn": vpn, "lldp": [],
        "sessions": st.get("sessions"), "mem_total": st.get("mem_total"), "mem_free": st.get("mem_free"),
    }


# ---------------------------------------------------------------- service

LOCK = threading.Lock()
CONSOLES = {}        # console -> (Session, sortie, derniere utilisation)
FAILS = {}
SENSIBLE = re.compile(r"\b(password|passwd|psksecret|private-key|preshared-key|community|secret|token|auth-pwd|priv-pwd)\b", re.I)


class Handler(http.server.BaseHTTPRequestHandler):
    server_version = "TL-RouterOS-central"
    sys_version = ""
    protocol_version = "HTTP/1.1"
    timeout = 60

    def log_message(self, fmt, *args):
        pass

    def setup(self):
        if hasattr(self.request, "do_handshake"):
            self.request.do_handshake()
        super().setup()

    def send(self, code, body, ctype="application/json"):
        data = (json.dumps(body) if ctype == "application/json" else body).encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype + "; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    def body(self, limit=1 << 20):
        try:
            n = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            raise ValueError("Content-Length invalide")
        if n < 0 or n > limit:
            raise ValueError("requete trop grosse")
        d = json.loads(self.rfile.read(n) or b"{}") if n else {}
        if not isinstance(d, dict):
            raise ValueError("JSON attendu")
        return d

    def ip(self):
        a = self.client_address[0]
        return a[7:] if a.startswith("::ffff:") else a

    def is_manager(self):
        """Vrai si la connexion vient du TL-Manager appaire (certificat client epingle)."""
        m = manager()
        if not m:
            return False
        try:
            der = self.connection.getpeercert(binary_form=True)
        except (AttributeError, ValueError):
            return False
        return bool(der) and hmac.compare_digest(hashlib.sha256(der).hexdigest(), m.get("fp", ""))

    def contact(self):
        try:
            write_json(CONTACT, {"ts": time.time(), "ip": self.ip()})
        except OSError:
            pass

    def do_GET(self):
        path = self.path.split("?")[0]
        if path == "/central/v1/hello":
            from .cli import VERSION
            c = txn.running()
            return self.send(200, {"produit": "TL-RouterOS", "hostname": c.get("system global")["hostname"],
                                   "version": VERSION, "appaire": bool(manager()), "gere": self.is_manager()})
        if not self.is_manager():
            return self.send(403, {"error": "TL-Manager non appaire"})
        self.contact()
        try:
            if path == "/central/v1/etat":
                return self.send(200, etat())
            if path == "/central/v1/config":
                from .cli import show_config
                return self.send(200, "\n".join(show_config(txn.running())) + "\n", "text/plain")
        except Exception as e:
            txn.log("central : erreur %r" % e)
            return self.send(500, {"error": "erreur interne (voir le journal)"})
        self.send(404, {"error": "introuvable"})

    def do_POST(self):
        path = self.path.split("?")[0]
        try:
            if path == "/central/v1/pair":
                return self.pair()
            if not self.is_manager():
                return self.send(403, {"error": "TL-Manager non appaire"})
            self.contact()
            d = self.body(4 << 20)
            if path == "/central/v1/exec":
                return self.send(200, self.exec_line(d))
            if path == "/central/v1/config":
                return self.send(200, self.config(d))
            if path == "/central/v1/confirmer":
                if txn.pending():
                    txn.confirm()
                    txn.log("central : modification confirmee (TL-Manager toujours joignable)")
                return self.send(200, {"ok": True})
            if path == "/central/v1/enregistrer":
                # chaque 'end' applique ; enregistrer = confirmer ce qui attend et ecrire sur le support
                txn.confirm()
                return self.send(200, {"ok": True, "sortie": "configuration enregistree"})
            if path == "/central/v1/maj":
                if maj_etat()["etat"] == "en_cours":
                    return self.send(200, {"error": "une mise a jour est deja en cours"})
                maj_lancer(_user(d))
                return self.send(200, {"ok": True})
        except (ValueError, KeyError, TypeError) as e:
            return self.send(400, {"error": "requete invalide (%s)" % e})
        except Exception as e:
            txn.log("central : erreur %r" % e)
            return self.send(500, {"error": "erreur interne (voir le journal)"})
        self.send(404, {"error": "introuvable"})

    def pair(self):
        ip = self.ip()
        now = time.time()
        with LOCK:
            if len(FAILS) > 10000:
                FAILS.clear()
            n, t0 = FAILS.get(ip, (0, now))
            if now - t0 > 600:
                n, t0 = 0, now
            FAILS[ip] = (n + 1, t0)
        if n >= 10:
            return self.send(429, {"error": "trop de demandes, reessaie dans 10 minutes"})
        d = self.body(64 << 10)
        ca, cert = str(d.get("ca", "")), str(d.get("cert", ""))
        nom = re.sub(r"[^A-Za-z0-9 ._-]", "", str(d.get("nom", "TL-Manager")))[:40] or "TL-Manager"
        try:
            mfp = fp_pem(cert)
            fp_pem(ca)
        except (ValueError, ssl.SSLError):
            return self.send(400, {"error": "certificats invalides"})
        if not _verify(ca, cert):
            return self.send(400, {"error": "le certificat client n'est pas signe par l'autorite fournie"})
        code = pair_code(fp_pem(open(CRT).read()), mfp)
        with LOCK:
            lst = [p for p in pending_list() if p["ip"] != ip][-4:]
            lst.append({"ip": ip, "nom": nom, "ts": now, "fp": mfp, "ca": ca, "code": code})
            write_json(PENDING, lst)
        txn.log("central : demande d'appairage de %s (%s), a valider par 'execute central accept <code>'" % (nom, ip))
        self.send(200, {"attente": True})

    def exec_line(self, d):
        from .cli import Session, CliError
        from .model import ConfError
        priv = 15 if d.get("priv") == 15 else 1
        key = "%s|%s" % (str(d.get("console", ""))[:64], priv)
        user = _user(d)
        with LOCK:
            now = time.time()
            for k in [k for k, v in CONSOLES.items() if now - v[2] > 1800]:
                CONSOLES.pop(k, None)
            if len(CONSOLES) > 50:
                CONSOLES.pop(min(CONSOLES, key=lambda k: CONSOLES[k][2]))
            ent = CONSOLES.get(key)
            if ent is None:
                out = []
                s = Session(user="tl-manager:" + user, profile="super_admin" if priv == 15 else "read_only",
                            out=out.append, remote=True)
                ent = (s, out, now)
            CONSOLES[key] = (ent[0], ent[1], now)
        s, out = ent[0], ent[1]
        out.clear()
        line = str(d.get("ligne", ""))[:500].strip()
        if line.split(" ")[:1] in (["exit"], ["quit"]) and not s.frames:
            line = ""
        try:
            if line:
                s.run_line(line)
        except (CliError, ConfError, ValueError, KeyError) as e:
            out.append("erreur : %s" % e)
        if line and not line.endswith("?"):
            txn.log("central : %s (TL-Manager) : %s" % (user, line if not SENSIBLE.search(line) else "<secret>"))
        p = txn.pending()
        return {"sortie": "\n".join(str(x) for x in out) + ("\n" if out else ""), "prompt": s.prompt(),
                "rollback": max(0, int(p["deadline"] - time.time())) if p else None}

    def config(self, d):
        from .cli import Session, CliError
        from .model import ConfError
        lines = d.get("lignes") or []
        if not isinstance(lines, list) or len(lines) > 2000:
            raise ValueError("liste de commandes invalide")
        out, errors = [], []
        s = Session(user="tl-manager:" + _user(d), profile="super_admin", out=out.append, remote=True)
        for line in lines:
            line = str(line).strip()
            if not line or line.startswith(("!", "#")):
                continue
            try:
                s.run_line(line)
            except (CliError, ConfError, ValueError, KeyError) as e:
                errors.append("%s -> %s" % (line if not SENSIBLE.search(line) else "<secret>", e))
        if s.frames:
            errors.append("bloc non ferme (end manquant)")
        txn.log("central : %d commande(s) poussee(s) par TL-Manager (%s)" % (len(lines), _user(d)))
        if d.get("enregistrer") and not errors:
            txn.confirm()
            out.append("configuration enregistree")
        p = txn.pending()
        return {"sortie": "\n".join(str(x) for x in out), "erreurs": errors,
                "rollback": max(0, int(p["deadline"] - time.time())) if p else None}


def _user(d):
    return re.sub(r"[^A-Za-z0-9._-]", "", str(d.get("user", "")))[:32] or "tl-manager"


def _verify(ca, cert):
    with tempfile.TemporaryDirectory() as t:
        a, b = os.path.join(t, "ca.pem"), os.path.join(t, "c.pem")
        with open(a, "w") as f:
            f.write(ca)
        with open(b, "w") as f:
            f.write(cert)
        r = subprocess.run(["openssl", "verify", "-purpose", "sslclient", "-CAfile", a, b],
                           capture_output=True, text=True, timeout=10)
        return r.returncode == 0


def allowed(ip, nets):
    if not nets:
        return True
    try:
        a = ipaddress.ip_address(ip)
        return any(a in ipaddress.ip_network(n, strict=False) for n in nets)
    except ValueError:
        return False


class Server(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    allow = []

    def get_request(self):
        while True:
            sock, addr = self.socket.accept()
            if allowed(addr[0], self.allow):     # double barriere : le pare-feu filtre deja
                break
            sock.close()
        sock.settimeout(60)
        return self.ctx().wrap_socket(sock, server_side=True, do_handshake_on_connect=False), addr

    def handle_error(self, request, client_address):
        pass

    def ctx(self):
        c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        c.minimum_version = ssl.TLSVersion.TLSv1_2
        c.set_ciphers("ECDHE+AESGCM:ECDHE+CHACHA20")
        c.options |= ssl.OP_NO_COMPRESSION | getattr(ssl, "OP_NO_RENEGOTIATION", 0)
        c.load_cert_chain(CRT, KEY)
        if os.path.exists(MGR_CA) and manager():
            c.load_verify_locations(MGR_CA)
            c.verify_mode = ssl.CERT_OPTIONAL     # /hello et /pair sans certificat client
        return c


def start(c):
    """Lance le service dans un fil (appele par le service web). None si desactive."""
    cm = c.get("system central-management")
    if cm["status"] != "enable":
        return None
    ensure_cert(c.get("system global")["hostname"])
    os.makedirs(CRUN, mode=0o700, exist_ok=True)
    srv = Server(("0.0.0.0", int(cm["port"])), Handler)
    srv.allow = list(cm["allow"])
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    txn.log("central : gestion centrale a l'ecoute sur le port %d" % cm["port"])
    return srv


if __name__ == "__main__":
    print(__doc__)
    sys.exit(0)
