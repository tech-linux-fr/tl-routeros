# -*- coding: utf-8 -*-
"""Commandes execute ..."""

import ipaddress
import os
import subprocess
import time

from . import modules, txn
from .model import Config, factory, dec, ETC
from .schema import MODULES

WORDS = {
    "ping": "ping <hote> [nombre]",
    "traceroute": "traceroute <hote>",
    "confirm": "garder la modification en attente",
    "rollback": "revenir a la derniere config confirmee",
    "backup": "backup config <scp://user@hote/fichier | fichier>",
    "restore": "restore config <scp://... | fichier>",
    "factoryreset": "remise a zero (config d'usine)",
    "reboot": "redemarrer",
    "shutdown": "eteindre",
    "module": "module list | install <nom> | remove <nom>",
    "wireguard": "wireguard genkey | client-config <tunnel> <pair>",
    "vpn": "vpn profile <serveur|ssl> <utilisateur> | certificate <nom> | revoke ipsec|openvpn <nom> | ca",
    "ddns": "ddns update",
    "security": "security update (listes de blocage, filtrage DNS, regles IPS) | unban <ip|all>",
    "update": "update check | update now (mise a jour du systeme)",
    "date": "afficher la date",
    "start-shell": "shell Alpine root (si 'config system global' > 'set admin-shell enable')",
    "central": "central status | accept <code> | forget (gestion par TL-Manager)",
}



def _bypass_now(s):
    """module bypass tout juste installe : appliquer le relais sans attendre le redemarrage"""
    from . import hardware
    from .apply import apply_bypass, ApplyError
    if not hardware.detect():
        s.out("Aucun relais de bypass reconnu sur ce materiel : le module ne fera rien.")
        return
    try:
        apply_bypass(s.cfg)
        s.out("Bypass : %s" % ", ".join("%s %s" % kv for kv in hardware.bypass_state().items()))
    except ApplyError as e:
        s.out(str(e))

def start_shell(s):
    """shell Alpine root : super_admin, desactive d'usine, terminal reel seulement, journalise"""
    from .cli import CliError
    s.need_admin()
    if s.cfg.get("system global")["admin-shell"] != "enable":
        raise CliError("shell desactive : 'config system global' > 'set admin-shell enable' > 'end' (a reserver au depannage)")
    if not (os.isatty(0) and os.isatty(1)):
        raise CliError("start-shell demande un terminal (SSH ou console), pas l'interface web ni TL-Manager")
    origin = os.environ.get("SSH_CONNECTION", "console").split(" ")[0]
    txn.log("shell : %s ouvre un shell root depuis %s" % (s.user, origin))
    s.out("Shell Alpine root : les changements faits ici ne passent pas par la config TL-RouterOS.")
    s.out("Tapez 'exit' pour revenir a la CLI.")
    env = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "HOME": "/root", "TERM": os.environ.get("TERM", "vt100"),
           "PS1": "[shell] \\h:\\w# ", "USER": "root", "LOGNAME": "root", "SHELL": "/bin/ash"}
    sh = "/bin/ash" if os.path.exists("/bin/ash") else "/bin/sh"
    subprocess.run([sh, "-l"], env=env, cwd="/root" if os.path.isdir("/root") else "/")
    txn.log("shell : %s a ferme le shell root" % s.user)


def completions(done):
    if not done:
        return [(w, h) for w, h in WORDS.items()]
    if done[0] == "central" and len(done) == 1:
        return [("status", "etat et demandes d'appairage"), ("accept", "valider avec le code de TL-Manager"), ("forget", "oublier TL-Manager")]
    if done[0] == "module" and len(done) == 1:
        return [("list", ""), ("install", ""), ("remove", "")]
    if done[0] == "module" and len(done) == 2:
        return [(m, v["desc"]) for m, v in MODULES.items()]
    return []


def _confirm(s, question):
    if not os.isatty(0):
        return True
    try:
        return input("%s (o/n) " % question).strip().lower() in ("o", "y", "oui", "yes")
    except EOFError:
        return False


def run(s, args):
    from .cli import CliError, match
    if not args:
        raise CliError("execute <%s>" % "|".join(WORDS))
    w = match(args[0], list(WORDS))
    rest = args[1:]
    if w not in ("ping", "traceroute", "date"):
        s.need_admin()
    if w == "ping":
        if not rest:
            raise CliError(WORDS[w])
        subprocess.run(["ping", "-c", rest[1] if len(rest) > 1 else "5", rest[0]])
    elif w == "traceroute":
        if not rest:
            raise CliError(WORDS[w])
        subprocess.run(["traceroute", "-n", "-w", "2", rest[0]])
    elif w == "date":
        s.out(time.strftime("%d/%m/%Y %H:%M:%S %Z"))
    elif w == "confirm":
        s.out("modification confirmee et enregistree" if txn.confirm() else "rien en attente, config enregistree")
    elif w == "rollback":
        if _confirm(s, "Revenir a la derniere config confirmee ?"):
            txn.rollback("manuel")
            s.cfg = txn.running()
            s.out("retour arriere effectue")
    elif w == "backup":
        if len(rest) != 2 or rest[0] != "config":
            raise CliError(WORDS[w])
        dest = rest[1]
        data = txn.running().to_json()
        if dest.startswith("scp://"):
            _scp_put(data, dest)
        else:
            with open(os.open(dest, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f:
                f.write(data)
        s.out("sauvegarde ecrite : %s" % dest)
    elif w == "restore":
        if len(rest) != 2 or rest[0] != "config":
            raise CliError(WORDS[w])
        src = rest[1]
        text = _scp_get(src) if src.startswith("scp://") else open(src).read()
        cfg = Config.from_json(text)
        if _confirm(s, "Remplacer toute la configuration ?"):
            txn.commit(cfg, remote=s.remote, out=s.out)
            s.cfg = txn.running()
            s.out("configuration restauree")
    elif w == "factoryreset":
        if _confirm(s, "Tout effacer et revenir a la config d'usine ?"):
            cfg = factory()
            txn.commit(cfg, remote=False, out=s.out)
            s.cfg = txn.running()
            s.out("config d'usine appliquee (admin / admin)")
    elif w == "reboot":
        if _confirm(s, "Redemarrer le routeur ?"):
            txn.confirm()
            subprocess.run(["reboot"])
    elif w == "shutdown":
        if _confirm(s, "Eteindre le routeur ?"):
            txn.confirm()
            subprocess.run(["poweroff"])
    elif w == "module":
        sub = rest[0] if rest else "list"
        if sub == "list":
            inst = set(modules.installed())
            for m, v in MODULES.items():
                s.out("%-16s %-10s %s" % (m, "installe" if m in inst else "-", v["desc"]))
        elif sub == "install" and len(rest) == 2:
            try:
                modules.install(rest[1], out=s.out)
            except (KeyError, RuntimeError) as e:
                raise CliError(str(e))
            if rest[1] == "bypass":
                _bypass_now(s)
        elif sub == "remove" and len(rest) == 2:
            try:
                modules.remove(rest[1], s.cfg, out=s.out)
            except (KeyError, RuntimeError) as e:
                raise CliError(str(e))
            if rest[1] == "bypass":
                from . import hardware
                if hardware.detect():
                    hardware.watchdog(False)
        else:
            raise CliError(WORDS[w])
    elif w == "wireguard":
        if rest and rest[0] == "genkey":
            priv = subprocess.run(["wg", "genkey"], capture_output=True, text=True).stdout.strip()
            pub = subprocess.run(["wg", "pubkey"], input=priv, capture_output=True, text=True).stdout.strip()
            s.out("privee : %s" % priv)
            s.out("publique : %s" % pub)
        elif len(rest) == 3 and rest[0] == "client-config":
            for l in wg_client_config(s.cfg, rest[1], rest[2]):
                s.out(l)
        else:
            raise CliError(WORDS[w])
    elif w == "ddns":
        from .guard import ddns_update_all
        for l in ddns_update_all(s.cfg, force=True):
            s.out(l)
    elif w == "vpn":
        from . import apply as A, pki
        sub = rest[0] if rest else ""
        try:
            if sub == "profile" and len(rest) == 3:
                for l in A.ovpn_profile(s.cfg, rest[1], rest[2]).splitlines():
                    s.out(l)
            elif sub == "certificate" and len(rest) == 2:
                b64, pw = pki.client_p12(rest[1])
                s.out("# certificat IPsec de %s (PKCS#12, base64). Mot de passe d'import : %s" % (rest[1], pw))
                s.out("# sur un PC : enregistrer les lignes ci-dessous puis 'base64 -d fichier > %s.p12'" % rest[1])
                for i in range(0, len(b64), 76):
                    s.out(b64[i:i + 76])
            elif sub == "revoke" and len(rest) == 3 and rest[1] in ("ipsec", "openvpn"):
                if rest[1] == "ipsec":
                    pki.revoke(rest[2])
                    pki.install_swanctl(A.ROOT)
                    subprocess.run(["swanctl", "--load-creds"], capture_output=True)
                else:
                    A.ovpn_revoke(rest[2])
                s.out("certificat de %s revoque" % rest[2])
            elif sub == "ca":
                for l in pki.ca_pem().splitlines():
                    s.out(l)
            else:
                raise CliError(WORDS[w])
        except (pki.PkiError, A.ApplyError) as e:
            raise CliError(str(e))
    elif w == "security":
        from .guard import security_updates
        sub = rest[0] if rest else ""
        if sub == "update":
            if not security_updates(s.cfg, force=True, out=s.out):
                s.out("rien a mettre a jour (aucune liste, filtrage DNS ou IPS active)")
        elif sub == "unban" and len(rest) == 2:
            if rest[1] == "all":
                r = subprocess.run(["nft", "flush", "set", "inet", "tlr", "dos_ban"], capture_output=True, text=True)
            else:
                try:
                    ipaddress.IPv4Address(rest[1])
                except ValueError:
                    raise CliError("adresse IPv4 attendue")
                r = subprocess.run(["nft", "delete", "element", "inet", "tlr", "dos_ban", "{ %s }" % rest[1]],
                                   capture_output=True, text=True)
            s.out("debanni" if r.returncode == 0 else (r.stderr.strip() or "introuvable"))
        else:
            raise CliError(WORDS[w])
    elif w == "start-shell":
        start_shell(s)
    elif w == "central":
        from . import central
        sub = rest[0] if rest else "status"
        if sub == "status":
            for l in central.status_lines(s.cfg):
                s.out(l)
        elif sub == "accept" and len(rest) == 2:
            try:
                d = central.accept(rest[1], s.user)
            except ValueError as e:
                raise CliError(str(e))
            s.out("TL-Manager %s (%s) appaire : il gere maintenant ce routeur." % (d.get("nom", ""), d["ip"]))
        elif sub == "forget":
            central.forget(s.user)
            s.out("appairage supprime : TL-Manager ne peut plus gerer ce routeur")
        else:
            raise CliError(WORDS[w])
    elif w == "update":
        sub = rest[0] if rest else "check"
        if sub == "check":
            subprocess.run(["apk", "update", "-q"])
            subprocess.run(["apk", "version", "-l", "<"])
        elif sub == "now":
            if _confirm(s, "Mettre a jour le systeme et les modules ?"):
                subprocess.run(["apk", "update", "-q"])
                r = subprocess.run(["apk", "upgrade", "--no-progress"])
                txn.persist()
                s.out("mise a jour terminee" if r.returncode == 0 else "echec de la mise a jour")
        else:
            raise CliError(WORDS[w])


def wg_client_config(c, tunnel, peer):
    """profil client WireGuard (le pair doit avoir sa cle privee de son cote)"""
    from .apply import wg_private_key
    from .cli import CliError
    w = c.get("vpn wireguard", tunnel)
    if not w or peer not in w["peer"]:
        raise CliError("tunnel ou pair introuvable")
    p = w["peer"][peer]
    priv = wg_private_key(c, tunnel, w)
    pub = subprocess.run(["wg", "pubkey"], input=priv, capture_output=True, text=True).stdout.strip()
    endpoint = w["endpoint"] or "<IP-publique>"
    if ":" not in endpoint:
        endpoint += ":%d" % w["listen-port"]
    allowed = ["0.0.0.0/0"]
    L = ["[Interface]", "PrivateKey = <cle privee du client>",
         "Address = %s" % ", ".join(p["allowed-ips"])]
    if w["dns"]:
        L.append("DNS = %s" % ", ".join(w["dns"]))
    L += ["", "[Peer]", "PublicKey = %s" % pub, "Endpoint = %s" % endpoint,
          "AllowedIPs = %s" % ", ".join(allowed), "PersistentKeepalive = 25"]
    if p["preshared-key"]:
        L.insert(-3, "PresharedKey = %s" % dec(p["preshared-key"]))
    return L


def _scp_parts(url):
    rest = url[len("scp://"):]
    hostpart, _, path = rest.partition("/")
    return hostpart, "/" + path


def _scp_put(data, url):
    host, path = _scp_parts(url)
    tmp = "/tmp/tlr-backup-%d.json" % os.getpid()
    with open(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f:
        f.write(data)
    try:
        r = subprocess.run(["scp", "-i", os.path.join(ETC, "backup_key"), "-o", "BatchMode=yes",
                            "-o", "StrictHostKeyChecking=accept-new", tmp, "%s:%s" % (host, path)],
                           capture_output=True, text=True)
        if r.returncode != 0:
            raise RuntimeError("scp : " + r.stderr.strip())
    finally:
        os.unlink(tmp)


def _scp_get(url):
    host, path = _scp_parts(url)
    tmp = "/tmp/tlr-restore-%d.json" % os.getpid()
    r = subprocess.run(["scp", "-i", os.path.join(ETC, "backup_key"), "-o", "BatchMode=yes",
                        "%s:%s" % (host, path), tmp], capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError("scp : " + r.stderr.strip())
    with open(tmp) as f:
        text = f.read()
    os.unlink(tmp)
    return text
