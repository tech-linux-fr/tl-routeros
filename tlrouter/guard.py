# -*- coding: utf-8 -*-
"""
Gardien (service tlrouter-guard, relance par OpenRC s'il s'arrete) :
  - surveillance des WAN (ping/http/dns) et bascule des routes
  - mise a jour des adresses fqdn du pare-feu
  - DDNS
  - relance des clients DHCP/PPPoE tombes
  - sauvegarde automatique
  - listes de blocage, filtrage DNS et regles IPS (telechargement en tache de fond)
Et les evenements des clients DHCP (udhcpc) et PPPoE (pppd).
"""

import base64
import ipaddress
import json
import os
import socket
import subprocess
import threading
import time
import urllib.parse
import urllib.request

from . import apply as A
from . import render as R
from . import txn
from .model import RUN, dec, ETC

LEASES = os.path.join(RUN, "lease")
LINKMON = os.path.join(RUN, "linkmon.json")


def _write_json(path, data):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        json.dump(data, f)
    os.replace(tmp, path)


def reapply_dynamic(c=None):
    c = c or txn.running()
    with A.Lock():
        return A.apply_all(c, steps=A.DYNAMIC)


# ---------------------------------------------------------------- evenements DHCP / PPPoE

def dhcp_event(action, env=os.environ):
    iface = env.get("interface", "")
    if not iface:
        return
    path = os.path.join(LEASES, iface + ".json")
    if action in ("deconfig", "leasefail", "nak"):
        subprocess.run(["ip", "-4", "addr", "flush", "dev", iface, "scope", "global"], capture_output=True)
        subprocess.run(["ip", "link", "set", iface, "up"], capture_output=True)
        try:
            os.unlink(path)
        except OSError:
            return          # aucun bail avant : rien a recalculer
    elif action in ("bound", "renew"):
        ip = env.get("ip")
        prefix = int(env.get("mask") or 24)
        old = {}
        try:
            with open(path) as f:
                old = json.load(f)
        except (OSError, ValueError):
            pass
        if old.get("ip") and (old["ip"], old.get("prefix")) != (ip, prefix):
            subprocess.run(["ip", "addr", "del", "%s/%s" % (old["ip"], old["prefix"]), "dev", iface],
                           capture_output=True)
        subprocess.run(["ip", "addr", "replace", "%s/%d" % (ip, prefix), "dev", iface], capture_output=True)
        routers = (env.get("router") or "").split()
        lease = {"ip": ip, "prefix": prefix, "router": routers[0] if routers else None,
                 "dns": (env.get("dns") or "").split(), "time": int(time.time()),
                 "lease": int(env.get("lease") or 0)}
        _write_json(path, lease)
        strip = lambda d: {k: v for k, v in d.items() if k != "time"}
        if strip(old) == strip(lease):
            return
    else:
        return
    reapply_dynamic()
    txn.log("dhcp %s %s : %s" % (iface, action, env.get("ip", "")))


def ppp_event(up, args, env=os.environ):
    # ip-up : ifname tty speed local remote ipparam
    name = args[5] if len(args) > 5 else args[0]
    path = os.path.join(LEASES, name + ".json")
    if up:
        dns = [x for x in (env.get("DNS1"), env.get("DNS2")) if x]
        _write_json(path, {"ip": args[3], "prefix": 32, "router": None, "peer": args[4], "dns": dns,
                           "time": int(time.time())})
    else:
        try:
            os.unlink(path)
        except OSError:
            pass
    reapply_dynamic()


# ---------------------------------------------------------------- surveillance des liens

def probe(lm, dev, target):
    t0 = time.time()
    if lm["protocol"] == "ping":
        r = subprocess.run(["ping", "-c", "1", "-W", "2", "-I", dev, target], capture_output=True)
        ok = r.returncode == 0
    elif lm["protocol"] == "dns":
        r = subprocess.run(["timeout", "3", "nslookup", "tech-linux.fr", target], capture_output=True)
        ok = r.returncode == 0
    else:
        r = subprocess.run(["wget", "-q", "-T", "3", "-O", "/dev/null", "http://%s/" % target],
                           capture_output=True)
        ok = r.returncode == 0
    return ok, int((time.time() - t0) * 1000)


class Guard:
    def __init__(self):
        self.next_probe = {}
        self.state = {}
        self.last = {"fqdn": 0, "clients": 0, "backup": 0, "security": 0, "ips": 0}
        self.worker = None
        self.ddns_next = {}
        try:
            with open(LINKMON) as f:
                self.state = json.load(f)
        except (OSError, ValueError):
            pass

    def tick(self):
        c = txn.running()
        now = time.time()
        changed = False
        ifs = dict(c.items("system interface"))
        for n, lm in c.items("system link-monitor"):
            if lm["status"] != "enable" or lm["srcintf"] not in ifs:
                continue
            if now < self.next_probe.get(n, 0):
                continue
            self.next_probe[n] = now + lm["interval"]
            dev = R.l3dev(lm["srcintf"], ifs[lm["srcintf"]])
            ok = False
            rtt = None
            for target in lm["server"]:
                ok, rtt = probe(lm, dev, target)
                if ok:
                    break
            st = self.state.setdefault(n, {"state": "up", "fails": 0, "oks": 0})
            if ok:
                st["oks"] += 1
                st["fails"] = 0
                st["rtt"] = rtt
                if st["state"] == "down" and st["oks"] >= lm["recoverytime"]:
                    st["state"] = "up"
                    changed = True
                    txn.log("lien %s (%s) retabli" % (n, lm["srcintf"]))
            else:
                st["fails"] += 1
                st["oks"] = 0
                st["rtt"] = None
                if st["state"] == "up" and st["fails"] >= lm["failtime"]:
                    st["state"] = "down"
                    changed = True
                    txn.log("lien %s (%s) en panne : bascule" % (n, lm["srcintf"]))
        _write_json(LINKMON, self.state)
        if changed:
            reapply_dynamic(c)
            subprocess.run(["conntrack", "-F"], capture_output=True)
        if now - self.last["fqdn"] > 120:
            self.last["fqdn"] = now
            refresh_fqdn(c)
        if now - self.last["clients"] > 30:
            self.last["clients"] = now
            try:
                with A.Lock():
                    A.apply_clients(c)
            except Exception as e:
                txn.log("clients : %s" % e)
        for line in ddns_update_all(c, nexts=self.ddns_next):
            txn.log(line)
        if now - self.last["security"] > 60 and not (self.worker and self.worker.is_alive()):
            self.last["security"] = now
            self.worker = threading.Thread(target=security_updates, args=(c,), daemon=True)
            self.worker.start()
        if now - self.last["ips"] > 30:
            self.last["ips"] = now
            ips_watch(c)
        ab = c.get("system auto-backup")
        if ab["status"] == "enable" and ab["url"] and now - self.last["backup"] > ab["interval"] * 60:
            self.last["backup"] = now
            auto_backup(c, ab)

    def run(self):
        while True:
            try:
                self.tick()
            except Exception as e:
                txn.log("gardien : %s" % e)
            time.sleep(1)


def _due(age, minutes):
    return age is None or age > minutes * 60


def security_updates(c, force=False, out=None):
    """telecharge ce qui est perime ; renvoie des lignes de compte rendu"""
    from . import security as S
    lines = []
    say = (lambda m: (lines.append(m), out(m) if out else None))
    feeds_changed = False
    for n, f in c.items("firewall threat-feed"):
        if f["status"] != "enable" or not (force or _due(S.feed_age(n), f["refresh"])):
            continue
        try:
            nb = S.update_feed(n, f)
            feeds_changed = True
            say("liste %s : %d reseaux" % (n, nb))
        except Exception as e:
            say("liste %s : echec (%s)" % (n, e))
    if feeds_changed:
        err = S.load_feeds(c, R.setname)
        if err:
            say("listes : chargement refuse par nftables : %s" % err)
    df = c.get("system dns-filter")
    if df["status"] == "enable" and (force or _due(S.dnsfilter_age(), df["refresh"])):
        try:
            nb, errs = S.update_dnsfilter(df)
            for e in errs:
                say("filtrage DNS : %s" % e)
            say("filtrage DNS : %d domaines bloques" % nb)
            A.service("dnsmasq", "restart")
        except Exception as e:
            say("filtrage DNS : echec (%s)" % e)
    ips = c.get("ips settings")
    from .modules import installed
    if ips["status"] == "enable" and "ips" in installed() and (force or _due(S.ips_age(), ips["refresh"])):
        try:
            nb = S.update_ips(ips)
            say("IPS : %d regles chargees" % nb)
            pid = A._pid_alive(S.IPS_PID)
            if pid:
                os.kill(pid, 12)   # SIGUSR2 : relecture des regles sans coupure
            else:
                with A.Lock():
                    A.apply_ips(c)
        except Exception as e:
            say("IPS : echec de la mise a jour des regles (%s)" % e)
    for l in lines:
        txn.log(l)
    return lines


def ips_watch(c):
    """relance Suricata s'il est tombe, et borne la taille du journal d'alertes"""
    from . import security as S
    from .modules import installed
    ips = c.get("ips settings")
    if ips["status"] != "enable" or "ips" not in installed():
        return
    eve = os.path.join(S.IPS_LOG, "eve.json")
    try:
        if os.path.getsize(eve) > 20 * 1024 * 1024:
            os.truncate(eve, 0)
    except OSError:
        pass
    if os.path.exists(S.IPS_RULES) and not A._pid_alive(S.IPS_PID):
        try:
            with A.Lock():
                A.apply_ips(c)
            txn.log("IPS : Suricata (re)demarre")
        except Exception as e:
            txn.log("IPS : %s" % e)


def refresh_fqdn(c):
    for n, a in c.items("firewall address"):
        if a["type"] != "fqdn" or not a["fqdn"]:
            continue
        try:
            ips = sorted({i[4][0] for i in socket.getaddrinfo(a["fqdn"], None, socket.AF_INET)})
        except OSError:
            continue
        if ips:
            subprocess.run(["nft", "add", "element", "inet", "tlr", R.setname("fqdn", n),
                            "{ %s }" % ", ".join("%s timeout 1h" % i for i in ips)], capture_output=True)


# ---------------------------------------------------------------- DDNS

def public_ip():
    for url in ("https://api.ipify.org", "https://ifconfig.me/ip", "https://ipv4.icanhazip.com"):
        try:
            with urllib.request.urlopen(url, timeout=5) as r:
                ip = r.read().decode().strip()
                ipaddress.IPv4Address(ip)
                return ip
        except Exception:
            continue
    return None


def _http(url, user=None, pw=None, method="GET", data=None, headers=None):
    req = urllib.request.Request(url, method=method, data=data)
    req.add_header("User-Agent", "TL-RouterOS-ddns/1.0")
    if user is not None:
        req.add_header("Authorization", "Basic " + base64.b64encode(("%s:%s" % (user, pw)).encode()).decode())
    for k, v in (headers or {}).items():
        req.add_header(k, v)
    with urllib.request.urlopen(req, timeout=10) as r:
        return r.read().decode()


def ddns_update(c, d, ip):
    srv = d["ddns-server"]
    dom = d["ddns-domain"]
    user = d["ddns-username"]
    pw = dec(d["ddns-password"])
    qd = urllib.parse.quote
    if srv == "duckdns":
        sub = dom.replace(".duckdns.org", "")
        r = _http("https://www.duckdns.org/update?domains=%s&token=%s&ip=%s" % (qd(sub), qd(pw), ip))
        return r.strip().startswith("OK"), r.strip()
    if srv == "ovh":
        r = _http("https://www.ovh.com/nic/update?system=dyndns&hostname=%s&myip=%s" % (qd(dom), ip), user, pw)
    elif srv == "noip":
        r = _http("https://dynupdate.no-ip.com/nic/update?hostname=%s&myip=%s" % (qd(dom), ip), user, pw)
    elif srv == "dyndns":
        r = _http("https://members.dyndns.org/v3/update?hostname=%s&myip=%s" % (qd(dom), ip), user, pw)
    elif srv == "custom":
        r = _http(d["ddns-url"].replace("{ip}", ip).replace("{domain}", qd(dom)),
                  user if user else None, pw)
        return True, r.strip()[:80]
    elif srv == "cloudflare":
        h = {"Authorization": "Bearer " + pw, "Content-Type": "application/json"}
        api = "https://api.cloudflare.com/client/v4"
        zone = d["ddns-zone"] or ".".join(dom.split(".")[-2:])
        z = json.loads(_http("%s/zones?name=%s" % (api, qd(zone)), headers=h))["result"]
        if not z:
            return False, "zone %s introuvable" % zone
        zid = z[0]["id"]
        recs = json.loads(_http("%s/zones/%s/dns_records?type=A&name=%s" % (api, zid, qd(dom)), headers=h))["result"]
        body = json.dumps({"type": "A", "name": dom, "content": ip, "ttl": 120, "proxied": False}).encode()
        if recs:
            r = _http("%s/zones/%s/dns_records/%s" % (api, zid, recs[0]["id"]), method="PUT", data=body, headers=h)
        else:
            r = _http("%s/zones/%s/dns_records" % (api, zid), method="POST", data=body, headers=h)
        ok = json.loads(r).get("success", False)
        return ok, "ok" if ok else r[:120]
    else:
        return False, "fournisseur inconnu"
    r = r.strip()
    return r.startswith("good") or r.startswith("nochg"), r


def ddns_update_all(c, force=False, nexts=None):
    out = []
    now = time.time()
    nexts = nexts if nexts is not None else {}
    for k, d in c.items("system ddns"):
        if not force and now < nexts.get(k, 0):
            continue
        nexts[k] = now + d["update-interval"]
        if d["use-public-ip"] == "enable":
            ip = public_ip()
        else:
            ipi = R.iface_ip(c, d["monitor-interface"]) if d["monitor-interface"] else None
            ip = str(ipi.ip) if ipi else None
        if not ip:
            out.append("ddns %s : pas d'adresse a publier" % k)
            continue
        path = os.path.join(RUN, "ddns-%s.json" % k)
        try:
            with open(path) as f:
                last = json.load(f)
        except (OSError, ValueError):
            last = {}
        if not force and last.get("ip") == ip and last.get("ok"):
            continue
        try:
            ok, msg = ddns_update(c, d, ip)
        except Exception as e:
            ok, msg = False, str(e)
        _write_json(path, {"ip": ip, "ok": ok, "msg": msg, "time": int(now)})
        out.append("ddns %s : %s -> %s (%s)" % (k, d["ddns-domain"], ip, "ok" if ok else "echec : " + msg))
    return out


def auto_backup(c, ab):
    from .execute import _scp_put
    url = ab["url"].rstrip("/") + "/%s-%s.json" % (c.get("system global")["hostname"], time.strftime("%Y%m%d-%H%M"))
    try:
        _scp_put(c.to_json(), url)
        txn.log("sauvegarde automatique : %s" % url)
    except Exception as e:
        txn.log("sauvegarde automatique en echec : %s" % e)
