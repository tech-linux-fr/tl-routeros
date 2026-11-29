# -*- coding: utf-8 -*-
"""
Application d'une config sur le systeme. Chaque etape compare l'etat voulu a
l'etat reel et ne touche que ce qui differe : une modification d'une politique
de pare-feu ne fait pas tomber les interfaces.
"""

import fcntl
import ipaddress
import json
import os
import re
import shutil
import subprocess
import time

from . import render as R
from .model import RUN, dec, ETC

LIB = "/var/lib/tlrouter"
DRY = {"on": False, "log": []}
TAG = "tlr"       # alias pose sur les peripheriques crees par TL-RouterOS
ROOT = os.environ.get("TLR_ROOT", "")   # racine de test pour les fichiers systeme


def rp(path):
    if ROOT and not path.startswith((ETC, RUN)):
        return ROOT + path
    return path


class ApplyError(Exception):
    pass


def sh(cmd, check=True, input=None, quiet=False):
    """lance une commande (liste) ; en mode simulation, la note seulement"""
    if DRY["on"]:
        DRY["log"].append(" ".join(cmd))
        return ""
    r = subprocess.run(cmd, capture_output=True, text=True, input=input)
    if check and r.returncode != 0:
        raise ApplyError("%s : %s" % (" ".join(cmd), (r.stderr or r.stdout).strip()))
    return r.stdout


def spawn(cmd):
    """lance un demon sans l'attendre (clients DHCP/PPPoE)"""
    if DRY["on"]:
        DRY["log"].append(" ".join(cmd))
        return
    subprocess.Popen(cmd, start_new_session=True, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                     stderr=subprocess.DEVNULL, cwd="/")


def sh_json(cmd):
    if DRY["on"]:
        return []
    r = subprocess.run(cmd, capture_output=True, text=True)
    try:
        return json.loads(r.stdout or "[]")
    except ValueError:
        return []


def write_file(path, text, mode=0o644):
    """ecrit si le contenu change ; renvoie True si modifie"""
    if DRY["on"]:
        DRY["log"].append("ecrire %s" % path)
        return True
    path = rp(path)
    try:
        with open(path) as f:
            if f.read() == text:
                return False
    except OSError:
        pass
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = path + ".tmp"
    with open(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode), "w") as f:
        f.write(text)
    os.replace(tmp, path)
    return True


def service(name, action):
    if DRY["on"]:
        DRY["log"].append("service %s %s" % (name, action))
        return
    if not ROOT and os.path.exists("/etc/init.d/" + name):
        subprocess.run(["rc-service", "-q", name, action], capture_output=True)
        if action in ("start", "restart"):
            subprocess.run(["rc-update", "-q", "add", name, "default"], capture_output=True)
        elif action == "stop":
            subprocess.run(["rc-update", "-q", "del", name, "default"], capture_output=True)


class Lock:
    def __enter__(self):
        os.makedirs(RUN, exist_ok=True)
        self.f = open(os.path.join(RUN, "lock"), "w")
        fcntl.flock(self.f, fcntl.LOCK_EX)
        return self

    def __exit__(self, *a):
        fcntl.flock(self.f, fcntl.LOCK_UN)
        self.f.close()


# ---------------------------------------------------------------- noyau

SYSCTL = {
    "net.ipv4.ip_forward": "1",
    "net.ipv4.conf.all.rp_filter": "2",
    "net.ipv4.conf.default.rp_filter": "2",
    "net.ipv4.conf.all.accept_redirects": "0",
    "net.ipv4.conf.all.send_redirects": "0",
    "net.ipv4.conf.all.accept_source_route": "0",
    "net.ipv4.tcp_syncookies": "1",
    "net.ipv4.icmp_echo_ignore_broadcasts": "1",
    "net.netfilter.nf_conntrack_max": "262144",
    "net.core.netdev_max_backlog": "16384",
    "net.ipv4.conf.all.arp_ignore": "1",
}


def apply_sysctl(c):
    vals = dict(SYSCTL)
    v6 = "0" if c.get("system global")["ipv6"] == "enable" else "1"
    vals["net.ipv6.conf.all.disable_ipv6"] = v6
    vals["net.ipv6.conf.default.disable_ipv6"] = v6
    for k, v in vals.items():
        p = "/proc/sys/" + k.replace(".", "/")
        if DRY["on"]:
            DRY["log"].append("sysctl %s=%s" % (k, v))
            continue
        try:
            with open(p, "w") as f:
                f.write(v)
        except OSError:
            pass


# ---------------------------------------------------------------- interfaces

BOND_MODE = {"active": "802.3ad", "passive": "802.3ad", "static": "balance-xor"}
HASH = {"L2": "layer2", "L3": "layer2+3", "L4": "layer3+4"}


def wanted_links(c):
    """peripheriques virtuels voulus : nom -> (kind, params, membres)"""
    out = {}
    for n, i in c.items("system interface"):
        t = i["type"]
        if t == "vlan":
            out[n] = ("vlan", {"link": i["interface"], "id": i["vlanid"]})
        elif t == "aggregate":
            out[n] = ("bond", {"mode": BOND_MODE[i["lacp-mode"]], "lacp_rate": i["lacp-speed"],
                               "xmit_hash_policy": HASH[i["algorithm"]]})
        elif t == "switch":
            out[n] = ("bridge", {"stp": i["stp"]})
        elif t in ("loopback", "tunnel"):
            out[n] = ("dummy", {})
    for n, w in c.items("vpn wireguard"):
        if w["status"] == "enable":
            out[n] = ("wireguard", {})
    ids = R.ipsec_ifids(c)
    for n, p1 in c.items("vpn ipsec phase1-interface"):
        dev = None
        if p1["interface"] and p1["interface"] != "any":
            dev = R.l3dev(p1["interface"], c.get("system interface", p1["interface"]))
        out[n] = ("xfrm", {"if_id": ids[n], "dev": dev})
    return out


def current_links():
    out = {}
    for l in sh_json(["ip", "-j", "-d", "link", "show"]):
        info = l.get("linkinfo", {})
        out[l["ifname"]] = {
            "kind": info.get("info_kind", ""), "data": info.get("info_data", {}),
            "alias": l.get("ifalias", ""), "master": l.get("master"), "mtu": l.get("mtu"),
            "mac": l.get("address"), "up": "UP" in l.get("flags", []), "link": l.get("link"),
        }
    return out


def _same(kind, params, cur):
    if cur["kind"] != kind:
        return False
    d = cur["data"]
    if kind == "vlan":
        return d.get("id") == params["id"] and cur.get("link") == params["link"]
    if kind == "bond":
        return d.get("mode") == params["mode"]
    if kind == "xfrm":
        return d.get("if_id") == params["if_id"]
    return True


def apply_links(c):
    want = wanted_links(c)
    cur = current_links()
    ifs = dict(c.items("system interface"))
    # 1. supprimer nos peripheriques en trop ou a recreer (VLAN d'abord)
    order = sorted(cur.items(), key=lambda kv: kv[1]["kind"] != "vlan")
    for name, l in order:
        if l["alias"] != TAG:
            continue
        if name not in want or not _same(want[name][0], want[name][1], l):
            sh(["ip", "link", "del", name], check=False)
            cur.pop(name, None)
    # 2. creer agregats, ponts, boucles, tunnels
    for name, (kind, p) in want.items():
        if kind in ("vlan",) or name in cur:
            continue
        if kind == "bond":
            sh(["ip", "link", "add", name, "type", "bond", "mode", p["mode"], "miimon", "100"]
               + (["lacp_rate", p["lacp_rate"]] if p["mode"] == "802.3ad" else [])
               + ["xmit_hash_policy", p["xmit_hash_policy"]])
        elif kind == "bridge":
            sh(["ip", "link", "add", name, "type", "bridge", "stp_state", "1" if p["stp"] == "enable" else "0"])
        elif kind == "dummy":
            sh(["ip", "link", "add", name, "type", "dummy"])
        elif kind == "wireguard":
            sh(["ip", "link", "add", name, "type", "wireguard"])
        elif kind == "xfrm":
            sh(["ip", "link", "add", name, "type", "xfrm", "if_id", str(p["if_id"])]
               + (["dev", p["dev"]] if p["dev"] else []))
        sh(["ip", "link", "set", name, "alias", TAG])
    # 3. rattacher les membres
    masters = {}
    for n, i in ifs.items():
        if i["type"] in ("aggregate", "switch"):
            for m in i["member"]:
                masters[m] = n
    for n, i in ifs.items():
        l = cur.get(n, {})
        want_master = masters.get(n)
        if want_master and l.get("master") != want_master:
            if ifs[want_master]["type"] == "aggregate":
                sh(["ip", "link", "set", n, "down"], check=False)
            sh(["ip", "link", "set", n, "master", want_master])
        elif not want_master and l.get("master") and l.get("master") in ifs:
            sh(["ip", "link", "set", n, "nomaster"], check=False)
    # 4. VLAN (apres leurs parents)
    for name, (kind, p) in want.items():
        if kind == "vlan" and name not in cur:
            sh(["ip", "link", "add", "link", p["link"], "name", name, "type", "vlan", "id", str(p["id"])])
            sh(["ip", "link", "set", name, "alias", TAG])
    # 5. mtu, mac, etat
    for n, i in ifs.items():
        l = cur.get(n, {})
        if i["mtu"] and l.get("mtu") != i["mtu"] and n not in masters:
            sh(["ip", "link", "set", n, "mtu", str(i["mtu"])], check=False)
        if i["macaddr"] and l.get("mac") != i["macaddr"]:
            sh(["ip", "link", "set", n, "address", i["macaddr"]], check=False)
        if i["status"] == "up" and not l.get("up"):
            sh(["ip", "link", "set", n, "up"], check=False)
        elif i["status"] == "down" and l.get("up"):
            sh(["ip", "link", "set", n, "down"], check=False)
    for n, w in c.items("vpn wireguard"):
        if w["status"] == "enable":
            sh(["ip", "link", "set", n, "mtu", str(w["mtu"]), "up"], check=False)
    for n in c.keys("vpn ipsec phase1-interface"):
        sh(["ip", "link", "set", n, "up"], check=False)
    if not os.path.exists("/sys/class/net/lo") or True:
        sh(["ip", "link", "set", "lo", "up"], check=False)


def wanted_addrs(c):
    """peripherique -> ensemble d'adresses voulues (None = gere par un client DHCP/PPP/VPN)"""
    out = {}
    for n, i in c.items("system interface"):
        dev = R.l3dev(n, i)
        if i["mode"] in ("dhcp", "pppoe"):
            out[dev] = None
            continue
        s = set()
        if i["ip"] != "0.0.0.0/0":
            s.add(i["ip"])
        s.update(i["secondaryip"])
        out[dev] = s
    for n, w in c.items("vpn wireguard"):
        out[n] = {w["ip"]} if w["ip"] != "0.0.0.0/0" else set()
    for n, p1 in c.items("vpn ipsec phase1-interface"):
        out[n] = {p1["tunnel-ip"]} if p1["tunnel-ip"] != "0.0.0.0/0" else set()
    return out


def apply_addrs(c):
    want = wanted_addrs(c)
    cur = {}
    for l in sh_json(["ip", "-j", "-4", "addr", "show"]):
        cur[l["ifname"]] = {"%s/%d" % (a["local"], a["prefixlen"]) for a in l.get("addr_info", [])
                            if a.get("family") == "inet" and a.get("scope") == "global"}
    for dev, addrs in want.items():
        if addrs is None:
            continue
        have = cur.get(dev, set())
        for a in sorted(have - addrs):
            sh(["ip", "addr", "del", a, "dev", dev], check=False)
        for a in sorted(addrs - have):
            sh(["ip", "addr", "add", a, "dev", dev])


# ---------------------------------------------------------------- clients DHCP / PPPoE

def _pid_alive(pidfile):
    try:
        with open(pidfile) as f:
            pid = int(f.read().strip())
        os.kill(pid, 0)
        return pid
    except (OSError, ValueError):
        return None


def apply_clients(c):
    os.makedirs(RUN, exist_ok=True) if not DRY["on"] else None
    want_dhcp, want_ppp = {}, {}
    for n, i in c.items("system interface"):
        if i["status"] != "up":
            continue
        if i["mode"] == "dhcp":
            want_dhcp[n] = i
        elif i["mode"] == "pppoe":
            want_ppp[n] = i
    # arreter les clients en trop
    if not DRY["on"]:
        for f in os.listdir(RUN):
            m = re.fullmatch(r"(udhcpc|pppd)-(.+)\.pid", f)
            if not m:
                continue
            kind, n = m.groups()
            if (kind == "udhcpc" and n not in want_dhcp) or (kind == "pppd" and n not in want_ppp):
                pid = _pid_alive(os.path.join(RUN, f))
                if pid:
                    os.kill(pid, 15)
                try:
                    os.unlink(os.path.join(RUN, f))
                    os.unlink(os.path.join(RUN, "lease", n + ".json"))
                except OSError:
                    pass
    hostname = c.get("system global")["hostname"]
    for n in want_dhcp:
        pidf = os.path.join(RUN, "udhcpc-%s.pid" % n)
        if DRY["on"] or not _pid_alive(pidf):
            spawn(["udhcpc", "-i", n, "-f", "-R", "-S", "-p", pidf, "-x", "hostname:" + hostname,
                   "-s", "/usr/lib/tlrouter/udhcpc.script"])
    for n, i in want_ppp.items():
        pidf = os.path.join(RUN, "pppd-%s.pid" % n)
        if not DRY["on"] and _pid_alive(pidf):
            continue
        secrets = '"%s" * "%s"\n' % (i["username"], dec(i["password"]))
        write_file("/etc/ppp/tlr-%s.secrets" % n, secrets, 0o600)
        dev = R.l3dev(n, i)
        spawn(["pppd", "plugin", "pppoe.so", "nic-" + n, "ifname", dev, "user", i["username"],
            "linkname", "tlr-" + n, "ipparam", n, "persist", "maxfail", "0",
            "holdoff", "5", "noauth", "nodefaultroute", "usepeerdns", "mtu", "1492", "mru", "1492", "nodetach"])


# ---------------------------------------------------------------- nftables

def apply_nft(c):
    try:
        _apply_nft(c, True)
    except ApplyError as e:
        if c.get("system global")["fastpath"] != "enable" or "flow" not in str(e):
            raise
        # noyau ou cartes sans flowtable : sans acceleration
        _apply_nft(c, False)


def _apply_nft(c, fastpath):
    text = R.nft_ruleset(c, fastpath=fastpath)
    path = os.path.join(RUN, "nft.conf")
    # conserver le contenu des sets dynamiques (portail captif, fqdn)
    keep = []
    if not DRY["on"]:
        r = subprocess.run(["nft", "-j", "list", "sets", "table", "inet", "tlr"], capture_output=True, text=True)
        try:
            for item in json.loads(r.stdout or "{}").get("nftables", []):
                s = item.get("set")
                if s and s.get("elem") and ("set %s " % s["name"]) in text:
                    elems = []
                    for e in s["elem"]:
                        if isinstance(e, dict) and "elem" in e:
                            v = e["elem"]["val"]
                            t = e["elem"].get("expires") or e["elem"].get("timeout")
                            elems.append("%s timeout %ds" % (v, t) if t else str(v))
                        else:
                            elems.append(str(e))
                    keep.append("add element inet tlr %s { %s }" % (s["name"], ", ".join(elems)))
        except ValueError:
            pass
    full = "table inet tlr\ndelete table inet tlr\n" + text + "\n".join(keep) + "\n"
    write_file(path, full, 0o600)
    if DRY["on"]:
        return
    r = subprocess.run(["nft", "-c", "-f", path], capture_output=True, text=True)
    if r.returncode != 0:
        raise ApplyError("regles de pare-feu refusees par nftables :\n" + r.stderr.strip())
    sh(["nft", "-f", path])


# ---------------------------------------------------------------- dnsmasq

def apply_dnsmasq(c):
    if not DRY["on"]:
        os.makedirs(LIB, exist_ok=True)
    changed = write_file("/etc/dnsmasq.d/tlrouter.conf", R.dnsmasq_conf(c))
    changed |= write_file("/etc/dnsmasq.conf", "# TL-RouterOS\nconf-dir=/etc/dnsmasq.d,*.conf\n")
    write_file("/etc/resolv.conf", "nameserver 127.0.0.1\nsearch %s\n" % c.get("system dns")["domain"])
    if changed:
        service("dnsmasq", "restart")


# ---------------------------------------------------------------- routes

def _route_cmd(r):
    cmd = []
    if r.get("type") == "blackhole":
        cmd += ["blackhole", r["dst"]]
    else:
        cmd += [r["dst"]]
        if r.get("via"):
            cmd += ["via", r["via"]]
        if r.get("dev"):
            cmd += ["dev", r["dev"]]
        cmd += ["onlink"] if r.get("via") and r.get("dev") and r["proto"] == R.PROTO_STATIC and False else []
    cmd += ["metric", str(r["metric"]), "proto", str(r["proto"]), "table", r["table"]]
    return cmd


def apply_routes(c):
    want = R.wanted_routes(c)
    have = []
    for r in sh_json(["ip", "-j", "-4", "route", "show", "table", "all"]):
        proto = str(r.get("protocol", ""))
        if proto not in (str(R.PROTO_STATIC), str(R.PROTO_DHCP), str(R.PROTO_VPN)):
            continue
        have.append(r)

    def key_have(r):
        dst = r["dst"] if r["dst"] != "default" else "0.0.0.0/0"
        if "/" not in dst:
            dst += "/32"
        return (str(r.get("table", "main")), dst, int(r.get("metric", 0)))

    def key_want(r):
        return (r["table"], r["dst"], r["metric"])

    wkeys = {key_want(r) for r in want}
    for r in have:
        if key_have(r) not in wkeys:
            k = key_have(r)
            sh(["ip", "route", "del", k[1], "metric", str(k[2]), "table", k[0]], check=False)
    errors = []
    for r in want:
        try:
            sh(["ip", "route", "replace"] + _route_cmd(r))
        except ApplyError as e:
            errors.append(str(e))
    # regles : plage 1000-1999 (PBR) et 2000-2999 (retour par le WAN d'arrivee)
    rules = []
    for r in want:
        if r.get("rule_from"):
            rules.append(["from", r["rule_from"], "lookup", r["table"], "pref", str(1900 + int(r["table"]) - 100)])
        if r.get("pbr"):
            pr = r["pbr"]
            pref = str(1000 + int(r["table"]) - 1000)
            srcs = pr["src"] or [None]
            dsts = pr["dst"] or [None]
            iifs = r["rule_iif"] or [None]
            for s in srcs:
                for d in dsts:
                    for i in iifs:
                        rule = []
                        if s:
                            rule += ["from", s]
                        if d:
                            rule += ["to", d]
                        if i:
                            rule += ["iif", i]
                        rules.append(rule + ["lookup", r["table"], "pref", pref])
    cur = sh_json(["ip", "-j", "-4", "rule", "show"])
    for ru in cur:
        if 1000 <= int(ru.get("priority", 0)) < 2000:
            sh(["ip", "rule", "del", "pref", str(ru["priority"])], check=False)
    for rule in rules:
        sh(["ip", "rule", "add"] + rule, check=False)
    if errors:
        raise ApplyError("routes : " + "; ".join(errors))


# ---------------------------------------------------------------- VPN

def wg_private_key(c, name, w):
    key = dec(w["private-key"])
    if key:
        return key
    path = os.path.join(ETC, "wg", name + ".key")
    try:
        with open(path) as f:
            return f.read().strip()
    except OSError:
        pass
    if DRY["on"] or not shutil.which("wg"):
        return "CLE-PRIVEE"
    key = sh(["wg", "genkey"]).strip()
    write_file(path, key + "\n", 0o600)
    return key


def apply_wireguard(c):
    for n, w in c.items("vpn wireguard"):
        if w["status"] != "enable":
            continue
        priv = wg_private_key(c, n, w)
        path = os.path.join(RUN, "wg-%s.conf" % n)
        write_file(path, R.wireguard_conf(c, n, w, priv), 0o600)
        sh(["wg", "setconf", n, path])


def ensure_pki(name):
    pki = os.path.join(ETC, "pki", name)
    if DRY["on"] or os.path.exists(os.path.join(pki, "tc.key")):
        return pki
    os.makedirs(pki, exist_ok=True)
    env = dict(os.environ, EASYRSA_PKI=pki, EASYRSA_BATCH="1", EASYRSA_ALGO="ec", EASYRSA_CURVE="secp384r1",
               EASYRSA_REQ_CN="TL-RouterOS " + name)
    er = shutil.which("easyrsa") or "/usr/share/easy-rsa/easyrsa"
    subprocess.run([er, "init-pki", "soft"], env=env, capture_output=True)
    for step in (["build-ca", "nopass"], ["build-server-full", "server", "nopass"]):
        r = subprocess.run([er] + step, env=env, capture_output=True, text=True)
        if r.returncode != 0:
            raise ApplyError("easy-rsa %s : %s" % (step[0], r.stderr.strip()))
    subprocess.run(["openvpn", "--genkey", "secret", os.path.join(pki, "tc.key")], capture_output=True)
    return pki


def apply_openvpn(c):
    servers = {n: (s, ("ovpn-" + n)[:15]) for n, s in c.items("vpn openvpn server")}
    ssl = R.ssl_as_openvpn(c)
    if ssl["status"] == "enable" or os.path.exists(rp("/etc/openvpn/tlr-ssl.conf")):
        servers["ssl"] = (ssl, "ssl.root")
    wanted = set()
    for n, (s, dev) in servers.items():
        svc = "openvpn.tlr-%s" % n
        conf = "/etc/openvpn/tlr-%s.conf" % n
        if s["status"] != "enable":
            service(svc, "stop")
            continue
        wanted.add(n)
        pki = ensure_pki("openvpn")
        changed = write_file(conf, R.openvpn_conf(c, n, s, dev, pki, ssl=(n == "ssl")))
        if not DRY["on"] and not os.path.exists("/etc/init.d/" + svc) and os.path.exists("/etc/init.d/openvpn"):
            os.symlink("openvpn", "/etc/init.d/" + svc)
        service(svc, "restart" if changed else "start")
    if not DRY["on"] and os.path.isdir(rp("/etc/openvpn")):
        for f in os.listdir(rp("/etc/openvpn")):
            m = re.fullmatch(r"tlr-(.+)\.conf", f)
            if m and m.group(1) not in wanted:
                service("openvpn.tlr-" + m.group(1), "stop")
                os.unlink(rp("/etc/openvpn/" + f))


def apply_ipsec(c):
    has = bool(c.keys("vpn ipsec phase1-interface"))
    path = rp("/etc/swanctl/conf.d/tlrouter.conf")
    if not has:
        if os.path.exists(path):
            os.unlink(path)
            sh(["swanctl", "--load-all", "--clear"], check=False)
        return
    changed = write_file(path, R.swanctl_conf(c), 0o600)
    service("charon", "start")
    if changed:
        sh(["swanctl", "--load-all", "--clear"], check=False)


# ---------------------------------------------------------------- services systeme

def apply_system(c):
    g = c.get("system global")
    write_file("/etc/hostname", g["hostname"] + "\n")
    if not ROOT:
        sh(["hostname", g["hostname"]], check=False)
    tz = "/usr/share/zoneinfo/" + g["timezone"]
    if not ROOT and (DRY["on"] or os.path.exists(tz)):
        if not DRY["on"] and os.path.realpath("/etc/localtime") != os.path.realpath(tz):
            try:
                os.unlink("/etc/localtime")
            except OSError:
                pass
            os.symlink(tz, "/etc/localtime")
    # SSH
    sshd = ("# genere par TL-RouterOS\nPort %d\nPermitRootLogin no\nPasswordAuthentication yes\n"
            "KbdInteractiveAuthentication no\nAllowGroups tlradmin\nClientAliveInterval 30\n"
            "ClientAliveCountMax 4\nMaxAuthTries 4\nLoginGraceTime 30\nSubsystem sftp internal-sftp\n"
            "Match Group tlradmin\n    ForceCommand /usr/bin/tlrouter cli\n" % g["admin-ssh-port"])
    changed = write_file("/etc/ssh/sshd_config.d/tlrouter.conf", sshd)
    main = rp("/etc/ssh/sshd_config")
    if not DRY["on"] and os.path.exists(main):
        with open(main) as f:
            txt = f.read()
        if "Include /etc/ssh/sshd_config.d/*.conf" not in txt:
            write_file("/etc/ssh/sshd_config", "Include /etc/ssh/sshd_config.d/*.conf\n" + txt)
            changed = True
    if changed:
        service("sshd", "restart")
    # NTP (chrony)
    ntp = c.get("system ntp")
    lines = ["# genere par TL-RouterOS", "driftfile /var/lib/chrony/drift", "makestep 1 3", "rtcsync"]
    if ntp["ntpsync"] == "enable":
        lines += ["pool %s iburst" % s for s in ntp["server"]]
    if ntp["server-mode"] == "enable":
        for n in ntp["interface"]:
            ip = R.iface_ip(c, n)
            if ip:
                lines.append("allow %s" % ip.network)
    if write_file("/etc/chrony/chrony.conf", "\n".join(lines) + "\n"):
        service("chronyd", "restart")
    # syslog distant (busybox syslogd)
    sl = c.get("log syslogd setting")
    opts = 'SYSLOGD_OPTS="-t -C1024'
    if sl["status"] == "enable" and sl["server"]:
        opts += " -L -R %s:%d" % (sl["server"], sl["port"])
    if write_file("/etc/conf.d/syslog", opts + '"\n'):
        service("syslog", "restart")
    # SNMP
    sn = c.get("system snmp")
    if sn["status"] == "enable":
        comm = dec(sn["community"]) or "public"
        txt = "# genere par TL-RouterOS\nagentAddress udp:161\n"
        for h in sn["hosts"] or ["0.0.0.0/0"]:
            txt += "rocommunity %s %s\n" % (comm, h)
        txt += "sysLocation %s\nsysContact %s\nsysName %s\n" % (sn["location"], sn["contact"], g["hostname"])
        if write_file("/etc/snmp/snmpd.conf", txt, 0o600):
            service("snmpd", "restart")
    else:
        service("snmpd", "stop") if os.path.exists("/etc/snmp/snmpd.conf") else None
    apply_admins(c)


def apply_admins(c):
    """comptes Linux des administrateurs (groupe tlradmin, shell = CLI)"""
    if DRY["on"] or ROOT:
        DRY["log"].append("comptes admin : %s" % " ".join(c.keys("system admin")))
        return
    subprocess.run(["addgroup", "-S", "tlradmin"], capture_output=True)
    existing = set()
    try:
        with open("/etc/group") as f:
            for line in f:
                p = line.strip().split(":")
                if p[0] == "tlradmin" and len(p) > 3 and p[3]:
                    existing = set(p[3].split(","))
    except OSError:
        pass
    for name, a in c.items("system admin"):
        if subprocess.run(["id", name], capture_output=True).returncode != 0:
            subprocess.run(["adduser", "-D", "-s", "/usr/bin/tlrsh", "-G", "tlradmin", name], capture_output=True)
        subprocess.run(["addgroup", name, "tlradmin"], capture_output=True)
        if a["password"]:
            subprocess.run(["chpasswd", "-e"], input="%s:%s\n" % (name, a["password"]), text=True, capture_output=True)
        home = os.path.expanduser("~" + name)
        if a["ssh-public-key1"]:
            os.makedirs(home + "/.ssh", exist_ok=True)
            write_file(home + "/.ssh/authorized_keys", a["ssh-public-key1"] + "\n", 0o600)
            shutil.chown(home + "/.ssh/authorized_keys", name)
    for name in existing - set(c.keys("system admin")):
        subprocess.run(["deluser", "--remove-home", name], capture_output=True)


def apply_shaper(c):
    shaped = set()
    for n, s in c.items("firewall shaper"):
        i = c.get("system interface", s["interface"])
        dev = R.l3dev(s["interface"], i)
        shaped.add(dev)
        if s["egress-kbps"]:
            sh(["tc", "qdisc", "replace", "dev", dev, "root", "cake", "bandwidth", "%dkbit" % s["egress-kbps"]], check=False)
        else:
            sh(["tc", "qdisc", "del", "dev", dev, "root"], check=False)
        sh(["tc", "qdisc", "del", "dev", dev, "ingress"], check=False)
        if s["ingress-kbps"]:
            sh(["tc", "qdisc", "add", "dev", dev, "handle", "ffff:", "ingress"], check=False)
            sh(["tc", "filter", "add", "dev", dev, "parent", "ffff:", "matchall", "action", "police", "rate",
                "%dkbit" % s["ingress-kbps"], "burst", "%dk" % max(32, s["ingress-kbps"] // 64), "drop"], check=False)
    state = os.path.join(RUN, "shaped.json")
    try:
        with open(state) as f:
            before = set(json.load(f))
    except (OSError, ValueError):
        before = set()
    for dev in before - shaped:
        sh(["tc", "qdisc", "del", "dev", dev, "root"], check=False)
        sh(["tc", "qdisc", "del", "dev", dev, "ingress"], check=False)
    if not DRY["on"]:
        write_file(state, json.dumps(sorted(shaped)))


# ---------------------------------------------------------------- ensemble

STEPS = [
    ("noyau", apply_sysctl),
    ("interfaces", apply_links),
    ("adresses", apply_addrs),
    ("clients DHCP/PPPoE", apply_clients),
    ("WireGuard", apply_wireguard),
    ("pare-feu", apply_nft),
    ("routes", apply_routes),
    ("DHCP/DNS", apply_dnsmasq),
    ("OpenVPN / VPN SSL", apply_openvpn),
    ("IPsec", apply_ipsec),
    ("systeme", apply_system),
    ("limitation de debit", apply_shaper),
]

DYNAMIC = [("pare-feu", apply_nft), ("routes", apply_routes), ("DHCP/DNS", apply_dnsmasq), ("IPsec", apply_ipsec)]


def apply_all(c, steps=None, modules=None):
    """applique ; renvoie la liste des erreurs non bloquantes"""
    from .modules import installed
    mods = set(modules if modules is not None else installed())
    skip = set()
    if "wireguard" not in mods:
        skip.add("WireGuard")
    if "openvpn" not in mods:
        skip.add("OpenVPN / VPN SSL")
    if "ipsec" not in mods:
        skip.add("IPsec")
    warnings = []
    for name, fn in steps or STEPS:
        if name in skip:
            continue
        try:
            fn(c)
        except ApplyError as e:
            if name in ("pare-feu", "interfaces"):
                raise ApplyError("%s : %s" % (name, e))
            warnings.append("%s : %s" % (name, e))
    return warnings
