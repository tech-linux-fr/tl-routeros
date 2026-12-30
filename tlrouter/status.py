# -*- coding: utf-8 -*-
"""Commandes get ... (etat) et diagnose ..."""

import json
import os
import subprocess
import time

from . import render as R
from .model import load_ports


def _run(cmd):
    r = subprocess.run(cmd, capture_output=True, text=True)
    return (r.stdout or r.stderr).rstrip("\n").split("\n")


def _json(cmd):
    r = subprocess.run(cmd, capture_output=True, text=True)
    try:
        return json.loads(r.stdout or "[]")
    except ValueError:
        return []


def _bypass_line():
    try:
        from . import hardware
        from .modules import installed
        if "bypass" not in installed():
            return "Bypass: module non installe"
        name = hardware.detect()
        if not name:
            return "Bypass: aucun (materiel sans relais reconnu)"
        st = hardware.bypass_state(name)
        return "Bypass: %s (%s)" % (", ".join("%s %s" % kv for kv in st.items()), hardware.PROFILES[name]["desc"])
    except Exception as e:
        return "Bypass: ? (%s)" % e


def get_status(c):
    from .cli import VERSION
    g = c.get("system global")
    up = 0
    try:
        with open("/proc/uptime") as f:
            up = int(float(f.read().split()[0]))
    except OSError:
        pass
    alp = ""
    try:
        with open("/etc/alpine-release") as f:
            alp = f.read().strip()
    except OSError:
        pass
    mem = {}
    try:
        with open("/proc/meminfo") as f:
            for l in f:
                k, v = l.split(":")
                mem[k] = int(v.split()[0])
    except OSError:
        pass
    from .txn import pending
    from .modules import installed
    p = pending()
    return [
        "Version: TL-RouterOS %s (Alpine %s)" % (VERSION, alp or "?"),
        "Hostname: %s" % g["hostname"],
        "Uptime: %dj %02dh %02dm" % (up // 86400, up % 86400 // 3600, up % 3600 // 60),
        "Memoire: %d Mo libres / %d Mo" % (mem.get("MemAvailable", 0) // 1024, mem.get("MemTotal", 0) // 1024),
        "Ports physiques: %d" % len(load_ports()),
        "Modules: %s" % (" ".join(installed()) or "aucun"),
        "Acceleration: %s" % g["fastpath"],
        _bypass_line(),
        "Modification en attente: %s" % ("oui, retour arriere dans %d s" % max(0, p["deadline"] - time.time()) if p else "non"),
    ]


def get_interfaces(c):
    addrs = {l["ifname"]: l for l in _json(["ip", "-j", "-4", "addr", "show"])}
    L = []
    for n, i in c.items("system interface"):
        dev = R.l3dev(n, i)
        a = addrs.get(dev, {})
        ips = ["%s/%d" % (x["local"], x["prefixlen"]) for x in a.get("addr_info", []) if x.get("family") == "inet"]
        state = "up" if "LOWER_UP" in a.get("flags", []) else "down"
        speed = ""
        try:
            with open("/sys/class/net/%s/speed" % dev) as f:
                speed = f.read().strip() + "Mb/s"
        except OSError:
            pass
        L.append("== [ %s ]  %s" % (n, i["alias"] or ""))
        L.append("type: %-10s mode: %-7s ip: %-18s status: %-5s lien: %s %s" % (
            i["type"], i["mode"], " ".join(ips) or "-", i["status"], state, speed))
    return L


def get_routes(c):
    L = ["Codes: S - statique, D - DHCP/PPPoE, V - VPN, C - connecte, B - trou noir", ""]
    names = {str(R.PROTO_STATIC): "S", str(R.PROTO_DHCP): "D", str(R.PROTO_VPN): "V", "kernel": "C"}
    for r in _json(["ip", "-j", "-4", "route", "show", "table", "main"]):
        code = "B" if r.get("type") == "blackhole" else names.get(str(r.get("protocol")), "?")
        dst = "0.0.0.0/0" if r["dst"] == "default" else r["dst"]
        m = int(r.get("metric", 0))
        dist = "[%d/%d]" % (m // 65536, m % 65536) if code != "C" else ""
        via = "via %s, " % r["gateway"] if r.get("gateway") else "est directement connecte, "
        L.append("%-3s %-18s %-9s %s%s" % (code, dst, dist, via, r.get("dev", "")))
    return L


def get_arp(c):
    L = ["Adresse          MAC                Interface"]
    for n in _json(["ip", "-j", "-4", "neigh", "show"]):
        if n.get("lladdr"):
            L.append("%-16s %-18s %s" % (n["dst"], n["lladdr"], n["dev"]))
    return L


def get_leases(c):
    L = ["IP               MAC                Nom                  Expire"]
    try:
        with open("/var/lib/tlrouter/dnsmasq.leases") as f:
            for l in f:
                p = l.split()
                if len(p) >= 4:
                    exp = time.strftime("%d/%m %H:%M", time.localtime(int(p[0]))) if p[0] != "0" else "jamais"
                    L.append("%-16s %-18s %-20s %s" % (p[2], p[1], p[3], exp))
    except OSError:
        pass
    return L


def get_linkmon(c):
    st = R.runtime_state()["linkmon"]
    L = []
    for n, lm in c.items("system link-monitor"):
        s = st.get(n, {})
        L.append("%-12s %-8s etat: %-5s pertes: %s  latence: %s ms" % (
            n, lm["srcintf"], s.get("state", "?"), s.get("fails", 0), s.get("rtt", "-")))
    return L or ["aucune surveillance (config system link-monitor)"]


def get_wireguard(c):
    return _run(["wg", "show"])


def get_ipsec(c):
    return _run(["swanctl", "--list-sas"])


def get_sessions_count(c):
    try:
        with open("/proc/sys/net/netfilter/nf_conntrack_count") as f:
            n = f.read().strip()
    except OSError:
        n = "?"
    return ["sessions actives : %s" % n]


def get_performance(c):
    L = _run(["uptime"])
    try:
        with open("/proc/net/dev") as f:
            L += [l.rstrip() for l in f][2:]
    except OSError:
        pass
    return L


def get_threats(c):
    from . import security as S
    L = []
    for n, f in c.items("firewall threat-feed"):
        age = S.feed_age(n)
        L.append("%-16s %-8s %-8s %7d reseaux  %s" % (
            n, f["type"], f["direction"], len(S.cached_feed(n)),
            "jamais telechargee" if age is None else "il y a %d min" % (age // 60)))
    ban = _json(["nft", "-j", "list", "set", "inet", "tlr", "dos_ban"])
    banned = []
    for item in (ban.get("nftables", []) if isinstance(ban, dict) else []):
        st = item.get("set")
        if st:
            for e in st.get("elem", []):
                banned.append(str(e["elem"]["val"]) if isinstance(e, dict) and "elem" in e else str(e))
    L.append("IP bannies automatiquement : %d %s" % (len(banned), " ".join(banned[:50])))
    df = c.get("system dns-filter")
    if df["status"] == "enable":
        age = S.dnsfilter_age()
        try:
            with open(S.DNSF) as fh:
                head = fh.readline().strip().lstrip("# ")
        except OSError:
            head = "pas encore telecharge"
        L.append("filtrage DNS : %s%s" % (head, "" if age is None else " (il y a %d min)" % (age // 60)))
    return L or ["aucune protection configuree"]


def get_ips(c):
    from . import security as S
    ips = c.get("ips settings")
    if ips["status"] != "enable":
        return ["IPS desactive (config ips settings)"]
    pid = None
    try:
        with open(S.IPS_PID) as f:
            pid = int(f.read().strip())
        os.kill(pid, 0)
    except (OSError, ValueError):
        pid = None
    L = ["Suricata : %s, mode %s, interfaces %s" % ("actif (pid %d)" % pid if pid else "arrete", ips["mode"],
                                                     " ".join(R.ips_devs(c)))]
    try:
        with open(S.IPS_RULES) as f:
            L.append("regles : %d" % sum(1 for _ in f))
    except OSError:
        L.append("regles : pas encore telechargees (execute security update)")
    alerts = []
    try:
        with open(os.path.join(S.IPS_LOG, "eve.json")) as f:
            for line in f.readlines()[-200:]:
                try:
                    e = json.loads(line)
                except ValueError:
                    continue
                if "alert" in e:
                    a = e["alert"]
                    alerts.append("%s %s %s:%s -> %s:%s [%s] %s" % (
                        e.get("timestamp", "")[:19], a.get("action", ""), e.get("src_ip"), e.get("src_port", ""),
                        e.get("dest_ip"), e.get("dest_port", ""), a.get("severity", ""), a.get("signature", "")))
    except OSError:
        pass
    L.append("dernieres alertes :")
    L += alerts[-20:] or ["  aucune"]
    return L


def get_vrrp(c):
    L = []
    for n, v in c.items("system vrrp"):
        i = c.get("system interface", v["interface"]) or {}
        dev = R.l3dev(v["interface"], i) if v["interface"] else ""
        have = set()
        for a in _json(["ip", "-j", "-4", "addr", "show", "dev", dev]) if dev else []:
            for x in a.get("addr_info", []):
                have.add("%s/%s" % (x["local"], x["prefixlen"]))
        master = all(x in have for x in v["vrip"]) and v["vrip"]
        L.append("%-12s vrid %-3d %-8s %s  %s" % (n, v["vrid"], dev, "MAITRE" if master else "secours", " ".join(v["vrip"])))
    return L or ["aucun groupe VRRP (config system vrrp)"]


GETTERS = [
    ("system status", get_status),
    ("system interface physical", get_interfaces),
    ("system arp", get_arp),
    ("system performance status", get_performance),
    ("system session status", get_sessions_count),
    ("system link-monitor status", get_linkmon),
    ("system dhcp lease-list", get_leases),
    ("router info routing-table all", get_routes),
    ("vpn wireguard status", get_wireguard),
    ("vpn ipsec tunnel summary", get_ipsec),
    ("firewall threat status", get_threats),
    ("ips status", get_ips),
    ("system vrrp status", get_vrrp),
]

DIAG_WORDS = ["sys", "sniffer", "firewall", "netlink", "debug"]


def diagnose(s, args):
    from .cli import CliError, match
    if not args:
        raise CliError("diagnose sys session list|clear | sniffer packet <if> '<filtre>' [nb] | firewall ruleset | netlink interface list")
    a = match(args[0], DIAG_WORDS)
    rest = args[1:]
    if a == "sys":
        sub = " ".join(rest)
        if "session list".startswith(sub) or sub.startswith("session l"):
            for l in _run(["conntrack", "-L", "-o", "extended"])[:500]:
                s.out(l)
        elif sub.startswith("session c"):
            s.need_admin()
            _run(["conntrack", "-F"])
            s.out("sessions videes")
        elif sub.startswith("top"):
            for l in _run(["top", "-b", "-n", "1"])[:30]:
                s.out(l)
        else:
            raise CliError("diagnose sys session list|clear | diagnose sys top")
    elif a == "sniffer":
        if len(rest) < 2 or not "packet".startswith(rest[0]):
            raise CliError("diagnose sniffer packet <interface|any> '<filtre>' [nombre]")
        iface = rest[1]
        flt = rest[2] if len(rest) > 2 else ""
        count = rest[3] if len(rest) > 3 else "50"
        cmd = ["tcpdump", "-l", "-n", "-c", count, "-i", iface]
        if flt and flt != "none":
            cmd += flt.split()
        try:
            subprocess.run(cmd)
        except KeyboardInterrupt:
            pass
    elif a == "firewall":
        for l in _run(["nft", "list", "table", "inet", "tlr"]):
            s.out(l)
    elif a == "netlink":
        for l in _run(["ip", "-s", "-d", "link", "show"]):
            s.out(l)
    elif a == "debug":
        for l in _run(["tail", "-n", "100", "/var/log/messages"]):
            s.out(l)
