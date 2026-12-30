# -*- coding: utf-8 -*-
"""
Traduction de la config en fichiers et etats Linux :
  - jeu de regles nftables (pare-feu, NAT, VIP, portail captif, acceleration)
  - dnsmasq (DHCP, DNS, relais)
  - routes et regles de routage
  - WireGuard, OpenVPN / VPN SSL, strongSwan
Aucune action ici : uniquement du texte et des listes, faciles a tester.
"""

import ipaddress
import json
import os
import re

from . import schema as SC
from .model import RUN, dec

PROTO_STATIC = 200   # routes "router static"
PROTO_DHCP = 201     # routes recues en DHCP / PPPoE
PROTO_VPN = 202      # routes des tunnels
CT_NAT = 0x10000     # ct mark des connexions a NATer (+ id de politique)
CAPTIVE_PORT = 8008

DAYS = {"lun": "Monday", "mar": "Tuesday", "mer": "Wednesday", "jeu": "Thursday", "ven": "Friday",
        "sam": "Saturday", "dim": "Sunday"}
DAY_ORDER = list(DAYS)


# ---------------------------------------------------------------- etat dynamique

def runtime_state():
    """baux DHCP/PPPoE et etat des surveillances de liens"""
    st = {"lease": {}, "linkmon": {}}
    d = os.path.join(RUN, "lease")
    if os.path.isdir(d):
        for f in os.listdir(d):
            try:
                with open(os.path.join(d, f)) as fh:
                    st["lease"][f[:-5]] = json.load(fh)
            except (OSError, ValueError):
                pass
    try:
        with open(os.path.join(RUN, "linkmon.json")) as fh:
            st["linkmon"] = json.load(fh)
    except (OSError, ValueError):
        pass
    return st


def l3dev(name, iface):
    """nom du peripherique Linux qui porte l'IP de l'interface"""
    if iface and iface.get("mode") == "pppoe":
        return ("ppp-" + name)[:15]
    return name


def ifmap(c):
    """nom d'interface ou de zone -> liste de peripheriques Linux"""
    ifs = dict(c.items("system interface"))
    out = {n: [l3dev(n, i)] for n, i in ifs.items()}
    for n in c.keys("vpn wireguard"):
        out[n] = [n]
    for n in c.keys("vpn ipsec phase1-interface"):
        out[n] = [n]
    for n in c.keys("vpn openvpn server"):
        out[n] = [("ovpn-" + n)[:15]]
    out["ssl.root"] = ["ssl.root"]
    for z, ze in c.items("system zone"):
        out[z] = [d for m in ze["interface"] for d in out.get(m, [m])]
    return out


def iface_ip(c, name, st=None):
    """adresse IPv4Interface courante d'une interface (statique ou bail)"""
    i = c.get("system interface", name)
    if i is None:
        w = c.get("vpn wireguard", name)
        if w and w["ip"] != "0.0.0.0/0":
            return ipaddress.IPv4Interface(w["ip"])
        return None
    if i["mode"] == "static":
        return None if i["ip"] == "0.0.0.0/0" else ipaddress.IPv4Interface(i["ip"])
    lease = (st or runtime_state())["lease"].get(name)
    if lease and lease.get("ip"):
        return ipaddress.IPv4Interface("%s/%s" % (lease["ip"], lease.get("prefix", 32)))
    return None


# ---------------------------------------------------------------- nftables

def q(s):
    return '"%s"' % s


def nset(items):
    items = list(items)
    if len(items) == 1:
        return items[0]
    return "{ %s }" % ", ".join(items)


def _addr_matches(c, names, seen=None):
    """noms d'adresses -> (liste ip/plages, liste mac, sets fqdn) ; None = tout"""
    seen = seen or set()
    ips, macs, fq = [], [], []
    for n in names:
        if n == "all":
            return None
        if n in seen:
            continue
        seen.add(n)
        if n == "none":
            ips.append("0.0.0.0/32")
            continue
        g = c.get("firewall addrgrp", n)
        if g:
            r = _addr_matches(c, g["member"], seen)
            if r is None:
                return None
            ips += r[0]
            macs += r[1]
            fq += r[2]
            continue
        v = c.get("firewall vip", n)
        if v:
            ips.append(v["mappedip"])
            continue
        a = c.get("firewall address", n)
        if not a:
            continue
        if a["type"] == "ipmask":
            if a["subnet"] == "0.0.0.0/0":
                return None
            ips.append(a["subnet"])
        elif a["type"] == "iprange":
            ips.append("%s-%s" % (a["start-ip"], a["end-ip"]))
        elif a["type"] == "fqdn":
            fq.append(setname("fqdn", n))
        elif a["type"] == "mac":
            macs += a["macaddr"]
    return ips, macs, fq


def setname(kind, name):
    return "%s_%s" % (kind, re.sub(r"[^A-Za-z0-9_]", "_", name))


def _services(c, names, seen=None):
    """noms de services -> liste de fragments de correspondance nft ('' = tout)"""
    seen = seen or set()
    out = []
    for n in names:
        if n in seen:
            continue
        seen.add(n)
        g = c.get("firewall service group", n)
        if g:
            r = _services(c, g["member"], seen)
            if "" in r:
                return [""]
            out += r
            continue
        s = SC.BUILTIN_SERVICES.get(n) or c.data.get("firewall service custom", {}).get(n)
        if s is None:
            continue
        s = dict(SC.SCHEMA["firewall service custom"]["fields"] and {
            "protocol": "TCP/UDP/SCTP", "tcp-portrange": [], "udp-portrange": [], "icmptype": -1,
            "protocol-number": 0}, **s)
        if s["protocol"] == "IP":
            if not s["protocol-number"]:
                return [""]
            out.append("meta l4proto %d" % s["protocol-number"])
        elif s["protocol"] == "ICMP":
            out.append("icmp type %d" % s["icmptype"] if s["icmptype"] >= 0 else "meta l4proto icmp")
        else:
            for proto in ("tcp", "udp"):
                ports = [p.split(":")[0] for p in s["%s-portrange" % proto]]
                if ports:
                    out.append("%s dport %s" % (proto, nset(ports)))
    return out


def _schedule(text):
    """'always' ou 'lun-ven 08:00-18:00' / 'sam,dim' -> fragment nft"""
    text = (text or "always").strip().lower()
    if text in ("", "always"):
        return ""
    parts = text.split()
    frag = []
    for p in parts:
        if re.fullmatch(r"\d{1,2}:\d{2}-\d{1,2}:\d{2}", p):
            a, b = p.split("-")
            frag.append('meta hour "%s"-"%s"' % (a.zfill(5), b.zfill(5)))
            continue
        days = []
        for chunk in p.split(","):
            if "-" in chunk:
                a, b = chunk.split("-")
                ia, ib = DAY_ORDER.index(a[:3]), DAY_ORDER.index(b[:3])
                days += DAY_ORDER[ia:ib + 1]
            elif chunk[:3] in DAYS:
                days.append(chunk[:3])
        if days:
            frag.append("meta day %s" % nset(q(DAYS[d]) for d in days))
    return " ".join(frag)


def nft_ruleset(c, st=None, fastpath=True):
    st = st or runtime_state()
    g = c.get("system global")
    ifs = dict(c.items("system interface"))
    imap = ifmap(c)
    L = []
    w = L.append
    w("table inet tlr {")

    # -- sets : fqdn (remplis par le gardien), portail captif
    for n, a in c.items("firewall address"):
        if a["type"] == "fqdn":
            w("  set %s { type ipv4_addr; flags timeout; }" % setname("fqdn", n))
    captive = [n for n, i in ifs.items() if i["security-mode"] == "captive-portal"]
    for n in captive:
        w("  set %s { type ether_addr; flags timeout; }" % setname("cp", n))
    wan = wan_devs(c)
    feeds = [(n, f) for n, f in c.items("firewall threat-feed") if f["status"] == "enable"]
    for n, f in feeds:
        w("  set %s { type ipv4_addr; flags interval; auto-merge; }" % setname("tf", n))
    dos = c.get("firewall dos-policy")
    dos_on = dos["status"] == "enable"
    if dos_on:
        ban = dos["ban-time"]
        w("  set dos_ban { type ipv4_addr; flags dynamic,timeout; timeout %dm; size 65535; }" % ban)
        w("  set dos_meter { type ipv4_addr; flags dynamic,timeout; timeout 1m; size 65535; }")
        w("  set dos_syn { type ipv4_addr; flags dynamic,timeout; timeout 10s; size 65535; }")
        w("  set dos_icmp { type ipv4_addr; flags dynamic,timeout; timeout 10s; size 65535; }")
        w("  set dos_ssh { type ipv4_addr; flags dynamic,timeout; timeout 2m; size 65535; }")
        w("  set dos_vpn { type ipv4_addr; flags dynamic,timeout; timeout 2m; size 65535; }")
        w("  set dos_conn { type ipv4_addr; flags dynamic; size 65535; }")
    ips = c.get("ips settings")
    ips_block = ips["status"] == "enable" and ips["mode"] == "block"

    # -- acceleration
    ft_devs = sorted({l3dev(n, i) for n, i in ifs.items()
                      if i["type"] in ("physical", "vlan", "aggregate", "switch") and i["status"] == "up"
                      and not any(n in x["member"] for x in ifs.values())})
    # l'IPS en ligne doit voir tous les paquets : pas de raccourci flowtable
    fast = fastpath and g["fastpath"] == "enable" and ft_devs and not ips_block
    if fast:
        w("  flowtable ft { hook ingress priority filter; devices = { %s }; }" % ", ".join(q(d) for d in ft_devs))

    # -- pre-filtre : listes de reputation, anti-DoS (avant tout le reste)
    pre = []
    exempt = dos["exempt"] if dos_on else []
    if exempt:
        pre.append("ip saddr %s return" % nset(exempt))
    if dos_on and wan:
        wn = nset(q(d) for d in wan)
        if dos["martians"] == "enable":
            pre.append("iifname %s ip saddr { 0.0.0.0/8, 127.0.0.0/8, 224.0.0.0/4, 240.0.0.0/4 } "
                       "counter drop comment \"sources impossibles\"" % wn)
        pre.append("ip saddr @dos_ban counter drop comment \"bannis\"")
    for n, f in feeds:
        if f["direction"] in ("inbound", "both"):
            devs = [d for x in f["interface"] for d in imap.get(x, [x])] if f["interface"] else wan
            if devs:
                pre.append("iifname %s ip saddr @%s counter drop comment %s" % (
                    nset(q(d) for d in devs), setname("tf", n), q("liste " + n)))
    if dos_on and wan:
        if dos["syn-rate"]:
            pre.append("iifname %s tcp flags & (syn|ack) == syn ct state new update @dos_syn "
                       "{ ip saddr limit rate over %d/second burst %d packets } counter drop comment \"syn flood\"" % (
                           wn, dos["syn-rate"], dos["syn-rate"]))
        if dos["icmp-rate"]:
            pre.append("iifname %s icmp type echo-request update @dos_icmp "
                       "{ ip saddr limit rate over %d/second burst %d packets } counter drop comment \"icmp flood\"" % (
                           wn, dos["icmp-rate"], dos["icmp-rate"]))
        if dos["conn-limit"]:
            pre.append("iifname %s ct state new add @dos_conn { ip saddr ct count over %d } "
                       "counter drop comment \"trop de connexions\"" % (wn, dos["conn-limit"]))
    if pre:
        w("  chain prefilter {")
        w("    type filter hook prerouting priority -150; policy accept;")
        for r in pre:
            w("    " + r)
        w("  }")

    # -- entree (administration du routeur)
    w("  chain input {")
    w("    type filter hook input priority filter; policy drop;")
    w("    ct state established,related accept")
    w("    ct state invalid drop")
    w('    iif "lo" accept')
    w("    ip protocol icmp icmp type { destination-unreachable, time-exceeded, parameter-problem } accept")
    if dos_on and dos["ssh-rate"]:
        w("    tcp dport %d ct state new %supdate @dos_ssh { ip saddr limit rate over %d/minute burst %d packets } "
          "add @dos_ban { ip saddr } counter drop comment \"force brute ssh\"" % (
              g["admin-ssh-port"], ("ip saddr != %s " % nset(exempt)) if exempt else "",
              dos["ssh-rate"], dos["ssh-rate"]))
    if dos_on and dos["vpn-rate"]:
        vports = [s_["port"] for _, s_ in c.items("vpn openvpn server") if s_["status"] == "enable" and s_["proto"] == "tcp"]
        if c.get("vpn ssl settings")["status"] == "enable":
            vports.append(c.get("vpn ssl settings")["port"])
        if vports:
            w("    tcp dport %s ct state new %supdate @dos_vpn { ip saddr limit rate over %d/minute burst %d packets } "
              "add @dos_ban { ip saddr } counter drop comment \"force brute vpn\"" % (
                  nset(str(x) for x in sorted(set(vports))), ("ip saddr != %s " % nset(exempt)) if exempt else "",
                  dos["vpn-rate"], dos["vpn-rate"]))
    ports = access_ports(c)
    for n, i in sorted(ifs.items()):
        devs = imap[n]
        acc = set(i["allowaccess"])
        rules = []
        if "ping" in acc:
            rules.append("icmp type echo-request")
        for a in sorted(acc - {"ping"}):
            for frag in ports.get(a, []):
                rules.append(frag)
        if i["security-mode"] == "captive-portal":
            rules += ["udp dport 53", "tcp dport 53", "udp dport 67", "tcp dport %d" % CAPTIVE_PORT]
        for r in dict.fromkeys(rules):
            w("    iifname %s %s accept" % (nset(q(d) for d in devs), r))
    # gestion centrale : depuis les adresses de TL-Manager, quelle que soit l'interface (VPN compris)
    cm = c.get("system central-management")
    if cm["status"] == "enable" and cm["allow"]:
        w("    ip saddr %s tcp dport %d accept comment \"tl-manager\"" % (nset(cm["allow"]), cm["port"]))
    # dhcp/dns si un serveur DHCP ecoute sur l'interface
    for _, d in c.items("system dhcp server"):
        if d["status"] == "enable" and d["interface"] in imap:
            w("    iifname %s udp dport 67 accept" % nset(q(x) for x in imap[d["interface"]]))
    for _, d in c.items("system dns-server"):
        if d["interface"] in imap:
            w("    iifname %s meta l4proto { tcp, udp } th dport 53 accept" % nset(q(x) for x in imap[d["interface"]]))
    for n, i in ifs.items():
        if i["mode"] == "dhcp":
            w("    iifname %s udp sport 67 udp dport 68 accept" % q(l3dev(n, i)))
    # VPN
    for n, wg in c.items("vpn wireguard"):
        if wg["status"] == "enable":
            w("    udp dport %d accept comment %s" % (wg["listen-port"], q("wireguard " + n)))
    for n, s in c.items("vpn openvpn server"):
        if s["status"] == "enable":
            w("    %s dport %d accept comment %s" % (s["proto"], s["port"], q("openvpn " + n)))
    ssl = c.get("vpn ssl settings")
    if ssl["status"] == "enable":
        devs = [d for x in ssl["source-interface"] for d in imap.get(x, [x])]
        w("    iifname %s tcp dport %d accept comment \"vpn ssl\"" % (nset(q(d) for d in devs), ssl["port"]))
    for n, p1 in c.items("vpn ipsec phase1-interface"):
        devs = imap.get(p1["interface"], []) if p1["interface"] and p1["interface"] != "any" else []
        pre = "iifname %s " % nset(q(d) for d in devs) if devs else ""
        w("    %sudp dport { 500, 4500 } accept comment %s" % (pre, q("ipsec " + n)))
        w("    %sip protocol esp accept" % pre)
    for n, v in c.items("system vrrp"):
        if v["status"] == "enable" and v["interface"] in imap:
            w("    iifname %s ip protocol vrrp accept comment %s" % (nset(q(d) for d in imap[v["interface"]]), q("vrrp " + n)))
    if dos_on and wan and dos["portscan"] == "enable":
        w("    iifname %s ct state new %supdate @dos_meter { ip saddr limit rate over %d/minute burst %d packets } "
          "add @dos_ban { ip saddr } comment \"balayage de ports\"" % (
              nset(q(d) for d in wan), ("ip saddr != %s " % nset(exempt)) if exempt else "",
              dos["portscan-rate"], dos["portscan-rate"]))
    w("    counter comment \"refuse\"")
    w("  }")
    # doublons (dhcp/dns ouverts par allowaccess et par le serveur)
    start = L.index("  chain input {")
    end = L.index("  }", start)
    seen, uniq = set(), []
    for line in L[start:end]:
        if line in seen:
            continue
        seen.add(line)
        uniq.append(line)
    L[start:end] = uniq

    # -- transit
    w("  chain forward {")
    w("    type filter hook forward priority filter; policy drop;")
    w("    tcp flags syn tcp option maxseg size set rt mtu")
    if fast:
        w("    ip protocol { tcp, udp } ct state established flow add @ft")
    w("    ct state established,related accept")
    w("    ct state invalid drop")
    for n, f in feeds:
        if f["direction"] in ("outbound", "both"):
            devs = [d for x in f["interface"] for d in imap.get(x, [x])] if f["interface"] else wan
            if devs:
                w("    oifname %s ip daddr @%s counter reject comment %s" % (
                    nset(q(d) for d in devs), setname("tf", n), q("liste " + n)))
    df = c.get("system dns-filter")
    lan_dns = [d for _, x in c.items("system dns-server") if x["interface"] in imap for d in imap[x["interface"]]]
    if df["status"] == "enable" and df["block-dot"] == "enable" and lan_dns:
        w("    iifname %s tcp dport 853 counter reject with tcp reset comment \"DNS chiffre bloque\"" % nset(
            q(d) for d in lan_dns))
    for n in captive:
        w("    iifname %s ether saddr != @%s %s drop" % (nset(q(d) for d in imap[n]), setname("cp", n),
                                                       _exempt(ifs[n]["security-exempt"])))
    for z, ze in c.items("system zone"):
        if ze["intrazone"] == "allow" and ze["interface"]:
            devs = nset(q(d) for d in imap[z])
            w("    iifname %s oifname %s accept comment %s" % (devs, devs, q("zone " + z)))
    for pid, p in c.items("firewall policy"):
        if p["status"] != "enable":
            continue
        for rule in policy_rules(c, pid, p, imap):
            w("    " + rule)
    w("    counter comment \"refus implicite\"")
    w("  }")

    # -- IPS en ligne : tout le trafic des interfaces analysees passe par Suricata
    if ips_block:
        idevs = ips_devs(c)
        if idevs:
            dn = nset(q(d) for d in idevs)
            bypass = " bypass" if ips["fail-open"] == "enable" else ""
            w("  chain ips {")
            w("    type filter hook forward priority filter + 10; policy accept;")
            w("    iifname %s queue num 0%s" % (dn, bypass))
            w("    oifname %s queue num 0%s" % (dn, bypass))
            w("  }")

    # -- sortie du routeur : rien de filtre
    w("  chain output { type filter hook output priority filter; policy accept; }")

    # -- NAT destination (VIP) et portail captif
    w("  chain dstnat {")
    w("    type nat hook prerouting priority dstnat; policy accept;")
    for n in captive:
        i = ifs[n]
        ip = ipaddress.IPv4Interface(i["ip"]).ip
        w("    iifname %s ether saddr != @%s %s tcp dport 80 dnat ip to %s:%d" % (
            nset(q(d) for d in imap[n]), setname("cp", n), _exempt(i["security-exempt"]), ip, CAPTIVE_PORT))
    for n, v in c.items("firewall vip"):
        w("    " + vip_rule(c, n, v, imap, st))
    if df["status"] == "enable" and df["force-dns"] == "enable" and lan_dns:
        w("    iifname %s meta l4proto { tcp, udp } th dport 53 fib daddr type != local redirect to :53 "
          "comment \"DNS force\"" % nset(q(d) for d in lan_dns))
    w("  }")

    # -- NAT source
    w("  chain srcnat {")
    w("    type nat hook postrouting priority srcnat; policy accept;")
    for pid, p in c.items("firewall policy"):
        if p["status"] != "enable" or p["action"] != "accept" or p["nat"] != "enable":
            continue
        mark = "0x%x" % (CT_NAT + int(pid))
        if p["ippool"] == "enable" and p["poolname"]:
            pool = c.get("firewall ippool", p["poolname"][0])
            w("    ct mark %s snat ip to %s-%s" % (mark, pool["startip"], pool["endip"]))
        else:
            w("    ct mark %s masquerade" % mark)
    # NAT retour des VIP (hairpin) : le LAN qui joint l'IP publique
    for n, v in c.items("firewall vip"):
        if v["extintf"] != "any" and "-" not in v["mappedip"]:
            pass
    w("  }")
    w("}")
    return "\n".join(L) + "\n"


def wan_devs(c):
    return sorted({l3dev(n, i) for n, i in c.items("system interface") if i["role"] == "wan" and i["status"] == "up"})


def ips_devs(c):
    ips = c.get("ips settings")
    if ips["interface"]:
        imap = ifmap(c)
        return sorted({d for x in ips["interface"] for d in imap.get(x, [x])})
    return wan_devs(c)


def _exempt(items):
    macs = [x for x in items if re.fullmatch(r"([0-9a-f]{2}:){5}[0-9a-f]{2}", x)]
    ips = [x for x in items if x not in macs]
    frag = []
    if macs:
        frag.append("ether saddr != %s" % nset(macs))
    if ips:
        frag.append("ip saddr != %s" % nset(ips))
    return " ".join(frag)


def _snmp_ports(c):
    hosts = c.get("system snmp")["hosts"]
    return ["ip saddr %s udp dport 161" % nset(hosts)] if hosts else ["udp dport 161"]


def _central_ports(c):
    cm = c.get("system central-management")
    if cm["status"] != "enable":
        return []
    return ["ip saddr %s tcp dport %d" % (nset(cm["allow"]), cm["port"])] if cm["allow"] else ["tcp dport %d" % cm["port"]]


def access_ports(c):
    g = c.get("system global")
    p = {
        # le port 80 ne fait que rediriger vers l'HTTPS : ouvert avec l'acces https
        "https": ["tcp dport { 80, %d }" % g["admin-sport"]] if g["admin-sport"] != 80 else ["tcp dport 80"],
        "http": ["tcp dport 80"],
        "ssh": ["tcp dport %d" % g["admin-ssh-port"]],
        "snmp": _snmp_ports(c),
        "dns": ["meta l4proto { tcp, udp } th dport 53"],
        "dhcp": ["udp dport 67"],
        "ntp": ["udp dport 123"],
        "ike": ["udp dport { 500, 4500 }", "ip protocol esp"],
        "wireguard": ["udp dport %d" % w["listen-port"] for _, w in c.items("vpn wireguard")],
        "openvpn": ["%s dport %d" % (s["proto"], s["port"]) for _, s in c.items("vpn openvpn server")],
        "sslvpn": ["tcp dport %d" % c.get("vpn ssl settings")["port"]],
        "central": _central_ports(c),
    }
    return p


def policy_rules(c, pid, p, imap):
    base = []
    if "any" not in p["srcintf"]:
        base.append("iifname %s" % nset(q(d) for n in p["srcintf"] for d in imap.get(n, [n])))
    if "any" not in p["dstintf"]:
        base.append("oifname %s" % nset(q(d) for n in p["dstintf"] for d in imap.get(n, [n])))
    variants = [base]
    src = _addr_matches(c, p["srcaddr"])
    dst = _addr_matches(c, p["dstaddr"])
    variants = _expand(variants, src, "saddr")
    variants = _expand(variants, dst, "daddr")
    if any(c.get("firewall vip", n) for n in p["dstaddr"]):
        variants = [v + ["ct status dnat"] for v in variants]
    svcs = _services(c, p["service"])
    if "" in svcs or not svcs:
        svcs = [""]
    sched = _schedule(p["schedule"])
    out = []
    comment = "policy %s%s" % (pid, (" " + p["name"]) if p["name"] else "")
    for v in variants:
        for s in svcs:
            parts = v + ([s] if s else []) + ([sched] if sched else [])
            if p["action"] == "accept":
                if p["nat"] == "enable":
                    parts.append("ct state new ct mark set 0x%x" % (CT_NAT + int(pid)))
                if p["logtraffic"] == "all":
                    parts.append('log prefix "pol%s accept "' % pid)
                parts.append("counter accept")
            else:
                if p["logtraffic"] == "all":
                    parts.append('log prefix "pol%s deny "' % pid)
                parts.append("counter drop")
            out.append(" ".join(parts) + " comment %s" % q(comment.replace('"', "'")))
    return out


def _expand(variants, match, direction):
    if match is None:
        return variants
    ips, macs, fq = match
    out = []
    if ips:
        out += [v + ["ip %s %s" % (direction, nset(ips))] for v in variants]
    for s in fq:
        out += [v + ["ip %s @%s" % (direction, s)] for v in variants]
    if macs and direction == "saddr":
        out += [v + ["ether saddr %s" % nset(macs)] for v in variants]
    if not out:  # objets vides : ne rien laisser passer
        out = [v + ["ip %s 0.0.0.0/32" % direction] for v in variants]
    return out


def vip_rule(c, name, v, imap, st):
    parts = []
    if v["extintf"] and v["extintf"] != "any":
        parts.append("iifname %s" % nset(q(d) for d in imap.get(v["extintf"], [v["extintf"]])))
    if v["extip"] and v["extip"] != "0.0.0.0":
        parts.append("ip daddr %s" % v["extip"])
    else:
        parts.append("fib daddr type local")
    target = v["mappedip"]
    if v["portforward"] == "enable":
        parts.append("%s dport %s" % (v["protocol"], v["extport"]))
        mp = v["mappedport"]
        if "-" in v["extport"] and "-" in mp:
            target = "%s:%s" % (v["mappedip"], mp)
        else:
            target = "%s:%s" % (v["mappedip"], mp.split("-")[0])
    parts.append("dnat ip to %s" % target)
    parts.append("comment %s" % q("vip " + name))
    return " ".join(parts)


# ---------------------------------------------------------------- dnsmasq

def dnsmasq_conf(c, st=None):
    st = st or runtime_state()
    dns = c.get("system dns")
    imap = ifmap(c)
    L = ["# genere par TL-RouterOS - ne pas modifier",
         "no-resolv", "no-poll", "bind-dynamic", "interface=lo",
         "cache-size=%d" % dns["cache-size"],
         "domain-needed", "bogus-priv", "stop-dns-rebind", "rebind-localhost-ok",
         "local=/%s/" % dns["domain"], "domain=%s" % dns["domain"], "expand-hosts",
         "dhcp-authoritative", "dhcp-leasefile=/var/lib/tlrouter/dnsmasq.leases",
         "log-facility=/var/log/dnsmasq.log", "log-async"]
    if dns["dnssec"] == "enable":
        L += ["dnssec", "conf-file=/usr/share/dnsmasq/trust-anchors.conf"]
    upstream = [x for x in (dns["primary"], dns["secondary"]) if x]
    for n, i in c.items("system interface"):
        if i["mode"] in ("dhcp", "pppoe") and i["dns-server-override"] == "enable":
            upstream += st["lease"].get(n, {}).get("dns", [])
    for u in dict.fromkeys(upstream):
        L.append("server=%s" % u)
    listen = set()
    for _, d in c.items("system dns-server"):
        listen.update(imap.get(d["interface"], []))
    for _, r in c.items("system dns-database"):
        if r["hostname"] and r["ip"]:
            L.append("host-record=%s,%s" % (r["hostname"], r["ip"]))
    for k, d in c.items("system dhcp server"):
        if d["status"] != "enable" or not d["interface"]:
            continue
        i = c.get("system interface", d["interface"])
        if not i or i["mode"] != "static":
            continue
        tag = "d%s" % k
        iip = ipaddress.IPv4Interface(i["ip"])
        mask = d["netmask"] or str(iip.network.netmask)
        dev = l3dev(d["interface"], i)
        listen.add(dev)
        L.append("dhcp-range=set:%s,%s,%s,%s,%d" % (tag, d["start-ip"], d["end-ip"], mask, d["lease-time"]))
        L.append("dhcp-option=tag:%s,option:router,%s" % (tag, d["default-gateway"] or iip.ip))
        if d["dns-service"] == "specify":
            servers = [x for x in (d["dns-server1"], d["dns-server2"]) if x]
        else:
            servers = [str(iip.ip)]
        L.append("dhcp-option=tag:%s,option:dns-server,%s" % (tag, ",".join(servers)))
        if d["ntp-service"] == "specify" and d["ntp-server1"]:
            L.append("dhcp-option=tag:%s,option:ntp-server,%s" % (tag, d["ntp-server1"]))
        elif d["ntp-service"] == "local":
            L.append("dhcp-option=tag:%s,option:ntp-server,%s" % (tag, iip.ip))
        if d["domain"]:
            L.append("dhcp-option=tag:%s,option:domain-name,%s" % (tag, d["domain"]))
        for opt in d["options"]:
            L.append("dhcp-option=tag:%s,%s" % (tag, opt))
        for rk, r in d["reserved-address"].items():
            L.append("dhcp-host=%s,%s%s" % (r["mac"], r["ip"], (",%s" % _hostname(r["description"])) if r["description"] else ""))
    for n, i in c.items("system interface"):
        if i["dhcp-relay-service"] == "enable" and i["mode"] == "static":
            ip = ipaddress.IPv4Interface(i["ip"]).ip
            for srv in i["dhcp-relay-ip"]:
                L.append("dhcp-relay=%s,%s" % (ip, srv))
            listen.add(l3dev(n, i))
    for dev in sorted(listen):
        L.append("interface=%s" % dev)
    if c.get("system dns-filter")["status"] == "enable":
        from .security import DNSF
        L.append("conf-file=%s" % DNSF)
    return "\n".join(L) + "\n"


def _hostname(text):
    return re.sub(r"[^A-Za-z0-9-]", "-", text)[:63].strip("-") or "hote"


# ---------------------------------------------------------------- routes

def metric(distance, priority=0):
    return distance * 65536 + priority


def wanted_routes(c, st=None):
    """liste de dict(dst, via, dev, metric, proto, table)"""
    st = st or runtime_state()
    ifs = dict(c.items("system interface"))
    imap = ifmap(c)
    down = linkmon_down(c, st)
    out = []
    for k, r in c.items("router static"):
        if r["status"] != "enable":
            continue
        dev = imap.get(r["device"], [None])[0] if r["device"] else None
        if r["device"] in down:
            continue
        if r["blackhole"] == "enable":
            out.append({"dst": r["dst"], "type": "blackhole", "metric": metric(r["distance"], r["priority"]),
                        "proto": PROTO_STATIC, "table": "main"})
            continue
        out.append({"dst": r["dst"], "via": r["gateway"] or None, "dev": dev,
                    "metric": metric(r["distance"], r["priority"]), "proto": PROTO_STATIC, "table": "main"})
    for n, i in ifs.items():
        if i["mode"] not in ("dhcp", "pppoe") or i["defaultgw"] != "enable" or n in down:
            continue
        lease = st["lease"].get(n) or {}
        if i["mode"] == "dhcp" and lease.get("router"):
            out.append({"dst": "0.0.0.0/0", "via": lease["router"], "dev": l3dev(n, i),
                        "metric": metric(i["distance"]), "proto": PROTO_DHCP, "table": "main"})
        elif i["mode"] == "pppoe" and lease.get("ip"):
            out.append({"dst": "0.0.0.0/0", "via": None, "dev": l3dev(n, i),
                        "metric": metric(i["distance"]), "proto": PROTO_DHCP, "table": "main"})
    # tunnels WireGuard : reseaux des pairs hors du reseau du tunnel
    for n, w in c.items("vpn wireguard"):
        if w["status"] != "enable":
            continue
        tnet = ipaddress.IPv4Interface(w["ip"]).network if w["ip"] != "0.0.0.0/0" else None
        for _, peer in w["peer"].items():
            for a in peer["allowed-ips"]:
                net = ipaddress.IPv4Network(a)
                if tnet and net.subnet_of(tnet):
                    continue
                out.append({"dst": a, "via": None, "dev": n, "metric": metric(10), "proto": PROTO_VPN, "table": "main"})
    # IPsec route-based
    for n, p1 in c.items("vpn ipsec phase1-interface"):
        if p1["type"] == "dynamic" and p1["ipv4-start-ip"] and p1["ipv4-end-ip"]:
            # retour vers les nomades : leurs adresses virtuelles sont derriere l'interface xfrm
            try:
                nets = ipaddress.summarize_address_range(ipaddress.IPv4Address(p1["ipv4-start-ip"]),
                                                         ipaddress.IPv4Address(p1["ipv4-end-ip"]))
                for net in nets:
                    out.append({"dst": str(net), "via": None, "dev": n, "metric": metric(15),
                                "proto": PROTO_VPN, "table": "main"})
            except (ValueError, TypeError):
                pass
            continue
        if p1["type"] != "static":
            continue
        for _, p2 in p1["phase2"].items():
            if p2["dst-subnet"] != "0.0.0.0/0":
                out.append({"dst": p2["dst-subnet"], "via": None, "dev": n, "metric": metric(15),
                            "proto": PROTO_VPN, "table": "main"})
    out = _sdwan_merge(c, out, imap)
    # tables par WAN : les reponses repartent par le WAN d'arrivee
    idx = 0
    for n, i in sorted(ifs.items()):
        if i["role"] != "wan":
            continue
        idx += 1
        gw = None
        if i["mode"] == "dhcp":
            gw = (st["lease"].get(n) or {}).get("router")
        elif i["mode"] == "static":
            for _, r in c.items("router static"):
                if r["dst"] == "0.0.0.0/0" and r["device"] == n and r["gateway"]:
                    gw = r["gateway"]
        ip = iface_ip(c, n, st)
        if ip is None or (i["mode"] != "pppoe" and not gw):
            continue
        out.append({"dst": "0.0.0.0/0", "via": gw, "dev": l3dev(n, i), "metric": 0, "proto": PROTO_DHCP,
                    "table": str(100 + idx), "rule_from": str(ip.ip)})
    # routage par politique
    for k, pr in c.items("router policy"):
        if pr["status"] != "enable" or (not pr["gateway"] and not pr["output-device"]):
            continue
        if pr["output-device"] in down:
            continue
        dev = imap.get(pr["output-device"], [None])[0] if pr["output-device"] else None
        out.append({"dst": "0.0.0.0/0", "via": pr["gateway"] or None, "dev": dev, "metric": 0,
                    "proto": PROTO_STATIC, "table": str(1000 + int(k)), "pbr": pr,
                    "rule_iif": [d for x in pr["input-device"] for d in imap.get(x, [x])]})
    return out


def _sdwan_merge(c, routes, imap):
    """SD-WAN : les routes par defaut des membres a la meme distance deviennent une route ECMP"""
    sd = c.get("system sdwan")
    if sd["status"] != "enable" or not sd["member"]:
        return routes
    weight = {}
    for n, m in sd["member"].items():
        for d in imap.get(n, [n]):
            weight[d] = m["weight"]
        i = c.get("system interface", n)
        if i:
            weight[l3dev(n, i)] = m["weight"]
    groups = {}
    for r in routes:
        if r["table"] == "main" and r["dst"] == "0.0.0.0/0" and r.get("dev") in weight and r.get("type") != "blackhole":
            groups.setdefault(r["metric"], []).append(r)
    out = []
    done = set()
    for r in routes:
        g = groups.get(r["metric"]) if r in groups.get(r["metric"], []) else None
        if not g or len(g) < 2:
            out.append(r)
            continue
        if r["metric"] in done:
            continue
        done.add(r["metric"])
        out.append({"dst": "0.0.0.0/0", "metric": r["metric"], "proto": min(x["proto"] for x in g), "table": "main",
                    "nexthops": [{"via": x.get("via"), "dev": x["dev"], "weight": weight[x["dev"]]} for x in g]})
    return out


def keepalived_conf(c):
    from .model import dec
    L = ["# genere par TL-RouterOS", "global_defs {", "    router_id %s" % c.get("system global")["hostname"],
         "    enable_script_security", "}"]
    for n, v in c.items("system vrrp"):
        if v["status"] != "enable" or not v["interface"] or not v["vrip"]:
            continue
        i = c.get("system interface", v["interface"]) or {}
        L += ["vrrp_instance %s {" % n,
              "    state BACKUP",
              "    interface %s" % l3dev(v["interface"], i),
              "    virtual_router_id %d" % v["vrid"],
              "    priority %d" % v["priority"],
              "    advert_int %d" % v["adv-interval"]]
        if v["preempt"] != "enable":
            L.append("    nopreempt")
        pw = dec(v["password"]) if v["password"] else ""
        if pw:
            L += ["    authentication {", "        auth_type PASS", "        auth_pass %s" % pw[:8], "    }"]
        L.append("    virtual_ipaddress {")
        for a in v["vrip"]:
            L.append("        %s dev %s" % (a, l3dev(v["interface"], i)))
        L += ["    }", "}"]
    return "\n".join(L) + "\n"


def linkmon_down(c, st):
    out = set()
    for n, lm in c.items("system link-monitor"):
        if lm["status"] == "enable" and lm["update-static-route"] == "enable":
            if st["linkmon"].get(n, {}).get("state") == "down":
                out.add(lm["srcintf"])
    return out


# ---------------------------------------------------------------- VPN

def wireguard_conf(c, name, w, privkey):
    L = ["[Interface]", "PrivateKey = %s" % privkey, "ListenPort = %d" % w["listen-port"]]
    for pk, p in w["peer"].items():
        L += ["", "# %s" % pk, "[Peer]", "PublicKey = %s" % p["public-key"]]
        if p["preshared-key"]:
            L.append("PresharedKey = %s" % dec(p["preshared-key"]))
        L.append("AllowedIPs = %s" % ", ".join(p["allowed-ips"]))
        if p["endpoint"]:
            L.append("Endpoint = %s" % p["endpoint"])
        if p["persistent-keepalive"]:
            L.append("PersistentKeepalive = %d" % p["persistent-keepalive"])
    return "\n".join(L) + "\n"


def openvpn_conf(c, name, s, dev, pki, ssl=False):
    net = ipaddress.IPv4Network(s["tunnel-network"])
    L = ["# genere par TL-RouterOS", "dev %s" % dev, "dev-type tun", "topology subnet",
         "proto %s-server" % s["proto"] if s["proto"] == "tcp" else "proto udp",
         "port %d" % s["port"],
         "server %s %s" % (net.network_address, net.netmask),
         "ca %s/ca.crt" % pki, "cert %s/issued/server.crt" % pki, "key %s/private/server.key" % pki,
         "dh none", "tls-crypt %s/tc.key" % pki,
         # TLS 1.2 minimum, profil de certificats moderne, pas de compression (attaques VORACLE)
         "tls-version-min 1.2", "tls-cert-profile preferred", "allow-compression no",
         "crl-verify %s" % OVPN_CRL,
         "data-ciphers %s" % s["cipher"], "keepalive 10 60", "persist-key", "persist-tun",
         "max-clients %d" % s.get("max-clients", 100),
         "user nobody", "group nobody", "verb 3",
         "status %s/ovpn-%s.status 10" % (RUN, name)]
    if s.get("idle-timeout"):
        L.append("inactive %d" % s["idle-timeout"])
    for r in s["push-route"]:
        n = ipaddress.IPv4Network(r)
        L.append('push "route %s %s"' % (n.network_address, n.netmask))
    if s["redirect-gateway"] == "enable":
        L.append('push "redirect-gateway def1"')
    for d in s["dns"]:
        L.append('push "dhcp-option DNS %s"' % d)
    if s["auth"] in ("certificate", "both"):
        L.append("remote-cert-tls client")
    if s["auth"] in ("user", "both"):
        # jeton de session : le mot de passe n'est pas redemande (ni garde par le client) a chaque renegociation
        L += ["script-security 2",
              'auth-user-pass-verify "/usr/bin/tlrouter vpn-auth %s" via-file' % name,
              "username-as-common-name", "auth-gen-token 43200"]
    if s["auth"] == "user":
        L.append("verify-client-cert none")
    return "\n".join(L) + "\n"


def ssl_as_openvpn(c):
    """La config VPN SSL presentee comme un serveur OpenVPN TCP"""
    s = c.get("vpn ssl settings")
    return {
        "status": s["status"], "proto": "tcp", "port": s["port"], "tunnel-network": s["tunnel-ip-pool"],
        "push-route": s["split-tunneling-routing-address"] if s["split-tunneling"] == "enable" else [],
        "redirect-gateway": "disable" if s["split-tunneling"] == "enable" else "enable",
        "dns": [x for x in (s["dns-server1"], s["dns-server2"]) if x],
        "auth": s["auth"], "groups": s["groups"], "cipher": "AES-256-GCM",
        "endpoint": s["endpoint"], "max-clients": s["max-clients"], "idle-timeout": s["idle-timeout"],
    }


OVPN_CRL = "/etc/openvpn/tlr-crl.pem"


def openvpn_profile(c, name, s, pki_files, user, cert=None, key=None):
    """profil .ovpn d'un client : CA, cle tls-crypt, certificat personnel si demande"""
    host = s["endpoint"] or "<adresse-publique>"
    L = ["# TL-RouterOS : profil %s pour %s" % (name, user), "client", "dev tun",
         "proto %s" % ("tcp-client" if s["proto"] == "tcp" else "udp"),
         "remote %s %d" % (host, s["port"]), "resolv-retry infinite", "nobind", "persist-key", "persist-tun",
         "remote-cert-tls server", "verify-x509-name server name", "tls-version-min 1.2",
         "data-ciphers %s" % s["cipher"], "verb 3"]
    if s["auth"] in ("user", "both"):
        L += ["auth-user-pass", "auth-nocache"]
    L += ["<ca>", pki_files["ca"].strip(), "</ca>", "<tls-crypt>", pki_files["tc"].strip(), "</tls-crypt>"]
    if cert:
        L += ["<cert>", cert.strip(), "</cert>", "<key>", key.strip(), "</key>"]
    return "\n".join(L) + "\n"


def swanctl_conf(c, st=None):
    st = st or runtime_state()
    L = ["# genere par TL-RouterOS", "connections {"]
    secrets = ["secrets {"]
    pools = ["pools {"]
    users = {}
    idx = 0
    for n, p1 in c.items("vpn ipsec phase1-interface"):
        idx += 1
        ifid = 100 + idx
        local = iface_ip(c, p1["interface"], st) if p1["interface"] and p1["interface"] != "any" else None
        L.append("  %s {" % n)
        L.append("    version = %s" % p1["ike-version"])
        if local:
            L.append("    local_addrs = %s" % local.ip)
        L.append("    remote_addrs = %s" % (p1["remote-gw"] if p1["type"] == "static" else "%any"))
        L.append("    proposals = %s" % ",".join(p1["proposal"]))
        L.append("    rekey_time = %ds" % p1["keylife"])
        L.append("    fragmentation = yes")
        if p1["ike-version"] == "1":
            L.append("    aggressive = no")
        if p1["type"] == "dynamic":
            L.append("    mobike = %s" % ("yes" if p1["mobike"] == "enable" else "no"))
            L.append("    unique = replace")
        if p1["authmethod"] in ("signature", "eap"):
            L.append("    send_cert = always")
        if p1["dpd"] != "disable":
            L.append("    dpd_delay = 20s")
        L.append("    if_id_in = %d" % ifid)
        L.append("    if_id_out = %d" % ifid)
        if p1["type"] == "dynamic":
            L.append("    pools = pool-%s" % n)
            pools += ["  pool-%s {" % n, "    addrs = %s-%s" % (p1["ipv4-start-ip"], p1["ipv4-end-ip"])]
            if p1["dns-server1"]:
                pools.append("    dns = %s" % p1["dns-server1"])
            pools.append("  }")
        # le routeur s'authentifie par certificat des qu'il ne s'agit pas d'une cle partagee :
        # avec EAP, une cle partagee commune permettrait a n'importe quel utilisateur de se faire
        # passer pour le routeur et de capturer les mots de passe des autres
        L.append("    local {")
        L.append("      auth = %s" % ("psk" if p1["authmethod"] == "psk" else "pubkey"))
        if p1["authmethod"] != "psk":
            L.append("      certs = %s" % IPSEC_CERT)
        if p1["local-id"]:
            L.append("      id = %s" % p1["local-id"])
        L.append("    }")
        L.append("    remote {")
        L.append("      auth = %s" % {"psk": "psk", "signature": "pubkey", "eap": "eap-mschapv2"}[p1["authmethod"]])
        if p1["authmethod"] == "eap":
            L.append("      eap_id = %any")
        if p1["authmethod"] == "signature":
            L.append("      cacerts = %s" % IPSEC_CA)
        if p1["peerid"]:
            L.append("      id = %s" % p1["peerid"])
        L.append("    }")
        L.append("    children {")
        for pn, p2 in p1["phase2"].items() or [("default", None)]:
            if p2 is None:
                p2 = {"src-subnet": "0.0.0.0/0", "dst-subnet": "0.0.0.0/0",
                      "proposal": ["aes256gcm16-ecp384"], "pfs": "enable", "keylifeseconds": 3600}
            L.append("      %s {" % pn)
            L.append("        local_ts = %s" % p2["src-subnet"])
            L.append("        remote_ts = %s" % ("dynamic" if p1["type"] == "dynamic" else p2["dst-subnet"]))
            # ESP n'a pas de PRF : "-prfsha384" (ancienne valeur par defaut) est retire
            props = [re.sub(r"-prf\w+", "", x) for x in p2["proposal"]]
            if p2["pfs"] != "enable":
                props = [re.sub(r"-(ecp|modp|curve)\w+$", "", x) for x in props]
            L.append("        esp_proposals = %s" % ",".join(props))
            L.append("        rekey_time = %ds" % p2["keylifeseconds"])
            L.append("        start_action = %s" % ("start" if p1["type"] == "static" else "none"))
            L.append("        dpd_action = %s" % ("restart" if p1["type"] == "static" else "clear"))
            L.append("      }")
        L.append("    }")
        L.append("  }")
        if p1["authmethod"] == "psk" and p1["psksecret"]:
            secrets += ["  ike-%s {" % n, "    secret = %s" % _sw_quote(dec(p1["psksecret"]))]
            if p1["type"] == "static" and p1["peerid"]:
                secrets.append("    id-remote = %s" % p1["peerid"])
            secrets.append("  }")
        if p1["authmethod"] == "eap":
            for gname in p1["groups"]:
                gr = c.get("user group", gname)
                for u in (gr["member"] if gr else []):
                    lu = c.get("user local", u)
                    if lu and lu["status"] == "enable" and lu["type"] == "password":
                        users[u] = dec(lu["passwd"])
    for u, pw in users.items():
        secrets += ["  eap-%s {" % re.sub(r"\W", "_", u), "    id = %s" % u, "    secret = %s" % _sw_quote(pw), "  }"]
    L.append("}")
    secrets.append("}")
    pools.append("}")
    return "\n".join(L + pools + secrets) + "\n"


IPSEC_CA = "tlr-ca.crt"
IPSEC_CERT = "tlr-server.crt"


def strongswan_conf():
    """reglages generaux de charon : routes posees par TL-RouterOS (interfaces xfrm), discretion"""
    return ("# genere par TL-RouterOS\ncharon {\n    install_routes = no\n    send_vendor_id = no\n"
            "    cisco_unity = no\n    dos_protection = yes\n    half_open_timeout = 30\n}\n")


def ipsec_server_names(c):
    """identites a mettre dans le certificat du routeur (SAN)"""
    names = []
    for _, p1 in c.items("vpn ipsec phase1-interface"):
        if p1["authmethod"] != "psk" and p1["local-id"] and p1["local-id"] not in names:
            names.append(p1["local-id"])
    return names


def _sw_quote(s):
    return '"%s"' % s.replace("\\", "\\\\").replace('"', '\\"')


def ipsec_ifids(c):
    return {n: 100 + i for i, n in enumerate(c.keys("vpn ipsec phase1-interface"), 1)}
