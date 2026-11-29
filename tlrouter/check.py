# -*- coding: utf-8 -*-
"""Controle de coherence d'une config complete, avant application."""

import ipaddress

from . import schema as SC
from .model import ConfError, is_table, load_ports


def installed_modules():
    from .modules import installed
    return installed()


def validate(c, ports=None, modules=None):
    """Renvoie la liste des erreurs (vide = config valide)."""
    errs = []
    ports = set(ports if ports is not None else load_ports().keys())
    modules = set(modules if modules is not None else installed_modules())

    def err(msg):
        errs.append(msg)

    # references
    for path, spec in SC.SCHEMA.items():
        if spec.get("module") and c.data.get(path) and spec["module"] not in modules:
            err("%s : le module '%s' n'est pas installe (execute module install %s)" % (path, spec["module"], spec["module"]))
        entries = c.items(path) if is_table(spec) else [("", c.get(path))]
        for key, e in entries:
            _check_refs(c, path, key, spec, e, err)

    ifs = dict(c.items("system interface"))
    zones = dict(c.items("system zone"))
    used_member = {}
    addrs = []

    for name, i in ifs.items():
        t = i["type"]
        where = "interface %s" % name
        if t == "physical" and ports and name not in ports:
            err("%s : aucun port physique de ce nom (ports : %s)" % (where, " ".join(sorted(ports))))
        if t == "vlan":
            if not i["interface"]:
                err("%s : 'set interface' manquant pour le VLAN" % where)
            elif ifs.get(i["interface"], {}).get("type") not in ("physical", "aggregate", "switch"):
                err("%s : la parente doit etre physique, agregat ou pont" % where)
            if not 1 <= i["vlanid"] <= 4094:
                err("%s : 'set vlanid' entre 1 et 4094" % where)
        if t in ("aggregate", "switch"):
            if not i["member"]:
                err("%s : aucun membre" % where)
            for m in i["member"]:
                mi = ifs.get(m)
                if not mi:
                    continue
                if mi["type"] not in ("physical", "aggregate") or (t == "aggregate" and mi["type"] != "physical"):
                    err("%s : %s ne peut pas etre membre" % (where, m))
                if m in used_member:
                    err("%s : %s est deja membre de %s" % (where, m, used_member[m]))
                used_member[m] = name
        if i["mode"] == "pppoe" and "pppoe" not in modules:
            err("%s : PPPoE demande le module pppoe" % where)
        if i["mode"] == "static" and i["ip"] != "0.0.0.0/0":
            addrs.append((name, i["ip"]))
        for s in i["secondaryip"]:
            addrs.append((name, s))
        if i["security-mode"] == "captive-portal":
            if "captive-portal" not in modules:
                err("%s : le portail captif demande le module captive-portal" % where)
            if i["mode"] != "static":
                err("%s : le portail captif demande une IP fixe" % where)
        if i["dhcp-relay-service"] == "enable" and not i["dhcp-relay-ip"]:
            err("%s : 'set dhcp-relay-ip' manquant" % where)

    for m, agg in used_member.items():
        mi = ifs.get(m, {})
        if mi.get("mode") != "static" or mi.get("ip") != "0.0.0.0/0":
            err("interface %s : membre de %s, elle ne doit pas avoir d'adresse" % (m, agg))

    # chevauchement de sous-reseaux
    nets = []
    for name, a in addrs:
        n = ipaddress.IPv4Interface(a).network
        for other, on in nets:
            if other != name and n.overlaps(on) and n.prefixlen < 32:
                err("interface %s : %s chevauche le reseau de %s" % (name, n, other))
        nets.append((name, n))

    zone_of = {}
    for z, ze in zones.items():
        for m in ze["interface"]:
            if m in zone_of:
                err("zone %s : %s est deja dans la zone %s" % (z, m, zone_of[m]))
            zone_of[m] = z
            if m in ifs and any(m in p["srcintf"] + p["dstintf"] for _, p in c.items("firewall policy")):
                err("zone %s : %s est dans une zone, utiliser la zone dans les politiques" % (z, m))

    # dhcp
    for k, d in c.items("system dhcp server"):
        where = "dhcp server %s" % k
        i = ifs.get(d["interface"])
        if not i:
            err("%s : 'set interface' manquant" % where)
            continue
        if i["mode"] != "static" or i["ip"] == "0.0.0.0/0":
            err("%s : l'interface %s n'a pas d'IP fixe" % (where, d["interface"]))
            continue
        net = ipaddress.IPv4Interface(i["ip"]).network
        for f in ("start-ip", "end-ip"):
            if not d[f]:
                err("%s : 'set %s' manquant" % (where, f))
            elif ipaddress.IPv4Address(d[f]) not in net:
                err("%s : %s %s hors du reseau %s" % (where, f, d[f], net))
        if d["start-ip"] and d["end-ip"] and ipaddress.IPv4Address(d["start-ip"]) > ipaddress.IPv4Address(d["end-ip"]):
            err("%s : start-ip apres end-ip" % where)
        for rk, r in d["reserved-address"].items():
            if not r["mac"] or not r["ip"]:
                err("%s reserved-address %s : mac et ip obligatoires" % (where, rk))

    # routes
    for k, r in c.items("router static"):
        if r["blackhole"] == "disable" and not r["gateway"] and not r["device"]:
            err("router static %s : 'set gateway' ou 'set device' obligatoire" % k)

    # politiques
    for k, p in c.items("firewall policy"):
        where = "firewall policy %s" % k
        for f in ("srcintf", "dstintf", "srcaddr", "dstaddr", "service"):
            if not p[f]:
                err("%s : '%s' obligatoire" % (where, f))
        if p["ippool"] == "enable" and not p["poolname"]:
            err("%s : 'set poolname' manquant" % where)
        if p["groups"] and not any(ifs.get(s, {}).get("security-mode") == "captive-portal" for s in p["srcintf"]):
            pass  # groupes utilises aussi pour les VPN

    for k, v in c.items("firewall vip"):
        if not v["mappedip"]:
            err("firewall vip %s : 'set mappedip' manquant" % k)
        if v["portforward"] == "enable" and not (v["extport"] and v["mappedport"]):
            v_err = "firewall vip %s : extport et mappedport obligatoires avec portforward" % k
            err(v_err)

    for k, d in c.items("system ddns"):
        if not d["ddns-domain"]:
            err("system ddns %s : 'set ddns-domain' manquant" % k)
        if d["ddns-server"] == "custom" and not d["ddns-url"]:
            err("system ddns %s : 'set ddns-url' manquant" % k)

    for k, w in c.items("vpn wireguard"):
        if k in ifs:
            err("vpn wireguard %s : nom deja utilise par une interface" % k)
        for pk, peer in w["peer"].items():
            if not peer["public-key"]:
                err("vpn wireguard %s peer %s : 'set public-key' manquant" % (k, pk))
            if not peer["allowed-ips"]:
                err("vpn wireguard %s peer %s : 'set allowed-ips' manquant" % (k, pk))

    for k, p1 in c.items("vpn ipsec phase1-interface"):
        if k in ifs:
            err("ipsec %s : nom deja utilise par une interface" % k)
        if p1["type"] == "static" and not p1["remote-gw"]:
            err("ipsec %s : 'set remote-gw' manquant" % k)
        if p1["authmethod"] == "psk" and not p1["psksecret"]:
            err("ipsec %s : 'set psksecret' manquant" % k)
        if p1["type"] == "dynamic" and not (p1["ipv4-start-ip"] and p1["ipv4-end-ip"]):
            err("ipsec %s : pool nomades ipv4-start-ip / ipv4-end-ip manquant" % k)

    ssl = c.get("vpn ssl settings")
    if ssl["status"] == "enable" and not ssl["source-interface"]:
        err("vpn ssl settings : 'set source-interface' manquant")

    admins = c.items("system admin")
    if not any(a["accprofile"] == "super_admin" for _, a in admins):
        err("system admin : il faut au moins un compte super_admin")
    return errs


def _check_refs(c, path, key, spec, e, err, prefix=""):
    for fname, fs in spec["fields"].items():
        if fs.get("kind") == SC.T:
            for sk, se in e.get(fname, {}).items():
                _check_refs(c, path, key, fs, se, err, "%s %s " % (fname, sk))
            continue
        if fs.get("type") not in ("ref", "reflist"):
            continue
        v = e.get(fname)
        vals = v if isinstance(v, list) else ([v] if v else [])
        targets = [fs["target"]] + fs.get("extra", [])
        known = set(c.names(targets))
        if fs["target"] == "system interface":
            known |= set(c.keys("vpn wireguard")) | set(c.keys("vpn ipsec phase1-interface"))
            known |= {"any"}
            if "ssl.root" not in known:
                known.add("ssl.root")
        for x in vals:
            if x not in known:
                err("%s %s : %s%s '%s' n'existe pas" % (path, key, prefix, fname, x))


def assert_valid(c, **kw):
    errs = validate(c, **kw)
    if errs:
        raise ConfError("\n".join(errs))
