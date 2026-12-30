# -*- coding: utf-8 -*-
"""Controle de coherence d'une config complete, avant application."""

import ipaddress

from . import schema as SC
from .model import ConfError, dec, is_table, load_ports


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

    # gestion centrale
    cm = c.get("system central-management")
    if cm["status"] == "enable":
        if cm["port"] in (c.get("system global")["admin-sport"], c.get("system global")["admin-ssh-port"], 80):
            err("central-management : le port %d est deja pris" % cm["port"])
        if not cm["allow"]:
            for n, i in ifs.items():
                if i["role"] == "wan" and "central" in i["allowaccess"]:
                    err("central-management : ouvert sur le WAN %s sans 'set allow' (adresse de TL-Manager)" % n)
        else:
            for a in cm["allow"]:
                if a.split("/")[0] in ("0.0.0.0",):
                    err("central-management : 'set allow' trop large (%s)" % a)

    # snmp
    sn = c.get("system snmp")
    if sn["status"] == "enable":
        if sn["version"] == "v2c":
            comm = dec(sn["community"])
            if len(comm) < 16 or comm.lower() in ("public", "private"):
                err("snmp : communaute v2c de 16 caracteres minimum (ni public ni private)")
            if not sn["hosts"]:
                err("snmp : en v2c, 'set hosts' est obligatoire (managers autorises)")
        else:
            if not sn["user"]:
                err("snmp : aucun utilisateur v3 ('config user' dans 'config system snmp')")
            for n, u in sn["user"].items():
                if len(dec(u["auth-pwd"])) < 12:
                    err("snmp user %s : mot de passe d'authentification de 12 caracteres minimum" % n)
                if u["security-level"] == "auth-priv":
                    pw = dec(u["priv-pwd"])
                    if len(pw) < 12:
                        err("snmp user %s : mot de passe de chiffrement de 12 caracteres minimum" % n)
                    elif pw == dec(u["auth-pwd"]):
                        err("snmp user %s : les mots de passe d'authentification et de chiffrement doivent differer" % n)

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

    # VPN : algorithmes faibles, cles partagees, identites
    import re as _re
    weak = {"des", "3des", "md5", "sha1", "modp768", "modp1024", "modp1536", "blowfish", "cast128", "null", "aes128cbc"}

    def weak_tokens(props):
        return sorted({t for p in props for t in _re.split(r"[-_]", p.lower()) if t in weak})

    for k, p1 in c.items("vpn ipsec phase1-interface"):
        w_ = weak_tokens(p1["proposal"])
        if w_:
            err("ipsec %s : algorithmes trop faibles refuses dans proposal (%s)" % (k, " ".join(w_)))
        for pk, p2 in p1["phase2"].items():
            w_ = weak_tokens(p2["proposal"])
            if w_:
                err("ipsec %s phase2 %s : algorithmes trop faibles refuses (%s)" % (k, pk, " ".join(w_)))
        if p1["authmethod"] == "psk":
            if p1["type"] == "dynamic":
                err("ipsec %s : nomades avec cle partagee refuses (un utilisateur pourrait se faire passer pour "
                    "le routeur) : 'set authmethod eap' ou 'signature'" % k)
            if p1["psksecret"] and len(dec(p1["psksecret"])) < 20:
                err("ipsec %s : cle partagee trop courte (20 caracteres minimum)" % k)
        else:
            if not p1["local-id"]:
                err("ipsec %s : 'set local-id <nom DNS public du routeur>' obligatoire (il va dans le certificat)" % k)
        if p1["ike-version"] == "1" and p1["type"] == "dynamic":
            err("ipsec %s : IKEv1 refuse pour les nomades, utiliser IKEv2" % k)

    # comptes des VPN : mots de passe solides
    vpn_groups = set(ssl_groups := c.get("vpn ssl settings")["groups"]) if c.get("vpn ssl settings")["status"] == "enable" else set()
    for _, s_ in c.items("vpn openvpn server"):
        if s_["status"] == "enable" and s_["auth"] in ("user", "both"):
            vpn_groups |= set(s_["groups"])
    for _, p1 in c.items("vpn ipsec phase1-interface"):
        if p1["authmethod"] == "eap":
            vpn_groups |= set(p1["groups"])
    for g in sorted(vpn_groups):
        gr = c.get("user group", g)
        for u in (gr["member"] if gr else []):
            lu = c.get("user local", u)
            if lu and lu["type"] == "password" and len(dec(lu["passwd"])) < 12:
                err("user local %s : mot de passe VPN trop court (12 caracteres minimum)" % u)

    # WireGuard : un pair ne doit pas pouvoir capter le trafic d'un autre
    for k, w in c.items("vpn wireguard"):
        nets = []
        for pk, peer in w["peer"].items():
            for a in peer["allowed-ips"]:
                n = ipaddress.IPv4Network(a, strict=False)
                if n.prefixlen == 0 and len(w["peer"]) > 1:
                    err("vpn wireguard %s peer %s : 0.0.0.0/0 interdit quand le tunnel a plusieurs pairs" % (k, pk))
                for other, on in nets:
                    if other != pk and n.overlaps(on):
                        err("vpn wireguard %s : %s (%s) chevauche %s (%s)" % (k, a, pk, on, other))
                nets.append((pk, n))

    ssl = c.get("vpn ssl settings")
    if ssl["status"] == "enable" and not ssl["source-interface"]:
        err("vpn ssl settings : 'set source-interface' manquant")

    # protections, SD-WAN, VRRP, IPS
    import re
    for k, f in c.items("firewall threat-feed"):
        if f["type"] == "ip-list" and not re.match(r"https?://", f["url"]):
            err("firewall threat-feed %s : 'set url' (http:// ou https://) manquant" % k)
        if f["type"] == "country":
            if not f["country"]:
                err("firewall threat-feed %s : 'set country' manquant (ex. cn ru)" % k)
            for cc in f["country"]:
                if not re.fullmatch(r"[A-Za-z]{2}", cc):
                    err("firewall threat-feed %s : code pays invalide '%s' (2 lettres)" % (k, cc))
    df = c.get("system dns-filter")
    for u in df["blocklist"]:
        if not re.match(r"https?://", u):
            err("system dns-filter : blocklist '%s' doit commencer par http:// ou https://" % u)
    sd = c.get("system sdwan")
    if sd["status"] == "enable":
        if len(sd["member"]) < 2:
            err("system sdwan : il faut au moins deux membres (config member / edit <interface>)")
        for m in sd["member"]:
            if m not in ifs:
                err("system sdwan member %s : interface inconnue" % m)
            elif ifs[m]["role"] != "wan":
                err("system sdwan member %s : l'interface doit avoir 'set role wan'" % m)
    vrids = {}
    for k, v in c.items("system vrrp"):
        if not v["interface"]:
            err("system vrrp %s : 'set interface' manquant" % k)
        if not v["vrip"]:
            err("system vrrp %s : 'set vrip' manquant" % k)
        key = (v["interface"], v["vrid"])
        if key in vrids:
            err("system vrrp %s : vrid %d deja utilise par %s sur cette interface" % (k, v["vrid"], vrids[key]))
        vrids[key] = k
    ips = c.get("ips settings")
    if ips["status"] == "enable":
        if not ips["categories"]:
            err("ips settings : aucune categorie de regles")
        if not ips["interface"] and not any(i["role"] == "wan" for i in ifs.values()):
            err("ips settings : aucune interface WAN, preciser 'set interface'")

    # administration exposee sur Internet avec le mot de passe d'usine : refuse
    from .model import check_password
    exposed = [n for n, i in ifs.items() if i["role"] == "wan" and set(i["allowaccess"]) & {"http", "https", "ssh"}]
    if exposed:
        for n, a in c.items("system admin"):
            if a["password"] and check_password("admin", a["password"]):
                err("system admin %s : mot de passe d'usine interdit quand l'administration est ouverte sur le WAN (%s)"
                    % (n, " ".join(exposed)))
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
