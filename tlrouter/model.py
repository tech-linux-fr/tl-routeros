# -*- coding: utf-8 -*-
"""Modele de configuration : lecture, ecriture, valeurs, controle de coherence."""

import base64
import copy
import ipaddress
import json
import os
import re
import hmac
import shutil
import subprocess

from . import schema as SC

ETC = os.environ.get("TLR_ETC", "/etc/tlrouter")
RUN = os.environ.get("TLR_RUN", "/run/tlrouter")
CONFIG = os.path.join(ETC, "config.json")
PORTS = os.path.join(ETC, "ports.json")


class ConfError(Exception):
    pass


# ---------------------------------------------------------------- valeurs

def _ip(text):
    try:
        return str(ipaddress.IPv4Address(text))
    except ValueError:
        raise ConfError("adresse IP invalide : %s" % text)


def _ipmask(tokens):
    """['10.0.0.1/24'] ou ['10.0.0.1', '255.255.255.0'] -> '10.0.0.1/24'"""
    if len(tokens) == 2:
        text = "%s/%s" % (tokens[0], tokens[1])
    elif len(tokens) == 1:
        text = tokens[0]
        if "/" not in text:
            text += "/32"
    else:
        raise ConfError("attendu : IP/masque ou IP MASQUE")
    try:
        iface = ipaddress.IPv4Interface(text)
    except ValueError:
        raise ConfError("adresse/masque invalide : %s" % " ".join(tokens))
    return "%s/%d" % (iface.ip, iface.network.prefixlen)


def _net(tokens):
    if len(tokens) == 2:
        text = "%s/%s" % (tokens[0], tokens[1])
    elif len(tokens) == 1:
        text = tokens[0] if "/" in tokens[0] else tokens[0] + "/32"
    else:
        raise ConfError("attendu : reseau/masque")
    try:
        return str(ipaddress.IPv4Network(text, strict=False))
    except ValueError:
        raise ConfError("reseau invalide : %s" % " ".join(tokens))


def _portrange(t):
    m = re.fullmatch(r"(\d+)(?:-(\d+))?(?::(\d+)(?:-(\d+))?)?", t)
    if not m:
        raise ConfError("plage de ports invalide : %s" % t)
    for g in m.groups():
        if g is not None and not 0 < int(g) < 65536:
            raise ConfError("port hors plage : %s" % t)
    return t


CHECKS = {
    "hostname": (r"[A-Za-z0-9][A-Za-z0-9-]{0,62}", "lettres, chiffres et tirets"),
    "ifname": (r"[A-Za-z][A-Za-z0-9_.-]{0,14}", "15 caracteres max : lettres, chiffres, . _ -"),
    "word": (r"[A-Za-z0-9_.@:+-][A-Za-z0-9 _.@:+/-]{0,62}", "64 caracteres max"),
    "mac": (r"([0-9a-f]{2}:){5}[0-9a-f]{2}", "aa:bb:cc:dd:ee:ff"),
    "mac0": (r"(([0-9a-f]{2}:){5}[0-9a-f]{2})?", "aa:bb:cc:dd:ee:ff"),
    "wgkey": (r"[A-Za-z0-9+/]{42}[AEIMQUYcgkosw480]=", "cle WireGuard en base64"),
}


def check_word(kind, value):
    rx, hint = CHECKS[kind]
    if not re.fullmatch(rx, value):
        raise ConfError("valeur invalide '%s' (%s)" % (value, hint))
    return value


def hash_password(plain):
    """Empreinte SHA-512 crypt ($6$), utilisable aussi par chpasswd -e."""
    for cmd in (["openssl", "passwd", "-6", "-stdin"], ["mkpasswd", "-m", "sha512", "-s"]):
        if shutil.which(cmd[0]):
            r = subprocess.run(cmd, input=plain + "\n", capture_output=True, text=True)
            if r.returncode == 0 and r.stdout.startswith("$6$"):
                return r.stdout.strip()
    raise ConfError("impossible de hacher le mot de passe (openssl absent)")


def check_password(plain, hashed):
    if not hashed:
        return plain == ""
    if not hashed.startswith("$6$"):
        return False
    salt = hashed.split("$")[2]
    r = subprocess.run(["openssl", "passwd", "-6", "-salt", salt, "-stdin"], input=plain + "\n",
                       capture_output=True, text=True)
    return r.returncode == 0 and hmac.compare_digest(r.stdout.strip(), hashed)


def enc(plain):
    return "ENC " + base64.b64encode(plain.encode()).decode() if plain else ""


def dec(value):
    if isinstance(value, str) and value.startswith("ENC "):
        try:
            return base64.b64decode(value[4:]).decode()
        except Exception:
            return ""
    return value or ""


def parse_value(fs, tokens, name="valeur"):
    t = fs["type"]
    if t in ("list", "reflist"):
        out = []
        for tok in tokens:
            if "choices" in fs and tok not in fs["choices"]:
                raise ConfError("%s : '%s' inconnu (%s)" % (name, tok, " ".join(fs["choices"])))
            item = fs.get("item")
            if item == "ip":
                tok = _ip(tok)
            elif item == "net":
                tok = _net([tok])
            elif item == "ipmask":
                tok = _ipmask([tok])
            elif item == "portrange":
                tok = _portrange(tok)
            if fs.get("check"):
                tok = check_word(fs["check"], tok.lower())
            if tok not in out:
                out.append(tok)
        return out
    if t == "ipmask":
        return _ipmask(tokens)
    if t == "net":
        return _net(tokens)
    if not tokens:
        raise ConfError("%s : valeur manquante" % name)
    if t == "str" or t == "ref":
        v = " ".join(tokens)
        if fs.get("check"):
            v = check_word(fs["check"], v.lower() if fs["check"].startswith("mac") else v)
        return v
    if t == "secret":
        v = " ".join(tokens)
        if v.startswith("ENC ") or v.startswith("$6$"):
            return v
        if fs.get("hashed"):
            return hash_password(v) if v else ""
        return enc(v)
    if len(tokens) != 1:
        raise ConfError("%s : une seule valeur attendue" % name)
    v = tokens[0]
    if t == "int":
        try:
            n = int(v)
        except ValueError:
            raise ConfError("%s : entier attendu" % name)
        if n < fs.get("min", -2 ** 31) or n > fs.get("max", 2 ** 31):
            raise ConfError("%s : entre %s et %s" % (name, fs.get("min"), fs.get("max")))
        return n
    if t == "ip":
        return _ip(v) if v else ""
    if t == "bool":
        if v not in ("enable", "disable"):
            raise ConfError("%s : enable ou disable" % name)
        return v
    if t == "enum":
        if v not in fs["choices"]:
            matches = [c for c in fs["choices"] if c.startswith(v)]
            if len(matches) != 1:
                raise ConfError("%s : choisir parmi %s" % (name, " ".join(fs["choices"])))
            v = matches[0]
        return v
    if t == "secret":
        if v.startswith("ENC ") or v.startswith("$6$"):
            return v
        if fs.get("hashed"):
            return hash_password(v) if v else ""
        return enc(v)
    raise ConfError("type inconnu %s" % t)


def fmt_value(fs, v):
    """valeur -> texte pour show"""
    t = fs["type"]
    if t in ("list", "reflist"):
        return " ".join(quote(x) for x in v)
    if t == "secret":
        return v if v else '""'
    if isinstance(v, int):
        return str(v)
    if t == "ipmask" and v:
        i = ipaddress.IPv4Interface(v)
        return "%s %s" % (i.ip, i.network.netmask)
    if t == "net" and v:
        n = ipaddress.IPv4Network(v)
        return "%s %s" % (n.network_address, n.netmask)
    return quote(v)


def quote(s):
    s = str(s)
    if s == "" or re.search(r"[\s\"']", s):
        return '"%s"' % s.replace("\\", "\\\\").replace('"', '\\"')
    return s


# ---------------------------------------------------------------- acces

def is_table(spec):
    return spec.get("kind") == SC.T


def defaults_of(spec):
    return {k: copy.deepcopy(f["default"]) for k, f in spec["fields"].items() if f.get("type") != "table" and "kind" not in f}


def subtables(spec):
    return {k: f for k, f in spec["fields"].items() if f.get("kind") == SC.T}


def full_entry(spec, entry):
    """entree creuse -> entree complete (valeurs par defaut ajoutees)"""
    out = defaults_of(spec)
    for k, v in entry.items():
        if k in subtables(spec):
            continue
        out[k] = v
    for k, sub in subtables(spec).items():
        out[k] = {kk: full_entry(sub, vv) for kk, vv in entry.get(k, {}).items()}
    return out


class Config:
    """Arbre de config. data[path] = dict (settings) ou dict cle->entree (table).
    Les entrees ne gardent que les valeurs differentes du defaut."""

    def __init__(self, data=None):
        self.data = data or {}

    def copy(self):
        return Config(copy.deepcopy(self.data))

    # -- tables
    def table(self, path):
        return self.data.setdefault(path, {})

    def settings(self, path):
        return self.data.setdefault(path, {})

    def get(self, path, key=None):
        """entree complete (avec defauts)"""
        spec = SC.SCHEMA[path]
        if is_table(spec):
            e = self.data.get(path, {}).get(str(key))
            return None if e is None else full_entry(spec, e)
        return full_entry(spec, self.data.get(path, {}))

    def items(self, path):
        spec = SC.SCHEMA[path]
        return [(k, full_entry(spec, e)) for k, e in self.data.get(path, {}).items()]

    def keys(self, path):
        return list(self.data.get(path, {}).keys())

    def names(self, paths):
        out = []
        for p in paths:
            if p == "firewall service custom":
                out += list(SC.BUILTIN_SERVICES)
            if p == "firewall address":
                out += list(SC.BUILTIN_ADDRESSES)
            out += self.keys(p)
        return out

    def normalize(self):
        """retire les valeurs par defaut et les blocs vides (forme canonique)"""
        def strip(spec, e):
            out = {}
            for k, v in e.items():
                fs = spec["fields"].get(k)
                if fs is None:
                    continue
                if fs.get("kind") == SC.T:
                    sub = {kk: strip(fs, vv) for kk, vv in v.items()}
                    if sub:
                        out[k] = sub
                elif v != fs["default"]:
                    out[k] = v
            return out
        data = {}
        for path in SC.ORDER:
            if path not in self.data:
                continue
            spec = SC.SCHEMA[path]
            if is_table(spec):
                t = {k: strip(spec, e) for k, e in self.data[path].items()}
            else:
                t = strip(spec, self.data[path])
            if t:
                data[path] = t
        self.data = data
        return self

    def to_json(self):
        return json.dumps({"tlrouter": 1, "config": self.data}, indent=1, ensure_ascii=False, sort_keys=False)

    @classmethod
    def from_json(cls, text):
        d = json.loads(text)
        if "config" not in d:
            raise ConfError("fichier de config TL-RouterOS invalide")
        conf = d["config"]
        sn = conf.get("system snmp") if isinstance(conf, dict) else None
        if isinstance(sn, dict) and sn.get("community") and "version" not in sn:
            sn["version"] = "v2c"       # 1.2.1 et avant : SNMP v2c seulement
        return cls(conf)

    @classmethod
    def load(cls, path=CONFIG):
        with open(path) as f:
            return cls.from_json(f.read())

    def save(self, path=CONFIG):
        self.normalize()
        os.makedirs(os.path.dirname(path), exist_ok=True)
        tmp = path + ".tmp"
        with open(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f:
            f.write(self.to_json())
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)

    # -- usages (pour refuser la suppression d'un objet utilise)
    def used_by(self, path, key):
        out = []
        for p, spec in SC.SCHEMA.items():
            entries = self.items(p) if is_table(spec) else [("", self.get(p))]
            for k, e in entries:
                for fname, fs in spec["fields"].items():
                    if fs.get("type") not in ("ref", "reflist"):
                        continue
                    targets = [fs["target"]] + fs.get("extra", [])
                    if path not in targets:
                        continue
                    v = e.get(fname)
                    if v == key or (isinstance(v, list) and key in v):
                        out.append("%s %s (%s)" % (p, k, fname))
        return out


# ---------------------------------------------------------------- ports physiques

def load_ports():
    """{'port1': {'mac': ..., 'driver': ...}}, figee a l'installation"""
    try:
        with open(PORTS) as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def discover_nics():
    """cartes Ethernet physiques presentes (nom noyau, mac, pilote, pci)"""
    out = []
    base = "/sys/class/net"
    for name in sorted(os.listdir(base)) if os.path.isdir(base) else []:
        p = os.path.join(base, name)
        if not os.path.exists(os.path.join(p, "device")):
            continue
        if os.path.exists(os.path.join(p, "wireless")):
            continue
        try:
            with open(os.path.join(p, "address")) as f:
                mac = f.read().strip()
            drv = os.path.basename(os.readlink(os.path.join(p, "device", "driver")))
            bus = os.path.basename(os.readlink(os.path.join(p, "device")))
        except OSError:
            mac, drv, bus = "", "", ""
        out.append({"kernel": name, "mac": mac, "driver": drv, "bus": bus})
    # ordre stable : position sur le bus PCI
    out.sort(key=lambda n: (n["bus"], n["kernel"]))
    return out


# ---------------------------------------------------------------- usine

def factory(ports=None):
    """Config d'usine : port1 = WAN en DHCP, port2 = LAN 10.20.0.1/24 avec DHCP,
    une politique LAN -> WAN avec NAT. Une seule carte : port1 en LAN."""
    ports = sorted(ports if ports is not None else load_ports().keys(), key=lambda s: int(re.sub(r"\D", "", s) or 0))
    c = Config()
    c.settings("system global")
    ifs = c.table("system interface")
    for p in ports:
        ifs[p] = {"type": "physical", "status": "down"}
    c.table("system admin")["admin"] = {"accprofile": "super_admin", "password": hash_password("admin")}
    lan_ip = "10.20.0.1/24"
    if len(ports) >= 2:
        ifs[ports[0]] = {"type": "physical", "role": "wan", "mode": "dhcp", "allowaccess": ["ping"], "alias": "WAN"}
        ifs[ports[1]] = {"type": "physical", "role": "lan", "ip": lan_ip,
                         "allowaccess": ["ping", "https", "ssh", "dns", "dhcp"], "alias": "LAN"}
        c.table("system dhcp server")["1"] = {"interface": ports[1], "start-ip": "10.20.0.100", "end-ip": "10.20.0.200"}
        c.table("system dns-server")[ports[1]] = {"interface": ports[1]}
        c.table("firewall policy")["1"] = {
            "name": "LAN vers Internet", "srcintf": [ports[1]], "dstintf": [ports[0]],
            "srcaddr": ["all"], "dstaddr": ["all"], "service": ["ALL"], "action": "accept", "nat": "enable"}
    elif ports:
        ifs[ports[0]] = {"type": "physical", "role": "lan", "mode": "static", "ip": lan_ip,
                         "allowaccess": ["ping", "https", "ssh"]}
    return c.normalize()


def follow_subnet(old, new):
    """Quand l'IP d'une interface change de reseau, deplace les adresses du serveur DHCP
    (plage, passerelle, reservations) qui etaient dans l'ancien reseau vers le nouveau,
    au meme rang. Sinon, changer l'IP du LAN serait refuse tant que la plage n'est pas
    corrigee... ce qu'on ne peut pas faire avant, puisqu'elle serait hors reseau.
    Retourne la liste des changements (texte)."""
    notes = []
    oifs = old.table("system interface")
    for name, i in new.table("system interface").items():
        o = oifs.get(name)
        if not o or o.get("ip") in (None, "", "0.0.0.0/0") or not i.get("ip") or i["ip"] == "0.0.0.0/0":
            continue
        try:
            on = ipaddress.IPv4Interface(o["ip"]).network
            nn = ipaddress.IPv4Interface(i["ip"]).network
        except ValueError:
            continue
        if on == nn:
            continue

        def move(a):
            if not a:
                return a
            x = ipaddress.IPv4Address(a)
            if x not in on:
                return a
            off = int(x) - int(on.network_address)
            if off >= nn.num_addresses - 1:
                off = nn.num_addresses - 2
            return str(nn.network_address + max(off, 1))

        for k, d in new.table("system dhcp server").items():
            if d.get("interface") != name:
                continue
            for f in ("start-ip", "end-ip", "default-gateway"):
                if d.get(f):
                    v = move(d[f])
                    if v != d[f]:
                        notes.append("dhcp server %s : %s %s -> %s" % (k, f, d[f], v))
                        d[f] = v
            for r in (d.get("reserved-address") or {}).values():
                if r.get("ip"):
                    v = move(r["ip"])
                    if v != r["ip"]:
                        notes.append("dhcp server %s : reservation %s -> %s" % (k, r["ip"], v))
                        r["ip"] = v
    return notes
