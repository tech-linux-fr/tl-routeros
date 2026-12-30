# -*- coding: utf-8 -*-
"""
Schema de la configuration TL-RouterOS.

Toute la config tient dans un arbre JSON. Chaque chemin ("system interface",
"firewall policy"...) est soit un bloc de reglages (settings), soit une table
d'entrees que l'on cree avec "edit". Une table peut contenir des sous-tables
(config reserved-address dans un serveur DHCP, config peer dans un tunnel
WireGuard...). La CLI, l'interface web et le moteur lisent tous ce schema.

Types de champs :
  str      texte libre               int      entier (min/max)
  enum     valeur dans choices        bool     enable / disable
  ipmask   10.0.0.1/24 ou 10.0.0.1 255.255.255.0
  ip       adresse IPv4               net      reseau (10.0.0.0/24)
  list     liste de mots (set x a b)  ref      nom d'une entree d'une autre table
  reflist  liste de refs              secret   mot de passe (stocke chiffre/hache)
  table    sous-table
"""

S = "settings"
T = "table"


def F(type_, default=None, help="", **kw):
    d = {"type": type_, "default": default, "help": help}
    d.update(kw)
    return d


def ENUM(choices, default=None, help=""):
    return F("enum", default if default is not None else choices[0], help, choices=list(choices))


def BOOL(default="disable", help=""):
    return F("bool", default, help)


def REF(target, help="", default=None, extra=()):
    return F("ref", default, help, target=target, extra=list(extra))


def REFLIST(target, help="", extra=(), default=None):
    return F("reflist", default if default is not None else [], help, target=target, extra=list(extra))


# Interfaces (physiques, VLAN, agregats, ponts, boucle, tunnels)
IFACE_TARGETS = ["system interface", "system zone"]

# Services predefinis
BUILTIN_SERVICES = {
    "ALL": {"protocol": "IP"},
    "ALL_TCP": {"protocol": "TCP/UDP/SCTP", "tcp-portrange": ["1-65535"]},
    "ALL_UDP": {"protocol": "TCP/UDP/SCTP", "udp-portrange": ["1-65535"]},
    "ALL_ICMP": {"protocol": "ICMP"},
    "PING": {"protocol": "ICMP", "icmptype": 8},
    "HTTP": {"protocol": "TCP/UDP/SCTP", "tcp-portrange": ["80"]},
    "HTTPS": {"protocol": "TCP/UDP/SCTP", "tcp-portrange": ["443"]},
    "SSH": {"protocol": "TCP/UDP/SCTP", "tcp-portrange": ["22"]},
    "DNS": {"protocol": "TCP/UDP/SCTP", "tcp-portrange": ["53"], "udp-portrange": ["53"]},
    "NTP": {"protocol": "TCP/UDP/SCTP", "udp-portrange": ["123"]},
    "SMTP": {"protocol": "TCP/UDP/SCTP", "tcp-portrange": ["25"]},
    "SMTPS": {"protocol": "TCP/UDP/SCTP", "tcp-portrange": ["465", "587"]},
    "IMAPS": {"protocol": "TCP/UDP/SCTP", "tcp-portrange": ["993"]},
    "RDP": {"protocol": "TCP/UDP/SCTP", "tcp-portrange": ["3389"]},
    "SAMBA": {"protocol": "TCP/UDP/SCTP", "tcp-portrange": ["139", "445"]},
    "SNMP": {"protocol": "TCP/UDP/SCTP", "udp-portrange": ["161-162"]},
    "SYSLOG": {"protocol": "TCP/UDP/SCTP", "udp-portrange": ["514"]},
    "FTP": {"protocol": "TCP/UDP/SCTP", "tcp-portrange": ["21"]},
    "WIREGUARD": {"protocol": "TCP/UDP/SCTP", "udp-portrange": ["51820"]},
    "IKE": {"protocol": "TCP/UDP/SCTP", "udp-portrange": ["500", "4500"]},
    "OPENVPN": {"protocol": "TCP/UDP/SCTP", "udp-portrange": ["1194"]},
}
BUILTIN_ADDRESSES = {"all": {"type": "ipmask", "subnet": "0.0.0.0/0"}, "none": {"type": "ipmask", "subnet": "0.0.0.0/32"}}

ALLOWACCESS = ["ping", "https", "http", "ssh", "snmp", "dns", "dhcp", "ntp", "wireguard", "ike", "openvpn", "sslvpn", "central"]

DHCP_RESERVED = {
    "kind": T, "key": "id", "auto_id": True,
    "fields": {
        "mac": F("str", "", "adresse MAC (aa:bb:cc:dd:ee:ff)", check="mac"),
        "ip": F("ip", "", "adresse reservee"),
        "description": F("str", ""),
    },
}

SNMP_USER = {
    "kind": T, "key": "name", "keycheck": "word",
    "fields": {
        "security-level": ENUM(["auth-priv", "auth-no-priv"], help="auth-priv = authentification et chiffrement"),
        "auth-proto": ENUM(["sha256", "sha512"], help="hachage d'authentification"),
        "auth-pwd": F("secret", "", "mot de passe d'authentification (12 caracteres minimum)"),
        "priv-proto": ENUM(["aes"], help="chiffrement (AES-128 CFB)"),
        "priv-pwd": F("secret", "", "mot de passe de chiffrement (12 caracteres minimum)"),
    },
}

WG_PEER = {
    "kind": T, "key": "name",
    "fields": {
        "public-key": F("str", "", "cle publique du pair", check="wgkey"),
        "preshared-key": F("secret", "", "cle pre-partagee (facultatif)"),
        "endpoint": F("str", "", "adresse:port du pair (vide pour un client nomade)"),
        "allowed-ips": F("list", [], "reseaux joignables par ce pair (10.8.0.2/32 ...)", item="net"),
        "persistent-keepalive": F("int", 0, "secondes, 0 = desactive", min=0, max=65535),
        "comment": F("str", ""),
    },
}

IPSEC_PHASE2 = {
    "kind": T, "key": "name",
    "fields": {
        "src-subnet": F("net", "0.0.0.0/0", "reseau local"),
        "dst-subnet": F("net", "0.0.0.0/0", "reseau distant"),
        "proposal": F("list", ["aes256gcm16-ecp384", "aes256-sha256-modp2048"], "propositions ESP"),
        "pfs": BOOL("enable"),
        "keylifeseconds": F("int", 3600, "", min=120, max=172800),
    },
}

SCHEMA = {
    # ------------------------------------------------------------------ systeme
    "system global": {
        "kind": S,
        "fields": {
            "hostname": F("str", "TL-Router", "nom du routeur", check="hostname"),
            "alias": F("str", ""),
            "timezone": F("str", "Europe/Paris", "fuseau horaire (zoneinfo)"),
            "admin-sport": F("int", 443, "port HTTPS de l'administration", min=1, max=65535),
            "admin-ssh-port": F("int", 22, "port SSH", min=1, max=65535),
            "admintimeout": F("int", 15, "deconnexion apres N minutes d'inactivite", min=1, max=480),
            "admin-shell": BOOL("disable", "autoriser 'start-shell' (shell Alpine root) pour les super_admin, en SSH et console"),
            "admin-lockout-threshold": F("int", 5, "echecs avant blocage", min=1, max=20),
            "rollback-timeout": F("int", 300, "secondes avant retour arriere si une modif n'est pas confirmee (0 = jamais)", min=0, max=3600),
            "language": ENUM(["french", "english"]),
            "fastpath": BOOL("enable", "acceleration des flux etablis (flowtable nftables)"),
            "ipv6": BOOL("disable", "routage IPv6"),
        },
    },
    "system interface": {
        "kind": T, "key": "name", "keycheck": "ifname",
        "fields": {
            "type": ENUM(["physical", "vlan", "aggregate", "switch", "loopback", "tunnel"], help="physique, VLAN 802.1Q, agregat LACP, pont logiciel, boucle"),
            "alias": F("str", "", "nom affiche"),
            "role": ENUM(["lan", "wan", "dmz", "undefined"], "undefined"),
            "status": ENUM(["up", "down"]),
            "mode": ENUM(["static", "dhcp", "pppoe"], help="adressage"),
            "ip": F("ipmask", "0.0.0.0/0", "adresse IP et masque"),
            "secondaryip": F("list", [], "adresses secondaires (10.0.0.1/24 ...)", item="ipmask"),
            "allowaccess": F("list", [], "services d'administration ouverts sur l'interface", choices=ALLOWACCESS),
            "mtu": F("int", 1500, "", min=576, max=9216),
            "macaddr": F("str", "", "forcer une adresse MAC", check="mac0"),
            "description": F("str", ""),
            # vlan
            "interface": REF("system interface", "interface parente (VLAN)"),
            "vlanid": F("int", 0, "numero de VLAN", min=0, max=4094),
            # agregat / pont
            "member": REFLIST("system interface", "interfaces membres (agregat ou pont)"),
            "lacp-mode": ENUM(["active", "passive", "static"], help="active/passive = LACP 802.3ad, static = sans negociation"),
            "lacp-speed": ENUM(["slow", "fast"]),
            "algorithm": ENUM(["L3", "L4", "L2"], help="repartition du trafic dans l'agregat"),
            "stp": BOOL("disable", "spanning tree sur le pont"),
            # dhcp / pppoe client
            "defaultgw": BOOL("enable", "prendre la route par defaut recue (DHCP/PPPoE)"),
            "distance": F("int", 5, "distance de la route par defaut recue", min=1, max=255),
            "dns-server-override": BOOL("enable", "utiliser les DNS recus"),
            "username": F("str", "", "identifiant PPPoE"),
            "password": F("secret", "", "mot de passe PPPoE"),
            # relais dhcp
            "dhcp-relay-service": BOOL(),
            "dhcp-relay-ip": F("list", [], "serveurs DHCP vers lesquels relayer", item="ip"),
            # portail captif (module)
            "security-mode": ENUM(["none", "captive-portal"]),
            "security-groups": REFLIST("user group", "groupes autorises sur le portail"),
            "security-exempt": F("list", [], "adresses MAC ou IP dispensees du portail"),
            "security-timeout": F("int", 28800, "duree d'une connexion au portail (secondes)", min=300, max=604800),
            # surveillance
            "monitor-bandwidth": BOOL("enable"),
        },
    },
    "system zone": {
        "kind": T, "key": "name", "keycheck": "word",
        "fields": {
            "interface": REFLIST("system interface", "interfaces de la zone"),
            "intrazone": ENUM(["deny", "allow"], help="trafic entre interfaces de la zone"),
            "description": F("str", ""),
        },
    },
    "system dns": {
        "kind": S,
        "fields": {
            "primary": F("ip", "1.1.1.1"),
            "secondary": F("ip", "9.9.9.9"),
            "domain": F("str", "lan", "domaine local"),
            "cache-size": F("int", 1000, "", min=0, max=100000),
            "dnssec": BOOL(),
        },
    },
    "system dns-database": {
        "kind": T, "key": "name", "keycheck": "word",
        "fields": {
            "hostname": F("str", "", "nom (pc1.lan)"),
            "ip": F("ip", ""),
        },
    },
    "system dns-server": {
        "kind": T, "key": "name", "keycheck": "word", "help": "interfaces sur lesquelles le routeur repond en DNS",
        "fields": {
            "interface": REF("system interface"),
            "mode": ENUM(["recursive", "non-recursive"]),
        },
    },
    "system dhcp server": {
        "kind": T, "key": "id", "auto_id": True,
        "fields": {
            "status": ENUM(["enable", "disable"]),
            "interface": REF("system interface"),
            "start-ip": F("ip", ""),
            "end-ip": F("ip", ""),
            "netmask": F("ip", "", "masque (vide = celui de l'interface)"),
            "default-gateway": F("ip", "", "passerelle (vide = IP de l'interface)"),
            "dns-service": ENUM(["default", "specify", "local"], help="default = le routeur, specify = dns-server1/2"),
            "dns-server1": F("ip", ""),
            "dns-server2": F("ip", ""),
            "ntp-service": ENUM(["local", "specify", "default"]),
            "ntp-server1": F("ip", ""),
            "domain": F("str", ""),
            "lease-time": F("int", 86400, "secondes", min=300, max=8640000),
            "options": F("list", [], "options DHCP brutes, ex. 66,tftp.lan 150,10.0.0.5"),
            "reserved-address": DHCP_RESERVED,
        },
    },
    "system ddns": {
        "kind": T, "key": "id", "auto_id": True,
        "fields": {
            "ddns-server": ENUM(["cloudflare", "ovh", "duckdns", "noip", "dyndns", "custom"]),
            "ddns-domain": F("str", "", "nom a mettre a jour (routeur.exemple.fr)"),
            "ddns-zone": F("str", "", "zone (Cloudflare : nom de la zone)"),
            "ddns-username": F("str", ""),
            "ddns-password": F("secret", "", "mot de passe ou jeton API"),
            "ddns-url": F("str", "", "URL personnalisee ({ip} et {domain} remplaces)"),
            "monitor-interface": REF("system interface", "interface dont on publie l'IP"),
            "use-public-ip": BOOL("enable", "publier l'IP publique vue d'Internet (utile derriere une box)"),
            "update-interval": F("int", 300, "secondes", min=60, max=86400),
        },
    },
    "system ntp": {
        "kind": S,
        "fields": {
            "ntpsync": BOOL("enable"),
            "server": F("list", ["pool.ntp.org"], "serveurs NTP"),
            "server-mode": BOOL("disable", "servir l'heure aux interfaces"),
            "interface": REFLIST("system interface", "interfaces ou servir l'heure"),
        },
    },
    "system admin": {
        "kind": T, "key": "name", "keycheck": "word",
        "fields": {
            "accprofile": ENUM(["super_admin", "read_only"]),
            "password": F("secret", "", "mot de passe", hashed=True),
            "ssh-public-key1": F("str", "", "cle SSH publique"),
            "trusthost": F("list", [], "reseaux autorises a se connecter (vide = tous)", item="net"),
            "remote-auth": BOOL("disable", "authentifier par RADIUS/LDAP"),
        },
    },
    "system bypass": {
        "kind": S, "module": "bypass", "help": "relais de bypass des boitiers reseau reconnus (ex. IBASE IB831 / SG250E : port3 <-> port4)",
        "fields": {
            "mode": ENUM(["normal", "bypass"], help="normal = le routeur filtre ; bypass = les deux ports de la paire sont relies directement"),
            "watchdog": BOOL("disable", "chien de garde materiel : si le routeur se bloque, il redemarre (bypass pendant le redemarrage)"),
            "watchdog-timeout": F("int", 60, "secondes sans reponse avant redemarrage", min=10, max=255),
        },
    },
    "system central-management": {
        "kind": S, "help": "gestion par TL-Manager (port dedie, appairage par code, certificat client epingle)",
        "fields": {
            "status": BOOL("disable"),
            "port": F("int", 2507, "port HTTPS de la gestion centrale", min=1024, max=65535),
            "allow": F("list", [], "adresses ou reseaux de TL-Manager autorises (vide = tous)", item="net"),
            # anciens champs (1.2.1 et avant, sans effet) : gardes pour relire les configs existantes
            "type": ENUM(["none", "tl-manager"]),
            "server": F("str", "", "(ancien, sans effet)"),
            "token": F("secret", ""),
        },
    },
    "system snmp": {
        "kind": S,
        "fields": {
            "status": BOOL(),
            "version": ENUM(["v3", "v2c"], help="v3 = identifiant, authentification et chiffrement ; v2c = communaute en clair (deconseille)"),
            "user": SNMP_USER,
            "community": F("secret", "", "communaute SNMP v2c (16 caracteres minimum)"),
            "hosts": F("list", [], "managers autorises (obligatoire en v2c ; vide en v3 = tous)", item="net"),
            "contact": F("str", ""),
            "location": F("str", ""),
        },
    },
    "system link-monitor": {
        "kind": T, "key": "name", "keycheck": "word", "help": "surveillance d'un WAN pour la bascule",
        "fields": {
            "srcintf": REF("system interface", "interface surveillee"),
            "server": F("list", ["1.1.1.1", "9.9.9.9"], "cibles testees", item="ip"),
            "protocol": ENUM(["ping", "http", "dns"]),
            "interval": F("int", 5, "secondes", min=1, max=3600),
            "failtime": F("int", 3, "echecs avant de couper", min=1, max=100),
            "recoverytime": F("int", 5, "succes avant de retablir", min=1, max=100),
            "update-static-route": BOOL("enable", "retirer les routes de ce WAN quand il tombe"),
            "status": BOOL("enable"),
        },
    },
    "system sdwan": {
        "kind": S, "help": "repartition de charge entre plusieurs WAN (routes ECMP)",
        "fields": {
            "status": BOOL("disable"),
            "load-balance-mode": ENUM(["session", "source-dest-ip"],
                                      help="session = par connexion (ports compris), source-dest-ip = par couple d'adresses"),
            "member": {
                "kind": T, "key": "name", "keycheck": "ifname",
                "fields": {
                    "weight": F("int", 1, "poids du lien (1 Gb/s = 1, 2 Gb/s = 2 ...)", min=1, max=255),
                },
            },
        },
    },
    "system vrrp": {
        "kind": T, "key": "name", "keycheck": "word", "module": "vrrp",
        "help": "haute disponibilite : adresse virtuelle partagee entre deux routeurs",
        "fields": {
            "status": BOOL("enable"),
            "interface": REF("system interface"),
            "vrid": F("int", 1, "numero du groupe VRRP (identique sur les deux routeurs)", min=1, max=255),
            "vrip": F("list", [], "adresses virtuelles (192.168.1.1/24 ...)", item="ipmask"),
            "priority": F("int", 100, "le plus haut devient maitre", min=1, max=254),
            "preempt": BOOL("enable", "reprendre la main quand il revient"),
            "adv-interval": F("int", 1, "secondes entre deux annonces", min=1, max=255),
            "password": F("secret", "", "mot de passe des annonces (facultatif)"),
        },
    },
    "system dns-filter": {
        "kind": S, "help": "filtrage DNS par listes (publicites, malware, phishing)",
        "fields": {
            "status": BOOL("disable"),
            "blocklist": F("list", [], "URL de listes (format hosts, domaines ou adblock)"),
            "block-domain": F("list", [], "domaines bloques en plus (sous-domaines compris)"),
            "allow-domain": F("list", [], "domaines jamais bloques"),
            "max-domains": F("int", 300000, "plafond de domaines charges (memoire)", min=1000, max=5000000),
            "force-dns": BOOL("enable", "rediriger vers le routeur le DNS du LAN envoye a d'autres serveurs"),
            "block-dot": BOOL("disable", "bloquer le DNS chiffre DoT (port 853) depuis le LAN"),
            "refresh": F("int", 1440, "minutes entre deux telechargements", min=60, max=10080),
        },
    },
    "ips settings": {
        "kind": S, "module": "ips", "help": "detection / prevention d'intrusion (Suricata)",
        "fields": {
            "status": BOOL("disable"),
            "mode": ENUM(["monitor", "block"], help="monitor = alerte seulement (passif), block = coupe le trafic malveillant (en ligne)"),
            "interface": REFLIST("system interface", "interfaces analysees (vide = toutes les interfaces WAN)"),
            "rules-url": F("str", "https://rules.emergingthreats.net/open/suricata-7.0.3/emerging.rules.tar.gz",
                           "archive de regles (ET Open par defaut)"),
            "categories": F("list", ["exploit", "malware", "botcc", "compromised", "drop", "dshield", "ciarmy",
                                     "scan", "attack_response", "web_server", "dos", "coinminer", "phishing",
                                     "mobile_malware", "worm"],
                            "categories ET chargees (moins = moins de memoire)"),
            "fail-open": BOOL("enable", "laisser passer le trafic si Suricata ne repond plus (mode block)"),
            "memcap": F("int", 256, "memoire maximale de Suricata (Mo)", min=64, max=65536),
            "home-net": F("list", ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"], "reseaux internes", item="net"),
            "refresh": F("int", 1440, "minutes entre deux mises a jour des regles", min=60, max=10080),
        },
    },
    "system auto-backup": {
        "kind": S,
        "fields": {
            "status": BOOL(),
            "url": F("str", "", "scp://user@serveur/dossier"),
            "interval": F("int", 1440, "minutes", min=5, max=10080),
            "keep": F("int", 30, "versions gardees", min=1, max=1000),
        },
    },
    "user radius": {
        "kind": T, "key": "name", "keycheck": "word",
        "fields": {
            "server": F("str", ""),
            "secret": F("secret", ""),
            "auth-port": F("int", 1812, "", min=1, max=65535),
            "timeout": F("int", 5, "", min=1, max=60),
        },
    },
    "user ldap": {
        "kind": T, "key": "name", "keycheck": "word",
        "fields": {
            "server": F("str", ""),
            "port": F("int", 636, "", min=1, max=65535),
            "secure": ENUM(["ldaps", "starttls", "disable"]),
            "dn": F("str", "", "base de recherche (DC=exemple,DC=local)"),
            "cnid": F("str", "sAMAccountName"),
            "username": F("str", "", "compte de liaison"),
            "password": F("secret", ""),
            "group-filter": F("str", "", "DN du groupe autorise"),
        },
    },
    "log syslogd setting": {
        "kind": S,
        "fields": {
            "status": BOOL(),
            "server": F("str", ""),
            "port": F("int", 514, "", min=1, max=65535),
            "mode": ENUM(["udp", "tcp"]),
        },
    },
    # ------------------------------------------------------------------ routage
    "router static": {
        "kind": T, "key": "seq-num", "auto_id": True,
        "fields": {
            "status": BOOL("enable"),
            "dst": F("net", "0.0.0.0/0", "reseau de destination"),
            "gateway": F("ip", "", "passerelle"),
            "device": REF("system interface", "interface de sortie"),
            "distance": F("int", 10, "", min=1, max=255),
            "priority": F("int", 0, "", min=0, max=65535),
            "blackhole": BOOL(),
            "comment": F("str", ""),
        },
    },
    "router policy": {
        "kind": T, "key": "seq-num", "auto_id": True, "help": "routage selon la source (PBR)",
        "fields": {
            "status": BOOL("enable"),
            "input-device": REFLIST("system interface"),
            "src": F("list", [], "", item="net"),
            "dst": F("list", [], "", item="net"),
            "gateway": F("ip", ""),
            "output-device": REF("system interface"),
            "comment": F("str", ""),
        },
    },
    # ------------------------------------------------------------------ pare-feu
    "firewall address": {
        "kind": T, "key": "name", "keycheck": "word",
        "fields": {
            "type": ENUM(["ipmask", "iprange", "fqdn", "mac"]),
            "subnet": F("net", "0.0.0.0/0"),
            "start-ip": F("ip", ""),
            "end-ip": F("ip", ""),
            "fqdn": F("str", ""),
            "macaddr": F("list", [], "", check="mac"),
            "comment": F("str", ""),
        },
    },
    "firewall addrgrp": {
        "kind": T, "key": "name", "keycheck": "word",
        "fields": {
            "member": REFLIST("firewall address", extra=["firewall addrgrp"]),
            "comment": F("str", ""),
        },
    },
    "firewall service custom": {
        "kind": T, "key": "name", "keycheck": "word",
        "fields": {
            "protocol": ENUM(["TCP/UDP/SCTP", "ICMP", "IP"]),
            "tcp-portrange": F("list", [], "ports TCP (80 443 8000-8100)", item="portrange"),
            "udp-portrange": F("list", [], "ports UDP", item="portrange"),
            "icmptype": F("int", -1, "type ICMP (-1 = tous)", min=-1, max=255),
            "protocol-number": F("int", 0, "numero de protocole IP (0 = tous)", min=0, max=255),
            "comment": F("str", ""),
        },
    },
    "firewall service group": {
        "kind": T, "key": "name", "keycheck": "word",
        "fields": {
            "member": REFLIST("firewall service custom", extra=["firewall service group"]),
            "comment": F("str", ""),
        },
    },
    "firewall vip": {
        "kind": T, "key": "name", "keycheck": "word", "help": "NAT de destination / redirection de ports",
        "fields": {
            "extintf": REF("system interface", "interface externe", default="any"),
            "extip": F("str", "0.0.0.0", "IP externe (0.0.0.0 = IP de l'interface)"),
            "mappedip": F("str", "", "IP interne (ou plage a.b.c.d-a.b.c.e)"),
            "portforward": BOOL(),
            "protocol": ENUM(["tcp", "udp", "sctp"]),
            "extport": F("str", "", "port ou plage externe"),
            "mappedport": F("str", "", "port ou plage interne"),
            "comment": F("str", ""),
        },
    },
    "firewall ippool": {
        "kind": T, "key": "name", "keycheck": "word", "help": "plage d'IP publiques pour le NAT source",
        "fields": {
            "startip": F("ip", ""),
            "endip": F("ip", ""),
            "comment": F("str", ""),
        },
    },
    "firewall policy": {
        "kind": T, "key": "policyid", "auto_id": True, "ordered": True,
        "fields": {
            "name": F("str", ""),
            "status": BOOL("enable"),
            "srcintf": REFLIST("system interface", extra=["system zone"], default=[]),
            "dstintf": REFLIST("system interface", extra=["system zone"], default=[]),
            "srcaddr": REFLIST("firewall address", extra=["firewall addrgrp", "firewall vip"], default=[]),
            "dstaddr": REFLIST("firewall address", extra=["firewall addrgrp", "firewall vip"], default=[]),
            "service": REFLIST("firewall service custom", extra=["firewall service group"], default=[]),
            "action": ENUM(["deny", "accept"]),
            "nat": BOOL(),
            "ippool": BOOL(),
            "poolname": REFLIST("firewall ippool"),
            "groups": REFLIST("user group", "groupes (portail captif / VPN)"),
            "logtraffic": ENUM(["disable", "all"]),
            "schedule": F("str", "always", "always, ou plage horaire lun-ven 08:00-18:00"),
            "comments": F("str", ""),
        },
    },
    "firewall threat-feed": {
        "kind": T, "key": "name", "keycheck": "word",
        "help": "listes d'IP a bloquer (reputation, pays), rechargees automatiquement",
        "fields": {
            "status": BOOL("enable"),
            "type": ENUM(["ip-list", "country"], help="liste d'IP telechargee (url) ou pays (country)"),
            "url": F("str", "", "URL d'une liste d'adresses/reseaux, un par ligne (type ip-list)"),
            "country": F("list", [], "codes pays ISO a bloquer (cn ru kp ...) pour le type country"),
            "direction": ENUM(["inbound", "both", "outbound"],
                              help="inbound = bloquer ce qui arrive de ces IP, outbound = empecher le LAN de les joindre"),
            "interface": REFLIST("system interface", "interfaces concernees (vide = toutes les interfaces WAN)"),
            "refresh": F("int", 1440, "minutes entre deux telechargements", min=15, max=10080),
            "comment": F("str", ""),
        },
    },
    "firewall dos-policy": {
        "kind": S, "help": "protections legeres contre les attaques (aucun paquet ne quitte le noyau)",
        "fields": {
            "status": BOOL("enable"),
            "syn-rate": F("int", 200, "nouvelles connexions TCP par seconde et par IP venant du WAN (0 = sans limite)", min=0, max=1000000),
            "conn-limit": F("int", 500, "connexions simultanees par IP venant du WAN (0 = sans limite)", min=0, max=1000000),
            "icmp-rate": F("int", 20, "pings par seconde et par IP venant du WAN (0 = sans limite)", min=0, max=100000),
            "ssh-rate": F("int", 10, "connexions SSH par minute et par IP avant bannissement (0 = sans limite)", min=0, max=10000),
            "vpn-rate": F("int", 30, "connexions VPN SSL / OpenVPN TCP par minute et par IP avant bannissement (0 = sans limite)", min=0, max=10000),
            "portscan": BOOL("enable", "bannir une IP du WAN qui sonde les ports fermes du routeur"),
            "portscan-rate": F("int", 30, "sondes par minute avant bannissement", min=5, max=10000),
            "ban-time": F("int", 30, "duree d'un bannissement automatique (minutes)", min=1, max=10080),
            "martians": BOOL("enable", "refuser sur les WAN les sources impossibles (0/8, 127/8, multicast, 240/4)"),
            "exempt": F("list", [], "reseaux jamais limites ni bannis (10.0.0.0/8 ...)", item="net"),
        },
    },
    "firewall shaper": {
        "kind": T, "key": "name", "keycheck": "word", "help": "limitation de debit par interface",
        "fields": {
            "interface": REF("system interface"),
            "egress-kbps": F("int", 0, "debit sortant max (0 = illimite)", min=0, max=100000000),
            "ingress-kbps": F("int", 0, "debit entrant max (0 = illimite)", min=0, max=100000000),
        },
    },
    # ------------------------------------------------------------------ utilisateurs
    "user local": {
        "kind": T, "key": "name", "keycheck": "word",
        "fields": {
            "type": ENUM(["password", "radius", "ldap"]),
            "passwd": F("secret", "", "mot de passe (reversible : necessaire pour les VPN EAP/OpenVPN)"),
            "server": F("str", "", "serveur radius/ldap si type distant"),
            "status": BOOL("enable"),
            "email": F("str", ""),
        },
    },
    "user group": {
        "kind": T, "key": "name", "keycheck": "word",
        "fields": {
            "member": REFLIST("user local", extra=["user radius", "user ldap"]),
        },
    },
    # ------------------------------------------------------------------ VPN (modules)
    "vpn wireguard": {
        "kind": T, "key": "name", "keycheck": "ifname", "module": "wireguard",
        "fields": {
            "status": BOOL("enable"),
            "ip": F("ipmask", "0.0.0.0/0", "adresse du tunnel (10.8.0.1/24)"),
            "listen-port": F("int", 51820, "", min=1, max=65535),
            "private-key": F("secret", "", "genere automatiquement si vide"),
            "mtu": F("int", 1420, "", min=1280, max=9000),
            "dns": F("list", [], "DNS donnes aux clients (profils generes)", item="ip"),
            "endpoint": F("str", "", "adresse publique annoncee dans les profils clients"),
            "peer": WG_PEER,
        },
    },
    "vpn openvpn server": {
        "kind": T, "key": "name", "keycheck": "word", "module": "openvpn",
        "fields": {
            "status": BOOL("enable"),
            "proto": ENUM(["udp", "tcp"]),
            "port": F("int", 1194, "", min=1, max=65535),
            "tunnel-network": F("net", "10.9.0.0/24"),
            "push-route": F("list", [], "reseaux annonces aux clients", item="net"),
            "redirect-gateway": BOOL("disable", "tout le trafic client passe par le VPN"),
            "dns": F("list", [], "", item="ip"),
            "auth": ENUM(["certificate", "user", "both"],
                         help="certificate = certificat client, user = mot de passe, both = les deux (le plus sur)"),
            "groups": REFLIST("user group"),
            "cipher": ENUM(["AES-256-GCM", "CHACHA20-POLY1305", "AES-128-GCM"]),
            "endpoint": F("str", "", "adresse publique annoncee dans les profils clients (nom DNS ou IP)"),
            "max-clients": F("int", 100, "clients simultanes", min=1, max=10000),
            "idle-timeout": F("int", 0, "deconnexion apres N secondes sans trafic (0 = jamais)", min=0, max=86400),
        },
    },
    "vpn ssl settings": {
        "kind": S, "module": "openvpn",
        "help": "VPN SSL nomade : OpenVPN en TCP sur un port HTTPS, profil a telecharger sur le portail",
        "fields": {
            "status": BOOL(),
            "port": F("int", 10443, "", min=1, max=65535),
            "source-interface": REFLIST("system interface", "interfaces d'ecoute"),
            "tunnel-ip-pool": F("net", "10.212.134.0/24"),
            "split-tunneling": BOOL("enable"),
            "split-tunneling-routing-address": F("list", [], "reseaux internes annonces", item="net"),
            "dns-server1": F("ip", ""),
            "dns-server2": F("ip", ""),
            "groups": REFLIST("user group"),
            "idle-timeout": F("int", 300, "deconnexion apres N secondes sans trafic (0 = jamais)", min=0, max=86400),
            "auth": ENUM(["both", "user"], help="both = certificat personnel + mot de passe (conseille), user = mot de passe seul"),
            "endpoint": F("str", "", "adresse publique annoncee dans les profils (nom DNS ou IP)"),
            "max-clients": F("int", 100, "clients simultanes", min=1, max=10000),
        },
    },
    "vpn ipsec phase1-interface": {
        "kind": T, "key": "name", "keycheck": "ifname", "module": "ipsec",
        "fields": {
            "type": ENUM(["static", "dynamic"], help="static = site a site, dynamic = clients nomades"),
            "interface": REF("system interface", "interface WAN"),
            "ike-version": ENUM(["2", "1"]),
            "remote-gw": F("str", "", "adresse du pair"),
            "local-id": F("str", "", "identite du routeur : son nom DNS public (obligatoire pour eap et signature)"),
            "peerid": F("str", "", "identite attendue du pair"),
            "authmethod": ENUM(["psk", "signature", "eap"],
                               help="psk = cle partagee (site a site), signature = certificats, eap = identifiants des nomades"),
            "psksecret": F("secret", ""),
            "proposal": F("list", ["aes256gcm16-prfsha384-ecp384", "aes256-sha256-modp2048"], "propositions IKE"),
            "dpd": ENUM(["on-idle", "on-demand", "disable"]),
            "mobike": BOOL("enable", "garder le tunnel quand l'adresse du client change (nomades)"),
            "keylife": F("int", 86400, "", min=120, max=172800),
            "ipv4-start-ip": F("ip", "", "pool nomades : debut"),
            "ipv4-end-ip": F("ip", "", "pool nomades : fin"),
            "dns-server1": F("ip", ""),
            "groups": REFLIST("user group", "comptes EAP autorises"),
            "tunnel-ip": F("ipmask", "0.0.0.0/0", "IP sur l'interface tunnel (route-based)"),
            "phase2": IPSEC_PHASE2,
        },
    },
}

# ordre d'affichage de "show"
ORDER = list(SCHEMA.keys())

MODULES = {
    "wireguard": {"apk": ["wireguard-tools"], "desc": "VPN WireGuard"},
    "openvpn": {"apk": ["openvpn", "easy-rsa"], "desc": "OpenVPN et VPN SSL"},
    "ipsec": {"apk": ["strongswan"], "desc": "IPsec IKEv1/IKEv2 (strongSwan)"},
    "captive-portal": {"apk": [], "desc": "Portail captif"},
    "pppoe": {"apk": ["ppp-pppoe"], "desc": "Client PPPoE"},
    "snmp": {"apk": ["net-snmp"], "desc": "Agent SNMP"},
    "frr": {"apk": ["frr"], "desc": "Routage dynamique OSPF / BGP (FRRouting)"},
    "vrrp": {"apk": ["keepalived"], "desc": "Haute disponibilite VRRP (keepalived)"},
    "bypass": {"apk": [], "desc": "Relais de bypass et chien de garde (IBASE IB831 / SG250E)"},
    "ips": {"apk": ["suricata"], "desc": "IPS/IDS Suricata (1,5 Go de RAM minimum)", "min-ram-mb": 1536},
}


def spec(path):
    return SCHEMA.get(path)


def all_paths():
    return ORDER
