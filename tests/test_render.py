#!/usr/bin/env python3
"""
Tests sans reseau : une config complete (zones, VIP, horaires, fqdn, portail
captif, WireGuard, OpenVPN, VPN SSL, IPsec, PBR) doit etre valide, et le jeu
de regles nftables genere doit etre accepte par "nft -c".

  sudo python3 tests/test_render.py
"""
import os
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
T = tempfile.mkdtemp(prefix="tlr-render.")
os.environ.update(TLR_ETC=T, TLR_RUN=T, TLR_MODULES="wireguard,openvpn,ipsec,captive-portal,pppoe,vrrp,ips", TLR_CACHE=T)
with open(os.path.join(T, "ports.json"), "w") as f:
    f.write('{"port1":{},"port2":{},"port3":{},"port4":{},"port5":{}}')

from tlrouter import cli, render as R  # noqa: E402
from tlrouter.check import validate  # noqa: E402
from tlrouter.model import factory  # noqa: E402

SCRIPT = """
config system dhcp server
    delete 1
end
config system dns-server
    delete port2
end
config system interface
    edit port1
        set mode dhcp
        set role wan
    next
    edit port2
        set mode pppoe
        set role wan
        set allowaccess ping
        set username fti/abc
        set password secret
    next
    edit port3
        set type physical
        set status up
    next
    edit port4
        set status up
    next
    edit port5
        set status up
    next
    edit lag1
        set type aggregate
        set member port4 port5
        set ip 10.20.0.1/24
    next
    edit vl20
        set type vlan
        set interface port3
        set vlanid 20
        set ip 10.30.0.1/24
        set allowaccess ping
    next
    edit guest
        set type vlan
        set interface port3
        set vlanid 99
        set ip 10.99.0.1/24
        set security-mode captive-portal
        set security-exempt 02:00:00:00:00:99
    next
end
config system zone
    edit interne
        set interface vl20 lag1
        set intrazone allow
    next
end
config firewall address
    edit maj
        set type fqdn
        set fqdn deb.tech-linux.fr
    next
    edit plage
        set type iprange
        set start-ip 10.30.0.10
        set end-ip 10.30.0.20
    next
end
config firewall service custom
    edit web-alt
        set tcp-portrange 8080-8090 8443
        set udp-portrange 4433
    next
end
config firewall service group
    edit web
        set member HTTP HTTPS web-alt
    next
end
config firewall vip
    edit nas
        set extintf port1
        set mappedip 10.20.0.5
        set portforward enable
        set extport 2222
        set mappedport 22
    next
end
config firewall ippool
    edit pub
        set startip 203.0.113.10
        set endip 203.0.113.12
    next
end
config firewall policy
    edit 0
        set srcintf interne
        set dstintf port1 port2
        set srcaddr all
        set dstaddr all
        set service ALL
        set action accept
        set nat enable
    next
    edit 0
        set srcintf guest
        set dstintf port1
        set srcaddr all
        set dstaddr all
        set service web DNS
        set action accept
        set nat enable
        set ippool enable
        set poolname pub
        set schedule "lun-ven 08:00-18:00"
        set logtraffic all
    next
    edit 0
        set srcintf port1
        set dstintf interne
        set srcaddr all
        set dstaddr nas
        set service SSH
        set action accept
    next
    edit 0
        set srcintf interne
        set dstintf port1
        set srcaddr plage
        set dstaddr maj
        set service HTTPS
        set action deny
    next
end
config router static
    edit 0
        set dst 172.16.0.0/16
        set gateway 10.20.0.254
        set device lag1
    next
end
config router policy
    edit 0
        set input-device vl20
        set src 10.30.0.0/24
        set output-device port2
    next
end
config system link-monitor
    edit wan1
        set srcintf port1
    next
end
config user local
    edit alice
        set passwd motdepasse-solide-2026
    next
end
config user group
    edit nomades
        set member alice
    next
end
config vpn wireguard
    edit wg0
        set ip 10.8.0.1/24
        config peer
            edit site2
                set public-key xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=
                set endpoint 198.51.100.7:51820
                set allowed-ips 10.8.0.2/32 192.168.50.0/24
            next
        end
    next
end
config vpn openvpn server
    edit bureau
        set push-route 10.20.0.0/24
        set auth user
        set groups nomades
    next
end
config vpn ssl settings
    set status enable
    set source-interface port1
    set groups nomades
    set split-tunneling-routing-address 10.20.0.0/24
end
config vpn ipsec phase1-interface
    edit siege
        set interface port1
        set remote-gw 198.51.100.20
        set psksecret "cle partagee longue du siege"
        config phase2
            edit lan
                set src-subnet 10.20.0.0/24
                set dst-subnet 10.200.0.0/16
            next
        end
    next
    edit nomade
        set type dynamic
        set interface port1
        set authmethod eap
        set local-id vpn.exemple.fr
        set ipv4-start-ip 10.66.0.10
        set ipv4-end-ip 10.66.0.50
        set groups nomades
    next
end
config system ddns
    edit 0
        set ddns-server duckdns
        set ddns-domain tlr.duckdns.org
        set ddns-password jeton
    next
end
config firewall threat-feed
    edit spamhaus
        set url https://www.spamhaus.org/drop/drop.txt
        set direction both
    next
    edit pays
        set type country
        set country cn kp
    next
end
config firewall dos-policy
    set exempt 198.51.100.0/24
end
config system dns-server
    edit vl20
        set interface vl20
    next
end
config system dns-filter
    set status enable
    set blocklist https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts
    set allow-domain ok.pub.example
    set block-dot enable
end
config system sdwan
    set status enable
    config member
        edit port1
        next
        edit port2
            set weight 2
        next
    end
end
config system vrrp
    edit lan20
        set interface vl20
        set vrid 20
        set vrip 10.30.0.254/24
        set priority 150
        set password secretvr
    next
end
config ips settings
    set status enable
    set mode block
end"""

fails = 0


def check(name, cond):
    global fails
    print("  %s  %s" % ("OK" if cond else "KO", name))
    if not cond:
        fails += 1


# la CLI travaille sur une config en memoire (pas d'application)
from tlrouter import txn  # noqa: E402
c = factory()
s = cli.Session(out=lambda *a: None)
s.cfg = c
applied = []
txn.commit = lambda cfg, remote=None, out=print: applied.append(1) or "saved"
errs = []
for n, line in enumerate(SCRIPT.strip().splitlines(), 1):
    try:
        s.run_line(line)
    except Exception as e:
        errs.append("ligne %d (%s) : %s" % (n, line.strip(), e))
check("script CLI sans erreur %s" % errs, not errs)
c = s.cfg
v = validate(c)
check("config complete valide %s" % v, not v)

st = {"lease": {"port1": {"ip": "203.0.113.50", "prefix": 24, "router": "203.0.113.1", "dns": ["203.0.113.1"]}},
      "linkmon": {}}
nft = R.nft_ruleset(c, st, fastpath=False)
# noyau sans nft_queue (conteneur) : la syntaxe est controlee, l'existence du module non
nq = subprocess.run(["sh", "-c", "modprobe nft_queue 2>/dev/null || grep -q nft_queue /proc/modules"]).returncode == 0
open(os.path.join(T, "r.nft"), "w").write(nft if nq else nft.replace(" queue num 0 bypass", " counter"))
r = subprocess.run(["ip", "netns", "exec", "tlrcheck", "nft", "-c", "-f", os.path.join(T, "r.nft")],
                   capture_output=True, text=True) if subprocess.run(
    ["ip", "netns", "add", "tlrcheck"], capture_output=True).returncode == 0 else None
if r is None:
    r = subprocess.run(["nft", "-c", "-f", os.path.join(T, "r.nft")], capture_output=True, text=True)
subprocess.run(["ip", "netns", "del", "tlrcheck"], capture_output=True)
check("nft -c accepte le jeu de regles" + ("" if r.returncode == 0 else " :\n" + r.stderr), r.returncode == 0)
check("NAT avec pool", "snat ip to 203.0.113.10-203.0.113.12" in nft)
check("horaire", 'meta day { "Monday", "Tuesday", "Wednesday", "Thursday", "Friday" } meta hour "08:00"-"18:00"' in nft)
check("portail captif : redirection HTTP", "dnat ip to 10.99.0.1:8008" in nft)
check("PPPoE : peripherique ppp-port2", '"ppp-port2"' in nft)
check("zone developpee", 'iifname { "vl20", "lag1" }' in nft)
check("fqdn en set", "@fqdn_maj" in nft)
check("VIP ssh", "tcp dport 2222 dnat ip to 10.20.0.5:22" in nft)
check("IPsec ouvert sur le WAN", 'iifname "port1" udp dport { 500, 4500 } accept' in nft)

dm = R.dnsmasq_conf(c, st)
check("dnsmasq : DNS du FAI", "server=203.0.113.1" in dm)

routes = R.wanted_routes(c, st)
check("route par defaut DHCP", any(x["dst"] == "0.0.0.0/0" and x["via"] == "203.0.113.1" and x["table"] == "main" for x in routes))
check("route statique", any(x["dst"] == "172.16.0.0/16" for x in routes))
check("route WireGuard", any(x["dst"] == "192.168.50.0/24" and x["dev"] == "wg0" for x in routes))
check("route IPsec", any(x["dst"] == "10.200.0.0/16" and x["dev"] == "siege" for x in routes))
check("table de retour WAN", any(x.get("rule_from") == "203.0.113.50" for x in routes))
st["linkmon"] = {"wan1": {"state": "down"}}
routes2 = R.wanted_routes(c, st)
check("bascule : plus de route par port1 quand le lien tombe",
      not any(x.get("dev") == "port1" and x["table"] == "main" for x in routes2))

sw = R.swanctl_conf(c, st)
check("swanctl : site a site", "remote_addrs = 198.51.100.20" in sw and "if_id_in = 101" in sw)
check("swanctl : nomades EAP", "eap-mschapv2" in sw and 'secret = "motdepasse-solide-2026"' in sw and "addrs = 10.66.0.10-10.66.0.50" in sw)
ov = R.openvpn_conf(c, "ssl", R.ssl_as_openvpn(c), "ssl.root", "/pki")
check("VPN SSL : OpenVPN TCP", "proto tcp-server" in ov and "port 10443" in ov)
wg = R.wireguard_conf(c, "wg0", c.get("vpn wireguard", "wg0"), "PRIV")
check("WireGuard : pair", "Endpoint = 198.51.100.7:51820" in wg)


# ---- protections, SD-WAN, VRRP, IPS
check("listes : set intervalle", "set tf_spamhaus { type ipv4_addr; flags interval; auto-merge; }" in nft)
check("listes : entrant sur les WAN", 'iifname { "port1", "ppp-port2" } ip saddr @tf_spamhaus counter drop' in nft)
check("listes : sortant", 'oifname { "port1", "ppp-port2" } ip daddr @tf_spamhaus counter reject' in nft)
check("pays : entrant seulement", "@tf_pays" in nft and "ip daddr @tf_pays" not in nft)
check("anti-DoS : syn flood", "limit rate over 200/second" in nft)
check("anti-DoS : exemption", "ip saddr 198.51.100.0/24 return" in nft)
check("anti force brute SSH", "update @dos_ssh" in nft and "add @dos_ban" in nft)
check("balayage de ports", "update @dos_meter" in nft)
check("DNS force", "th dport 53 fib daddr type != local redirect to :53" in nft)
check("DoT bloque", "tcp dport 853 counter reject with tcp reset" in nft)
check("IPS en ligne : nfqueue", "queue num 0 bypass" in nft)
check("IPS en ligne : pas de flowtable", "flowtable" not in R.nft_ruleset(c, st, fastpath=True))
check("VRRP accepte", "ip protocol vrrp accept" in nft)
check("dnsmasq : filtrage DNS", "conf-file=" in dm)
st2 = {"lease": {"port1": {"ip": "203.0.113.50", "prefix": 24, "router": "203.0.113.1"},
                 "port2": {"ip": "198.51.100.9"}}, "linkmon": {}}
ec = [x for x in R.wanted_routes(c, st2) if x.get("nexthops")]
check("SD-WAN : une route ECMP a deux sauts", len(ec) == 1 and len(ec[0]["nexthops"]) == 2
      and {n["weight"] for n in ec[0]["nexthops"]} == {1, 2})
from tlrouter import apply as A  # noqa: E402
cmd = A._route_cmd(ec[0]) if ec else []
check("SD-WAN : commande ip route", "nexthop" in cmd and cmd.index("metric") < cmd.index("nexthop"))
st3 = dict(st2, linkmon={})
c2 = c.copy() if hasattr(c, "copy") else c
ka = R.keepalived_conf(c)
check("keepalived : instance", "virtual_router_id 20" in ka and "10.30.0.254/24 dev vl20" in ka and "auth_pass secretv" in ka)

from tlrouter import security as SEC  # noqa: E402
nets = SEC.parse_ip_list("; Spamhaus\n1.2.3.0/24 ; SBL1\n1.2.3.128/25\n5.6.7.8\nfoo\n0.0.0.0/0\n")
check("listes : analyse et fusion", nets == ["1.2.3.0/24", "5.6.7.8/32"])
doms = SEC.parse_domains("# x\n0.0.0.0 ads.example.com\n127.0.0.1 localhost\n||track.example.net^\nmal.example.org\n"
                         "0.0.0.0 sub.ads.example.com\n")
check("filtrage DNS : formats hosts/adblock/domaines", sorted(doms) == ["ads.example.com", "mal.example.org",
                                                                          "sub.ads.example.com", "track.example.net"])
conf, nb = SEC.build_dnsfilter(dict(c.get("system dns-filter"), **{"block-domain": ["pub.example"]}),
                               ["0.0.0.0 ads.example.com\n0.0.0.0 sub.ads.example.com\n0.0.0.0 x.ok.pub.example\n"])
check("filtrage DNS : sous-domaines fusionnes, liste blanche", nb == 2 and "local=/ads.example.com/" in conf
      and "sub.ads" not in conf and "server=/ok.pub.example/#" in conf)
import io, tarfile  # noqa: E402,E401
buf = io.BytesIO()
with tarfile.open(fileobj=buf, mode="w:gz") as tf:
    for name, body in (("rules/emerging-malware.rules", 'alert tcp any any -> any any (msg:"m"; sid:1;)\n# x\n'),
                       ("rules/emerging-info.rules", 'alert tcp any any -> any any (msg:"i"; sid:2;)\n'),
                       ("rules/classification.config", "config classification: x,y,1\n")):
        b = body.encode()
        ti = tarfile.TarInfo(name)
        ti.size = len(b)
        tf.addfile(ti, io.BytesIO(b))
rules, extra = SEC.ips_rules_from_tar(buf.getvalue(), ["malware"], True)
check("IPS : categories et mode block", rules == ['drop tcp any any -> any any (msg:"m"; sid:1;)'] and "classification.config" in extra)
y = SEC.suricata_yaml(c, c.get("ips settings"), ["port1"])
check("IPS : config Suricata nfq", y.startswith("%YAML 1.1") and "nfq:" in y and "fail-open: yes" in y)
open(os.path.join(T, "feeds.txt"), "w")
os.makedirs(os.path.join(T, "feeds"), exist_ok=True)
open(os.path.join(T, "feeds", "spamhaus.txt"), "w").write("1.2.3.0/24\n5.6.7.8/32\n")
SEC.FEEDS = os.path.join(T, "feeds")
sc = SEC.feed_load_script(c, R.setname)
check("listes : rechargement depuis le cache", "add element inet tlr tf_spamhaus { 1.2.3.0/24, 5.6.7.8/32 }" in sc
      and "flush set inet tlr tf_pays" in sc)

# show -> re-saisie identique
txt = "\n".join(cli.show_config(c))
s2 = cli.Session(out=lambda *a: None, check=False)
s2.cfg = factory()
s2.cfg.data = {}
for line in txt.splitlines():
    s2.run_line(line)
import json  # noqa: E402
check("show puis re-saisie donne la meme config", json.dumps(s2.cfg.normalize().data, sort_keys=True) == json.dumps(c.normalize().data, sort_keys=True))


# ---- VPN durcis
check("IPsec nomades : le routeur s'authentifie par certificat", "certs = tlr-server.crt" in sw and "id = vpn.exemple.fr" in sw)
check("IPsec nomades : unique=replace, mobike, fragmentation", "unique = replace" in sw and "mobike = yes" in sw and "fragmentation = yes" in sw)
check("IPsec site a site : cle partagee", "ike-siege" in sw)
check("IPsec : route de retour vers le pool des nomades",
      any(x["dev"] == "nomade" and x["dst"] == "10.66.0.10/31" for x in R.wanted_routes(c, st)))
check("strongswan.conf : routes gerees par TL-RouterOS", "install_routes = no" in R.strongswan_conf())
check("VPN SSL : TLS 1.2 minimum, sans compression, CRL", "tls-version-min 1.2" in ov and "allow-compression no" in ov
      and "crl-verify" in ov)
check("VPN SSL : certificat + mot de passe par defaut", "remote-cert-tls client" in ov and "verify-client-cert none" not in ov)
check("VPN SSL : jeton de session, deconnexion inactif", "auth-gen-token" in ov and "inactive 300" in ov)
check("VPN : force brute limitee par le pare-feu", "update @dos_vpn" in nft and "tcp dport 10443" in nft)
pr = R.openvpn_profile(c, "ssl", R.ssl_as_openvpn(c), {"ca": "CA", "tc": "TC"}, "alice", "CERT", "KEY")
check("profil client : verification du serveur", "verify-x509-name server name" in pr and "remote-cert-tls server" in pr
      and "auth-nocache" in pr and "<cert>" in pr)

def bad(lines):
    f = factory()
    sx = cli.Session(out=lambda *a: None, check=False)
    sx.cfg = f
    for l in lines:
        sx.run_line(l)
    return validate(sx.cfg)

e = bad(["config vpn ipsec phase1-interface", "edit t", "set remote-gw 1.2.3.4", "set psksecret court",
         "set proposal 3des-sha1-modp1024", "next", "end"])
check("IPsec : algorithmes faibles refuses", any("trop faibles" in x for x in e))
check("IPsec : cle partagee courte refusee", any("trop courte" in x for x in e))
e = bad(["config vpn ipsec phase1-interface", "edit t", "set type dynamic", "set psksecret une-cle-assez-longue-ok",
         "set ipv4-start-ip 10.1.1.1", "set ipv4-end-ip 10.1.1.9", "next", "end"])
check("IPsec : nomades avec cle partagee refuses", any("nomades avec cle partagee" in x for x in e))
e = bad(["config vpn wireguard", "edit wg1", "set ip 10.7.0.1/24", "config peer",
         "edit a", "set public-key xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=", "set allowed-ips 10.7.0.2/32", "next",
         "edit b", "set public-key xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=", "set allowed-ips 10.7.0.0/24", "next",
         "end", "next", "end"])
check("WireGuard : reseaux de pairs qui se chevauchent refuses", any("chevauche" in x for x in e))

from tlrouter import vpnauth as VA  # noqa: E402
VA.FAILS_DIR = os.path.join(T, "fails")
os.makedirs(VA.FAILS_DIR, exist_ok=True)
VA.time.sleep = lambda s: None
db = VA.build_db(c, "ssl", {})
dbf = os.path.join(T, "auth.json")
open(dbf, "w").write(__import__("json").dumps(db))
check("auth VPN : base en PBKDF2, sans mot de passe en clair", "motdepasse" not in open(dbf).read()
      and db["users"]["alice"].startswith("pbkdf2-sha256$"))
cred = os.path.join(T, "cred")
def try_login(pw, ip="198.51.100.9"):
    open(cred, "w").write("alice\n%s\n" % pw)
    return VA.check_file("ssl", cred, env={"untrusted_ip": ip}, db=dbf)
check("auth VPN (base) : bon mot de passe", try_login("motdepasse-solide-2026"))
for _ in range(5):
    try_login("mauvais")
check("auth VPN : compte bloque apres 5 echecs, meme avec le bon mot de passe", not try_login("motdepasse-solide-2026"))

from tlrouter.vpnauth import check as vcheck  # noqa: E402
check("auth VPN : bon mot de passe", vcheck(c, "ssl", "alice", "motdepasse-solide-2026"))
check("auth VPN : mauvais mot de passe", not vcheck(c, "ssl", "alice", "x"))

# administration ouverte sur le WAN avec le mot de passe d'usine : refusee
f2 = factory()
f2.table("system interface")["port1"]["allowaccess"] = ["ping", "https"]
check("mot de passe d'usine + admin sur le WAN refuse", any("mot de passe d'usine" in e for e in validate(f2)))
check("config d'usine valide", not validate(factory()))

print("\n%s" % ("tout est bon" if not fails else "%d echec(s)" % fails))
sys.exit(1 if fails else 0)
