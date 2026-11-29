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
os.environ.update(TLR_ETC=T, TLR_RUN=T, TLR_MODULES="wireguard,openvpn,ipsec,captive-portal,pppoe")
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
        set passwd motdepasse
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
        set psksecret "cle partagee"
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
"""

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
open(os.path.join(T, "r.nft"), "w").write(nft)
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
check("swanctl : nomades EAP", "eap-mschapv2" in sw and 'secret = "motdepasse"' in sw and "addrs = 10.66.0.10-10.66.0.50" in sw)
ov = R.openvpn_conf(c, "ssl", R.ssl_as_openvpn(c), "ssl.root", "/pki")
check("VPN SSL : OpenVPN TCP", "proto tcp-server" in ov and "port 10443" in ov and "verify-client-cert none" in ov)
wg = R.wireguard_conf(c, "wg0", c.get("vpn wireguard", "wg0"), "PRIV")
check("WireGuard : pair", "Endpoint = 198.51.100.7:51820" in wg)

# show -> re-saisie identique
txt = "\n".join(cli.show_config(c))
s2 = cli.Session(out=lambda *a: None, check=False)
s2.cfg = factory()
s2.cfg.data = {}
for line in txt.splitlines():
    s2.run_line(line)
import json  # noqa: E402
check("show puis re-saisie donne la meme config", json.dumps(s2.cfg.normalize().data, sort_keys=True) == json.dumps(c.normalize().data, sort_keys=True))

from tlrouter.vpnauth import check as vcheck  # noqa: E402
check("auth VPN : bon mot de passe", vcheck(c, "ssl", "alice", "motdepasse"))
check("auth VPN : mauvais mot de passe", not vcheck(c, "ssl", "alice", "x"))

print("\n%s" % ("tout est bon" if not fails else "%d echec(s)" % fails))
sys.exit(1 if fails else 0)
