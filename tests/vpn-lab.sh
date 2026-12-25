#!/bin/bash
# =============================================================================
#  Banc d'essai VPN de TL-RouterOS (espaces de noms reseau, aucune VM).
#
#   cli (198.51.100.2) ----- srv (198.51.100.1, "le routeur")
#
#  VPN SSL de bout en bout : PKI, profil client genere, certificat + mot de
#  passe, authentification sans root, blocage apres 5 echecs, revocation.
#  IPsec : la config swanctl generee (certificat du routeur, EAP, site a site)
#  est chargee par un vrai charon.
#
#  sudo bash tests/vpn-lab.sh     (openvpn, easy-rsa, strongswan-swanctl, charon-systemd)
#  Attention : ecrit dans /etc/openvpn et /etc/swanctl de la machine de test.
# =============================================================================
set -uo pipefail
cd "$(dirname "$0")/.."
SRC=$(pwd)
T=$(mktemp -d /tmp/tlr-vpnlab.XXXX)
export TLR_ETC=$T/etc TLR_RUN=$T/run TLR_MODULES=openvpn,ipsec PYTHONPATH=$SRC
mkdir -p $TLR_ETC $TLR_RUN
echo '{"port1":{},"port2":{}}' > $TLR_ETC/ports.json
OK=0; KO=0
ok()  { echo "  OK  $*"; OK=$((OK+1)); }
ko()  { echo "  KO  $*"; KO=$((KO+1)); }
t()   { local d="$1"; shift; if "$@" >/dev/null 2>&1; then ok "$d"; else ko "$d"; fi; }
nt()  { local d="$1"; shift; if "$@" >/dev/null 2>&1; then ko "$d"; else ok "$d"; fi; }

nettoyer() {
  for f in $T/*.pid; do [ -f "$f" ] && kill $(cat "$f") 2>/dev/null; done
  cp $T/charon-srv.log /tmp/vpnlab-charon.log 2>/dev/null
  pkill -f "tlr-vpnlab" 2>/dev/null
  for n in vsrv vcli; do ip netns del $n 2>/dev/null; done
  rm -f /var/run/charon.vici /var/run/charon-cli.vici /etc/strongswan.d/zz-tlr-lab.conf
  rm -f /etc/openvpn/tlr-auth-ssl.json /etc/openvpn/tlr-crl.pem /etc/strongswan.d/tlrouter.conf
  rm -rf /run/tlrouter-vpnauth
}
[ -n "${GARDER:-}" ] || trap nettoyer EXIT
nettoyer
command -v tlrouter >/dev/null || { echo "il faut /usr/bin/tlrouter (script qui lance python3 -m tlrouter)"; exit 2; }

for n in vsrv vcli; do ip netns add $n; ip -n $n link set lo up; done
ip link add vs0 netns vsrv type veth peer name vc0 netns vcli
ip -n vsrv addr add 198.51.100.1/24 dev vs0; ip -n vsrv link set vs0 up
ip -n vcli addr add 198.51.100.2/24 dev vc0; ip -n vcli link set vc0 up

echo "== 1. VPN SSL : configuration, PKI, profil"
python3 - "$T" <<'EOF'
import sys, os
T = sys.argv[1]
from tlrouter import cli, apply as A, render as R
from tlrouter.model import factory
from tlrouter.check import validate
s = cli.Session(out=lambda *a: None, check=False)
s.cfg = factory()
for l in ["config user local", "edit alice", "set passwd motdepasse-solide-2026", "next", "end",
          "config user group", "edit nomades", "set member alice", "next", "end",
          "config vpn ssl settings", "set status enable", "set source-interface port1", "set groups nomades",
          "set endpoint 198.51.100.1", "set split-tunneling-routing-address 10.20.0.0/24", "end"]:
    s.run_line(l)
c = s.cfg
e = validate(c, modules=["openvpn", "ipsec"])
assert not e, e
pki = A.ensure_pki("openvpn")
A.write_vpn_auth(c, ["ssl"])
conf = R.openvpn_conf(c, "ssl", R.ssl_as_openvpn(c), "tunssl", pki, ssl=True)
# Ubuntu : le groupe de nobody s'appelle nogroup
open(T + "/srv.conf", "w").write(conf.replace("group nobody", "group nogroup"))
open(T + "/alice.ovpn", "w").write(A.ovpn_profile(c, "ssl", "alice"))
EOF
t "config VPN SSL valide, PKI creee" test -f $T/srv.conf
t "base des comptes sans mot de passe en clair" sh -c "! grep -q motdepasse /etc/openvpn/tlr-auth-ssl.json && grep -q pbkdf2 /etc/openvpn/tlr-auth-ssl.json"
t "base lisible par le groupe de nobody seulement" sh -c "[ \$(stat -c %a /etc/openvpn/tlr-auth-ssl.json) = 640 ]"
t "profil client : certificat personnel inclus" grep -q "<cert>" $T/alice.ovpn
t "profil client : verification du serveur" grep -q "verify-x509-name server name" $T/alice.ovpn

ip netns exec vsrv openvpn --config $T/srv.conf --daemon tlr-vpnlab-srv --writepid $T/srv.pid --log $T/srv.log
sleep 2
t "serveur VPN SSL demarre (TCP 10443)" ip netns exec vsrv sh -c "ss -ltn | grep -q ':10443'"

client() {  # client <mot de passe> <journal> [profil]
  printf 'alice\n%s\n' "$1" > $T/cred
  sed "s#^auth-user-pass\$#auth-user-pass $T/cred#" ${3:-$T/alice.ovpn} > $T/cli.ovpn
  ip netns exec vcli openvpn --config $T/cli.ovpn --dev tuncli --log $T/$2 --writepid $T/cli.pid --daemon tlr-vpnlab-cli
  for i in $(seq 25); do
    grep -q "Initialization Sequence Completed" $T/$2 && return 0
    grep -q -e AUTH_FAILED -e "TLS Error" -e "VERIFY ERROR" -e "SIGTERM" $T/$2 && break
    sleep 0.4
  done
  return 1
}
stop_client() { kill $(cat $T/cli.pid 2>/dev/null) 2>/dev/null; rm -f $T/cli.pid; sleep 0.5; }

echo "== 2. connexions"
t "bon mot de passe + certificat : tunnel monte" client motdepasse-solide-2026 c1.log
t "le client joint le routeur dans le tunnel" ip netns exec vcli ping -c1 -W2 10.212.134.1
t "route interne poussee (split tunneling)" ip netns exec vcli sh -c "ip route | grep -q 10.20.0.0/24"
stop_client
nt "mauvais mot de passe : refuse" client mauvais c2.log; stop_client
for i in 1 2 3 4; do client mauvais c3-$i.log; stop_client; done
nt "apres 5 echecs : bloque meme avec le bon mot de passe" client motdepasse-solide-2026 c4.log; stop_client
t "blocage journalise" sh -c "ls /run/tlrouter-vpnauth | grep -q ."
rm -rf /run/tlrouter-vpnauth/*
t "deblocage (fin du delai simulee) : connexion de nouveau possible" client motdepasse-solide-2026 c5.log; stop_client

echo "== 3. revocation"
python3 -c "from tlrouter import apply as A; A.ovpn_revoke('alice')"
t "CRL publiee" sh -c "openssl crl -in /etc/openvpn/tlr-crl.pem -noout -text | grep -q 'Serial Number'"
nt "certificat revoque : refuse malgre le bon mot de passe" client motdepasse-solide-2026 c6.log; stop_client
sed '/<cert>/,/<\/key>/d' $T/alice.ovpn > $T/nocert.ovpn
nt "sans certificat (profil modifie) : refuse" client motdepasse-solide-2026 c7.log $T/nocert.ovpn; stop_client

echo "== 4. IPsec : la config generee est acceptee par charon"
python3 - "$T" <<'EOF'
import sys
T = sys.argv[1]
from tlrouter import cli, render as R, pki
from tlrouter.model import factory
s = cli.Session(out=lambda *a: None, check=False)
s.cfg = factory()
for l in ["config user local", "edit bob", "set passwd motdepasse-solide-2026", "next", "end",
          "config user group", "edit nomades", "set member bob", "next", "end",
          "config vpn ipsec phase1-interface",
          "edit siege", "set interface port1", "set remote-gw 198.51.100.2", "set psksecret une-cle-partagee-solide",
          "config phase2", "edit lan", "set src-subnet 10.20.0.0/24", "set dst-subnet 10.200.0.0/16", "next", "end", "next",
          "edit nomade", "set type dynamic", "set interface port1", "set authmethod eap", "set local-id vpn.exemple.fr",
          "set ipv4-start-ip 10.66.0.10", "set ipv4-end-ip 10.66.0.50", "set groups nomades", "next",
          "edit partenaire", "set interface port1", "set remote-gw 198.51.100.3", "set authmethod signature",
          "set local-id vpn.exemple.fr", "set peerid partenaire", "next", "end"]:
    s.run_line(l)
pki.server_cert(R.ipsec_server_names(s.cfg))
pki.install_swanctl()
import os
os.makedirs("/etc/swanctl/conf.d", exist_ok=True)
open("/etc/swanctl/conf.d/tlrouter.conf", "w").write(R.swanctl_conf(s.cfg, {"lease": {}, "linkmon": {}}))
open("/etc/strongswan.d/tlrouter.conf", "w").write(R.strongswan_conf())
EOF
rm -f /var/run/charon.vici
cat > /etc/strongswan.d/zz-tlr-lab.conf <<EOF
charon-systemd { filelog { lab { path = $T/charon-srv.log
  flush_line = yes
  default = 1
  ike = 2
  cfg = 2 } } }
EOF
ip netns exec vsrv /usr/sbin/charon-systemd >/dev/null 2>&1 &
echo $! > $T/charon.pid
for i in $(seq 30); do ip netns exec vsrv swanctl --stats >/dev/null 2>&1 && break; sleep 0.3; done
OUT=$(ip netns exec vsrv swanctl --load-all 2>&1)
echo "$OUT" > $T/swanctl.log
t "connexions chargees (siege, nomade, partenaire)" sh -c "echo \"\$0\" | grep -q \"loaded connection 'siege'\" && echo \"\$0\" | grep -q \"loaded connection 'nomade'\" && echo \"\$0\" | grep -q \"loaded connection 'partenaire'\"" "$OUT"
t "certificat du routeur et CA charges" sh -c "ip netns exec vsrv swanctl --list-certs | grep -q 'vpn.exemple.fr'"
t "pool des nomades charge" sh -c "echo \"\$0\" | grep -q \"loaded pool 'pool-nomade'\"" "$OUT"
nt "aucune erreur de chargement" sh -c "echo \"\$0\" | grep -v '^plugin ' | grep -qi -e 'failed' -e 'error'" "$OUT"

echo "== 5. IPsec de bout en bout (un second charon joue le site distant et le nomade)"
C=$T/cli-swan; mkdir -p $C/x509ca $C/x509 $C/private $C/conf.d
cp /etc/swanctl/x509ca/tlr-ca.crt $C/x509ca/
cat > $C/strongswan.conf <<EOF
charon-systemd {
  plugins { vici { socket = unix:///var/run/charon-cli.vici } }
  install_routes = no
}
EOF
cat > $C/swanctl.conf <<EOF
connections {
  hq {
    version = 2
    local_addrs = 198.51.100.2
    remote_addrs = 198.51.100.1
    proposals = aes256gcm16-prfsha384-ecp384
    local { auth = psk }
    remote { auth = psk }
    children { net { local_ts = 10.200.0.0/16
                     remote_ts = 10.20.0.0/24
                     esp_proposals = aes256gcm16-ecp384 } }
  }
  rw {
    version = 2
    local_addrs = 198.51.100.4
    remote_addrs = 198.51.100.1
    vips = 0.0.0.0
    proposals = aes256gcm16-prfsha384-ecp384
    local { auth = eap-mschapv2
            id = bob
            eap_id = bob }
    remote { auth = pubkey
             id = vpn.exemple.fr }
    children { rw { remote_ts = 10.20.0.0/24
                    esp_proposals = aes256gcm16-ecp384 } }
  }
}
secrets {
  ike-hq { secret = "une-cle-partagee-solide" }
  eap-bob { id = bob
            secret = "motdepasse-solide-2026" }
}
EOF
ip -n vcli addr add 198.51.100.4/24 dev vc0
ip -n vcli addr add 10.200.0.1/32 dev lo
ip -n vsrv addr add 10.20.0.1/32 dev lo
XFRM=0
if ip -n vsrv link add siege type xfrm if_id 101 2>/dev/null; then
  XFRM=1; ip -n vsrv link set siege up; ip -n vsrv route add 10.200.0.0/16 dev siege
  ip -n vsrv link add nomade type xfrm if_id 102; ip -n vsrv link set nomade up; ip -n vsrv route add 10.66.0.10/31 dev nomade
fi
ip netns exec vsrv sysctl -qw net.ipv4.ip_forward=1
ip netns exec vsrv swanctl --load-all >/dev/null 2>&1
rm -f /var/run/charon-cli.vici
STRONGSWAN_CONF=$C/strongswan.conf ip netns exec vcli /usr/sbin/charon-systemd >/dev/null 2>&1 &
echo $! > $T/charon-cli.pid
CS() { local a=$1; shift; ip netns exec vcli swanctl $a --uri unix:///var/run/charon-cli.vici "$@"; }
for i in $(seq 30); do CS --stats >/dev/null 2>&1 && break; sleep 0.3; done
CS --load-all --file $C/swanctl.conf > $T/cli-swan.log 2>&1
CS --initiate --child net > $T/init-net.log 2>&1
t "site a site : IKE etabli par cle partagee" grep -q "IKE_SA hq.* established" $T/init-net.log
t "site a site : ESP AES-GCM-256 et sous-reseaux acceptes par le routeur" sh -c "grep -q 'selected proposal: ESP:AES_GCM_16_256' $T/charon-srv.log && grep -q 'received: 10.200.0.0/16 => match: 10.200.0.0/16' $T/charon-srv.log"
if grep -q "unable to add SAD entry" $T/charon-srv.log; then
  echo "  --  ce noyau ne sait pas installer les SA IPsec : trafic chiffre non teste ici"
else
  t "site a site : tunnel etabli" grep -q "CHILD_SA net{.*} established" $T/init-net.log
  [ $XFRM = 1 ] && t "site a site : le LAN distant joint le LAN du routeur" ip netns exec vcli ping -c1 -W2 -I 10.200.0.1 10.20.0.1
fi
CS --initiate --child rw > $T/init-rw.log 2>&1
t "nomade EAP : le routeur prouve son identite par certificat" grep -q "authentication of 'vpn.exemple.fr' with ECDSA" $T/init-rw.log
t "nomade EAP : identifiants acceptes, adresse virtuelle du pool" grep -q "installing new virtual IP 10.66.0." $T/init-rw.log
CS --terminate --ike rw >/dev/null 2>&1
sed -i "s/secret = \"motdepasse-solide-2026\"/secret = \"mauvais-mot-de-passe\"/" $C/swanctl.conf
CS --load-all --file $C/swanctl.conf >/dev/null 2>&1
CS --initiate --child rw > $T/init-rw2.log 2>&1
nt "nomade EAP : mauvais mot de passe refuse" grep -q "installing new virtual IP" $T/init-rw2.log
CS --terminate --ike rw >/dev/null 2>&1
rm -f /etc/swanctl/conf.d/tlrouter.conf /etc/swanctl/x509/tlr-server.crt /etc/swanctl/private/tlr-server.key \
  /etc/swanctl/x509ca/tlr-ca.crt /etc/swanctl/x509crl/tlr.crl

echo
echo "Resultat : $OK reussis, $KO en echec"
[ $KO = 0 ]
