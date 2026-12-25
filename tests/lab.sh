#!/bin/bash
# =============================================================================
#  Banc d'essai TL-RouterOS en espaces de noms reseau (aucune VM necessaire).
#
#     isp (DHCP 203.0.113.0/24, "Internet" 198.51.100.1)
#      |  port1  WAN en DHCP
#   [ routeur r ]
#      |  port2  LAN 192.168.1.99/24 + serveur DHCP     -> ns lan (client DHCP)
#      |  port3  VLAN 10 : lan10 10.10.0.1/24            -> ns v10 (10.10.0.50)
#
#  sudo bash tests/lab.sh        (Linux avec iproute2, nftables, dnsmasq, busybox)
# =============================================================================
set -uo pipefail
cd "$(dirname "$0")/.."
SRC=$(pwd)
T=$(mktemp -d /tmp/tlr-lab.XXXX)
export TLR_ETC=$T/etc TLR_RUN=$T/run TLR_ROOT=$T/root TLR_MODULES=wireguard TLR_CACHE=$T/cache
export PYTHONPATH=$SRC
mkdir -p $TLR_ETC $TLR_RUN/lease $TLR_ROOT/etc/dnsmasq.d
OK=0; KO=0
ok()  { echo "  OK  $*"; OK=$((OK+1)); }
ko()  { echo "  KO  $*"; KO=$((KO+1)); }
t()   { local d="$1"; shift; if "$@" >/dev/null 2>&1; then ok "$d"; else ko "$d"; fi; }
nt()  { local d="$1"; shift; if "$@" >/dev/null 2>&1; then ko "$d"; else ok "$d"; fi; }
R()   { ip netns exec r "$@"; }
tlr() { ip netns exec r unshare -u python3 -m tlrouter "$@"; }

nettoyer() {
  for p in $(cat $T/*.pid 2>/dev/null); do kill $p 2>/dev/null; done
  pkill -f "tlr-lab" 2>/dev/null
  for n in r isp isp2 lan v10; do ip netns del $n 2>/dev/null; done
}
[ -n "${GARDER:-}" ] || trap nettoyer EXIT
nettoyer

# ---------------------------------------------------------------- topologie
for n in r isp isp2 lan v10; do ip netns add $n; ip -n $n link set lo up; done
ip link add port1 netns r type veth peer name isp0 netns isp
ip link add port2 netns r type veth peer name lan0 netns lan
ip link add port3 netns r type veth peer name v0 netns v10
ip link add port4 netns r type veth peer name isp20 netns isp2
cat > $TLR_ETC/ports.json <<EOF
{"port1":{"mac":"","driver":"veth","bus":"1"},"port2":{"mac":"","driver":"veth","bus":"2"},"port3":{"mac":"","driver":"veth","bus":"3"},"port4":{"mac":"","driver":"veth","bus":"4"}}
EOF

ip -n isp addr add 203.0.113.1/24 dev isp0; ip -n isp link set isp0 up
ip -n isp addr add 198.51.100.1/32 dev lo
ip netns exec isp dnsmasq --conf-file=/dev/null --interface=isp0 --bind-interfaces --port=0 \
  --dhcp-range=203.0.113.50,203.0.113.60,255.255.255.0,1h --dhcp-option=option:router,203.0.113.1 \
  --dhcp-option=option:dns-server,203.0.113.1 --dhcp-leasefile=$T/isp.leases --pid-file=$T/isp.pid

ip -n v10 link set v0 up
# le noyau a-t-il le 802.1Q ? (certains noyaux de conteneur non)
if ip -n v10 link add link v0 name v0.10 type vlan id 10 2>/dev/null; then
  VLAN=1; ip -n v10 addr add 10.10.0.50/24 dev v0.10; ip -n v10 link set v0.10 up
  L10=('edit port3' 'set status up' 'next' 'edit lan10' 'set type vlan' 'set interface port3' 'set vlanid 10' 'set ip 10.10.0.1/24' 'set allowaccess ping' 'next')
  IF10=lan10
else
  VLAN=0; echo "  --  pas de 802.1Q dans ce noyau : port3 sert de reseau 10.10.0.0/24"
  ip -n v10 addr add 10.10.0.50/24 dev v0
  L10=('edit port3' 'set status up' 'set ip 10.10.0.1/24' 'set allowaccess ping' 'next')
  IF10=port3
fi
ip -n v10 route add default via 10.10.0.1

echo "== 1. configuration d'usine + CLI"
tlr cli -c \
  'config system global' 'set hostname lab-router' 'set rollback-timeout 0' 'end' \
  'config system interface' \
    'edit port1' 'set mode dhcp' 'set role wan' 'set allowaccess ping' 'next' \
    'edit port2' 'set ip 192.168.1.99 255.255.255.0' 'set role lan' 'set allowaccess ping https ssh dns' 'next' \
    "${L10[@]}" \
  'end' \
  'config system dhcp server' 'edit 1' 'set interface port2' 'set start-ip 192.168.1.110' 'set end-ip 192.168.1.120' \
     'config reserved-address' 'edit 1' 'set mac 02:aa:bb:cc:dd:01' 'set ip 192.168.1.150' 'next' 'end' 'next' 'end' \
  'config system dns-server' 'edit port2' 'set interface port2' 'next' 'end' \
  'config firewall address' 'edit lan-net' 'set subnet 192.168.1.0/24' 'next' 'end' \
  'config firewall vip' 'edit web' 'set extintf port1' 'set mappedip 192.168.1.150' 'set portforward enable' \
     'set extport 8080' 'set mappedport 80' 'next' 'end' \
  'config firewall policy' \
    'edit 1' 'set name "LAN vers Internet"' 'set srcintf port2' 'set dstintf port1' 'set srcaddr lan-net' \
       'set dstaddr all' 'set service ALL' 'set action accept' 'set nat enable' 'next' \
    'edit 2' 'set srcintf port1' 'set dstintf port2' 'set srcaddr all' 'set dstaddr web' 'set service HTTP' \
       'set action accept' 'next' \
  'end'
t "config appliquee par la CLI" test -f $TLR_ETC/config.json
R ip link set lo up

echo "== 2. interfaces"
t "port2 a son IP" R sh -c "ip -4 addr show port2 | grep -q 192.168.1.99/24"
[ $VLAN = 1 ] && t "VLAN lan10 cree sur port3" R sh -c "ip -d link show lan10 | grep -q 'vlan protocol 802.1Q id 10'"
t "WAN port1 en DHCP (bail recu)" bash -c "for i in \$(seq 20); do ip netns exec r ip -4 addr show port1 | grep -q 203.0.113. && exit 0; sleep 0.5; done; exit 1"
t "route par defaut via le FAI" bash -c "for i in \$(seq 20); do ip netns exec r ip route | grep -q 'default via 203.0.113.1'; [ \$? = 0 ] && exit 0; sleep 0.5; done; exit 1"
WANIP=$(R ip -4 -o addr show port1 | awk '{print $4}' | cut -d/ -f1)

echo "== 3. DHCP / DNS cote LAN"
R dnsmasq --conf-file=$TLR_ROOT/etc/dnsmasq.d/tlrouter.conf --pid-file=$T/rdns.pid --port=53
ip -n lan link set lan0 address 02:aa:bb:cc:dd:01 up
cat > $T/udhcpc-lan.sh <<'EOF'
#!/bin/sh
[ "$1" = bound ] || exit 0
ip addr add $ip/$mask dev $interface
ip route add default via $router
EOF
chmod +x $T/udhcpc-lan.sh
t "client LAN obtient son bail reserve 192.168.1.150" ip netns exec lan busybox udhcpc -i lan0 -q -n -t 5 -s $T/udhcpc-lan.sh
t "adresse reservee recue" sh -c "ip -n lan -4 addr show lan0 | grep -q 192.168.1.150"
t "le LAN joint le routeur" ip netns exec lan ping -c1 -W1 192.168.1.99
t "le LAN joint Internet (NAT)" ip netns exec lan ping -c1 -W1 198.51.100.1
t "NAT : connexion vue avec l'IP WAN" sh -c "ip netns exec r conntrack -L 2>/dev/null | grep -q 'src=192.168.1.150.*dst=$WANIP' || ip netns exec r nft list chain inet tlr srcnat | grep -q 'masquerade'"
t "DNS local repond (routeur)" ip netns exec lan sh -c "busybox nslookup lab-router.lan 192.168.1.99 >/dev/null 2>&1 || busybox nslookup localhost 192.168.1.99"

echo "== 4. pare-feu"
t "le VLAN 10 joint sa passerelle" ip netns exec v10 ping -c1 -W1 10.10.0.1
nt "le VLAN 10 ne joint pas le LAN (pas de politique)" ip netns exec v10 ping -c1 -W1 192.168.1.150
nt "le VLAN 10 ne joint pas le SSH du routeur (allowaccess ping seul)" ip netns exec v10 busybox nc -w 1 10.10.0.1 22
tlr cli -c 'config firewall policy' 'edit 3' "set srcintf $IF10" 'set dstintf port2' 'set srcaddr all' \
  'set dstaddr all' 'set service PING' 'set action accept' 'next' 'end' >/dev/null
t "apres politique 3 : VLAN 10 -> LAN en ping" ip netns exec v10 ping -c1 -W1 192.168.1.150
tlr cli -c 'config firewall policy' 'move 3 before 1' 'end' >/dev/null
t "move : politique 3 en tete" sh -c "python3 -c \"import json;d=json.load(open('$TLR_ETC/config.json'));print(list(d['config']['firewall policy']))\" | grep -q \"\\['3', '1', '2'\\]\""

echo "== 5. redirection de port (VIP)"
echo ok > $T/index.html; ip netns exec lan busybox httpd -f -p 192.168.1.150:80 -h $T &
echo $! > $T/http.pid
t "Internet -> $WANIP:8080 arrive sur 192.168.1.150:80" bash -c "for i in \$(seq 10); do ip netns exec isp busybox wget -q -T 2 -O /dev/null http://$WANIP:8080/ && exit 0; sleep 0.5; done; exit 1"
nt "port 8081 ferme" ip netns exec isp busybox wget -q -T 2 -O /dev/null http://$WANIP:8081/

echo "== 6. coherence refusee"
OUT=$(tlr cli -c 'config system dhcp server' 'edit 1' 'set end-ip 10.0.0.5' 'next' 'end' 'abort' 2>&1)
t "DHCP hors du reseau refuse" sh -c "echo \"$OUT\" | grep -q 'hors du reseau'"
OUT=$(tlr cli -c 'config firewall address' 'delete lan-net' 'end' 2>&1)
t "suppression d'un objet utilise refusee" sh -c "echo \"$OUT\" | grep -q 'utilisee par'"

echo "== 7. retour arriere automatique"
tlr cli -c 'config system global' 'set rollback-timeout 3' 'end' >/dev/null
ip netns exec r unshare -u env TLR_REMOTE=1 python3 -m tlrouter cli -c 'config system interface' 'edit port3' \
  'set ip 10.10.7.1/24' 'next' 'end' >/dev/null 2>&1
t "modif distante appliquee (10.10.7.1)" R sh -c "ip -4 addr show port3 | grep -q 10.10.7.1"
sleep 5
t "non confirmee : retour a 10.10.0.1" R sh -c "ip -4 addr show port3 | grep -q 10.10.0.1"
nt "plus de 10.10.7.1" R sh -c "ip -4 addr show port3 | grep -q 10.10.7.1"

echo "== 8. WireGuard"
if command -v wg >/dev/null && R ip link add wgtest type wireguard 2>/dev/null; then
  R ip link del wgtest
  K=$(wg genkey | wg pubkey)
  tlr cli -c 'config system global' 'set rollback-timeout 0' 'end' \
    'config vpn wireguard' 'edit wg0' 'set ip 10.8.0.1/24' 'set listen-port 51820' \
      'config peer' 'edit pc1' "set public-key $K" 'set allowed-ips 10.8.0.2/32 172.16.5.0/24' 'next' 'end' 'next' 'end' >/dev/null
  t "tunnel wg0 actif" R sh -c "wg show wg0 | grep -q 'listening port: 51820'"
  t "route vers le reseau du pair" R sh -c "ip route | grep -q '172.16.5.0/24 dev wg0'"
  t "port WireGuard ouvert" R sh -c "nft list chain inet tlr input | grep -q 'udp dport 51820 accept'"
else
  echo "  --  WireGuard indisponible dans ce noyau, test saute"
fi

echo "== 9. affichage"
t "show reproduit la config" sh -c "ip netns exec r python3 -m tlrouter show | grep -q 'edit \"$IF10\"'"
t "get router info routing-table all" sh -c "ip netns exec r python3 -m tlrouter cli -c 'get router info routing-table all' | grep -q '0.0.0.0/0'"

echo "== 10. protections (listes, anti force brute, filtrage DNS)"
ip -n isp addr add 198.51.100.2/32 dev lo
mkdir -p $TLR_CACHE/feeds
printf '198.51.100.1/32\n198.51.100.2/32\n' > $TLR_CACHE/feeds/test.txt
t "ping Internet avant la liste" ip netns exec lan ping -c1 -W1 198.51.100.1
tlr cli -c 'config firewall threat-feed' 'edit test' 'set url https://exemple.invalid/liste.txt' \
  'set direction both' 'set refresh 10080' 'next' 'end' >/dev/null
t "liste chargee depuis le cache" R sh -c "nft list set inet tlr tf_test | grep -q 198.51.100.1"
nt "sortant : le LAN ne joint plus une IP de la liste" ip netns exec lan ping -c1 -W1 198.51.100.1
nt "entrant : une IP de la liste ne joint plus le WAN" ip netns exec isp ping -c1 -W1 -I 198.51.100.2 $WANIP
t "une IP hors liste joint toujours le WAN" ip netns exec isp ping -c1 -W1 $WANIP
tlr cli -c 'config firewall threat-feed' 'delete test' 'end' >/dev/null
t "liste retiree : Internet de nouveau joignable" ip netns exec lan ping -c1 -W1 198.51.100.1

tlr cli -c 'config firewall dos-policy' 'set ssh-rate 3' 'end' >/dev/null
for i in 1 2 3 4 5 6; do ip netns exec isp busybox nc -w 1 $WANIP 22 </dev/null >/dev/null 2>&1; done
t "force brute SSH : IP bannie" R sh -c "nft list set inet tlr dos_ban | grep -q 203.0.113.1"
nt "IP bannie : plus de ping" ip netns exec isp ping -c1 -W1 $WANIP
t "execute security unban all" sh -c "ip netns exec r python3 -m tlrouter cli -c 'execute security unban all' | grep -q debanni"
t "debannie : ping de nouveau" ip netns exec isp ping -c1 -W1 $WANIP

printf 'local=/pub.example/\n' > $TLR_CACHE/dnsfilter.conf
tlr cli -c 'config system dns-filter' 'set status enable' 'set block-dot enable' 'end' >/dev/null
kill $(cat $T/rdns.pid) 2>/dev/null; sleep 0.3
R dnsmasq --conf-file=$TLR_ROOT/etc/dnsmasq.d/tlrouter.conf --pid-file=$T/rdns.pid --port=53
t "dnsmasq inclut le filtrage" grep -q "conf-file=$TLR_CACHE/dnsfilter.conf" $TLR_ROOT/etc/dnsmasq.d/tlrouter.conf
t "domaine bloque : NXDOMAIN" ip netns exec lan sh -c "busybox nslookup x.pub.example 192.168.1.99 2>&1 | grep -q -e NXDOMAIN -e \"can't find\""
t "DNS force : une requete vers un autre serveur est servie par le routeur" ip netns exec lan sh -c "busybox nslookup lab-router.lan 203.0.113.1 >/dev/null 2>&1 || busybox nslookup localhost 203.0.113.1"
t "DoT 853 bloque" R sh -c "nft list chain inet tlr forward | grep -q 'tcp dport 853'"

echo "== 11. SD-WAN (deux WAN en ECMP)"
ip -n isp2 addr add 192.0.2.1/24 dev isp20; ip -n isp2 link set isp20 up
ip -n isp2 addr add 198.51.100.1/32 dev lo
tlr cli -c 'config system interface' 'edit port4' 'set status up' 'set role wan' 'set ip 192.0.2.2/24' 'set allowaccess ping' 'next' 'end' \
  'config router static' 'edit 1' 'set gateway 192.0.2.1' 'set device port4' 'set distance 5' 'next' 'end' \
  'config firewall policy' 'edit 4' 'set srcintf port2' 'set dstintf port4' 'set srcaddr lan-net' 'set dstaddr all' \
     'set service ALL' 'set action accept' 'set nat enable' 'next' 'end' \
  'config system sdwan' 'set status enable' 'config member' 'edit port1' 'next' 'edit port4' 'set weight 2' 'next' 'end' 'end' >/dev/null
t "route par defaut ECMP sur les deux WAN" R sh -c "ip route show default | grep -q 'nexthop via 203.0.113.1 dev port1 weight 1' && ip route show default | grep -q 'nexthop via 192.0.2.1 dev port4 weight 2'"
t "hachage par session (L4)" R sh -c "[ \$(cat /proc/sys/net/ipv4/fib_multipath_hash_policy) = 1 ]"
t "le LAN joint Internet via le SD-WAN" ip netns exec lan ping -c1 -W1 198.51.100.1
for p in 1 2 3 4 5 6 7 8 9 10 11 12; do ip netns exec lan busybox nc -w 1 198.51.100.1 $((1000+p)) </dev/null >/dev/null 2>&1; done
t "les connexions passent par les deux WAN" R sh -c "nft list chain inet tlr forward | grep '\"policy 1' | grep -qv 'packets 0 ' && nft list chain inet tlr forward | grep '\"policy 4\"' | grep -qv 'packets 0 '"

echo
echo "Resultat : $OK reussis, $KO en echec"
[ $KO = 0 ]
