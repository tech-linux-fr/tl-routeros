#!/bin/sh
# =============================================================================
#  TL-RouterOS - installation sur une Alpine Linux deja installee
#
#  Depuis le depot (recommande : mises a jour par "execute update now") :
#     wget -qO- https://repo.tech-linux.fr/tlrouteros/installer.sh | sh
#     (ou TLR_DEPOT=https://mon-serveur/tlrouteros sh installer.sh)
#
#  Depuis les sources du projet (sans depot) :
#     sh outils/installer-sur-alpine.sh --sources
#
#  Options : TLR_MODULES="wireguard ipsec"  TLR_HOSTNAME=routeur01
# =============================================================================
set -eu
TLR_DEPOT="${TLR_DEPOT:-https://repo.tech-linux.fr/tlrouteros}"
MODE=depot
[ "${1:-}" = "--sources" ] && MODE=sources

[ "$(id -u)" = 0 ] || { echo "a lancer en root"; exit 1; }
[ -f /etc/alpine-release ] || { echo "ce script est fait pour Alpine Linux"; exit 1; }
echo "==> TL-RouterOS sur Alpine $(cat /etc/alpine-release) (installation depuis : $MODE)"

# depot community (WireGuard, OpenVPN, strongSwan...) : l'activer s'il est commente
if grep -q '^#.*/community' /etc/apk/repositories 2>/dev/null; then
  sed -i 's|^#\(.*/community\)$|\1|' /etc/apk/repositories
fi

if [ "$MODE" = depot ]; then
  # cle et depot TL-RouterOS
  wget -qO /etc/apk/keys/tlrouter-depot.rsa.pub "$TLR_DEPOT/tlrouter-depot.rsa.pub"
  grep -qx "$TLR_DEPOT" /etc/apk/repositories || echo "$TLR_DEPOT" >> /etc/apk/repositories
  apk update -q
  apk add -q --no-progress tlrouter
else
  SRC=$(cd "$(dirname "$0")/.." && pwd)
  apk update -q || true
  apk add -q --no-progress doas python3 nftables dnsmasq iproute2 iproute2-tc iproute2-ss chrony openssh-server \
    conntrack-tools tcpdump ethtool openssl kmod busybox-extras
  mkdir -p /usr/lib/tlrouter
  rm -rf /usr/lib/tlrouter/tlrouter
  cp -r "$SRC/tlrouter" /usr/lib/tlrouter/
  find /usr/lib/tlrouter -name __pycache__ -prune -exec rm -rf {} +
  cp -r "$SRC/files/." /
  cp "$SRC/iso/installateur.sh" /usr/lib/tlrouter/
  chmod 755 /usr/bin/tlrouter /usr/bin/tlrsh /usr/lib/tlrouter/udhcpc.script /etc/init.d/tlrouter* \
            /etc/ppp/ip-up.d/tlrouter /etc/ppp/ip-down.d/tlrouter /usr/lib/tlrouter/installateur.sh
  grep -qx /usr/bin/tlrsh /etc/shells || echo /usr/bin/tlrsh >> /etc/shells
  for s in tlrouter tlrouter-guard tlrouter-web dnsmasq sshd chronyd; do rc-update add $s default >/dev/null 2>&1 || true; done
fi

mkdir -p /etc/tlrouter /var/lib/tlrouter /etc/dnsmasq.d /etc/ssh/sshd_config.d
printf '# TL-RouterOS\nconf-dir=/etc/dnsmasq.d,*.conf\n' > /etc/dnsmasq.conf

# TL-RouterOS configure les interfaces : l'ancien service "networking" s'efface
rc-update del networking boot 2>/dev/null || true
rc-update del networking default 2>/dev/null || true
printf '# TL-RouterOS configure les interfaces\nauto lo\niface lo inet loopback\n' > /etc/network/interfaces

# console serie en plus de l'ecran
grep -q '^ttyS0' /etc/inittab || echo 'ttyS0::respawn:/sbin/getty -L 115200 ttyS0 vt100' >> /etc/inittab
grep -qx ttyS0 /etc/securetty 2>/dev/null || echo ttyS0 >> /etc/securetty

# modules noyau utiles au demarrage
for m in 8021q bonding bridge nf_flow_table nf_flow_table_inet wireguard xfrm_interface sch_cake act_police; do
  grep -qx "$m" /etc/modules 2>/dev/null || echo "$m" >> /etc/modules
done

for m in ${TLR_MODULES:-}; do
  /usr/bin/tlrouter cli -c "execute module install $m" || echo "module $m : echec (installable plus tard)"
done

/usr/bin/tlrouter ports
if [ -n "${TLR_HOSTNAME:-}" ] && [ ! -f /etc/tlrouter/config.json ]; then
  /usr/bin/tlrouter boot >/dev/null 2>&1 || true
  /usr/bin/tlrouter cli -c 'config system global' "set hostname $TLR_HOSTNAME" 'end' >/dev/null || true
fi

# mode diskless : enregistrer l'etat
command -v lbu >/dev/null && lbu commit -d 2>/dev/null || true
echo "==> TL-RouterOS installe. Redemarrer : reboot"
echo "    Ensuite : https://10.20.0.1 (port2, admin / admin)"
