#!/bin/sh
# =============================================================================
#  TL-RouterOS - installateur (lance au demarrage de l'ISO, sur la console)
#
#  1. nom du routeur, port WAN, port LAN, IP du LAN, mot de passe admin
#  2. disque cible (efface apres confirmation)
#  3. une partition FAT32 de 1 Go : le systeme y est copie tel quel, il
#     demarre ensuite en RAM et y enregistre sa config (mode diskless Alpine)
# =============================================================================
MEDIA=/media/cdrom
LABEL=TLROUTER
TAILLE_MO=${TLR_TAILLE_MO:-1024}
export PATH=/usr/sbin:/usr/bin:/sbin:/bin

titre() {
  clear 2>/dev/null
  echo "=================================================================="
  echo "            TL-RouterOS $(sed -n 's/^VERSION = "\(.*\)"/\1/p' /usr/lib/tlrouter/tlrouter/cli.py) - installation"
  echo "=================================================================="
  echo
}

demander() {  # demander "question" "defaut" -> REPONSE
  printf "%s [%s] : " "$1" "$2"
  read -r REPONSE || REPONSE=""
  [ -n "$REPONSE" ] || REPONSE="$2"
}

clavier() {  # clavier fr | be | ch | us ... : applique et garde la disposition
  case "$1" in
    ch) setup-keymap ch fr >/dev/null 2>&1 ;;
    *)  setup-keymap "$1" "$1" >/dev/null 2>&1 ;;
  esac || echo "(disposition $1 indisponible, clavier inchange)"
}

echec() {  # une etape a echoue : on le dit, avec de quoi comprendre, au lieu de finir sur login
  set +e
  echo
  echo "!! L'installation a echoue (ligne $1). Le disque n'est pas utilisable en l'etat."
  echo "--- diagnostic ---"
  echo "noyau $(uname -r) ; modules : $(ls /lib/modules 2>/dev/null | tr '\n' ' ')"
  grep -E ' (vfat|msdos)$' /proc/filesystems || echo "vfat non charge"
  lsmod 2>/dev/null | grep -E '^(vfat|fat|nls_)' | awk '{print $1}' | tr '\n' ' '; echo
  dmesg 2>/dev/null | tail -8
  echo "------------------"
  echo "Prends cet ecran en photo, puis :"
  echo "  1) Recommencer l'installation"
  echo "  2) Console Alpine (depannage, exit pour revenir ici)"
  echo "  3) Redemarrer"
  while :; do
    demander "Choix" "1"
    case "$REPONSE" in
      1) exec "$0" ;;
      2) echo "Console de depannage (root). exit pour revenir au choix."; /bin/sh -l ;;
      3) reboot; sleep 30 ;;
    esac
  done
}

# --------------------------------------------------------------- clavier
clavier fr
titre
echo "Clavier : fr (AZERTY). Autres : be, ch, us, gb, de, es, it."
demander "Clavier" "fr"; [ "$REPONSE" = fr ] || clavier "$REPONSE"

# --------------------------------------------------------------- choix de depart
titre
echo "  1) Installer TL-RouterOS sur un disque"
echo "  2) Essayer TL-RouterOS sans installer (tout est perdu a l'arret)"
echo "  3) Console Alpine (depannage)"
echo
demander "Choix" "1"
case "$REPONSE" in
  2) /usr/bin/tlrouter boot; echo; echo "Mode essai : connexion admin / admin."; exit 0 ;;
  3) echo "Console de depannage (root). exit pour terminer le demarrage."; /bin/sh -l; exit 0 ;;
esac

# --------------------------------------------------------------- ports
/usr/bin/tlrouter ports >/dev/null 2>&1
titre
echo "Ports reseau detectes :"
echo
for p in $(ls /sys/class/net | grep '^port' | sort -V); do
  ip link set "$p" up 2>/dev/null
done
sleep 3
for p in $(ls /sys/class/net | grep '^port' | sort -V); do
  mac=$(cat /sys/class/net/$p/address)
  drv=$(basename "$(readlink /sys/class/net/$p/device/driver 2>/dev/null)" 2>/dev/null)
  if [ "$(cat /sys/class/net/$p/carrier 2>/dev/null)" = 1 ]; then lien="cable branche"; else lien="-"; fi
  printf "  %-7s %s  %-10s %s\n" "$p" "$mac" "$drv" "$lien"
done
NB=$(ls /sys/class/net | grep -c '^port')
[ "$NB" -ge 1 ] || { echo "Aucune carte Ethernet detectee."; exit 1; }
echo
demander "Nom du routeur" "TL-Router"; NOM=$REPONSE
if [ "$NB" -ge 2 ]; then
  demander "Port WAN (Internet, en DHCP)" "port1"; WAN=$REPONSE
  demander "Port LAN" "port2"; LAN=$REPONSE
else
  WAN=""; LAN=port1
  echo "Une seule carte : elle sert de LAN (le WAN se configurera plus tard)."
fi
demander "Adresse du LAN" "10.20.0.1/24"; LANIP=$REPONSE
demander "Serveur DHCP sur le LAN (o/n)" "o"; DHCP=$REPONSE
while :; do
  printf "Mot de passe admin (8 caracteres min.) : "; stty -echo 2>/dev/null; read -r PW1; stty echo 2>/dev/null; echo
  printf "Confirmation : "; stty -echo 2>/dev/null; read -r PW2; stty echo 2>/dev/null; echo
  [ "$PW1" = "$PW2" ] && [ ${#PW1} -ge 8 ] && break
  echo "Mots de passe differents ou trop courts, recommencer."
done

# --------------------------------------------------------------- disque
titre
echo "Disques :"
echo
# support de demarrage : /media/cdrom sur un CD (ou une VM), /media/sdX sur une cle USB.
# C'est le point de montage qui contient .alpine-release et apks/ ; il n'est jamais propose comme cible.
for m in $(awk '$2 ~ "^/media/" {print $2}' /proc/mounts); do
  if [ -f "$m/.alpine-release" ] && [ -d "$m/apks" ]; then MEDIA=$m; break; fi
done
SRCDEV=$(awk -v m="$MEDIA" '$2==m {print $1}' /proc/mounts | sed 's|/dev/||; s/[0-9]*$//; s/p$//')
[ -f "$MEDIA/.alpine-release" ] || { echo "Support d'installation introuvable (ni CD ni cle avec .alpine-release). Entree pour quitter."; read -r _; exit 1; }
for d in $(ls /sys/block | grep -Ev '^(loop|ram|sr|zram|fd)'); do
  [ "$d" = "$SRCDEV" ] && continue
  sz=$(( $(cat /sys/block/$d/size) / 2048 ))
  model=$(cat /sys/block/$d/device/model 2>/dev/null | tr -s ' ')
  printf "  %-10s %8s Mo  %s\n" "$d" "$sz" "$model"
  DEF=${DEF:-$d}
done
echo
[ -n "${DEF:-}" ] || { echo "Aucun disque cible."; exit 1; }
demander "Disque cible" "$DEF"; DISK=/dev/$REPONSE
[ -b "$DISK" ] || { echo "$DISK introuvable"; exit 1; }
[ "${DISK#/dev/}" != "$SRCDEV" ] || { echo "$DISK est le support d'installation : choisir un autre disque."; exit 1; }
echo
# taille de la partition : 1 Go, ou tout le disque s'il est plus petit (carte CF, DOM, petit SSD)
DISQUE_MO=$(( $(cat /sys/block/${DISK#/dev/}/size) / 2048 ))
BESOIN_MO=$(( $(du -sm "$MEDIA" 2>/dev/null | cut -f1) + 64 ))
if [ "$DISQUE_MO" -lt "$BESOIN_MO" ]; then
  echo "$DISK est trop petit : $DISQUE_MO Mo, il faut au moins $BESOIN_MO Mo."; exit 1
fi
[ "$DISQUE_MO" -gt $((TAILLE_MO + 1)) ] || TAILLE_MO=$((DISQUE_MO - 2))
echo "TOUT le contenu de $DISK va etre efface."
demander "Taper EFFACER pour continuer" ""
[ "$REPONSE" = "EFFACER" ] || { echo "Annule."; exit 1; }

# --------------------------------------------------------------- partition et copie
set -e
trap 'echec $LINENO' EXIT
# FAT32 : le noyau charge vfat et ses jeux de caracteres a la demande ; setup-bootable
# monte sans preciser le type, ce qui echoue ("Invalid argument") si vfat n'est pas charge
modprobe -a vfat nls_cp437 nls_iso8859_1 nls_utf8 2>/dev/null || true
grep -qw vfat /proc/filesystems || { echo "Le noyau ne sait pas lire le FAT32 (module vfat absent)."; exit 1; }
echo "==> Partition de $TAILLE_MO Mo sur $DISK"
for p in $(ls ${DISK}* 2>/dev/null | grep -v "^$DISK$"); do umount "$p" 2>/dev/null || true; done
dd if=/dev/zero of="$DISK" bs=1M count=4 2>/dev/null
echo "label: dos
start=2048, size=$((TAILLE_MO * 2048)), type=c, bootable" | sfdisk -q "$DISK"
case "$DISK" in *nvme*|*mmcblk*) PART=${DISK}p1 ;; *) PART=${DISK}1 ;; esac
# le noyau voit la partition tout de suite, le fichier /dev/xxx1 arrive plus tard (mdev) :
# on l'attend 10 s, puis on le cree soi-meme depuis /sys
blockdev --rereadpt "$DISK" 2>/dev/null || true
mdev -s 2>/dev/null || true
n=0; while [ ! -b "$PART" ] && [ $n -lt 10 ]; do sleep 1; mdev -s 2>/dev/null || true; n=$((n + 1)); done
if [ ! -b "$PART" ] && [ -r "/sys/class/block/${PART#/dev/}/dev" ]; then
  mm=$(cat "/sys/class/block/${PART#/dev/}/dev")
  mknod "$PART" b "${mm%:*}" "${mm#*:}"
fi
[ -b "$PART" ] || { echo "La partition $PART n'apparait pas."; exit 1; }
mkfs.vfat -F 32 -n "$LABEL" "$PART" >/dev/null
echo "==> Copie du systeme"
setup-bootable -v "$MEDIA" "$PART" >/tmp/tlr-bootable.log 2>&1 || { tail -15 /tmp/tlr-bootable.log; exit 1; }
mkdir -p /media/$LABEL
mount -t vfat "$PART" /media/$LABEL
rm -f /media/$LABEL/*.apkovl.tar.gz
mkdir -p /media/$LABEL/cache

# --------------------------------------------------------------- config du routeur
echo "==> Configuration"
/usr/bin/tlrouter boot >/dev/null 2>&1 || true
CMDS="/tmp/tlr-install.cli"
{
  echo "config system global"; echo "set hostname \"$NOM\""; echo "end"
  echo "config system interface"
  if [ -n "$WAN" ]; then
    echo "edit $WAN"; echo "set role wan"; echo "set mode dhcp"; echo "set allowaccess ping"; echo "set alias WAN"; echo "next"
  fi
  echo "edit $LAN"; echo "set role lan"; echo "set mode static"; echo "set ip $LANIP"
  echo "set allowaccess ping https ssh dns dhcp"; echo "set alias LAN"; echo "next"
  echo "end"
  echo "config system admin"; echo "edit admin"; echo "set password \"$PW1\""; echo "next"; echo "end"
} > "$CMDS"
# repartir de la config d'usine adaptee aux ports choisis
python3 - "$WAN" "$LAN" "$LANIP" "$DHCP" <<'EOF'
import ipaddress, sys
sys.path.insert(0, "/usr/lib/tlrouter")
from tlrouter.model import factory
wan, lan, lanip, dhcp = sys.argv[1:]
c = factory()
c.data.pop("system dhcp server", None)
c.data.pop("system dns-server", None)
c.data.pop("firewall policy", None)
for n, i in c.data["system interface"].items():
    i.clear(); i["status"] = "down"
for p in (wan, lan):
    if p:
        c.data["system interface"][p] = {}
net = ipaddress.IPv4Interface(lanip).network
ip = ipaddress.IPv4Interface(lanip).ip
if dhcp.lower().startswith("o"):
    hosts = list(net.hosts())
    start = hosts[99 if len(hosts) > 200 else len(hosts) // 3]
    end = hosts[min(199, len(hosts) - 1)]
    if start <= ip <= end:
        start = ip + 1
    c.data["system dhcp server"] = {"1": {"interface": lan, "start-ip": str(start), "end-ip": str(end)}}
c.data["system dns-server"] = {lan: {"interface": lan}}
if wan:
    c.data["firewall policy"] = {"1": {"name": "LAN vers Internet", "srcintf": [lan], "dstintf": [wan],
        "srcaddr": ["all"], "dstaddr": ["all"], "service": ["ALL"], "action": "accept", "nat": "enable"}}
c.normalize()
# l'IP du LAN est posee avant les serveurs DHCP (coherence)
c.data["system interface"][lan] = {"role": "lan", "ip": "%s/%d" % (ip, net.prefixlen)}
c.save()
EOF
/usr/bin/tlrouter cli -c < "$CMDS" || echo "attention : une partie de la config n'a pas pu etre appliquee"
rm -f "$CMDS"

# --------------------------------------------------------------- sauvegarde sur le disque
echo "==> Enregistrement sur le disque"
UUID=$(blkid -s UUID -o value "$PART")
grep -q "/media/$LABEL" /etc/fstab 2>/dev/null || echo "UUID=$UUID /media/$LABEL vfat noatime,rw 0 0" >> /etc/fstab
mkdir -p /etc/lbu
cat > /etc/lbu/lbu.conf <<EOF
# TL-RouterOS : la config est enregistree sur la partition $LABEL
LBU_MEDIA=$LABEL
BACKUP_LIMIT=5
EOF
rm -f /etc/apk/cache
ln -s /media/$LABEL/cache /etc/apk/cache
# depot local (paquets copies sur le disque) puis depots en ligne ; tlrouter vient du paquet
grep -vx "/media/$LABEL/apks" /etc/apk/repositories > /tmp/repos 2>/dev/null || true
{ echo "/media/$LABEL/apks"; grep -v '^/media/' /tmp/repos; } > /etc/apk/repositories
rm -f /tmp/repos
lbu include /var/lib/tlrouter 2>/dev/null || true
rc-update del tlrouter-installateur default >/dev/null 2>&1 || true
lbu package /media/$LABEL/ >/dev/null
sync
umount /media/$LABEL
trap - EXIT
set +e

titre
echo "TL-RouterOS est installe sur $DISK."
echo
echo "Retire la cle ou l'ISO, puis Entree pour redemarrer."
echo "Ensuite : https://${LANIP%/*}  ou  ssh admin@${LANIP%/*}"
read -r _
reboot
