#!/bin/bash
# =============================================================================
#  TL-RouterOS - fabrique l'ISO d'installation (BIOS et UEFI)
#
#  A lancer en root sur une machine Linux x86_64 reliee a Internet
#  (Debian, Ubuntu, Proxmox...), depuis le dossier du projet :
#
#     sudo bash construire-iso.sh
#
#  Le script :
#   1. telecharge l'ISO officielle Alpine "standard" (gardee dans cache/)
#   2. ajoute au depot de l'ISO les paquets du routeur ET de tous les modules
#      (WireGuard, OpenVPN, strongSwan, PPPoE, SNMP, FRR) : installation et
#      ajout de modules possibles sans Internet
#   3. fabrique le paquet tlrouter (outils/fabriquer-apk.py), l'ajoute et
#      signe ce depot avec la cle cles/tlrouter-depot.rsa (la meme que le depot
#      en ligne, creee la premiere fois, A GARDER, jamais sur GitHub)
#   4. ajoute la config de demarrage et l'installateur (apkovl)
#   5. refait le menu de demarrage (ecran ou console serie 115200)
#
#  Variables : ALPINE_BRANCH=v3.22  MIRROR=https://dl-cdn.alpinelinux.org/alpine
#              TLR_DEPOT=https://repo.tech-linux.fr/tlrouteros  TLR_REV=0 (revision du paquet)
#              TLR_APK=<paquet tlrouter deja fabrique>  SORTIE=<dossier de l'ISO>  CLES=  CACHE=
#  Resultat : TL-RouterOS-<version>-x86_64.iso (Rufus en mode DD, Etcher, Ventoy, dd)
# =============================================================================
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
VERSION=$(sed -n 's/^VERSION = "\(.*\)"/\1/p' "$HERE/tlrouter/cli.py")
MIRROR="${MIRROR:-https://dl-cdn.alpinelinux.org/alpine}"
ARCH=x86_64
SORTIE="${SORTIE:-$HERE}"                 # dossier de l'ISO produite
OUT="$SORTIE/TL-RouterOS-$VERSION-$ARCH.iso"
CACHE="${CACHE:-$HERE/cache}"
CLES="${CLES:-$HERE/cles}"
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
mkdir -p "$CACHE" "$CLES"

# paquets du coeur, de l'installateur et des modules
# socle Alpine nomme explicitement (l'initramfs installe ce "world" au demarrage) ;
# "?" = facultatif selon la version d'Alpine (gestionnaire de /dev : mdev)
BASE="alpine-base alpine-baselayout ?alpine-baselayout-data alpine-conf alpine-release openrc busybox busybox-openrc
      ?busybox-suid ?busybox-binsh ?mdev-openrc ?mdev-conf ?busybox-mdev-openrc musl-utils apk-tools"
CORE="doas python3 nftables dnsmasq iproute2 iproute2-tc iproute2-ss chrony openssh-server
      conntrack-tools tcpdump ethtool openssl kmod busybox-extras logrotate ca-certificates-bundle"
INSTALL="sfdisk dosfstools syslinux mtools blkid ?kbd-bkeymaps"
MODS="wireguard-tools openvpn easy-rsa strongswan ppp-pppoe net-snmp frr keepalived"

echo "==> Outils"
# en root, les outils manquants sont installes ; sinon (serveur de construction) ils doivent l'etre deja
need() {
  command -v "$1" >/dev/null && return 0
  [ "$(id -u)" = 0 ] || { echo "outil manquant : $1 (paquet $2)"; exit 1; }
  apt-get update -qq; apt-get install -y -qq "$2"
}
need xorriso xorriso; need curl curl; need python3 python3; need openssl openssl

# --------------------------------------------------------------- 1. ISO Alpine
echo "==> Version Alpine"
if [ -z "${ALPINE_BRANCH:-}" ]; then
  curl -fsSL "$MIRROR/latest-stable/releases/$ARCH/latest-releases.yaml" -o "$WORK/rel.yaml"
  ISO_NAME=$(awk '/flavor: alpine-standard$/ {f=1} f && /file: .*\.iso$/ {print $2; exit}' "$WORK/rel.yaml")
  ISO_SHA=$(awk '/flavor: alpine-standard$/ {f=1} f && /sha256:/ {print $2; exit}' "$WORK/rel.yaml")
  BRANCH=$(awk '/branch:/ {print $2; exit}' "$WORK/rel.yaml")
else
  BRANCH=$ALPINE_BRANCH
  curl -fsSL "$MIRROR/$BRANCH/releases/$ARCH/latest-releases.yaml" -o "$WORK/rel.yaml"
  ISO_NAME=$(awk '/flavor: alpine-standard$/ {f=1} f && /file: .*\.iso$/ {print $2; exit}' "$WORK/rel.yaml")
  ISO_SHA=$(awk '/flavor: alpine-standard$/ {f=1} f && /sha256:/ {print $2; exit}' "$WORK/rel.yaml")
fi
[ -n "$ISO_NAME" ] || { echo "ISO Alpine standard introuvable"; exit 1; }
echo "   $ISO_NAME ($BRANCH)"
ISO="$CACHE/$ISO_NAME"
if [ ! -f "$ISO" ] || ! echo "$ISO_SHA  $ISO" | sha256sum -c --status; then
  echo "==> Telechargement de $ISO_NAME"
  curl -fL --progress-bar "$MIRROR/$BRANCH/releases/$ARCH/$ISO_NAME" -o "$ISO.part"
  echo "$ISO_SHA  $ISO.part" | sha256sum -c --status || { echo "somme SHA-256 fausse"; exit 1; }
  mv "$ISO.part" "$ISO"
fi

echo "==> Extraction de l'ISO"
TREE="$WORK/iso"
mkdir -p "$TREE"
xorriso -osirrox on -indev "$ISO" -extract / "$TREE" >/dev/null 2>&1
chmod -R u+w "$TREE"
REPO="$TREE/apks/$ARCH"
[ -d "$REPO" ] || { echo "depot apks/$ARCH absent de l'ISO"; exit 1; }

# --------------------------------------------------------------- 2. paquets
echo "==> Cles Alpine"
KEYS="$WORK/keys"
mkdir -p "$KEYS"
KEYPKG=$(ls "$REPO"/alpine-keys-*.apk | head -1)
tar -xzf "$KEYPKG" -C "$WORK" etc/ usr/ 2>/dev/null || tar -xzf "$KEYPKG" -C "$WORK" 2>/dev/null || true
cp "$WORK"/etc/apk/keys/*.pub "$KEYS"/ 2>/dev/null || true
cp "$WORK"/usr/share/apk/keys/$ARCH/*.pub "$KEYS"/ 2>/dev/null || true
ls "$KEYS"/*.pub >/dev/null 2>&1 || { echo "cles Alpine introuvables"; exit 1; }

echo "==> apk.static"
curl -fsSL "$MIRROR/$BRANCH/main/$ARCH/APKINDEX.tar.gz" | tar -xzO APKINDEX > "$WORK/APKINDEX" 2>/dev/null
APKV=$(awk '/^P:apk-tools-static$/ {f=1} f && /^V:/ {print substr($0,3); exit}' "$WORK/APKINDEX")
curl -fsSL "$MIRROR/$BRANCH/main/$ARCH/apk-tools-static-$APKV.apk" -o "$WORK/apk-static.apk"
tar -xzf "$WORK/apk-static.apk" -C "$WORK" sbin/apk.static 2>/dev/null
APK="$WORK/sbin/apk.static"                 # sert seulement a indexer (pas besoin de root)
[ -x "$APK" ] || { echo "apk.static introuvable"; exit 1; }

echo "==> Telechargement des paquets (coeur, installateur, modules)"
# resolution des dependances sans apk ni root (outils/apk-recuperer.py)
# shellcheck disable=SC2086
python3 "$HERE/outils/apk-recuperer.py" --monde "$WORK/monde" "$MIRROR/$BRANCH" $ARCH "$WORK/fetch" $BASE $CORE $INSTALL
python3 "$HERE/outils/apk-recuperer.py" "$MIRROR/$BRANCH" $ARCH "$WORK/fetch" $MODS
AJOUT=0
for f in "$WORK"/fetch/*.apk; do
  b=$(basename "$f")
  [ -f "$REPO/$b" ] && continue
  cp "$f" "$REPO/"; AJOUT=$((AJOUT + 1))
done
echo "   $AJOUT paquets ajoutes au depot de l'ISO"

# --------------------------------------------------------------- 3. index signe
echo "==> Paquet tlrouter et index du depot signe"
KEY="$CLES/tlrouter-depot.rsa"
if [ ! -f "$KEY" ]; then
  openssl genrsa -out "$KEY" 4096 2>/dev/null
  chmod 600 "$KEY"
  echo "   nouvelle cle : $KEY (A SAUVEGARDER, jamais sur GitHub)"
fi
openssl rsa -in "$KEY" -pubout -out "$KEY.pub" 2>/dev/null
rm -f "$REPO"/tlrouter-[0-9]*.apk
if [ -n "${TLR_APK:-}" ]; then cp "$TLR_APK" "$REPO/"      # le meme paquet que le depot en ligne
else python3 "$HERE/outils/fabriquer-apk.py" "$KEY" "$REPO" "${TLR_REV:-0}"; fi
DESC=$(tar -xzOf "$REPO/APKINDEX.tar.gz" DESCRIPTION 2>/dev/null || echo "$BRANCH")
# --rewrite-arch : les paquets "noarch" sont indexes en $ARCH, comme dans les depots Alpine.
# Sans cela, apk 3 (Alpine 3.25+) les cherche dans apks/noarch/ et ne trouve ni le socle
# (alpine-baselayout, busybox-openrc, mdev-conf...) ni tlrouter : systeme sans /run ni comptes.
( cd "$REPO" && "$APK" index --no-warnings --allow-untrusted --rewrite-arch "$ARCH" -d "$DESC TL-RouterOS" \
    -o "$WORK/APKINDEX.unsigned.tar.gz" ./*.apk )
tar -xzOf "$WORK/APKINDEX.unsigned.tar.gz" APKINDEX | grep -q '^A:noarch$' && { echo "ERREUR : index avec des paquets noarch"; exit 1; }
ln -sfn "$ARCH" "$TREE/apks/noarch"         # par securite, pour un apk qui chercherait quand meme noarch/
cat > "$WORK/signer.py" <<'EOF'
# signe un index apk comme abuild-sign : un membre gzip "tar sans fin" contenant
# .SIGN.RSA256.<cle>.pub (signature SHA-256 de l index), place devant l index
import gzip, io, subprocess, sys, tarfile
index, key, pubname, out = sys.argv[1:]
data = open(index, "rb").read()
sig = subprocess.run(["openssl", "dgst", "-sha256", "-sign", key], input=data, capture_output=True, check=True).stdout
buf = io.BytesIO()
with tarfile.open(fileobj=buf, mode="w", format=tarfile.USTAR_FORMAT) as t:
    ti = tarfile.TarInfo(".SIGN.RSA256." + pubname)
    ti.size, ti.mode, ti.uname, ti.gname = len(sig), 0o644, "root", "root"
    t.addfile(ti, io.BytesIO(sig))
raw = buf.getvalue()
# retirer les blocs de fin d'archive : apk concatene les flux
end = 512 + ((len(sig) + 511) // 512) * 512
member = gzip.compress(raw[:end], 9)
open(out, "wb").write(member + data)
EOF
python3 "$WORK/signer.py" "$WORK/APKINDEX.unsigned.tar.gz" "$KEY" tlrouter-depot.rsa.pub "$REPO/APKINDEX.tar.gz"

# --------------------------------------------------------------- 4. apkovl : moteur + installateur
echo "==> Config de demarrage et installateur"
# le moteur vient du paquet tlrouter (installe depuis le depot de l'ISO au demarrage)
OVL="$WORK/ovl"
mkdir -p "$OVL/etc/apk/keys" "$OVL/etc/runlevels/default" "$OVL/etc/tlrouter" \
         "$OVL/var/lib/tlrouter" "$OVL/etc/dnsmasq.d" "$OVL/etc/ssh/sshd_config.d" "$OVL/etc/network"
cp "$KEYS"/*.pub "$KEY.pub" "$OVL/etc/apk/keys/"
cp -r "$HERE/iso/overlay/." "$OVL/"
chmod 755 "$OVL"/etc/init.d/*
echo "tl-router" > "$OVL/etc/hostname"
# depots : TL-RouterOS en ligne puis Alpine (le depot de la cle/du disque est ajoute par l'installateur)
printf '%s\n' "${TLR_DEPOT:-https://repo.tech-linux.fr/tlrouteros}" "$MIRROR/$BRANCH/main" "$MIRROR/$BRANCH/community" \
  > "$OVL/etc/apk/repositories"
# shellcheck disable=SC2086
{ cat "$WORK/monde"; echo tlrouter; } > "$OVL/etc/apk/world"
touch "$OVL/etc/.default_boot_services"      # services Alpine de base crees au 1er demarrage
for s in tlrouter tlrouter-guard tlrouter-web tlrouter-installateur dnsmasq sshd chronyd; do
  ln -sf "/etc/init.d/$s" "$OVL/etc/runlevels/default/$s"
done
printf 'auto lo\niface lo inet loopback\n' > "$OVL/etc/network/interfaces"
printf '# TL-RouterOS\nconf-dir=/etc/dnsmasq.d,*.conf\n' > "$OVL/etc/dnsmasq.conf"
printf '%s\n' 8021q bonding bridge nf_flow_table nf_flow_table_inet wireguard xfrm_interface sch_cake act_police \
  > "$OVL/etc/modules"
cat > "$OVL/etc/inittab" <<'EOF'
::sysinit:/sbin/openrc sysinit
::sysinit:/sbin/openrc boot
::wait:/sbin/openrc default
tty1::respawn:/sbin/getty 38400 tty1
tty2::respawn:/sbin/getty 38400 tty2
ttyS0::respawn:/sbin/getty -L 115200 ttyS0 vt100
::ctrlaltdel:/sbin/reboot
::shutdown:/sbin/openrc shutdown
EOF
printf 'tty1\ntty2\nttyS0\n' > "$OVL/etc/securetty"
cat > "$OVL/etc/issue" <<EOF

  TL-RouterOS $VERSION - \\n
  Administration : https://<IP du LAN>   ssh admin@<IP du LAN>

EOF
cat > "$OVL/etc/motd" <<EOF
TL-RouterOS $VERSION - projet TECH-LINUX
EOF
echo /usr/bin/tlrsh > "$OVL/etc/shells.tlr"
# chemins SANS "./" devant, comme lbu : l'initramfs passe cette liste a apk
# (--overlay-from-stdin) pour proteger ces fichiers. Avec "./etc/inittab", apk ne les
# reconnait pas, refuse d'ecraser /etc/inittab, /etc/issue... et abandonne
# alpine-baselayout, busybox-openrc, mdev : systeme sans /run ni /dev au demarrage.
# shellcheck disable=SC2046
( cd "$OVL" && tar --owner=0 --group=0 --numeric-owner -czf "$TREE/tlrouter.apkovl.tar.gz" $(ls -A) )
tar -tzf "$TREE/tlrouter.apkovl.tar.gz" | grep -q '^\./' && { echo "ERREUR : apkovl avec ./"; exit 1; }

# --------------------------------------------------------------- controle du demarrage
# L'initramfs installe le "world" depuis le depot de l'ISO. On le simule ici : un paquet
# introuvable ou en conflit ferait demarrer un systeme incomplet (vu en 3.24 : pas de /run).
echo "==> Controle : installation du systeme au demarrage (simulation)"
SIM="$WORK/sim"
mkdir -p "$SIM/etc/apk/keys" "$SIM/lib/apk/db" "$SIM/var/cache/apk"
cp "$OVL"/etc/apk/keys/*.pub "$SIM/etc/apk/keys/"
: > "$SIM/lib/apk/db/installed"; : > "$SIM/lib/apk/db/triggers"; echo "$ARCH" > "$SIM/etc/apk/arch"
cp "$OVL/etc/apk/world" "$SIM/etc/apk/world"
# shellcheck disable=SC2046
if "$APK" --root "$SIM" --arch $ARCH --repositories-file /dev/null -X "$TREE/apks" --no-network \
     --simulate add $(cat "$OVL/etc/apk/world") > "$WORK/sim.log" 2>&1; then
  echo "   ok : $(grep -c 'Installing' "$WORK/sim.log") paquets installes au demarrage"
elif grep -qiE "unable to select|unsatisf|breaks|conflict|UNTRUSTED|no such package" "$WORK/sim.log"; then
  echo "ERREUR : le systeme ne s'installerait pas en entier au demarrage :"
  grep -iE "error|unable|breaks|conflict|untrusted|satisfies|required by|no such" "$WORK/sim.log" | head -40
  exit 1
else
  echo "   simulation impossible ici (droits), controle ignore :"; tail -3 "$WORK/sim.log"
fi
# installation reelle dans un dossier jetable (sans scripts) : --simulate n'ouvre pas les fichiers,
# il ne voit donc pas un paquet indexe mais introuvable
"$APK" --root "$SIM" --arch $ARCH --repositories-file /dev/null -X "$TREE/apks" --no-network --no-scripts \
  --usermode --initdb add $(cat "$OVL/etc/apk/world") > "$WORK/inst.log" 2>&1 || true
if grep -qiE "not found|BAD signature|UNTRUSTED" "$WORK/inst.log"; then
  echo "ERREUR : paquets illisibles depuis le depot de l'ISO :"; grep -iE "not found|BAD|UNTRUSTED" "$WORK/inst.log" | head -20; exit 1
fi
for f in etc/passwd etc/fstab etc/init.d/mdev; do
  [ -e "$SIM/$f" ] || ! grep -q Installing "$WORK/inst.log" || { echo "ERREUR : $f absent apres installation"; exit 1; }
done
echo "   ok : installation reelle controlee ($(grep -c Installing "$WORK/inst.log") paquets)"
for p in alpine-base alpine-baselayout openrc tlrouter; do
  grep -q "Installing $p " "$WORK/sim.log" || ! grep -q Installing "$WORK/sim.log" \
    || { echo "ERREUR : $p ne serait pas installe au demarrage"; exit 1; }
done

# --------------------------------------------------------------- 5. menus de demarrage
echo "==> Menus de demarrage"
SYSL="$TREE/boot/syslinux/syslinux.cfg"
GRUB="$TREE/boot/grub/grub.cfg"
APPEND=$(awk '/^[[:space:]]*APPEND/ {sub(/^[[:space:]]*APPEND[[:space:]]+/, ""); print; exit}' "$SYSL")
APPEND=$(echo "$APPEND" | sed 's/console=[^ ]*//g; s/  */ /g; s/ *$//')
KERNEL=$(awk '/^[[:space:]]*KERNEL/ {print $2; exit}' "$SYSL")
INITRD=$(awk '/^[[:space:]]*INITRD/ {print $2; exit}' "$SYSL")
cat > "$SYSL" <<EOF
SERIAL 0 115200
TIMEOUT 50
PROMPT 1
DEFAULT ecran
UI menu.c32
MENU TITLE TL-RouterOS $VERSION

LABEL ecran
  MENU LABEL Installer / demarrer TL-RouterOS
  KERNEL $KERNEL
  INITRD $INITRD
  APPEND $APPEND console=ttyS0,115200 console=tty0

LABEL serie
  MENU LABEL Installer par la console serie (115200 bauds)
  KERNEL $KERNEL
  INITRD $INITRD
  APPEND $APPEND console=tty0 console=ttyS0,115200
EOF
# sans menu.c32 (Alpine 3.24) : invite "boot:" avec un ecran d'aide, ecran par defaut apres 5 s
if [ ! -f "$TREE/boot/syslinux/menu.c32" ]; then
  if [ -f "$TREE/boot/syslinux/vesamenu.c32" ]; then sed -i 's/^UI menu.c32/UI vesamenu.c32/' "$SYSL"
  else
    sed -i 's/^UI menu.c32/DISPLAY boot.txt/' "$SYSL"
    printf '\n  TL-RouterOS %s\n\n  ecran  : installer / demarrer (par defaut, dans 5 s)\n  serie  : installer par la console serie 115200 bauds\n\n' \
      "$VERSION" > "$TREE/boot/syslinux/boot.txt"
  fi
fi
if [ -f "$GRUB" ]; then
  cat > "$GRUB" <<EOF
set timeout=5
serial --unit=0 --speed=115200
terminal_input serial console
terminal_output serial console
menuentry "Installer / demarrer TL-RouterOS" {
  linux $KERNEL $APPEND console=ttyS0,115200 console=tty0
  initrd $INITRD
}
menuentry "Installer par la console serie (115200 bauds)" {
  linux $KERNEL $APPEND console=tty0 console=ttyS0,115200
  initrd $INITRD
}
EOF
fi

# --------------------------------------------------------------- 6. ISO
echo "==> Fabrication de $OUT"
rm -f "$OUT"
xorriso -indev "$ISO" -outdev "$OUT" -boot_image any replay \
  -rm_r /apks /boot/syslinux/syslinux.cfg /boot/grub/grub.cfg -- \
  -map "$TREE/apks" /apks \
  -map "$SYSL" /boot/syslinux/syslinux.cfg \
  $( [ -f "$TREE/boot/syslinux/boot.txt" ] && echo "-map $TREE/boot/syslinux/boot.txt /boot/syslinux/boot.txt" ) \
  $( [ -f "$GRUB" ] && echo "-map $GRUB /boot/grub/grub.cfg" ) \
  -map "$TREE/tlrouter.apkovl.tar.gz" /tlrouter.apkovl.tar.gz >/dev/null 2>&1
( cd "$SORTIE" && sha256sum "$(basename "$OUT")" > "$(basename "$OUT").sha256" )
echo
echo "ISO prete : $OUT ($(du -h "$OUT" | cut -f1))"
echo "Cle de signature du depot : $CLES/tlrouter-depot.rsa (a garder hors de GitHub)"
