#!/bin/bash
# =============================================================================
#  TL-RouterOS - depot de paquets Alpine (apk) signe
#
#     bash outils/depot-apk.sh cle <dossier-cles>
#         cree (une seule fois) la cle RSA du depot : <cles>/tlrouter-depot.rsa
#         (A SAUVEGARDER hors ligne, jamais sur GitHub) et sa cle publique .pub
#     bash outils/depot-apk.sh publier <dossier-cles> <dossier-depot> [revision]
#         fabrique tlrouter-<version>-r<revision>.apk, le range dans le depot,
#         regenere APKINDEX.tar.gz et le signe
#
#  Structure produite (a servir telle quelle en HTTPS, ex. repo.tech-linux.fr/tlrouteros) :
#     <depot>/x86_64/tlrouter-X.Y.Z-rN.apk
#     <depot>/x86_64/APKINDEX.tar.gz          index signe
#     <depot>/tlrouter-depot.rsa.pub          cle publique (-> /etc/apk/keys/)
#     <depot>/installer.sh                    installation sur une Alpine existante
#
#  Sur le routeur :  echo https://repo.tech-linux.fr/tlrouteros >> /etc/apk/repositories
#                    apk add tlrouter   (puis "execute update now" pour les mises a jour)
#  Necessite : python3, openssl, curl, tar.
# =============================================================================
set -euo pipefail
ACTION="${1:?usage : depot-apk.sh cle|publier ...}"; shift
CLES="${1:?dossier des cles}"; shift
HERE="$(cd "$(dirname "$0")/.." && pwd)"
MIRROR="${MIRROR:-https://dl-cdn.alpinelinux.org/alpine}"
ARCH=x86_64
KEY="$CLES/tlrouter-depot.rsa"

cle() {
  mkdir -p "$CLES"
  if [ ! -f "$KEY" ]; then
    openssl genrsa -out "$KEY" 4096 2>/dev/null
    chmod 600 "$KEY"
    echo "==> Nouvelle cle du depot : $KEY (A SAUVEGARDER, jamais sur GitHub)"
  fi
  openssl rsa -in "$KEY" -pubout -out "$KEY.pub" 2>/dev/null
}

# apk.static (outil officiel Alpine, binaire statique) pour indexer le depot
apk_static() {
  local w="$1"
  [ -x "$w/sbin/apk.static" ] && { echo "$w/sbin/apk.static"; return; }
  curl -fsSL "$MIRROR/latest-stable/main/$ARCH/APKINDEX.tar.gz" | tar -xzO APKINDEX > "$w/APKINDEX" 2>/dev/null
  local v
  v=$(awk '/^P:apk-tools-static$/ {f=1} f && /^V:/ {print substr($0,3); exit}' "$w/APKINDEX")
  curl -fsSL "$MIRROR/latest-stable/main/$ARCH/apk-tools-static-$v.apk" -o "$w/apk-static.apk"
  tar -xzf "$w/apk-static.apk" -C "$w" sbin/apk.static 2>/dev/null
  echo "$w/sbin/apk.static"
}

# signe un index comme abuild-sign (signature RSA SHA-256 devant l'index)
signer_index() {
  python3 - "$1" "$KEY" "$(basename "$KEY").pub" "$2" <<'EOF'
import gzip, io, subprocess, sys, tarfile
index, key, pubname, out = sys.argv[1:]
data = open(index, "rb").read()
sig = subprocess.run(["openssl", "dgst", "-sha256", "-sign", key], input=data, capture_output=True, check=True).stdout
buf = io.BytesIO()
with tarfile.open(fileobj=buf, mode="w", format=tarfile.USTAR_FORMAT) as t:
    ti = tarfile.TarInfo(".SIGN.RSA256." + pubname)
    ti.size, ti.mode, ti.uname, ti.gname = len(sig), 0o644, "root", "root"
    t.addfile(ti, io.BytesIO(sig))
    pos = buf.tell()
open(out, "wb").write(gzip.compress(buf.getvalue()[:pos], 9) + data)
EOF
}

case "$ACTION" in
  cle)
    cle
    echo "cle publique : $KEY.pub"
    ;;
  publier)
    DEPOT="${1:?dossier du depot}"; REV="${2:-0}"
    cle
    W=$(mktemp -d); trap 'rm -rf "$W"' EXIT
    mkdir -p "$DEPOT/$ARCH"
    PKG=$(python3 "$HERE/outils/fabriquer-apk.py" "$KEY" "$DEPOT/$ARCH" "$REV")
    echo "==> Paquet : $PKG"
    APK=$(apk_static "$W")
    ( cd "$DEPOT/$ARCH" && "$APK" index --no-warnings --allow-untrusted --rewrite-arch "$ARCH" -d "TL-RouterOS" \
        -o "$W/APKINDEX.tar.gz" ./*.apk )
    signer_index "$W/APKINDEX.tar.gz" "$DEPOT/$ARCH/APKINDEX.tar.gz"
    cp "$KEY.pub" "$DEPOT/"
    # installer.sh pointe vers l'adresse publique du depot (DEPOT_URL)
    sed "s|^TLR_DEPOT=.*|TLR_DEPOT=\"\${TLR_DEPOT:-${DEPOT_URL:-https://repo.tech-linux.fr/tlrouteros}}\"|" \
      "$HERE/outils/installer-sur-alpine.sh" > "$DEPOT/installer.sh"
    echo "==> Depot pret : $DEPOT ($(ls "$DEPOT/$ARCH"/*.apk | wc -l) paquet(s))"
    echo "   sur srv-depot c'est publie tout seul ; sinon : rsync -a $DEPOT/ serveur:/chemin/servi/tlrouteros/"
    ;;
  *) echo "action inconnue : $ACTION"; exit 2 ;;
esac
