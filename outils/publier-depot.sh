#!/bin/bash
# =============================================================================
#  TL-RouterOS - recette du serveur de construction (srv-depot)
#
#  Lancee par "construction lancer tlrouteros" (toutes les 10 minutes) avec :
#     DEPOT     clone git du projet          CLES   cles du projet (A SAUVEGARDER)
#     CACHE     ISO Alpine telechargee       WWW    dossier publie -> /srv/depot/tlrouteros
#     DEPOT_URL adresse publique (https://deb.tech-linux.fr/tlrouteros)
#
#  Ne fait rien tant que VERSION (tlrouter/cli.py) n'a pas change. Sinon :
#     WWW/x86_64/tlrouter-<version>-r0.apk + APKINDEX.tar.gz signe   (mises a jour des routeurs)
#     WWW/iso/TL-RouterOS-<version>-x86_64.iso + .sha256            (installation)
#     WWW/tlrouter-depot.rsa.pub, WWW/installer.sh
#  L'index est ecrit en dernier : srv-depot publie quand x86_64/APKINDEX.tar.gz existe.
#
#  Publier une version : changer VERSION dans tlrouter/cli.py, pousser sur main.
# =============================================================================
set -euo pipefail
: "${DEPOT:?}" "${CLES:?}" "${CACHE:?}" "${WWW:?}"
DEPOT_URL="${DEPOT_URL:-https://deb.tech-linux.fr/tlrouteros}"
VERSION=$(sed -n 's/^VERSION = "\(.*\)"/\1/p' "$DEPOT/tlrouter/cli.py")
[ -n "$VERSION" ] || { echo "VERSION introuvable dans tlrouter/cli.py"; exit 1; }
ISO="TL-RouterOS-$VERSION-x86_64.iso"

if ls "$WWW/x86_64/tlrouter-$VERSION-r"*.apk >/dev/null 2>&1 && [ -f "$WWW/iso/$ISO" ]; then
  echo "TL-RouterOS $VERSION deja publie"
  exit 0
fi
echo "==> TL-RouterOS $VERSION : construction"
mkdir -p "$WWW/x86_64" "$WWW/iso" "$CACHE"

# 1. paquet + index signe (les versions precedentes restent dans le depot)
export DEPOT_URL
bash "$DEPOT/outils/depot-apk.sh" publier "$CLES" "$WWW" 0
APK=$(ls "$WWW/x86_64/tlrouter-$VERSION-r"*.apk | sort -V | tail -1)

# 2. ISO avec ce meme paquet ; seule la derniere ISO est gardee
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
CLES="$CLES" CACHE="$CACHE" SORTIE="$T" TLR_APK="$APK" TLR_DEPOT="$DEPOT_URL" \
  bash "$DEPOT/construire-iso.sh"
rm -f "$WWW"/iso/TL-RouterOS-*.iso "$WWW"/iso/TL-RouterOS-*.iso.sha256
mv "$T/$ISO" "$T/$ISO.sha256" "$WWW/iso/"
# garder les 3 dernieres ISO Alpine du cache
ls -t "$CACHE"/alpine-standard-*.iso 2>/dev/null | tail -n +4 | xargs -r rm -f
echo "==> Publie : $DEPOT_URL/x86_64/ et $DEPOT_URL/iso/$ISO"
