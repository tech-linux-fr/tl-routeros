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
#     WWW/site/site.tar.gz + .sig, WWW/depot.gpg : site tl-router.tech-linux.fr, signe (GPG),
#                                                  recupere et verifie par le serveur web
#     Release GitHub vX.Y.Z : ISO, paquet, cle publique (+ .sha256), notes = CHANGELOG.md
#  L'index est ecrit en dernier : srv-depot publie quand x86_64/APKINDEX.tar.gz existe.
#
#  Publier une version : changer VERSION dans tlrouter/cli.py, ajouter "## X.Y.Z"
#  en tete de CHANGELOG.md, pousser sur main.
# =============================================================================
set -euo pipefail
: "${DEPOT:?}" "${CLES:?}" "${CACHE:?}" "${WWW:?}"
DEPOT_URL="${DEPOT_URL:-https://deb.tech-linux.fr/tlrouteros}"
VERSION=$(sed -n 's/^VERSION = "\(.*\)"/\1/p' "$DEPOT/tlrouter/cli.py")
[ -n "$VERSION" ] || { echo "VERSION introuvable dans tlrouter/cli.py"; exit 1; }
ISO="TL-RouterOS-$VERSION-x86_64.iso"

TAG="v$VERSION"

# Release GitHub a partir des fichiers publies (rattrapee si elle manque)
release() {
  [ -n "${GH_REPO:-}" ] && [ -n "${GH_TOKEN:-}" ] || { echo "GH_REPO/GH_TOKEN absents : pas de Release"; return 0; }
  export GH_REPO GH_TOKEN
  gh release view "$TAG" >/dev/null 2>&1 && return 0
  local R APK NOTES
  R=$(mktemp -d)
  APK=$(ls "$WWW/x86_64/tlrouter-$VERSION-r"*.apk | sort -V | tail -1)
  cp "$WWW/iso/$ISO" "$APK" "$WWW/tlrouter-depot.rsa.pub" "$R/"
  ( cd "$R" && for f in *; do sha256sum "$f" > "$f.sha256"; done )
  NOTES=$(sed -n "/^## $VERSION\$/,/^## /{/^## /d;p}" "$DEPOT/CHANGELOG.md" 2>/dev/null | sed '/./,$!d')
  [ -n "$NOTES" ] || NOTES="TL-RouterOS $VERSION"
  NOTES="$NOTES

---
**Installation** : ISO ci-dessous (Rufus en mode DD, Etcher, Ventoy, ou VM), puis https://192.168.1.99 sur port2.
**Mises a jour** : depot apk signe $DEPOT_URL (\`execute update now\` sur le routeur).
**Alpine existante** : \`wget -qO- $DEPOT_URL/installer.sh | sh\`"
  gh release create "$TAG" "$R"/* --target "$(git -C "$DEPOT" rev-parse HEAD)" \
    --title "TL-RouterOS $VERSION" --notes "$NOTES"
  echo "==> Release $TAG publiee sur github.com/$GH_REPO"
  rm -rf "$R"
}

# site vitrine : regenere a chaque passage (suit le code), archive reproductible signee GPG.
# Le serveur web ne republie que si l'archive change.
site() {
  local G="$CLES/gnupg" S="$CACHE/site" A="$WWW/site/site.tar.gz"
  install -d -m 700 "$G"
  if ! gpg --homedir "$G" --list-secret-keys "TL-RouterOS site" >/dev/null 2>&1; then
    gpg --homedir "$G" --batch --pinentry-mode loopback --passphrase "" \
      --quick-generate-key "TL-RouterOS site <noreply@tech-linux.fr>" rsa4096 sign never
    echo "==> Cle GPG du site creee ($G, A SAUVEGARDER avec construction sauvegarder)"
  fi
  gpg --homedir "$G" --export "TL-RouterOS site" > "$WWW/depot.gpg.tmp" && mv "$WWW/depot.gpg.tmp" "$WWW/depot.gpg"
  rm -rf "$S"
  python3 "$DEPOT/outils/site/generer-site.py" "$DEPOT" "$S" "$DEPOT_URL" "${GH_REPO:-}" --iso "$WWW/iso"
  mkdir -p "$WWW/site"
  # empreinte du contenu (archive a date fixe) : rien a faire si le site n'a pas change
  local E
  E=$(tar --sort=name --owner=0 --group=0 --numeric-owner --mtime='@0' -cf - -C "$S" . | sha256sum | cut -d' ' -f1)
  if [ -f "$A" ] && [ -f "$A.sig" ] && [ "$E" = "$(cat "$A.contenu" 2>/dev/null)" ]; then return 0; fi
  # les fichiers prennent l'heure de cette construction : le serveur web copie avec
  # rsync -t, qui ignore un fichier de meme taille et meme date (0.1.0 -> 1.0.0 : meme taille !)
  tar --sort=name --owner=0 --group=0 --numeric-owner --mtime="@$(date +%s)" -cf - -C "$S" . | gzip -9n > "$A.tmp"
  mv "$A.tmp" "$A"; echo "$E" > "$A.contenu"
  gpg --homedir "$G" --batch --yes --pinentry-mode loopback --passphrase "" \
    --local-user "TL-RouterOS site" --detach-sign -o "$A.sig" "$A"
  echo "==> Site signe : $DEPOT_URL/site/site.tar.gz"
}

if ls "$WWW/x86_64/tlrouter-$VERSION-r"*.apk >/dev/null 2>&1 && [ -f "$WWW/iso/$ISO" ]; then
  site
  release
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
site
release
