#!/usr/bin/env python3
"""Telecharge des paquets Alpine et toutes leurs dependances, sans apk ni root.

    apk-recuperer.py [--monde <fichier>] <miroir/branche> <arch> <dossier> paquet...

Un nom precede de "?" est facultatif (ignore s'il n'existe pas dans cette version
d'Alpine). --monde ecrit les noms demandes qui existent (pour /etc/apk/world).
    ex. apk-recuperer.py https://dl-cdn.alpinelinux.org/alpine/v3.24 x86_64 fetch python3 nftables

Lit les APKINDEX de main et community, resout les dependances (noms, so:, cmd:, pc:)
et les paquets "install_if" (ex. dnsmasq-openrc quand dnsmasq et openrc sont la),
puis telecharge les .apk manquants dans <dossier>. Les paquets sont signes par
Alpine : apk verifie leur signature a l'installation.
"""
import io, os, re, sys, tarfile, urllib.request

REPOS = ("main", "community")


def lire_index(base, arch):
    pkgs = []
    for repo in REPOS:
        url = "%s/%s/%s/APKINDEX.tar.gz" % (base, repo, arch)
        data = urllib.request.urlopen(url, timeout=120).read()
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as t:
            txt = t.extractfile("APKINDEX").read().decode("utf-8", "replace")
        for bloc in txt.split("\n\n"):
            p = {"repo": repo}
            for l in bloc.splitlines():
                if len(l) > 2 and l[1] == ":":
                    p[l[0]] = l[2:]
            if "P" in p:
                pkgs.append(p)
    return pkgs


def nom(tok):
    return re.split(r"[<>=~]", tok, 1)[0]


def resoudre(pkgs, demandes, existe=None):
    par_nom, fournit = {}, {}
    for p in pkgs:
        par_nom.setdefault(p["P"], p)       # main avant community
    for p in pkgs:
        for tok in p.get("p", "").split():
            n = nom(tok)
            prio = int(p.get("k", "0") or 0)
            cur = fournit.get(n)
            if cur is None or prio > int(cur.get("k", "0") or 0):
                fournit[n] = p

    def trouver(n):
        return par_nom.get(n) or fournit.get(n)

    choisis = {}
    trouves = []
    for d in demandes:
        n = d.lstrip("?")
        if trouver(n) is not None:
            trouves.append(n)
        elif d.startswith("?"):
            print("facultatif absent de cette version : %s" % n)
        else:
            trouves.append(n)        # erreur signalee plus bas
    if existe is not None:
        existe.extend(trouves)
    pile = list(trouves)
    manquants = []

    def ajouter(n):
        p = trouver(n)
        if p is None:
            manquants.append(n)
            return
        if p["P"] in choisis:
            return
        choisis[p["P"]] = p
        for d in p.get("D", "").split():
            if not d.startswith("!"):
                pile.append(nom(d))

    while True:
        while pile:
            ajouter(pile.pop())
        # install_if : ajoute les paquets dont toutes les conditions sont presentes
        presents = set(choisis)
        for p in choisis.values():
            presents.update(nom(t) for t in p.get("p", "").split())
        nouveaux = [p["P"] for p in par_nom.values()
                    if "i" in p and p["P"] not in choisis
                    and all(nom(t) in presents for t in p["i"].split() if not t.startswith("!"))]
        if not nouveaux:
            break
        pile.extend(nouveaux)
    if manquants:
        sys.exit("paquets introuvables : " + " ".join(sorted(set(manquants))))
    return list(choisis.values())


def main():
    args = sys.argv[1:]
    monde = None
    if args[:1] == ["--monde"]:
        monde, args = args[1], args[2:]
    if len(args) < 4:
        sys.exit(__doc__)
    base, arch, dest = args[0].rstrip("/"), args[1], args[2]
    os.makedirs(dest, exist_ok=True)
    trouves = []
    liste = resoudre(lire_index(base, arch), args[3:], trouves)
    if monde:
        open(monde, "w").write("\n".join(trouves) + "\n")
    n = 0
    for p in liste:
        f = "%s-%s.apk" % (p["P"], p["V"])
        cible = os.path.join(dest, f)
        if os.path.exists(cible):
            continue
        url = "%s/%s/%s/%s" % (base, p["repo"], arch, f)
        with urllib.request.urlopen(url, timeout=300) as r, open(cible + ".part", "wb") as o:
            o.write(r.read())
        os.replace(cible + ".part", cible)
        n += 1
    print("%d paquets resolus, %d telecharges" % (len(liste), n))


if __name__ == "__main__":
    main()
