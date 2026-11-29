#!/usr/bin/env python3
"""TL-RouterOS - site vitrine (tl-router.tech-linux.fr), genere par la recette de construction.

    python3 outils/site/generer-site.py <depot-git> <sortie> <depot-url> [proprietaire/depot-github]

<depot-url> : adresse publique du depot (ex. https://deb.tech-linux.fr/tlrouteros) ;
l'ISO est lue dans <depot-git>/../publie/iso ou via --iso <dossier>, les liens pointent
vers <depot-url>/iso/.

Ecrit dans <sortie> : index.html, fonctions.html, installation.html, commandes.html
(generee depuis le schema de configuration), mises-a-jour.html, notes-de-version.html,
site.css, site.js, img/. Aucune ressource externe. Le sitemap.xml est ajoute par le
serveur web (il connait le domaine du site).
"""
import html
import os
import re
import shutil
import sys

ICI = os.path.dirname(os.path.abspath(__file__))
e = html.escape


def md_inline(t):
    t = html.escape(t, quote=False)
    t = re.sub(r"`([^`]+)`", r"<code>\1</code>", t)
    t = re.sub(r"\*\*([^*]+)\*\*", r"<strong>\1</strong>", t)
    return t


def changelog(chemin):
    """CHANGELOG.md -> [(version, html)]"""
    try:
        texte = open(chemin, encoding="utf-8").read()
    except OSError:
        return []
    versions, cour, lignes = [], None, []

    def fermer():
        if cour is None:
            return
        out, liste = [], False
        for l in lignes:
            if l.startswith("- "):
                if not liste:
                    out.append("<ul>")
                    liste = True
                out.append("<li>%s</li>" % md_inline(l[2:]))
            else:
                if liste:
                    out.append("</ul>")
                    liste = False
                if l.strip():
                    out.append("<p>%s</p>" % md_inline(l))
        if liste:
            out.append("</ul>")
        versions.append((cour, "\n".join(out)))

    for l in texte.splitlines():
        m = re.match(r"^## +(\S+)", l)
        if m:
            fermer()
            cour, lignes = m.group(1), []
        elif cour is not None:
            lignes.append(l.rstrip())
    fermer()
    return versions


def taille(n):
    for u in ("o", "Ko", "Mo", "Go"):
        if n < 1024 or u == "Go":
            return ("%d %s" % (n, u)) if u == "o" else ("%.1f %s" % (n, u)).replace(".", ",")
        n /= 1024.0


def iso_publiee(dossier, version):
    f = "TL-RouterOS-%s-x86_64.iso" % version
    p = os.path.join(dossier or "", f)
    if not dossier or not os.path.isfile(p):
        return None
    try:
        sha = open(p + ".sha256").read().split()[0]
    except (OSError, IndexError):
        sha = ""
    return {"fichier": f, "taille": os.path.getsize(p), "sha": sha}


ICONES = {
    "pare-feu": '<path d="M12 3l7 3v6c0 4.5-3 7.5-7 9-4-1.5-7-4.5-7-9V6z"/><path d="M9 12l2 2 4-4"/>',
    "interfaces": '<rect x="3" y="3" width="7" height="7" rx="1.5"/><rect x="14" y="3" width="7" height="7" rx="1.5"/>'
                  '<rect x="8.5" y="14" width="7" height="7" rx="1.5"/><path d="M6.5 10v2h11v-2M12 12v2"/>',
    "vpn": '<rect x="4" y="10" width="16" height="11" rx="2"/><path d="M8 10V7a4 4 0 0 1 8 0v3"/>',
    "services": '<circle cx="12" cy="12" r="3"/><path d="M12 2v3M12 19v3M2 12h3M19 12h3M4.9 4.9l2.1 2.1M17 17l2.1 2.1'
                'M4.9 19.1L7 17M17 7l2.1-2.1"/>',
    "cli": '<path d="M4 6l5 5-5 5M11 17h8"/>',
    "web": '<rect x="3" y="4" width="18" height="14" rx="2"/><path d="M3 8h18M7 21h10"/>',
    "maj": '<path d="M4 12a8 8 0 1 0 2.4-5.7L4 8.6"/><path d="M4 4v4.6h4.6"/>',
}

FONCTIONS = [
    ("pare-feu", "Pare-feu et NAT", "Politiques ordonnées, objets adresses et services, VIP, IP pools, plages horaires."),
    ("interfaces", "Interfaces", "Ports physiques, VLAN, agrégats LACP, ponts, zones ; IP fixe, DHCP ou PPPoE."),
    ("vpn", "VPN", "WireGuard, IPsec IKEv2, OpenVPN et SSL VPN, en modules à installer à la demande."),
    ("services", "Services réseau", "DNS, serveur et relais DHCP, DDNS intégré, NTP, SNMP, syslog, portail captif."),
    ("cli", "CLI façon FortiOS", "config, edit, set, next, end : la syntaxe des pare-feu du marché."),
    ("web", "Interface web", "Tableau de bord, configuration complète et console, en HTTPS."),
    ("maj", "Léger et sûr", "Alpine Linux en RAM sur 1 Go, retour arrière automatique, mises à jour signées."),
]

GROUPES = [
    ("Interfaces et routage", [
        ("Ports physiques", "Détectés et nommés port1, port2… dans l'ordre des cartes, figés à l'installation."),
        ("VLAN 802.1Q", "Interfaces VLAN sur n'importe quel port ou agrégat."),
        ("Agrégats LACP", "Plusieurs ports en un seul lien, LACP actif ou passif."),
        ("Ponts et zones", "Ports regroupés en commutateur logiciel, zones pour écrire des politiques communes."),
        ("WAN multiples", "DHCP, IP fixe ou PPPoE, surveillance de lien et bascule automatique."),
        ("Routage", "Routes statiques avec distance et priorité, routage par politique (source, service)."),
    ]),
    ("Pare-feu", [
        ("Politiques ordonnées", "Interfaces d'entrée et de sortie, adresses, services, horaires, action et journalisation."),
        ("Objets", "Adresses (réseau, plage, FQDN), groupes, services personnalisés et groupes de services."),
        ("NAT", "NAT source par politique, IP pools, VIP pour publier des serveurs internes."),
        ("Limitation de débit", "Shapers par politique pour garder de la bande passante."),
        ("Accélération", "Flux établis traités en chemin rapide (flowtable du noyau)."),
    ]),
    ("VPN (modules)", [
        ("WireGuard", "Tunnels site à site ou nomades, profils clients générés par la CLI."),
        ("IPsec IKEv2", "strongSwan, interfaces de tunnel routées, utilisateurs EAP pour les nomades."),
        ("OpenVPN et SSL VPN", "Serveur OpenVPN, accès distant authentifié par les comptes locaux, RADIUS ou LDAP."),
    ]),
    ("Services", [
        ("DNS", "Relais avec cache, enregistrements locaux, zones internes."),
        ("DHCP", "Serveur par interface avec réservations, ou relais vers un serveur existant."),
        ("DDNS intégré", "Cloudflare, OVH, DuckDNS, No-IP, DynDNS ou fournisseur personnalisé."),
        ("Portail captif", "Par interface : page de connexion, comptes locaux, RADIUS ou LDAP, exemptions."),
        ("Supervision", "SNMP, syslog distant, NTP, sauvegarde automatique de la configuration."),
    ]),
    ("Administration", [
        ("CLI façon FortiOS", "En SSH et sur la console série : config, edit, set, show, get, execute, diagnose."),
        ("Interface web HTTPS", "Tableau de bord en direct, tous les réglages, console CLI intégrée."),
        ("Retour arrière", "Une modification non confirmée est annulée : on ne perd jamais l'accès."),
        ("Modules", "execute module install wireguard : les fonctions facultatives s'installent à la demande."),
    ]),
]

GITHUB_ICO = ('<svg class="gh" viewBox="0 0 16 16" aria-hidden="true"><path fill="currentColor" d="M8 0C3.58 0 0 3.58 0 8'
              'c0 3.54 2.29 6.53 5.47 7.59.4.07.55-.17.55-.38 0-.19-.01-.82-.01-1.49-2.01.37-2.53-.49-2.69-.94-.09-.23-.48-.94'
              '-.82-1.13-.28-.15-.68-.52-.01-.53.63-.01 1.08.58 1.23.82.72 1.21 1.87.87 2.33.66.07-.52.28-.87.51-1.07-1.78-.2-3.64'
              '-.89-3.64-3.95 0-.87.31-1.59.82-2.15-.08-.2-.36-1.02.08-2.12 0 0 .67-.21 2.2.82.64-.18 1.32-.27 2-.27.68 0 1.36.09 2'
              ' .27 1.53-1.04 2.2-.82 2.2-.82.44 1.1.16 1.92.08 2.12.51.56.82 1.27.82 2.15 0 3.07-1.87 3.75-3.65 3.95.29.25.54.73'
              '.54 1.48 0 1.07-.01 1.93-.01 2.2 0 .21.15.46.55.38A8.013 8.013 0 0016 8c0-4.42-3.58-8-8-8z"/></svg>')

PAGES = [
    ("index.html", "Présentation"),
    ("fonctions.html", "Fonctions"),
    ("installation.html", "Installation"),
    ("commandes.html", "Commandes"),
    ("mises-a-jour.html", "Mises à jour"),
    ("notes-de-version.html", "Versions"),
]


def icone(nom):
    return ('<svg class="ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" '
            'stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">%s</svg>' % ICONES[nom])


def lien(f):
    return "./" if f == "index.html" else f


def gabarit(titre, description, corps, version, github, actuelle="index.html"):
    gh = "https://github.com/%s" % github if github else ""
    nav = '<a href="./" aria-current="page">TL-RouterOS</a>'
    if gh:
        nav += '<a class="nav-gh" href="%s">%sGitHub</a>' % (e(gh), GITHUB_ICO)
    sous = "".join('<a href="%s"%s>%s</a>' % (lien(f), ' aria-current="page"' if f == actuelle else "", e(l))
                   for f, l in PAGES)
    pied_gh = ('<a href="%s">%sCode source</a>' % (e(gh), GITHUB_ICO)) if gh else ""
    return """<!doctype html>
<html lang="fr">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="dark">
<title>{titre}</title>
<meta name="description" content="{desc}">
<link rel="icon" href="img/favicon.png">
<link rel="stylesheet" href="site.css">
<script src="site.js" defer></script>
</head>
<body>
<header class="barre">
  <div class="largeur barre-in">
    <a class="marque" href="./"><img src="img/logo.svg" alt="" width="26" height="30">TL-RouterOS</a>
    <nav aria-label="Rubriques">{nav}</nav>
  </div>
  <div class="sous-barre"><div class="largeur"><nav class="sous-menu" aria-label="Pages">{sous}</nav></div></div>
</header>

<main id="haut">
{corps}
</main>

<footer class="pied">
  <div class="largeur pied-in"><span>TL-RouterOS {version} · famille TECH-LINUX, avec <a href="https://tl-switch.tech-linux.fr/">TL-SwitchOS</a></span>
  <span class="pied-liens"><a href="notes-de-version.html">Notes de version</a>{pied_gh}</span></div>
</footer>
</body>
</html>
""".format(titre=e(titre), desc=e(description), nav=nav, sous=sous, corps=corps, version=e(version), pied_gh=pied_gh)


def entete_doc(titre, chapo):
    return ('<section class="doc-tete"><div class="largeur"><h1>%s</h1><p class="chapo">%s</p></div></section>'
            % (titre, chapo))


def page_accueil(version, iso, depot_url, captures, github):
    gh = "https://github.com/%s" % github if github else ""
    dl = depot_url.rstrip("/") + "/iso/"
    gh_btn = '<a class="btn" href="%s">%sGitHub</a>' % (e(gh), GITHUB_ICO) if gh else ""
    if iso:
        hero_btn = '<a class="btn primaire" href="#telecharger">Télécharger</a>'
        carte_dl = (
            '<div class="dl-carte"><div><p class="dl-titre">TL-RouterOS {v}</p>'
            '<p class="muet">Image ISO · x86_64 · BIOS et UEFI · {t}</p></div>'
            '<a class="btn primaire" href="{dl}{f}" download>Télécharger l\'ISO</a>'
            '<div class="sha"><span>SHA-256</span><code>{s}</code>'
            '<button class="copier" type="button" data-copie="{s}" aria-label="Copier le SHA-256">Copier</button></div>'
            '</div>').format(v=e(version), t=taille(iso["taille"]), dl=e(dl), f=e(iso["fichier"]), s=e(iso["sha"] or "?"))
    else:
        hero_btn = '<span class="btn desactive">ISO bientôt disponible</span>'
        carte_dl = ('<div class="dl-carte"><div><p class="dl-titre">TL-RouterOS {v}</p>'
                    '<p class="muet">L\'image ISO arrive bientôt.</p></div></div>').format(v=e(version))
    plus = ('<p class="muet centre">Quoi de neuf : <a href="notes-de-version.html">notes de version</a>%s</p>'
            % (' · versions précédentes : <a href="%s/releases">GitHub</a>' % e(gh) if gh else ""))
    fonctions = "\n".join('<article class="carte">%s<h3>%s</h3><p>%s</p></article>' % (icone(i), t, d)
                          for i, t, d in FONCTIONS)
    apercu = ""
    if captures:
        f, l = captures[0]
        apercu = ('<section class="bloc largeur apercu"><figure><img src="img/%s" alt="%s" loading="lazy">'
                  '<figcaption>%s</figcaption></figure></section>' % (f, e(l), e(l)))
    corps = """<section class="hero">
  <div class="largeur hero-in">
    <p class="surtitre"><span class="point"></span>Version {version} disponible</p>
    <h1>Le routeur pare-feu,<br><span class="degrade">sur n'importe quel PC.</span></h1>
    <p class="chapo">TL-RouterOS transforme un PC ou une VM à plusieurs ports Ethernet en routeur pare-feu complet : NAT, VPN, DHCP, DNS, portail captif. Il tient sur 1 Go et tourne en mémoire.</p>
    <div class="actions">{hero_btn}{gh_btn}</div>
    <div class="console" aria-label="Exemple de session CLI">
<pre><span class="p">TL-Router #</span> config firewall policy
<span class="p">TL-Router (policy) #</span> edit 2
<span class="p">TL-Router (2) #</span> set name "LAN-vers-DMZ"
<span class="p">TL-Router (2) #</span> set srcintf port2
<span class="p">TL-Router (2) #</span> set dstintf port3
<span class="p">TL-Router (2) #</span> set srcaddr all
<span class="p">TL-Router (2) #</span> set dstaddr all
<span class="p">TL-Router (2) #</span> set service HTTPS SSH
<span class="p">TL-Router (2) #</span> set action accept
<span class="p">TL-Router (2) #</span> next
<span class="p">TL-Router (policy) #</span> end
<span class="p">TL-Router #</span></pre>
    </div>
  </div>
</section>

<div class="puces largeur" aria-label="Fonctions">
  <span>NAT</span><span>VLAN</span><span>LACP</span><span>WireGuard</span><span>IPsec</span><span>OpenVPN</span><span>SSL VPN</span><span>DHCP</span><span>DDNS</span><span>Portail captif</span>
</div>

<section id="fonctions" class="bloc largeur">
  <h2>Un vrai pare-feu, sans boîtier propriétaire</h2>
  <p class="intro">Basé sur Alpine Linux, administré comme les pare-feu du marché.</p>
  <div class="grille">
{fonctions}
  </div>
  <p class="suite"><a href="fonctions.html">Toutes les fonctions →</a></p>
</section>

{apercu}

<section id="installer" class="bloc largeur">
  <h2>Installé en quelques minutes</h2>
  <ol class="etapes">
    <li><span>1</span><h3>Graver</h3><p>L'ISO sur une clé USB, ou la monter dans une VM.</p></li>
    <li><span>2</span><h3>Répondre</h3><p>Nom, port WAN, port LAN, mot de passe, disque.</p></li>
    <li><span>3</span><h3>Administrer</h3><p>https://192.168.1.99 ou ssh admin@192.168.1.99.</p></li>
  </ol>
  <p class="muet centre">PC ou VM x86_64 · 2 ports Ethernet · 512 Mo de RAM · 1 Go de disque</p>
  <p class="suite"><a href="installation.html">Guide d'installation →</a></p>
</section>

<section id="telecharger" class="bloc largeur">
  <h2>Télécharger</h2>
  {carte_dl}
  {plus}
</section>""".format(version=e(version), hero_btn=hero_btn, gh_btn=gh_btn, fonctions=fonctions, apercu=apercu,
                       carte_dl=carte_dl, plus=plus)
    return gabarit("TL-RouterOS : routeur pare-feu libre sur PC", "TL-RouterOS : un PC ou une VM devient un routeur "
                   "pare-feu complet (NAT, VPN WireGuard, IPsec, OpenVPN, DHCP, DNS, portail captif).",
                   corps, version, github)


def page_fonctions(version, github, captures):
    blocs = []
    for titre, items in GROUPES:
        blocs.append('<section class="doc-groupe"><h2>%s</h2><div class="grille">%s</div></section>' % (
            e(titre), "".join('<article class="carte"><h3>%s</h3><p>%s</p></article>' % (e(a), e(b))
                              for a, b in items)))
    for f, l in captures[1:]:
        blocs.append('<section class="bloc apercu"><figure><img src="img/%s" alt="%s" loading="lazy">'
                     '<figcaption>%s</figcaption></figure></section>' % (f, e(l), e(l)))
    corps = entete_doc("Fonctions", "Un routeur pare-feu complet, avec les modules dont tu as besoin.") + \
        '<div class="largeur doc">%s</div>' % "".join(blocs)
    return gabarit("Fonctions · TL-RouterOS", "Fonctions de TL-RouterOS : pare-feu, NAT, VLAN, LACP, WireGuard, "
                   "IPsec, OpenVPN, DHCP, DNS, DDNS, portail captif.", corps, version, github, "fonctions.html")


def page_installation(version, github, depot_url):
    corps = entete_doc("Installation", "De la clé USB au routeur en service, en quelques minutes.") + """
<div class="largeur doc texte">
<h2>Matériel</h2>
<ul>
<li>PC ou machine virtuelle x86_64 (BIOS ou UEFI), 512 Mo de RAM, 1 Go de disque.</li>
<li>Au moins 2 ports Ethernet : un pour Internet (WAN), un pour le réseau local (LAN). En VM : une carte réseau virtuelle par port.</li>
<li>Toutes les fonctions et tous les modules sont sur l'ISO : l'installation ne demande pas Internet.</li>
</ul>

<h2>Vérifier l'image</h2>
<pre>sha256sum -c TL-RouterOS-{v}-x86_64.iso.sha256</pre>
<p>La ligne doit se terminer par <code>OK</code>. Sous Windows : <code>Get-FileHash</code> dans PowerShell.</p>

<h2>Installer</h2>
<ol>
<li>Grave l'ISO sur une clé USB (Rufus en mode DD, balenaEtcher, Ventoy ou <code>dd</code>), ou monte-la dans la VM.</li>
<li>Démarre dessus. Le menu propose l'écran ou la console série (115200 bauds).</li>
<li>L'installateur liste les ports détectés et demande : le nom du routeur, le port WAN, le port LAN et son adresse, le serveur DHCP, le mot de passe admin.</li>
<li>Choisis le disque et tape <code>EFFACER</code> pour confirmer. Une partition de 1 Go est créée : le système démarre en mémoire et y enregistre sa configuration. Une coupure de courant ne peut pas l'abîmer.</li>
<li>Retire la clé : le routeur redémarre, prêt.</li>
</ol>

<h2>Sur une Alpine Linux existante</h2>
<pre>wget -qO- {d}/installer.sh | sh
reboot</pre>
<p>Le script ajoute le dépôt signé de TL-RouterOS et installe le paquet <code>tlrouter</code>. Les versions suivantes arrivent par <code>execute update now</code>.</p>

<h2>Config d'usine</h2>
<table class="tableau">
<tr><th>Élément</th><th>Réglage</th></tr>
<tr><td><code>port1</code></td><td>WAN, adresse en DHCP, ping seulement</td></tr>
<tr><td><code>port2</code></td><td>LAN <code>192.168.1.99/24</code>, serveur DHCP <code>.110</code> à <code>.210</code>, DNS, HTTPS et SSH</td></tr>
<tr><td>Politique 1</td><td>LAN vers WAN avec NAT</td></tr>
<tr><td>Compte</td><td><code>admin</code> / <code>admin</code> (sauf mot de passe choisi à l'installation)</td></tr>
</table>

<h2>Accès</h2>
<table class="tableau">
<tr><th>Accès</th><th>Comment</th></tr>
<tr><td>Web</td><td><code>https://192.168.1.99</code> (certificat auto-signé)</td></tr>
<tr><td>SSH</td><td><code>ssh admin@192.168.1.99</code>, CLI directe</td></tr>
<tr><td>Console</td><td>Écran local ou série <code>ttyS0</code> 115200 8N1</td></tr>
</table>

<h2>Première configuration</h2>
<pre>config system global
    set hostname "routeur01"
end
config system interface
    edit "port3"
        set ip 192.168.10.1/24
        set allowaccess ping
    next
end
config firewall policy
    edit 2
        set srcintf "port2"
        set dstintf "port3"
        set srcaddr "all"
        set dstaddr "all"
        set service "ALL"
        set action accept
    next
end
execute confirm</pre>
<p>Toutes les commandes : <a href="commandes.html">référence des commandes</a>.</p>
</div>""".format(v=e(version), d=e(depot_url))
    return gabarit("Installation · TL-RouterOS", "Installer TL-RouterOS depuis une clé USB ou dans une VM : matériel, "
                   "étapes, config d'usine et première configuration.", corps, version, github, "installation.html")


def charger_schema(depot):
    """Lit le schema de configuration et les commandes execute directement dans le code."""
    sys.dont_write_bytecode = True
    sys.path.insert(0, depot)
    try:
        from tlrouter import schema, execute
        try:
            from tlrouter import status
            gets = [g[0] if isinstance(g, tuple) else g for g in status.GETTERS]
        except Exception:
            gets = []
        return schema.SCHEMA, getattr(execute, "WORDS", {}), gets, getattr(schema, "MODULES", {})
    except Exception as ex:          # la page des commandes ne doit jamais bloquer la construction
        print("commandes : schema illisible (%s)" % ex, file=sys.stderr)
        return {}, {}, [], {}


def decrire(f):
    t = f.get("type", "")
    if t == "enum":
        return " | ".join(f.get("choices", []))
    if t == "bool":
        return "enable | disable"
    if t in ("reflist", "ref"):
        return "nom(s) dans %s" % f.get("target", "")
    return t


def page_commandes(version, github, depot):
    sch, words, gets, modules = charger_schema(depot)
    sections = []
    gen = [
        ("config &lt;chemin&gt;", "Entrer dans une partie de la configuration"),
        ("edit &lt;nom&gt; / next", "Ouvrir ou créer une entrée d'une table, puis la valider"),
        ("set / unset / append / unselect", "Régler, remettre par défaut, ajouter ou retirer une valeur"),
        ("move / rename / clone / delete / purge", "Gérer les entrées d'une table"),
        ("show / get", "Afficher la configuration ou un état"),
        ("end / abort", "Appliquer ou abandonner les changements"),
        ("execute confirm / rollback", "Garder ou annuler une modification (retour arrière automatique sinon)"),
    ]
    sections.append('<section class="doc-groupe"><h2>Syntaxe</h2><table class="tableau commandes">'
                    '<tr><th>Commande</th><th>Rôle</th></tr>%s</table></section>'
                    % "".join('<tr><td><code>%s</code></td><td>%s</td></tr>' % (a, e(b)) for a, b in gen))
    if words:
        sections.append('<section class="doc-groupe"><h2>execute</h2><table class="tableau commandes">'
                        '<tr><th>Commande</th><th>Rôle</th></tr>%s</table></section>'
                        % "".join('<tr><td><code>execute %s</code></td><td>%s</td></tr>' % (e(w), e(h))
                                  for w, h in sorted(words.items())))
    if gets:
        sections.append('<section class="doc-groupe"><h2>get (état en direct)</h2><table class="tableau commandes">'
                        '<tr><th>Commande</th><th>Rôle</th></tr>%s</table></section>'
                        % "".join('<tr><td><code>get %s</code></td><td>État en direct</td></tr>' % e(g) for g in gets))
    for chemin, d in sch.items():
        champs = d.get("fields", {})
        rangs = "".join('<tr><td><code>set %s</code></td><td>%s%s</td></tr>' % (
            e(n), e(f.get("help") or decrire(f)),
            (" · défaut : <code>%s</code>" % e(" ".join(f["default"]) if isinstance(f["default"], list)
                                              else str(f["default"]))) if f.get("default") not in (None, "", []) else "")
            for n, f in champs.items())
        genre = "table (edit &lt;nom&gt;)" if d.get("kind") == "table" else "réglages"
        sections.append('<section class="doc-groupe"><h2>config %s</h2><p class="muet">%s</p>'
                        '<table class="tableau commandes"><tr><th>Commande</th><th>Valeurs</th></tr>%s</table></section>'
                        % (e(chemin), genre, rangs))
    mods = ""
    if modules:
        mods = "<p class=\"muet\">Modules : %s (<code>execute module install &lt;nom&gt;</code>).</p>" % \
            ", ".join("<code>%s</code>" % e(m) for m in modules)
    corps = entete_doc("Commandes", "Référence de la CLI, générée à partir du code de la version %s." % e(version)) + """
<div class="largeur doc">
<div class="filtre"><input type="search" id="filtre" placeholder="Chercher une commande (ex. policy, vip, wireguard)" aria-label="Chercher une commande"></div>
<p class="muet">Syntaxe à la façon FortiOS. Tab complète, <code>?</code> affiche l'aide. Les mêmes commandes passent par la console de l'interface web.</p>
{mods}
{sections}
</div>""".format(mods=mods, sections="".join(sections))
    return gabarit("Commandes · TL-RouterOS", "Référence des commandes de la CLI de TL-RouterOS.",
                   corps, version, github, "commandes.html")


def page_maj(version, github, depot_url):
    corps = entete_doc("Mises à jour", "Les nouvelles versions s'installent sans réinstaller ni perdre la configuration.") + """
<div class="largeur doc texte">
<h2>Par le dépôt signé</h2>
<p>TL-RouterOS est un paquet Alpine, <code>tlrouter</code>, publié sur un dépôt signé (<code>{d}</code>). Une seule commande met à jour TL-RouterOS, Alpine et les modules :</p>
<pre>execute update check
execute update now</pre>
<h2>Filet de sécurité</h2>
<ul>
<li>Paquets et index signés : le routeur n'accepte que ce qui est signé par la clé installée avec l'ISO.</li>
<li>Le système tourne en mémoire : la configuration enregistrée sur le disque est rechargée à chaque démarrage.</li>
<li>Après une modification de configuration risquée, <code>execute confirm</code> la garde ; sans confirmation, elle est annulée automatiquement.</li>
</ul>
<p>Le détail de chaque version : <a href="notes-de-version.html">notes de version</a>.</p>
</div>""".format(d=e(depot_url))
    return gabarit("Mises à jour · TL-RouterOS", "Mettre à jour TL-RouterOS par son dépôt apk signé.",
                   corps, version, github, "mises-a-jour.html")


def page_versions(version, github, versions):
    blocs = "".join('<section class="version" id="v%s"><h2>%s%s</h2>%s</section>' % (
        e(v), e(v), ' <span class="badge">actuelle</span>' if v == version else "", contenu)
        for v, contenu in versions)
    corps = entete_doc("Notes de version", "Ce qui change à chaque version de TL-RouterOS.") + \
        '<div class="largeur doc texte">%s</div>' % (blocs or "<p>Aucune note de version.</p>")
    return gabarit("Notes de version · TL-RouterOS", "Historique des versions de TL-RouterOS.",
                   corps, version, github, "notes-de-version.html")


def ecrire(www, nom, contenu):
    tmp = os.path.join(www, "." + nom + ".tmp")
    with open(tmp, "w", encoding="utf-8") as fh:
        fh.write(contenu)
    os.replace(tmp, os.path.join(www, nom))


def main():
    args = sys.argv[1:]
    iso_dir = None
    if "--iso" in args:
        i = args.index("--iso")
        iso_dir = args[i + 1] if i + 1 < len(args) else sys.exit(__doc__)
        del args[i:i + 2]
    if len(args) not in (3, 4):
        sys.exit(__doc__)
    depot, www, depot_url = args[0], args[1], args[2].rstrip("/")
    if not re.match(r"^https?://[A-Za-z0-9.:-]+(/[A-Za-z0-9._/-]*)?$", depot_url):
        sys.exit("adresse du depot invalide : %s" % depot_url)
    github = args[3] if len(args) == 4 and re.match(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$", args[3]) else ""
    m = re.search(r'^VERSION\s*=\s*"([^"]+)"', open(os.path.join(depot, "tlrouter", "cli.py")).read(), re.M)
    version = m.group(1) if m else "?"

    img = os.path.join(www, "img")
    os.makedirs(img, exist_ok=True)
    for f in ("logo.svg", "favicon.png"):
        src = os.path.join(depot, "tlrouter", "web", f)
        if os.path.exists(src):
            shutil.copyfile(src, os.path.join(img, f))
    captures = []
    for f, l in (("web-tableau-de-bord.png", "Le tableau de bord de l'interface web"),
                 ("web-politique.png", "Une politique de pare-feu dans l'interface web"),
                 ("web-adresses.png", "Les objets adresses")):
        src = os.path.join(depot, "docs", "captures", f)
        if os.path.exists(src):
            shutil.copyfile(src, os.path.join(img, f))
            captures.append((f, l))
    for f in ("site.css", "site.js"):
        shutil.copyfile(os.path.join(ICI, f), os.path.join(www, f))

    versions = changelog(os.path.join(depot, "CHANGELOG.md"))
    ecrire(www, "index.html", page_accueil(version, iso_publiee(iso_dir, version), depot_url, captures, github))
    ecrire(www, "fonctions.html", page_fonctions(version, github, captures))
    ecrire(www, "installation.html", page_installation(version, github, depot_url))
    ecrire(www, "commandes.html", page_commandes(version, github, depot))
    ecrire(www, "mises-a-jour.html", page_maj(version, github, depot_url))
    ecrire(www, "notes-de-version.html", page_versions(version, github, versions))
    print("site genere : %s (%d pages)" % (www, len(PAGES)))


if __name__ == "__main__":
    main()
