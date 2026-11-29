# TL-RouterOS

**Un PC ou une VM à plusieurs ports Ethernet devient un routeur pare-feu complet, sur moins de 1 Go de disque.**

TL-RouterOS repose sur Alpine Linux. Le routage, le filtrage et le NAT se font dans le noyau (nftables, flowtables) : rien ne passe par un programme en espace utilisateur sur le chemin des paquets. On l'administre avec une CLI façon FortiOS en SSH ou en console série, ou depuis une interface web HTTPS.

## Fonctions

| Domaine | Fonctions |
|---|---|
| Interfaces | ports physiques `port1..N` figés par adresse MAC, VLAN 802.1Q, agrégats LACP (802.3ad) ou statiques, ponts, boucles, MTU, adresse MAC forcée, adresses secondaires |
| Adressage WAN | statique, client DHCP, PPPoE (module `pppoe`), distance de la route reçue |
| Pare-feu | zones, objets adresses (réseau, plage, FQDN, MAC) et groupes, services et groupes de services, politiques ordonnées (`move`), horaires, journalisation, refus implicite |
| NAT | NAT source (masquerade ou pool d'IP publiques) par politique, VIP et redirection de ports |
| Routage | routes statiques (distance, priorité, trou noir), routage par politique (PBR), double WAN avec bascule (`system link-monitor`), retour par le WAN d'arrivée |
| Services | serveur DHCP (réservations, options), relais DHCP, DNS cache et local, DDNS (Cloudflare, OVH, DuckDNS, No-IP, DynDNS, URL perso), NTP client et serveur, SNMP, syslog distant, limitation de débit |
| VPN (modules) | WireGuard, OpenVPN, VPN SSL (OpenVPN en TCP, utilisateurs locaux), IPsec IKEv1/IKEv2 site à site et nomades EAP (strongSwan) |
| Portail captif (module) | par interface, exemptions MAC/IP |
| Fiabilité | retour arrière automatique d'une modif non confirmée, gardien supervisé, système en RAM (mode diskless Alpine) |

Les modules s'installent depuis la CLI : `execute module install wireguard`.

## La CLI

```
TL-Router # config system interface
TL-Router (interface) # edit port3
TL-Router (port3) # set ip 10.10.0.1/24
TL-Router (port3) # set allowaccess ping https ssh
TL-Router (port3) # next
TL-Router (interface) # end
Applique. Confirme automatiquement a la prochaine commande (sinon retour arriere dans 300 s).

TL-Router # config firewall policy
TL-Router (policy) # edit 0
nouvelle entree '2' ajoutee
TL-Router (2) # set srcintf port3
TL-Router (2) # set dstintf port1
TL-Router (2) # set srcaddr all
TL-Router (2) # set dstaddr all
TL-Router (2) # set service ALL
TL-Router (2) # set action accept
TL-Router (2) # set nat enable
TL-Router (2) # end
```

Les mots-clés s'abrègent (`conf sys int`), `?` liste les choix et Tab complète. `abort` annule le bloc en cours.

| Commande | Rôle |
|---|---|
| `show [chemin] [full-configuration]` | configuration au format CLI |
| `get system status`, `get system interface physical`, `get router info routing-table all` | état |
| `get system dhcp lease-list`, `get system arp`, `get system link-monitor status` | état |
| `execute ping`, `traceroute`, `confirm`, `rollback`, `backup config`, `restore config`, `factoryreset`, `reboot` | actions |
| `execute module list / install / remove` | modules |
| `execute wireguard genkey`, `execute wireguard client-config <tunnel> <pair>` | WireGuard |
| `diagnose sys session list`, `diagnose sniffer packet port1 'port 53'`, `diagnose firewall ruleset` | diagnostic |

### Retour arrière automatique

Une modification faite à distance (SSH ou web) est appliquée tout de suite, puis annulée au bout de `rollback-timeout` secondes (300 par défaut) si elle n'est pas confirmée. Taper n'importe quelle commande ensuite la confirme : si on peut encore taper, c'est que l'accès tient. Si la modif coupe la session, le routeur revient seul à la dernière config confirmée.

## Interface web

HTTPS sur le port d'administration (443 par défaut), certificat auto-signé créé au premier démarrage. Tous les menus sont générés à partir du schéma de la config : interfaces, zones, DHCP, DNS, DDNS, routes, politiques, adresses, services, VIP, pools NAT, VPN, utilisateurs, système, modules, sauvegarde et console CLI. Chaque formulaire affiche les commandes CLI qu'il va envoyer, et le retour arrière automatique s'applique comme en SSH.

| Tableau de bord | Politique |
|---|---|
| ![Tableau de bord](docs/captures/web-tableau-de-bord.png) | ![Politique](docs/captures/web-politique.png) |

Le même service sert la page du portail captif (HTTP, port 8008) sur les interfaces en `set security-mode captive-portal`.

## Installation

### ISO (recommandé)

Sur une machine Linux x86_64 reliée à Internet (Debian, Ubuntu, Proxmox) :

```bash
sudo bash construire-iso.sh
```

Le script télécharge l'ISO officielle Alpine « standard », ajoute à son dépôt les paquets du routeur et de tous les modules (installation possible sans Internet), fabrique le paquet `tlrouter`, signe ce dépôt avec `cles/tlrouter-depot.rsa` (créée la première fois, à garder hors de GitHub) et ajoute l'installateur. Résultat : `TL-RouterOS-<version>-x86_64.iso`, BIOS et UEFI.

Au démarrage de l'ISO, l'installateur demande le nom, le port WAN, le port LAN et son adresse, le mot de passe admin et le disque. Il crée une partition FAT32 de 1 Go : le système y est copié tel quel, démarre en RAM et y enregistre sa config (`lbu`). Une coupure de courant ne peut pas abîmer le système.

### Sur une Alpine déjà installée

```bash
wget -qO- https://deb.tech-linux.fr/tlrouteros/installer.sh | sh   # depuis le dépôt
sh outils/installer-sur-alpine.sh --sources                         # ou depuis les sources
reboot
```

## Dépôt de paquets (apk)

Le routeur est un vrai paquet Alpine `tlrouter`, signé, servi sur **https://deb.tech-linux.fr/tlrouteros** à côté de TL-SwitchOS :

| Adresse | Contenu |
|---|---|
| `/tlrouteros/x86_64/` | paquets `tlrouter` et `APKINDEX.tar.gz` signé |
| `/tlrouteros/iso/` | ISO d'installation de la dernière version |
| `/tlrouteros/tlrouter-depot.rsa.pub` | clé publique du dépôt |
| `/tlrouteros/installer.sh` | installation sur une Alpine existante |

**Sur srv-depot** (le serveur de construction de TL-SwitchOS), la recette `outils/publier-depot.sh` construit tout dès que `VERSION` change dans `tlrouter/cli.py` :

```bash
construction ajouter tlrouteros    # tech-linux-fr/tl-routeros, branche main,
                                   # recette outils/publier-depot.sh, https://deb.tech-linux.fr/tlrouteros
construction lancer tlrouteros
construction sauvegarder tlrouteros
```

Chaque nouvelle `VERSION` (avec sa section `## X.Y.Z` dans `CHANGELOG.md`) publie aussi une **Release GitHub** avec l'ISO, le paquet et la clé publique.

Le **site** https://tl-router.tech-linux.fr est généré à chaque passage (`outils/site/generer-site.py`), signé GPG et récupéré par le serveur web, comme celui de TL-SwitchOS.

**À la main**, ailleurs : `bash outils/depot-apk.sh publier cles depot 0`, puis servir `depot/` en HTTPS.

L'ISO contient le même paquet et la même clé : un routeur installé se met à jour avec `execute update now`.

## Config d'usine

- `port1` : WAN en DHCP, ping seulement.
- `port2` : LAN `192.168.1.99/24`, serveur DHCP `.110` à `.210`, DNS, administration HTTPS et SSH.
- Politique 1 : LAN vers WAN avec NAT.
- Compte `admin` / `admin`, à changer : `config system admin`, `edit admin`, `set password ...`.

## Organisation du code

```
tlrouter/          moteur (Python 3, bibliotheque standard uniquement)
  schema.py        toutes les tables et champs de la config
  model.py         valeurs, lecture/ecriture, config d'usine
  check.py         controle de coherence avant application
  render.py        config -> nftables, dnsmasq, routes, WireGuard, OpenVPN, strongSwan
  apply.py         application differentielle sur le systeme
  txn.py           confirmation et retour arriere
  cli.py           CLI facon FortiOS        status.py / execute.py : get, diagnose, execute
  guard.py         gardien : bascule WAN, DDNS, FQDN, clients DHCP/PPPoE, sauvegarde auto
  web.py, web/     interface web HTTPS et portail captif
files/             scripts OpenRC, udhcpc, pppd, shell des admins
iso/               installateur de l'ISO
construire-iso.sh  fabrique l'ISO (a lancer sur une machine reliee a Internet)
outils/            installation sur une Alpine existante
tests/lab.sh       banc d'essai en espaces de noms reseau (WAN DHCP, LAN, NAT, VIP, retour arriere)
tests/test_render.py  config complete validee, regles nftables verifiees par "nft -c"
```

## Tests

```bash
sudo python3 tests/test_render.py   # 25 controles, sans reseau
sudo bash tests/lab.sh              # 24 controles en reseau virtuel
```

Il faut iproute2, nftables, dnsmasq, busybox (udhcpc, httpd) et conntrack.

## Licence

GPL-3.0. Projet TECH-LINUX.
