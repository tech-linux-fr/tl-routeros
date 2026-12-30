# Historique des versions

Numérotation **1.V.C** : V change avec les nouvelles fonctions, C avec les correctifs (sécurité et bugs).

## 1.2.5

Bypass matériel des boîtiers IBASE IB831 (ex. StreamCore SG250E).

- **Nouveau module `bypass`** (`execute module install bypass`), à n'installer que sur ce matériel. Sans le module, rien ne change (VM, autres boîtiers).
- **Tous les ports actifs au démarrage** : sur ce matériel, le BIOS laisse port3 et port4 en bypass (ports reliés, sans lien vers le routeur). Avec le module, TL-RouterOS repasse le relais en mode normal à chaque démarrage (et dès l'installation du module).
- **`config system bypass`** : `set mode normal|bypass` pour relier port3 et port4 à volonté, `set watchdog enable` pour un chien de garde matériel (redémarrage si le routeur se bloque, `watchdog-timeout` en secondes). Page **Réseau > Bypass** dans l'interface web, état du relais dans `get system status`.
- **Interface web** : quand une modification est refusée, le message donne enfin la raison (au lieu de « bloc non fermé »).
- Rien n'est écrit dans la puce si le matériel n'est pas reconnu avec certitude (puce W83667HG-B et cartes réseau IBASE).

## 1.2.4

Interfaces : ajout et rattachement plus directs.

- **Tableau de bord > Réseau** : bouton « Ajouter : VLAN, agrégat LACP, pont… », interfaces en arborescence (VLAN sous leur port, ports membres sous leur agrégat), rôles en couleur.
- **Fiche d'un port** : section « Rattaché à ce port » avec ses VLAN et un bouton « Ajouter un VLAN sur ce port » (port parent déjà rempli).
- **Réseau > Interfaces** : un seul bouton « Ajouter », la création manuelle des interfaces est retirée (les ports physiques existent déjà).

## 1.2.3

Shell Alpine pour le dépannage, confirmation explicite dans l'interface web.

- **Shell Alpine** : `start-shell` (ou `execute start-shell`) ouvre un shell root en SSH ou en console, pour les super_admin, une fois `config system global` > `set admin-shell enable` ; désactivé d'usine, refusé depuis l'interface web et TL-Manager, ouverture et fermeture journalisées.
- **Retour arrière (web)** : une modification faite dans l'interface web n'est gardée qu'avec le bouton « Confirmer » en haut à droite ; sinon elle est annulée à la fin du délai (300 s par défaut). Plus de confirmation implicite au clic suivant.

## 1.2.2

Interface web retravaillée, gestion par TL-Manager, SNMPv3, durcissement.

- **Interface** : menu et barre du haut sombres, formulaires alignés (libellé à gauche, champ à droite), tableaux plus denses, thèmes clair et sombre.
- **Politiques** : vue « Par interfaces », les règles sont regroupées par couple entrée → sortie, chaque groupe se replie.
- **Interfaces** : bouton « Nouvelle interface » (VLAN, agrégat LACP, pont, boucle locale) ; chaque VLAN s'affiche sous son port, les membres sous leur agrégat.
- **DHCP** : plage proposée dès qu'on choisit l'interface, formulaire aligné, choix en double retirés.
- **Historique des commandes** : bouton « Historique » en haut, il ne couvre plus la page.
- **http → https** : le port 80 redirige vers l'interface HTTPS.
- **TL-Manager** : gestion centrale (protocole central v1, comme TL-SwitchOS) sur le port 2507, appairage par code à 6 chiffres, certificat client épinglé ; `execute central status | accept <code> | forget`, accès « central » par interface.
- **SNMP** : SNMPv3 par défaut (SHA-256/512, AES), utilisateurs dans `config system snmp` > `config user` ; v2c seulement avec une communauté de 16 caractères et des managers déclarés. Une ancienne config v2c doit passer `set version v2c`.
- **Sécurité** : connexion web en temps constant (pas de devinette des comptes), verrouillage par adresse et par compte, 20 sessions au plus ; TLS 1.2+ avec suites AEAD/PFS seulement, poignée de main dans le fil du client (un client muet ne bloque plus l'interface) ; SSH limité aux algorithmes modernes et aux réseaux `trusthost` de chaque administrateur.

## 1.2.1

Interface web plus simple.

- **Formulaires en sections** (Général, Adressage, Accès administratif…), libellés et valeurs en français, interrupteurs et boutons à choix au lieu des listes brutes ; options rares rangées dans « Options avancées ».
- **DHCP dans la fiche de l'interface** : Aucun, Serveur DHCP (plage proposée d'après l'adresse) ou Relais DHCP.
- **Assistant VPN IPsec** : site à site (clé générée) ou accès distant (groupe et premier utilisateur), avec adresses, politiques dans les deux sens et route créées en même temps.
- **Politiques** : interfaces, adresses et services choisis en étiquettes avec recherche.
- Liste des interfaces avec l'état du lien, rôles en couleur.

## 1.2.0

VPN durcis, nouvelle interface web, LAN d'usine en 10.20.0.1.

- **IPsec** : CA interne (ECDSA P-384) et certificat du routeur avec SAN, nomades EAP et sites par certificat, CRL ; AES-GCM 256 / ECP-384 par défaut ; DES, 3DES, MD5, SHA-1, Blowfish et groupes DH faibles refusés ; PSK de 20 caractères minimum et interdite pour les nomades ; IKEv1 refusé pour les nomades, jamais en mode agressif ; fragmentation IKE, MOBIKE, anti-DoS de charon.
- **Correctif** : la proposition ESP par défaut contenait une PRF, ce qui faisait échouer la négociation des tunnels (NO_PROPOSAL_CHOSEN).
- **VPN SSL / OpenVPN** : TLS 1.2 minimum, pas de compression (VORACLE), certificat personnel + mot de passe (`set auth both`, défaut), comptes hachés PBKDF2 lisibles seulement par OpenVPN, blocage après 5 échecs en 15 min, jetons de session, inactivité, nombre maximal de clients, révocation par CRL.
- **Correctifs** : création de la PKI OpenVPN impossible avec easy-rsa 3.1 ; OpenVPN ne démarrait pas (dossier client-config-dir absent).
- `execute vpn profile`, `execute vpn certificate`, `execute vpn revoke`, `execute vpn ca`.
- WireGuard : chevauchement des réseaux autorisés entre pairs refusé.
- Anti-force brute VPN (`set vpn-rate` dans `firewall dos-policy`).
- **Config d'usine** : LAN `10.20.0.1/24`, DHCP `.100` à `.200`, WAN en DHCP. Changer le réseau d'une interface déplace la plage DHCP avec elle.
- **Interface web** façon pare-feu du marché : menu à sections dépliables avec recherche, pages à onglets, tableau de bord en widgets (ressources, sécurité, VPN, façade des ports, débit WAN), surveillance des VPN, journaux, console CLI en bas de page.
- Nouveau logo.
- **Dépôt** : nouvelle adresse https://repo.tech-linux.fr/tlrouteros (l'ancienne reste servie pendant la transition).
- **ISO compatible Alpine 3.25 (apk 3)** : les paquets sans architecture sont indexés en x86_64, comme dans les dépôts Alpine (sinon le socle ne s'installait pas au démarrage) ; la construction vérifie une vraie installation du système avant de publier l'ISO.
- **Installateur** : clavier français (AZERTY) par défaut, autre disposition au choix, conservée après l'installation ; correctif de la copie sur le disque (« mount: Invalid argument », module FAT32 non chargé) ; en cas d'échec, diagnostic à l'écran au lieu de retomber sur la connexion.
- **Installateur** : après un échec, choix entre recommencer, console Alpine et redémarrage ; attente de la nouvelle partition avant le formatage (« mkfs.vfat: unable to open /dev/sda1 ») ; démarrage sur clé USB reconnu (la clé n'est plus proposée comme disque cible, elle était effacée à la place du disque interne) ; un disque de moins de 1 Go (carte CF, DOM, petite clé) reçoit une partition à sa taille au lieu d'être refusé ; un disque trop petit pour le système est signalé clairement.
- **Comptes** : la CLI des administrateurs (console et SSH) tourne en root par une règle doas limitée à `tlrouter cli` (elle ne pouvait rien appliquer) ; le compte root est verrouillé, le dépannage passe par la « Console Alpine » de l'ISO.
- `tests/vpn-lab.sh` : OpenVPN et IPsec testés de bout en bout.

## 1.1.0

Sécurité et multi-WAN, en restant léger.

- **Listes de blocage** (`firewall threat-feed`) : listes de réputation IP (Spamhaus DROP, FireHOL…) et blocage par pays, en entrée, en sortie ou les deux, chargées dans des ensembles nftables et rechargées automatiquement.
- **Anti-DoS** (`firewall dos-policy`, actif par défaut sur les WAN) : limite de SYN et de pings par IP, connexions simultanées par IP, sources impossibles, force brute SSH et balayage de ports avec bannissement automatique (`execute security unban`).
- **Filtrage DNS** (`system dns-filter`) : listes au format hosts, domaines ou adblock, liste blanche, DNS forcé vers le routeur, blocage du DNS chiffré DoT.
- **SD-WAN** (`system sdwan`) : répartition de charge entre plusieurs WAN par route ECMP pondérée, par session ou par couple d'adresses, combinée à la bascule `link-monitor`.
- **VRRP** (module `vrrp`) : haute disponibilité entre deux routeurs.
- **IPS** (module `ips`) : Suricata en mode passif ou en ligne, règles ET Open par catégories, mises à jour automatiques ; refuse de s'installer sous 1,5 Go de RAM.
- **Durcissement** : administration refusée sur un WAN tant que le mot de passe d'usine reste, SSH sans redirections ni tunnels, table de connexions dimensionnée selon la RAM.
- Interface web : nouvelles sections Sécurité, SD-WAN et VRRP.

## 1.0.0

Première version de TL-RouterOS, routeur et pare-feu basé sur Alpine Linux (tient sur 1 Go, tourne en RAM).

- **Interfaces** : ports physiques détectés (`port1`…), VLAN, agrégats LACP, ponts, loopback ; IP fixe, DHCP ou PPPoE ; zones.
- **Pare-feu** (nftables) : politiques ordonnées, adresses et groupes (FQDN compris), services, plages horaires, NAT source et IP pools, VIP (NAT destination), limitation de débit, accélération des flux.
- **Routage** : routes statiques avec distance et priorité, routage par politique, plusieurs WAN avec surveillance de lien.
- **Services** : DNS (relais et zones locales), serveur et relais DHCP, DDNS intégré (Cloudflare, OVH, DuckDNS, No-IP, DynDNS), NTP, SNMP, syslog, sauvegarde automatique.
- **VPN** (modules) : WireGuard, OpenVPN, SSL VPN, IPsec (strongSwan, IKEv2, utilisateurs EAP).
- **Portail captif** par interface, comptes locaux, RADIUS et LDAP.
- **Administration** : CLI config / edit / set (SSH et console série), interface web HTTPS, validation avec retour arrière automatique (`execute confirm`).
- **Installation** : ISO BIOS/UEFI avec installateur, ou sur une Alpine existante ; mises à jour par le dépôt apk signé (`execute update now`).
