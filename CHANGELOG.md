# Historique des versions

Numérotation **0.V.C** tant que le projet est en test : V change avec les nouvelles fonctions, C avec les correctifs.

## 0.1.0

Première version de TL-RouterOS, routeur et pare-feu basé sur Alpine Linux (tient sur 1 Go, tourne en RAM).

- **Interfaces** : ports physiques détectés (`port1`…), VLAN, agrégats LACP, ponts, loopback ; IP fixe, DHCP ou PPPoE ; zones.
- **Pare-feu** (nftables) : politiques ordonnées, adresses et groupes (FQDN compris), services, plages horaires, NAT source et IP pools, VIP (NAT destination), limitation de débit, accélération des flux.
- **Routage** : routes statiques avec distance et priorité, routage par politique, plusieurs WAN avec surveillance de lien.
- **Services** : DNS (relais et zones locales), serveur et relais DHCP, DDNS intégré (Cloudflare, OVH, DuckDNS, No-IP, DynDNS), NTP, SNMP, syslog, sauvegarde automatique.
- **VPN** (modules) : WireGuard, OpenVPN, SSL VPN, IPsec (strongSwan, IKEv2, utilisateurs EAP).
- **Portail captif** par interface, comptes locaux, RADIUS et LDAP.
- **Administration** : CLI à la façon FortiOS (SSH et console série), interface web HTTPS, validation avec retour arrière automatique (`execute confirm`).
- **Installation** : ISO BIOS/UEFI avec installateur, ou sur une Alpine existante ; mises à jour par le dépôt apk signé (`execute update now`).
