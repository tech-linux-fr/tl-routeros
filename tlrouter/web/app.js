/* TL-RouterOS - interface web.
   Les ecrans sont construits a partir du schema de config : chaque table devient
   une liste, chaque entree un formulaire. Toute modification est traduite en
   commandes CLI (affichees en bas a gauche) puis envoyee au routeur. */
"use strict";
const $ = (s) => document.querySelector(s);
let CSRF = "", ME = null, SCH = null, CFG = null, ST = null, VIEW = "dash", TIMER = null, PREV = null;
const RATE = {};

/* ---------- theme ---------- */
function setTheme(t) {
  document.documentElement.dataset.theme = t;
  try { localStorage.setItem("tlr-theme", t); } catch (e) { /* sans stockage */ }
  const b = $("#themeBtn"); if (b) b.replaceChildren(icon(t === "light" ? "moon" : "sun"));
}
(function () {
  let t = null; try { t = localStorage.getItem("tlr-theme"); } catch (e) { /* rien */ }
  document.documentElement.dataset.theme = t || (window.matchMedia && matchMedia("(prefers-color-scheme: light)").matches ? "light" : "dark");
})();

/* ---------- DOM ---------- */
function h(tag, attrs, ...kids) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === null || v === undefined || v === false) continue;
    if (k.startsWith("on")) e.addEventListener(k.slice(2), v);
    else if (k === "class") e.className = v;
    else if (k === "value") e.value = v;
    else if (k === "checked") e.checked = !!v;
    else e.setAttribute(k, v === true ? "" : v);
  }
  for (const c of kids.flat(3)) if (c !== null && c !== undefined && c !== false && c !== "")
    e.append(c instanceof Node ? c : document.createTextNode(String(c)));
  return e;
}
const NS = "http://www.w3.org/2000/svg";
function s(tag, attrs, ...kids) {
  const e = document.createElementNS(NS, tag);
  for (const [k, v] of Object.entries(attrs || {})) if (v !== null && v !== undefined) e.setAttribute(k, v);
  for (const c of kids.flat()) if (c) e.append(c);
  return e;
}
const ICONS = {
  plus: "M12 5v14M5 12h14",
  up: "M6 15l6-6 6 6",
  down: "M6 9l6 6 6-6",
  x: "M6 6l12 12M18 6L6 18",
  link: "M9 7H7a5 5 0 000 10h2M15 7h2a5 5 0 010 10h-2M8 12h8",
  grid: "M4 4h6v6H4zM14 4h6v6h-6zM4 14h6v6H4zM14 14h6v6h-6z",
  dot: "M12 8a4 4 0 110 8 4 4 0 010-8z",
  dash: "M3 13h8V3H3zM13 21h8V11h-8zM3 21h8v-6H3zM13 9h8V3h-8z",
  net: "M4 6h16v12H4zM8 10h2v4H8zM14 10h2v4h-2z",
  fw: "M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6z",
  vpn: "M7 11V7a5 5 0 0 1 10 0v4M5 11h14v10H5z",
  users: "M16 19v-1a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v1M9 10a3 3 0 1 0 0-6 3 3 0 0 0 0 6zM22 19v-1a4 4 0 0 0-3-3.9M16 4.1a3 3 0 0 1 0 5.8",
  sys: "M12 8a4 4 0 1 0 0 8 4 4 0 0 0 0-8zM12 2v3M12 19v3M2 12h3M19 12h3M4.9 4.9l2.1 2.1M17 17l2.1 2.1M4.9 19.1L7 17M17 7l2.1-2.1",
  console: "M4 5h16v14H4zM7 9l3 3-3 3M12 15h5",
  shield: "M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6zM9 12l2 2 4-4",
  log: "M6 3h9l4 4v14H6zM15 3v4h4M9 12h7M9 16h7M9 8h3",
  chev: "M9 6l6 6-6 6", search: "M11 18a7 7 0 1 0 0-14 7 7 0 0 0 0 14zM21 21l-4.3-4.3",
  sun: "M12 7a5 5 0 1 0 0 10 5 5 0 0 0 0-10zM12 1v2M12 21v2M1 12h2M21 12h2M4.2 4.2l1.4 1.4M18.4 18.4l1.4 1.4M4.2 19.8l1.4-1.4M18.4 5.6l1.4-1.4",
  moon: "M21 12.8A9 9 0 1 1 11.2 3a7 7 0 0 0 9.8 9.8z",
  menu: "M3 6h18M3 12h18M3 18h18", plus: "M12 5v14M5 12h14", x: "M6 6l12 12M18 6L6 18", ok: "M20 6L9 17l-5-5",
  warn: "M12 3l10 18H2zM12 10v4M12 18h.01", up: "M12 19V5M5 12l7-7 7 7", down: "M12 5v14M19 12l-7 7-7-7",
};
function icon(n) { return s("svg", { class: "i", viewBox: "0 0 24 24" }, s("path", { d: ICONS[n] || "" })); }
function toast(msg, bad) {
  const t = $("#toast"); t.textContent = msg; t.className = "toast" + (bad ? " bad" : "");
  clearTimeout(toast.t); toast.t = setTimeout(() => t.classList.add("hidden"), bad ? 8000 : 3500);
}
function fmtBytes(n) { if (n === undefined || n === null) return "-"; const u = ["o", "Ko", "Mo", "Go", "To"]; let i = 0; while (n >= 1024 && i < 4) { n /= 1024; i++; } return n.toFixed(i ? 1 : 0) + " " + u[i]; }
function fmtRate(bps) { if (bps === undefined) return "-"; const u = ["b/s", "Kb/s", "Mb/s", "Gb/s"]; let i = 0; while (bps >= 1000 && i < 3) { bps /= 1000; i++; } return bps.toFixed(i ? 1 : 0) + " " + u[i]; }
function fmtUp(sec) { const d = Math.floor(sec / 86400), hh = Math.floor(sec % 86400 / 3600), m = Math.floor(sec % 3600 / 60); return (d ? d + " j " : "") + hh + " h " + m + " min"; }

/* ---------- API ---------- */
async function api(url, body) {
  const opt = body === undefined ? { credentials: "same-origin" }
    : { method: "POST", credentials: "same-origin", headers: { "Content-Type": "application/json", "X-CSRF": CSRF }, body: JSON.stringify(body) };
  const r = await fetch(url, opt);
  if (r.status === 401) { showLogin(); throw new Error("Session expirée"); }
  const ct = r.headers.get("Content-Type") || "";
  const d = ct.includes("json") ? await r.json() : await r.text();
  if (!r.ok && d && d.error) throw new Error(d.error);
  return d;
}
function isAdmin() { return ME && ME.profile === "super_admin"; }

/* ---------- CLI ---------- */
function q(v) {
  v = String(v);
  if (v === "" || /[\s"'\\]/.test(v)) return '"' + v.replace(/\\/g, "\\\\").replace(/"/g, '\\"') + '"';
  return v;
}
function logCmds(lines) {
  const pre = $("#cmdlogPre");
  const shown = lines.map((l) => l.replace(/^(\s*set (?:password|passwd|psksecret|private-key|preshared-key|ddns-password|community|secret|token) ).*/, "$1********"));
  pre.textContent = (pre.textContent + "\n" + shown.join("\n")).trim().split("\n").slice(-200).join("\n");
  pre.scrollTop = pre.scrollHeight;
  if ($("#cmdlog").classList.contains("min")) $("#logBtn").classList.add("new");
}
async function sendCmds(lines, okMsg) {
  if (!lines.length) { toast("Rien à changer"); return false; }
  logCmds(lines);
  try {
    const r = await api("/api/cli", { lines });
    if (r.errors && r.errors.length) { toast(r.errors.join(" | "), true); if (r.out && r.out.length) logCmds(r.out.map((x) => "# " + x)); return false; }
    if (r.out && r.out.length) logCmds(r.out.map((x) => "# " + x));
    toast(okMsg || (r.pending ? "Appliqué. Cliquez sur « Confirmer » en haut à droite pour le garder (sinon retour arrière dans " + r.pending + " s)." : "Appliqué et enregistré"));
    await reload();
    return true;
  } catch (e) { toast(e.message, true); return false; }
}

/* ---------- navigation (sections depliables, pages a onglets) ---------- */
/* une page = un ou plusieurs onglets ; un onglet = une table du schema ou une vue speciale */
const MENU = [
  ["Tableau de bord", "dash", [
    ["dash", "Statut", [["dash", "Statut"]]],
    ["dash-sec", "Sécurité", [["dash-sec", "Sécurité"]]],
    ["dash-net", "Réseau", [["dash-net", "Interfaces"], ["routes", "Routage"], ["leases", "Baux DHCP"]]]]],
  ["Réseau", "net", [
    ["p-if", "Interfaces", [["system interface", "Interfaces"], ["system zone", "Zones"], ["system bypass", "Bypass"]]],
    ["p-dhcp", "DHCP", [["system dhcp server", "Serveurs DHCP"], ["leases", "Baux"]]],
    ["p-dns", "DNS", [["system dns", "Paramètres"], ["system dns-server", "Serveur DNS"], ["system dns-database", "Noms locaux"], ["system ddns", "DNS dynamique"]]],
    ["p-route", "Routage", [["router static", "Routes statiques"], ["router policy", "Routage par politique"], ["routes", "Table de routage"]]],
    ["p-sdwan", "SD-WAN", [["system sdwan", "Membres"], ["system link-monitor", "Surveillance des liens"]]],
    ["p-ha", "Haute disponibilité", [["system vrrp", "VRRP"]]]]],
  ["Politique & objets", "fw", [
    ["p-pol", "Politique pare-feu", [["firewall policy", "Politiques"]]],
    ["p-addr", "Adresses", [["firewall address", "Adresses"], ["firewall addrgrp", "Groupes d'adresses"]]],
    ["p-svc", "Services", [["firewall service custom", "Services"], ["firewall service group", "Groupes de services"]]],
    ["p-vip", "IP virtuelles", [["firewall vip", "IP virtuelles"], ["firewall ippool", "Pools d'IP"]]],
    ["p-shape", "Limitation de débit", [["firewall shaper", "Limiteurs"]]]]],
  ["Profils de sécurité", "shield", [
    ["p-ips", "Prévention d'intrusion", [["ips settings", "IPS"], ["log:ips", "Alertes"]]],
    ["p-dnsf", "Filtrage DNS", [["system dns-filter", "Filtrage DNS"]]],
    ["p-feed", "Listes de menaces", [["firewall threat-feed", "Listes"]]],
    ["p-dos", "Anti-DoS / force brute", [["firewall dos-policy", "Protections"]]]]],
  ["VPN", "vpn", [
    ["p-vmon", "Surveillance VPN", [["vpnmon", "Tunnels et connectés"]]],
    ["p-ipsec", "Tunnels IPsec", [["vpn ipsec phase1-interface", "Tunnels"]]],
    ["p-ssl", "VPN SSL", [["vpn ssl settings", "Paramètres"]]],
    ["p-ovpn", "OpenVPN", [["vpn openvpn server", "Serveurs"]]],
    ["p-wg", "WireGuard", [["vpn wireguard", "Interfaces"]]]]],
  ["Utilisateurs & authentification", "users", [
    ["p-users", "Utilisateurs et groupes", [["user local", "Utilisateurs"], ["user group", "Groupes"]]],
    ["p-auth", "Serveurs d'authentification", [["user radius", "RADIUS"], ["user ldap", "LDAP"]]]]],
  ["Système", "sys", [
    ["p-set", "Paramètres", [["system global", "Généraux"], ["system ntp", "NTP"]]],
    ["p-adm", "Administrateurs", [["system admin", "Administrateurs"]]],
    ["p-cfg", "Configuration", [["config", "Sauvegarde et restauration"], ["system auto-backup", "Sauvegarde automatique"]]],
    ["p-mod", "Modules", [["modules", "Modules"]]],
    ["p-sup", "Supervision", [["system snmp", "SNMP"], ["log syslogd setting", "Syslog"], ["system central-management", "TL-Manager"]]]]],
  ["Journal & rapports", "log", [
    ["p-log", "Journaux", [["log:system", "Système"], ["log:firewall", "Pare-feu"], ["log:vpn", "VPN"], ["log:admin", "Administration"], ["log:dhcp", "DHCP"]]]]],
];
let TAB = 0;
const OPEN = new Set();
function pageOf(id) { for (const [g, ic, pages] of MENU) for (const p of pages) if (p[0] === id) return { group: g, icon: ic, id: p[0], title: p[1], tabs: p[2] }; return null; }
function pageFor(view) {   /* compatibilite : ancien lien vers une table */
  if (pageOf(view)) return view;
  for (const [, , pages] of MENU) for (const p of pages) if (p[2].some((t) => t[0] === view)) return p[0];
  return "dash";
}
function title(view) { const p = pageOf(pageFor(view)); if (p && p.tabs.length > 1) for (const t of p.tabs) if (t[0] === view) return t[1]; return p ? p.title : view; }
function tabKey() { const p = pageOf(VIEW); return p ? p.tabs[Math.min(TAB, p.tabs.length - 1)][0] : "dash"; }
function buildNav() {
  const nav = $("#nav"); nav.replaceChildren();
  const filt = ($("#navSearch") && $("#navSearch").value || "").toLowerCase();
  const cur = pageOf(VIEW);
  if (cur) OPEN.add(cur.group);
  for (const [g, ic, pages] of MENU) {
    const items = pages.filter((p) => !filt || (g + " " + p[1] + " " + p[2].map((t) => t[1] + " " + t[0]).join(" ")).toLowerCase().includes(filt));
    if (!items.length) continue;
    const open = filt || OPEN.has(g);
    const head = h("a", { class: "nav-s" + (cur && cur.group === g ? " cur" : "") + (open ? " open" : ""), onclick: () => {
      if (pages.length === 1 && pages[0][2].length === 1 && pages[0][0] === "dash") return go("dash");
      if (OPEN.has(g)) OPEN.delete(g); else OPEN.add(g); buildNav();
    } }, icon(ic), h("span", {}, g), icon("chev"));
    nav.append(head);
    if (!open) continue;
    const box = h("div", { class: "nav-sub" });
    for (const [k, t, tabs] of items) {
      const mods = tabs.map((x) => SCH && SCH.schema[x[0]] && SCH.schema[x[0]].module).filter(Boolean);
      const off = mods.length && mods.every((m) => !SCH.installed.includes(m));
      box.append(h("a", { class: (VIEW === k ? "on" : "") + (off ? " off" : ""), onclick: () => go(k) }, t, off ? h("span", { class: "pill tiny" }, "module") : null));
    }
    nav.append(box);
  }
}
function go(v, tab) {
  VIEW = pageFor(v);
  const p = pageOf(VIEW);
  TAB = tab !== undefined ? tab : Math.max(0, p ? p.tabs.findIndex((t) => t[0] === v) : 0);
  location.hash = VIEW + (TAB ? "/" + TAB : "");
  $("#side").classList.remove("open"); closeDrawer(); render();
}
function parseHash() {
  const raw = decodeURIComponent(location.hash.slice(1));
  const [v, t] = raw.split("/");
  const page = pageFor(v || "dash");
  const p = pageOf(page);
  let tab = parseInt(t || "0", 10) || 0;
  if (p && v !== page) tab = Math.max(0, p.tabs.findIndex((x) => x[0] === v));
  return [page, tab];
}

/* ---------- colonnes affichees par table ---------- */
const COLS = {
  "system interface": ["alias", "type", "role", "mode", "ip", "allowaccess", "status"],
  "system zone": ["interface", "intrazone"],
  "system dhcp server": ["interface", "start-ip", "end-ip", "status"],
  "system dns-database": ["hostname", "ip"], "system dns-server": ["interface", "mode"],
  "system ddns": ["ddns-server", "ddns-domain", "monitor-interface"],
  "router static": ["dst", "gateway", "device", "distance", "status"],
  "router policy": ["input-device", "src", "dst", "gateway", "output-device"],
  "system link-monitor": ["srcintf", "server", "protocol", "status"],
  "firewall policy": ["name", "srcintf", "dstintf", "srcaddr", "dstaddr", "service", "action", "nat", "status"],
  "firewall address": ["type", "subnet", "start-ip", "end-ip", "fqdn"], "firewall addrgrp": ["member"],
  "firewall service custom": ["protocol", "tcp-portrange", "udp-portrange"], "firewall service group": ["member"],
  "firewall vip": ["extintf", "extip", "mappedip", "extport", "mappedport"], "firewall ippool": ["startip", "endip"],
  "firewall shaper": ["interface", "egress-kbps", "ingress-kbps"],
  "firewall threat-feed": ["type", "url", "country", "direction", "status"],
  "system vrrp": ["interface", "vrid", "vrip", "priority", "status"],
  "vpn wireguard": ["ip", "listen-port", "status"], "vpn openvpn server": ["proto", "port", "tunnel-network", "auth"],
  "vpn ipsec phase1-interface": ["type", "interface", "remote-gw", "authmethod"],
  "user local": ["type", "status", "email"], "user group": ["member"], "user radius": ["server"], "user ldap": ["server", "dn"],
  "system admin": ["accprofile", "trusthost"],
};
/* champs affiches selon d'autres champs */
const SHOWIF = {
  "system interface": {
    interface: ["type", ["vlan"]], vlanid: ["type", ["vlan"]], member: ["type", ["aggregate", "switch"]],
    "lacp-mode": ["type", ["aggregate"]], "lacp-speed": ["type", ["aggregate"]], algorithm: ["type", ["aggregate"]],
    stp: ["type", ["switch"]], ip: ["mode", ["static"]], secondaryip: ["mode", ["static"]],
    defaultgw: ["mode", ["dhcp", "pppoe"]], distance: ["mode", ["dhcp", "pppoe"]], "dns-server-override": ["mode", ["dhcp", "pppoe"]],
    username: ["mode", ["pppoe"]], password: ["mode", ["pppoe"]], "dhcp-relay-ip": ["dhcp-relay-service", ["enable"]],
    "security-groups": ["security-mode", ["captive-portal"]], "security-exempt": ["security-mode", ["captive-portal"]],
    "security-timeout": ["security-mode", ["captive-portal"]],
  },
  "firewall address": { subnet: ["type", ["ipmask"]], "start-ip": ["type", ["iprange"]], "end-ip": ["type", ["iprange"]], fqdn: ["type", ["fqdn"]], macaddr: ["type", ["mac"]] },
  "firewall service custom": { "tcp-portrange": ["protocol", ["TCP/UDP/SCTP"]], "udp-portrange": ["protocol", ["TCP/UDP/SCTP"]], icmptype: ["protocol", ["ICMP"]], "protocol-number": ["protocol", ["IP"]] },
  "firewall threat-feed": { url: ["type", ["ip-list"]], country: ["type", ["country"]] },
  "firewall vip": { protocol: ["portforward", ["enable"]], extport: ["portforward", ["enable"]], mappedport: ["portforward", ["enable"]] },
  "firewall policy": { nat: ["action", ["accept"]], ippool: ["nat", ["enable"]], poolname: ["ippool", ["enable"]] },
  "system snmp": { community: ["version", ["v2c"]] },
  "system dhcp server": { "dns-server1": ["dns-service", ["specify"]], "dns-server2": ["dns-service", ["specify"]], "ntp-server1": ["ntp-service", ["specify"]] },
  "system ddns": { "ddns-url": ["ddns-server", ["custom"]], "ddns-zone": ["ddns-server", ["cloudflare"]], "monitor-interface": ["use-public-ip", ["disable"]] },
  "vpn ipsec phase1-interface": { "remote-gw": ["type", ["static"]], psksecret: ["authmethod", ["psk"]], "ipv4-start-ip": ["type", ["dynamic"]], "ipv4-end-ip": ["type", ["dynamic"]], "dns-server1": ["type", ["dynamic"]], groups: ["authmethod", ["eap"]] },
};

/* ---------- libelles et presentation ---------- */
/* libelle d'un champ : par table ("table.champ") puis commun ; sinon le nom CLI mis en forme */
const LBL = {
  "admin-shell": "Shell Alpine (start-shell)", "system bypass.mode": "Relais", "system bypass.watchdog": "Chien de garde", "watchdog-timeout": "Délai du chien de garde (s)",
  "system central-management.status": "Gestion par TL-Manager", "system snmp.user": "Utilisateurs SNMPv3", location: "Emplacement",
  "system snmp.status": "Agent SNMP", "system central-management.port": "Port", allow: "Adresses autorisées",
  "system interface.interface": "Interface parente", "system interface.vlanid": "Numéro de VLAN",
  "system dhcp server.interface": "Interface", version: "Version SNMP", "security-level": "Sécurité",
  "auth-proto": "Authentification", "auth-pwd": "Mot de passe d'authentification", "priv-proto": "Chiffrement",
  "priv-pwd": "Mot de passe de chiffrement", hosts: "Managers autorisés", community: "Communauté (v2c)",
  name: "Nom", alias: "Alias", type: "Type", role: "Rôle", status: "État", mode: "Adressage", ip: "Adresse IP / masque",
  secondaryip: "Adresses IP secondaires", allowaccess: "Accès administratif", mtu: "MTU", macaddr: "Adresse MAC",
  description: "Description", comment: "Commentaire", comments: "Commentaires", interface: "Interface", vlanid: "ID de VLAN",
  member: "Membres", "lacp-mode": "Mode LACP", "lacp-speed": "Vitesse LACP", algorithm: "Répartition", stp: "Spanning tree",
  defaultgw: "Récupérer la passerelle par défaut", distance: "Distance administrative", "dns-server-override": "Utiliser les DNS reçus",
  username: "Identifiant", password: "Mot de passe", "dhcp-relay-service": "Relais DHCP", "dhcp-relay-ip": "Serveurs DHCP",
  "security-mode": "Portail captif", "security-groups": "Groupes autorisés", "security-exempt": "Exemptions", "security-timeout": "Durée de session (s)",
  "monitor-bandwidth": "Surveiller le débit", "start-ip": "IP de début", "end-ip": "IP de fin", netmask: "Masque",
  "default-gateway": "Passerelle par défaut", "dns-service": "Serveur DNS", "dns-server1": "DNS 1", "dns-server2": "DNS 2",
  "ntp-service": "Serveur NTP", "ntp-server1": "NTP", domain: "Domaine", "lease-time": "Durée du bail (s)", options: "Options DHCP",
  "reserved-address": "Réservations", srcintf: "Interface d'entrée", dstintf: "Interface de sortie", srcaddr: "Source",
  dstaddr: "Destination", service: "Service", action: "Action", nat: "NAT", ippool: "Utiliser un pool d'IP", poolname: "Pools d'IP",
  groups: "Groupes d'utilisateurs", logtraffic: "Journaliser le trafic", schedule: "Planning", dst: "Destination", gateway: "Passerelle",
  device: "Interface", priority: "Priorité", blackhole: "Trou noir", subnet: "IP / masque", fqdn: "Nom de domaine (FQDN)",
  "remote-gw": "Passerelle distante", "local-id": "Identité locale (nom DNS public)", peerid: "Identité du pair",
  authmethod: "Authentification", psksecret: "Clé pré-partagée", proposal: "Chiffrement", dpd: "Détection de pair mort",
  "ike-version": "Version IKE", keylife: "Durée de vie de la clé (s)", "ipv4-start-ip": "Pool clients : début",
  "ipv4-end-ip": "Pool clients : fin", "tunnel-ip": "IP du tunnel", mobike: "MOBIKE", phase2: "Phase 2 (réseaux)",
  "src-subnet": "Réseau local", "dst-subnet": "Réseau distant", pfs: "PFS", keylifeseconds: "Durée de vie (s)",
  hostname: "Nom d'hôte", accprofile: "Profil", trusthost: "Hôtes de confiance", passwd: "Mot de passe", email: "E-mail",
  server: "Serveur", "listen-port": "Port d'écoute", port: "Port", proto: "Protocole", protocol: "Protocole",
  "tcp-portrange": "Ports TCP", "udp-portrange": "Ports UDP", extintf: "Interface externe", extip: "IP externe",
  mappedip: "IP interne", extport: "Port externe", mappedport: "Port interne", portforward: "Redirection de port",
  startip: "IP de début", endip: "IP de fin", "egress-kbps": "Débit sortant (kb/s)", "ingress-kbps": "Débit entrant (kb/s)",
  url: "URL", country: "Pays", direction: "Sens", vrid: "ID VRRP", vrip: "IP virtuelle", "tunnel-network": "Réseau du tunnel",
  auth: "Authentification", intrazone: "Trafic dans la zone", timezone: "Fuseau horaire", admintimeout: "Déconnexion après (min)",
  "admin-sport": "Port HTTPS d'administration", "admin-ssh-port": "Port SSH", "rollback-timeout": "Retour arrière auto (s)",
  "policyid": "ID", id: "ID", "seq-num": "N°", "allowed-ips": "IP autorisées", "public-key": "Clé publique", "private-key": "Clé privée",
  endpoint: "Point d'accès", "ddns-server": "Fournisseur", "ddns-domain": "Domaine", "monitor-interface": "Interface surveillée",
  "input-device": "Interface d'entrée", "output-device": "Interface de sortie", src: "Source", srcintf_: "",
  "vpn ipsec phase1-interface.type": "Type de VPN", "vpn ipsec phase1-interface.interface": "Interface WAN",
  "system dhcp server.interface": "Interface", "firewall policy.name": "Nom", "system interface.type": "Type d'interface",
  "system interface.mode": "Mode d'adressage",
};
/* valeurs affichees : par "table.champ", puis par champ, puis communes */
const VAL = {
  "system interface.type": { physical: "Physique", vlan: "VLAN", aggregate: "Agrégat (LACP)", switch: "Pont logiciel", loopback: "Boucle", tunnel: "Tunnel" },
  "system interface.mode": { static: "Manuel", dhcp: "DHCP", pppoe: "PPPoE" },
  "system interface.status": { up: "Activée", down: "Désactivée" },
  role: { lan: "LAN", wan: "WAN", dmz: "DMZ", undefined: "Non défini" },
  "vpn ipsec phase1-interface.type": { static: "Site à site", dynamic: "Accès distant (nomades)" },
  authmethod: { psk: "Clé pré-partagée", signature: "Certificat", eap: "Identifiant et mot de passe (EAP)" },
  action: { accept: "Accepter", deny: "Refuser" },
  logtraffic: { disable: "Non", all: "Tout le trafic" },
  status: { enable: "Activé", disable: "Désactivé" },
  "system bypass.mode": { normal: "Normal (filtré)", bypass: "Bypass (ports reliés)" },
  version: { v3: "v3 (recommandé)", v2c: "v2c (ancien, en clair)" },
  "security-level": { "auth-priv": "Authentification et chiffrement", "auth-no-priv": "Authentification seule" },
  "auth-proto": { sha256: "SHA-256", sha512: "SHA-512" }, "priv-proto": { aes: "AES-128" },
  "dns-service": { default: "Le routeur", specify: "Spécifier", local: null },
  "ntp-service": { local: "Le routeur", specify: "Spécifier", default: "Aucun" },
  "firewall address.type": { ipmask: "Sous-réseau", iprange: "Plage d'IP", fqdn: "Nom de domaine", mac: "Adresse MAC" },
  dpd: { "on-idle": "Si inactif", "on-demand": "À la demande", disable: "Désactivée" },
  "ike-version": { "2": "IKEv2", "1": "IKEv1" },
  intrazone: { deny: "Bloqué", allow: "Autorisé" },
  "security-mode": { none: "Aucun", "captive-portal": "Portail captif" },
  "user local.type": { password: "Mot de passe local", radius: "RADIUS", ldap: "LDAP" },
  "lacp-mode": { active: "Actif", passive: "Passif", static: "Statique" },
};
/* sections des formulaires ; les champs non cites vont dans "Options avancees" */
const LAYOUT = {
  "system interface": [
    ["", ["alias", "role", "type", "status"]],
    ["VLAN", ["interface", "vlanid"]],
    ["Membres", ["member", "lacp-mode", "lacp-speed", "algorithm", "stp"]],
    ["Adressage", ["mode", "ip", "username", "password", "defaultgw", "distance", "dns-server-override", "secondaryip"]],
    ["Accès administratif", ["allowaccess"]],
    ["", ["description"]],
  ],
  "firewall policy": [
    ["", ["name", "status"]],
    ["Trafic", ["srcintf", "dstintf", "srcaddr", "dstaddr", "service", "schedule"]],
    ["Action", ["action", "nat", "ippool", "poolname"]],
    ["Journalisation", ["logtraffic"]],
    ["", ["comments"]],
  ],
  "vpn ipsec phase1-interface": [
    ["Réseau", ["type", "interface", "remote-gw"]],
    ["Authentification", ["authmethod", "psksecret", "local-id", "groups"]],
    ["Clients nomades", ["ipv4-start-ip", "ipv4-end-ip", "dns-server1"]],
  ],
  "system dhcp server": [
    ["", ["interface", "status"]],
    ["Plage d'adresses", ["start-ip", "end-ip", "netmask", "default-gateway"]],
    ["Options", ["dns-service", "dns-server1", "dns-server2", "domain", "lease-time"]],
  ],
  "router static": [["", ["dst", "gateway", "device", "distance", "status", "comment"]]],
  "system snmp": [["", ["status", "version"]], ["Accès", ["hosts", "community"]], ["Identification", ["contact", "location"]]],
  "system central-management": [["", ["status", "port", "allow"]]],
  "firewall address": [["", ["type", "subnet", "start-ip", "end-ip", "fqdn", "macaddr", "comment"]]],
  "user local": [["", ["type", "passwd", "server", "status", "email"]]],
};
/* aides affichees sous les champs : remplacent celles du schema ("" = aucune) */
const HINT = {
  "system interface.interface": "Port ou agrégat qui transporte ce VLAN.", "system snmp.version": "", hosts: "Adresses ou réseaux des serveurs de supervision (Zabbix…). Vide en v3 = tous.",
  community: "16 caractères minimum, ni public ni private.", "system central-management.port": "", allow: "Adresse de TL-Manager (ex. 10.25.10.20). Obligatoire si l'accès passe par le WAN.", vlanid: "De 1 à 4094, le même que sur le switch.",
  alias: "", mode: "", ip: "Ex. 192.168.1.1/24", "system interface.type": "", description: "", name: "", status: "",
  secondaryip: "Ex. 10.0.1.1/24, séparées par des espaces.", allowaccess: "Services du routeur joignables depuis cette interface.",
  "start-ip": "", "end-ip": "", "dns-service": "", "ntp-service": "", "lease-time": "", netmask: "Vide = celui de l'interface.", "default-gateway": "Vide = l'IP de l'interface.", "remote-gw": "IP publique ou nom DNS du routeur d'en face.", "vpn ipsec phase1-interface.type": "",
  "vpn ipsec phase1-interface.interface": "", authmethod: "", psksecret: "20 caractères minimum, la même des deux côtés.",
  srcintf: "", dstintf: "", srcaddr: "", dstaddr: "", service: "", action: "", nat: "Les adresses sources sont remplacées par celle de l'interface de sortie.",
  dst: "Ex. 192.168.50.0/24 (0.0.0.0/0 = route par défaut).", gateway: "", device: "", comment: "", comments: "",
};
/* champs geres ailleurs (ex. relais DHCP dans le panneau DHCP de l'interface) */
const HIDE = { "system interface": ["dhcp-relay-service", "dhcp-relay-ip"], "system central-management": ["type", "server", "token"] };

function prettyKey(k) { const s = k.replace(/-/g, " "); return s.charAt(0).toUpperCase() + s.slice(1); }
function fieldLabel(path, k) { return LBL[path + "." + k] || LBL[k] || prettyKey(k); }
function fieldHint(path, k, f) {
  for (const key of [path + "." + k, k]) if (key in HINT) return HINT[key];
  return f.help || "";
}
function valLabel(path, k, v) {
  const t = VAL[path + "." + k] || VAL[k];
  return t && v in t ? t[v] : v;
}
/* nom d'une interface avec son alias : "port1 (WAN)" */
function ifLabel(n) {
  const e = (CFG["system interface"] || {})[n];
  return e && e.alias ? n + " (" + e.alias + ")" : n;
}
function refLabel(f, n) { return [f.target, ...(f.extra || [])].includes("system interface") ? ifLabel(n) : n; }

/* adresses IPv4 */
function ip2n(ip) { const p = String(ip).split(".").map(Number); return p.length === 4 && p.every((x) => x >= 0 && x <= 255) ? ((p[0] << 24) >>> 0) + (p[1] << 16) + (p[2] << 8) + p[3] : null; }
function n2ip(n) { return [n >>> 24, (n >>> 16) & 255, (n >>> 8) & 255, n & 255].join("."); }
function netOf(cidr) {
  const [ip, len] = String(cidr || "").split("/"); const n = ip2n(ip), l = parseInt(len, 10);
  if (n === null || !(l >= 0 && l <= 32)) return "";
  const m = l ? (~0 << (32 - l)) >>> 0 : 0;
  return n2ip((n & m) >>> 0) + "/" + l;
}
/* plage DHCP proposee : .100 a .200 sur un /24, sinon le milieu du reseau */
function dhcpRange(cidr) {
  const [ip, len] = String(cidr || "").split("/"); const n = ip2n(ip), l = parseInt(len, 10);
  if (n === null || !(l >= 8 && l <= 30)) return null;
  const m = (~0 << (32 - l)) >>> 0, net = (n & m) >>> 0, size = 2 ** (32 - l);
  if (l <= 24) return [n2ip(((n & 0xffffff00) >>> 0) + 100), n2ip(((n & 0xffffff00) >>> 0) + 200)];
  return [n2ip(net + Math.max(1, Math.floor(size / 3))), n2ip(net + size - 2)];
}
function lanIfaces() {
  return Object.entries(CFG["system interface"] || {}).filter(([, e]) => e.role !== "wan" && (e.mode || "static") === "static" && e.ip && e.ip !== "0.0.0.0/0").map(([k]) => k);
}
function wanIfaces() { return Object.entries(CFG["system interface"] || {}).filter(([, e]) => e.role === "wan").map(([k]) => k); }

/* liste a choix multiples : elements choisis en etiquettes, recherche pour en ajouter */
function picker(id, options, selected, onchange) {
  let sel = [...(selected || [])];
  const box = h("div", { class: "picker", id });
  const tags = h("div", { class: "tags" });
  const search = h("input", { class: "pk-in", placeholder: "+ Ajouter…", spellcheck: "false" });
  const list = h("div", { class: "pk-list hidden" });
  const lab = (v) => (options.find(([o]) => o === v) || [v, v])[1];
  function draw() {
    tags.replaceChildren(...sel.map((v) => h("span", { class: "tag" }, lab(v),
      h("button", { type: "button", "aria-label": "Retirer", onclick: () => { sel = sel.filter((x) => x !== v); draw(); onchange && onchange(); } }, "×"))));
    if (!sel.length) tags.append(h("span", { class: "muted pk-empty" }, "Aucun"));
  }
  function open() {
    const f = search.value.toLowerCase();
    const rest = options.filter(([v, t]) => !sel.includes(v) && (!f || (v + " " + t).toLowerCase().includes(f)));
    list.replaceChildren(...(rest.length ? rest.slice(0, 60).map(([v, t]) => h("button", { type: "button", onmousedown: (ev) => {
      ev.preventDefault(); sel.push(v); search.value = ""; draw(); open(); onchange && onchange();
    } }, t)) : [h("div", { class: "muted pk-none" }, "Aucun résultat")]));
    list.classList.remove("hidden");
  }
  search.addEventListener("focus", open);
  search.addEventListener("input", open);
  search.addEventListener("blur", () => setTimeout(() => list.classList.add("hidden"), 120));
  search.addEventListener("keydown", (ev) => {
    if (ev.key === "Enter") { ev.preventDefault(); const b = list.querySelector("button"); if (b) b.dispatchEvent(new MouseEvent("mousedown")); }
    if (ev.key === "Backspace" && !search.value && sel.length) { sel.pop(); draw(); onchange && onchange(); }
  });
  box.append(tags, h("div", { class: "pk-add" }, search, list));
  box.getValue = () => [...sel];
  draw();
  return box;
}

/* interrupteur et boutons segmentes */
function toggle(id, on, onchange) {
  const cb = h("input", { id, type: "checkbox", class: "switch", checked: on, onchange });
  cb.getValue = () => cb.checked ? "enable" : "disable";
  return cb;
}
function segmented(id, choices, val, onchange) {
  const box = h("div", { class: "seg", id, role: "radiogroup" });
  let cur = val;
  for (const [v, txt] of choices) {
    const b = h("button", { type: "button", class: v === cur ? "on" : "", onclick: () => {
      cur = v; for (const x of box.children) x.classList.toggle("on", x === b); if (onchange) onchange(v);
    } }, txt);
    box.append(b);
  }
  box.getValue = () => cur;
  return box;
}

/* ---------- valeurs ---------- */
function full(spec, e) {
  const out = {};
  for (const [k, f] of Object.entries(spec.fields)) {
    if (f.kind === "table") out[k] = (e && e[k]) || {};
    else out[k] = e && k in e ? e[k] : (Array.isArray(f.default) ? [...f.default] : f.default);
  }
  return out;
}
function shown(f, v) {
  if (Array.isArray(v)) return v.join(" ");
  if (v === null || v === undefined) return "";
  return String(v);
}
function names(f) {
  const out = [];
  const targets = [f.target, ...(f.extra || [])];
  for (const t of targets) {
    if (t === "firewall service custom") out.push(...SCH.services);
    if (t === "firewall address") out.push(...SCH.addresses);
    out.push(...Object.keys(CFG[t] || {}));
    if (t === "system interface") { out.push(...Object.keys(CFG["vpn wireguard"] || {}), ...Object.keys(CFG["vpn ipsec phase1-interface"] || {})); }
  }
  if (f.target === "system interface" && f.type === "reflist") out.push("any");
  return [...new Set(out)];
}

/* ---------- formulaire genere ---------- */
function fieldInput(path, name, f, val, onchange) {
  const id = "f-" + name;
  let inp;
  if (f.type === "bool") return toggle(id, val === "enable", onchange);
  if (f.type === "enum") {
    /* un libelle null masque un choix redondant (sauf s'il est la valeur actuelle) */
    const ch = f.choices.map((c) => [c, valLabel(path, name, c)]).filter(([c, t]) => t !== null || c === val).map(([c, t]) => [c, t === null ? c : t]);
    if (ch.length <= 4 && ch.every(([, t]) => String(t).length <= 26)) return segmented(id, ch, val, onchange);
    inp = h("select", { id, onchange }, ch.map(([c, t]) => h("option", { value: c, selected: c === val }, t)));
  } else if (f.type === "ref") {
    const ns = names(f);
    inp = h("select", { id, onchange }, h("option", { value: "" }, "(aucune)"), ns.map((c) => h("option", { value: c, selected: c === val }, refLabel(f, c))));
  } else if (f.type === "reflist" && (path === "firewall policy" || names(f).length > 8)) {
    return picker(id, names(f).map((c) => [c, refLabel(f, c)]), val, onchange);
  } else if (f.type === "reflist" || (f.type === "list" && f.choices)) {
    const ns = f.type === "reflist" ? names(f) : f.choices;
    const box = h("div", { class: "chips", id });
    for (const c of ns) {
      const cb = h("input", { type: "checkbox", value: c, checked: (val || []).includes(c), onchange });
      box.append(h("label", { class: "chip" }, cb, f.type === "reflist" ? refLabel(f, c) : (name === "allowaccess" ? c.toUpperCase() : c)));
    }
    box.getValue = () => [...box.querySelectorAll("input:checked")].map((x) => x.value);
    return box;
  } else if (f.type === "secret") {
    inp = h("input", { id, type: "password", autocomplete: "new-password", placeholder: val ? "inchangé" : "", oninput: onchange });
    inp.getValue = () => inp.value === "" ? val : inp.value;
    return inp;
  } else if (f.type === "int") {
    inp = h("input", { id, type: "number", value: val, min: f.min, max: f.max, oninput: onchange });
  } else {
    const v0 = (f.type === "ipmask" || f.type === "net") && val === "0.0.0.0/0" && f.default === "0.0.0.0/0" ? "" : shown(f, val);
    inp = h("input", { id, value: v0, oninput: onchange, spellcheck: "false", placeholder: f.type === "ipmask" ? "10.0.0.1/24" : "" });
  }
  return inp;
}
function readInput(f, el) {
  if (el.getValue) return el.getValue();
  const v = el.value;
  if (v === "" && (f.default === null || f.default === undefined || f.default === "")) return f.default;
  if (f.type === "int") return v === "" ? f.default : parseInt(v, 10);
  if (f.type === "list") return v.trim() ? v.trim().split(/\s+/) : [];
  if ((f.type === "ipmask" || f.type === "net") && v.trim() === "") return f.default;
  return v.trim();
}
function same(a, b) { return JSON.stringify(a) === JSON.stringify(b); }

/* lignes CLI pour passer de "avant" a "apres" (une entree, sous-tables comprises) */
function diffLines(spec, before, after, indent) {
  const pad = " ".repeat(indent);
  const L = [];
  for (const [k, f] of Object.entries(spec.fields)) {
    if (f.kind === "table") continue;
    const a = before[k], b = after[k];
    if (same(a, b)) continue;
    if (f.type === "secret" && (b === "********")) continue;
    const isDef = same(b, f.default) || (Array.isArray(b) && !b.length && Array.isArray(f.default) && !f.default.length);
    if (isDef) L.push(pad + "unset " + k);
    else if (Array.isArray(b)) L.push(pad + "set " + k + " " + b.map(q).join(" "));
    else L.push(pad + "set " + k + " " + q(b));
  }
  for (const [k, f] of Object.entries(spec.fields)) {
    if (f.kind !== "table") continue;
    const a = before[k] || {}, b = after[k] || {};
    if (same(a, b)) continue;
    L.push(pad + "config " + k);
    for (const key of Object.keys(a)) if (!(key in b)) L.push(pad + "    delete " + q(key));
    for (const [key, e] of Object.entries(b)) {
      const inner = diffLines(f, full(f, a[key]), full(f, e), indent + 8);
      if (inner.length || !(key in a)) L.push(pad + "    edit " + q(key), ...inner, pad + "    next");
    }
    L.push(pad + "end");
  }
  return L;
}

function entryForm(path, spec, entry, opts) {
  const vals = full(spec, entry);
  const inputs = {};
  const wrap = h("div");
  const cond = SHOWIF[path] || {};
  const labels = {};
  function refresh() {
    const cur = current();
    for (const [k, [dep, allowed]] of Object.entries(cond)) if (labels[k]) labels[k].classList.toggle("hidden", !allowed.includes(cur[dep]));
    for (const sec of wrap.querySelectorAll(":scope > fieldset.fsec:not(.keep)")) sec.classList.toggle("hidden", !sec.querySelector(":scope > label:not(.hidden)"));
    if (opts && opts.onchange) opts.onchange(cur);
  }
  function current() {
    const o = { ...vals };
    for (const [k, el] of Object.entries(inputs)) o[k] = readInput(spec.fields[k], el);
    return o;
  }
  const main = COLS[path] || [];
  const adv = h("details", { class: "sect" }, h("summary", {}, "Options avancées"));
  const hide = HIDE[path] || [];
  const mk = (k) => {
    const f = spec.fields[k];
    const el = fieldInput(path, k, f, vals[k], refresh);
    inputs[k] = el;
    const hint = fieldHint(path, k, f);
    const lab = f.type === "bool"
      ? h("label", { class: "lrow" }, h("span", { class: "lt" }, fieldLabel(path, k), hint ? h("div", { class: "hint" }, hint) : null), el)
      : h("label", {}, h("span", { class: "lt" }, fieldLabel(path, k)), el, hint ? h("div", { class: "hint" }, hint) : null);
    labels[k] = lab;
    return lab;
  };
  const lay = LAYOUT[path];
  if (lay) {
    const placed = new Set(hide);
    for (const [t, ks] of lay) {
      const sec = h("fieldset", { class: "fsec" }, t ? h("legend", {}, t) : null);
      for (const k of ks) if (spec.fields[k] && spec.fields[k].kind !== "table") { sec.append(mk(k)); placed.add(k); }
      if (sec.querySelector("label")) wrap.append(sec);
    }
    for (const [k, f] of Object.entries(spec.fields)) if (f.kind !== "table" && !placed.has(k)) adv.append(mk(k));
  } else {
    for (const [k, f] of Object.entries(spec.fields)) {
      if (f.kind === "table" || hide.includes(k)) continue;
      (main.length && !main.includes(k) && !cond[k] && !["name", "comment", "comments", "description"].includes(k) ? adv : wrap).append(mk(k));
    }
  }
  if (adv.children.length > 1) wrap.append(adv);
  // sous-tables
  const subs = {};
  for (const [k, f] of Object.entries(spec.fields)) {
    if (f.kind !== "table") continue;
    subs[k] = JSON.parse(JSON.stringify(vals[k] || {}));
    const box = h("div", { class: "sect" });
    const draw = () => {
      box.replaceChildren(h("h3", {}, fieldLabel(path, k)));
      const rows = Object.entries(subs[k]);
      const t = h("table", {}, h("thead", {}, h("tr", {}, h("th", {}, "Nom"), Object.keys(f.fields).slice(0, 3).map((c) => h("th", {}, fieldLabel(path + "/" + k, c))), h("th", {}))),
        h("tbody", {}, rows.map(([kk, e]) => h("tr", {},
          h("td", {}, kk), Object.keys(f.fields).slice(0, 3).map((c) => h("td", {}, shown(f.fields[c], full(f, e)[c]))),
          h("td", {}, h("button", { class: "btn small ghost", type: "button", onclick: () => subEdit(kk) }, "Modifier"),
            h("button", { class: "btn small danger", type: "button", onclick: () => { delete subs[k][kk]; draw(); } }, "×"))))));
      box.append(rows.length ? h("div", { class: "tablewrap" }, t) : h("p", { class: "muted" }, "Aucune entrée."),
        h("button", { class: "btn small", type: "button", onclick: () => subEdit(null) }, "Ajouter"));
    };
    const subEdit = (key) => {
      const area = h("div", { class: "card" });
      let nk = key;
      const keyIn = h("input", { value: key || (f.auto_id ? String(Math.max(0, ...Object.keys(subs[k]).map(Number)) + 1) : ""), disabled: !!key });
      const form = entryForm(path + "/" + k, f, key ? subs[k][key] : {});
      area.append(h("label", {}, fieldLabel(path, f.key || "name"), keyIn), form.el,
        h("div", { class: "modal-actions" },
          h("button", { class: "btn", type: "button", onclick: () => { area.remove(); } }, "Annuler"),
          h("button", { class: "btn primary", type: "button", onclick: () => {
            nk = key || keyIn.value.trim(); if (!nk) return toast("Nom obligatoire", true);
            const v = form.values(); const sparse = {};
            for (const [fk, ff] of Object.entries(f.fields)) if (!same(v[fk], ff.default)) sparse[fk] = v[fk];
            subs[k][nk] = sparse; area.remove(); draw();
          } }, "OK")));
      box.append(area);
    };
    draw();
    wrap.append(box);
  }
  setTimeout(refresh, 0);
  return { el: wrap, values: () => ({ ...current(), ...subs }),
    set(k, v) { if (inputs[k] && "value" in inputs[k]) { inputs[k].value = v; } } };
}

/* ---------- tiroir ---------- */
function openDrawer(titleTxt, body, actions) {
  const box = $("#modalBox");
  box.replaceChildren(
    h("div", { class: "drawer-h" }, h("div", {}, h("h2", {}, titleTxt)), h("button", { class: "icon-btn", type: "button", onclick: closeDrawer, "aria-label": "Fermer" }, icon("x"))),
    body, actions ? h("div", { class: "modal-actions" }, actions) : null);
  $("#modal").classList.remove("hidden");
}
function closeDrawer() { $("#modal").classList.add("hidden"); }

function editEntry(path, key, preset) {
  const spec = SCH.schema[path];
  const isTable = spec.kind === "table";
  const isNew = isTable && key === null;
  const before = full(spec, isTable ? (CFG[path] || {})[key] : CFG[path]);
  const start = isNew && preset ? { ...preset } : (isTable ? (CFG[path] || {})[key] : CFG[path]);
  let keyIn = null;
  const prev = h("pre", { class: "preview" });
  let dh = null;
  let lastIf = start && start.interface;
  const form = entryForm(path, spec, start, { onchange: (cur) => {
    if (dh) dh.update(cur);
    if (path === "system dhcp server" && cur.interface !== lastIf) {
      lastIf = cur.interface;
      const r = dhcpRange(((CFG["system interface"] || {})[cur.interface] || {}).ip);
      if (r && form) { form.set("start-ip", r[0]); form.set("end-ip", r[1]); }
    }
    upd(); } });
  if (path === "system interface") dh = dhcpPanel(key, () => upd());
  const lines = () => {
    let after = form.values();
    if (dh) { dh.update(after); after = { ...after, ...dh.ifaceVals() }; }
    const inner = diffLines(spec, before, after, isTable ? 8 : 4);
    if (!isTable) return inner.length ? ["config " + path, ...inner, "end"] : [];
    let k = key;
    if (isNew) { k = keyIn.value.trim() || (spec.auto_id ? "0" : ""); }
    if (!k) return [];
    const pre = dh ? dh.pre() : [], post = dh ? dh.post(k) : [];
    if (!inner.length && !isNew) return [...pre, ...post];
    return [...pre, "config " + path, "    edit " + q(k), ...inner, "    next", "end", ...post];
  };
  const upd = () => { prev.textContent = lines().join("\n") || "(aucun changement)"; };
  const body = h("div");
  if (isNew) {
    keyIn = h("input", { placeholder: (preset && preset._ph) || "nom", value: spec.auto_id ? "0" : "", oninput: upd, spellcheck: "false" });
    /* numero automatique : pas de champ a remplir */
    if (!spec.auto_id) body.append(h("fieldset", { class: "fsec keep" }, h("label", {}, h("span", { class: "lt" }, fieldLabel(path, spec.key)), keyIn,
      preset && preset._hint ? h("div", { class: "hint" }, preset._hint) : null)));
  }
  body.append(form.el);
  if (dh) { const adv = form.el.querySelector(":scope > details.sect"); form.el.insertBefore(dh.el, adv || null); }
  if (path === "system interface" && !isNew) body.append(ifaceChildren(key));
  body.append(h("details", { class: "sect" }, h("summary", {}, "Commandes CLI"), prev));
  const acts = [h("button", { class: "btn", type: "button", onclick: closeDrawer }, "Fermer")];
  if (isAdmin()) acts.push(h("button", { class: "btn primary", type: "button", onclick: async () => { if (await sendCmds(lines())) closeDrawer(); } }, "Appliquer"));
  openDrawer(isNew ? (preset && preset._title ? preset._title : "Créer : " + title(path)) : title(path) + " · " + (path === "system interface" ? ifLabel(key) : key), body, acts);
  upd();
}

/* ---------- interface : panneau DHCP (aucun / serveur / relais) ---------- */
function dhcpPanel(ifname, onchange) {
  const SP = SCH.schema["system dhcp server"];
  const found = Object.entries(CFG["system dhcp server"] || {}).find(([, e]) => e.interface === ifname);
  const srvId = found ? found[0] : null;
  const before = full(SP, found ? found[1] : null);
  const ifc = full(SCH.schema["system interface"], (CFG["system interface"] || {})[ifname]);
  let mode = found ? "server" : ifc["dhcp-relay-service"] === "enable" ? "relay" : "none";
  let lastIp = "";
  const inp = (k, ph) => h("input", { value: before[k] || "", placeholder: ph || "", spellcheck: "false", oninput: onchange });
  const F = {
    start: inp("start-ip"), end: inp("end-ip"), gw: inp("default-gateway", "IP de l'interface"),
    dns1: inp("dns-server1"), dns2: inp("dns-server2"), lease: h("input", { type: "number", value: before["lease-time"], min: 300, oninput: onchange }),
    relay: h("input", { value: (ifc["dhcp-relay-ip"] || []).join(" "), placeholder: "10.0.0.5 10.0.0.6", spellcheck: "false", oninput: onchange }),
  };
  let dnsMode = before["dns-service"] === "specify" ? "specify" : "default";
  const dnsBox = h("div", { class: "grid2" }, h("label", {}, h("span", { class: "lt" }, "DNS 1"), F.dns1), h("label", {}, h("span", { class: "lt" }, "DNS 2"), F.dns2));
  const dnsSeg = segmented("f-dhcp-dns", [["default", "Le routeur"], ["specify", "Spécifier"]], dnsMode, (v) => { dnsMode = v; sync(); onchange(); });
  const srvBox = h("div", {},
    h("div", { class: "grid2" }, h("label", {}, h("span", { class: "lt" }, "IP de début"), F.start), h("label", {}, h("span", { class: "lt" }, "IP de fin"), F.end)),
    h("label", {}, h("span", { class: "lt" }, "Passerelle par défaut"), F.gw),
    h("label", {}, h("span", { class: "lt" }, "Serveur DNS donné aux clients"), dnsSeg), dnsBox,
    h("label", {}, h("span", { class: "lt" }, "Durée du bail (secondes)"), F.lease),
    srvId ? h("p", { class: "hint" }, "Réservations et options : menu Réseau > DHCP.") : null);
  const relBox = h("div", {}, h("label", {}, h("span", { class: "lt" }, "Serveurs DHCP vers lesquels relayer"), F.relay,
    h("div", { class: "hint" }, "Une ou plusieurs adresses, séparées par des espaces. Les demandes DHCP du réseau de l'interface leur sont transmises.")));
  const seg = segmented("f-dhcp-mode", [["none", "Aucun"], ["server", "Serveur DHCP"], ["relay", "Relais DHCP"]], mode, (v) => {
    mode = v;
    if (v === "server" && !F.start.value && !F.end.value) { const r = dhcpRange(lastIp); if (r) { F.start.value = r[0]; F.end.value = r[1]; } }
    sync(); onchange();
  });
  const note = h("p", { class: "hint hidden" }, "Le serveur et le relais DHCP demandent un adressage manuel.");
  const el = h("fieldset", { class: "fsec keep" }, h("legend", {}, "DHCP"), h("label", {}, h("span", { class: "lt" }, "Service DHCP"), seg), note, srvBox, relBox);
  let staticMode = true;
  function sync() {
    srvBox.classList.toggle("hidden", !staticMode || mode !== "server");
    relBox.classList.toggle("hidden", !staticMode || mode !== "relay");
    dnsBox.classList.toggle("hidden", dnsMode !== "specify");
    seg.classList.toggle("hidden", !staticMode); note.classList.toggle("hidden", staticMode);
  }
  const eff = () => staticMode ? mode : "none";
  const api = {
    el,
    update(cur) { staticMode = (cur.mode || "static") === "static"; lastIp = cur.ip; sync(); },
    ifaceVals() {
      const m = eff();
      return { "dhcp-relay-service": m === "relay" ? "enable" : "disable", "dhcp-relay-ip": m === "relay" ? F.relay.value.trim().split(/\s+/).filter(Boolean) : [] };
    },
    /* a passer avant les commandes de l'interface (le serveur doit disparaitre avant le relais) */
    pre() { return srvId && eff() !== "server" ? ["config system dhcp server", "    delete " + q(srvId), "end"] : []; },
    /* apres (le serveur a besoin de l'IP de l'interface) */
    post(name) {
      if (eff() !== "server" || !name) return [];
      const after = { ...before, interface: name, "start-ip": F.start.value.trim(), "end-ip": F.end.value.trim(),
        "default-gateway": F.gw.value.trim(), "dns-service": dnsMode,
        "dns-server1": dnsMode === "specify" ? F.dns1.value.trim() : "", "dns-server2": dnsMode === "specify" ? F.dns2.value.trim() : "",
        "lease-time": parseInt(F.lease.value, 10) || SP.fields["lease-time"].default };
      const inner = diffLines(SP, srvId ? before : full(SP, null), after, 8);
      if (srvId && !inner.length) return [];
      return ["config system dhcp server", "    edit " + (srvId ? q(srvId) : "0"), ...inner, "    next", "end"];
    },
  };
  sync();
  return api;
}

/* ---------- assistant VPN IPsec ---------- */
function randomKey(n) {
  const a = new Uint8Array(n); crypto.getRandomValues(a);
  const abc = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789";
  return [...a].map((x) => abc[x % abc.length]).join("");
}
function wizField(label, el, hint) { return h("label", {}, h("span", { class: "lt" }, label), el, hint ? h("div", { class: "hint" }, hint) : null); }
function ifSelect(list, val, onchange) {
  return h("select", { onchange }, list.map((n) => h("option", { value: n, selected: n === val }, ifLabel(n))));
}
function ipsecWizard() {
  const wans = wanIfaces(), lans = lanIfaces();
  const used = new Set([...Object.keys(CFG["system interface"] || {}), ...Object.keys(CFG["vpn ipsec phase1-interface"] || {})]);
  let kind = "site";
  const prev = h("pre", { class: "preview" });
  const body = h("div");
  const upd = () => { prev.textContent = lines().join("\n"); };
  const I = (ph, v) => h("input", { placeholder: ph || "", value: v || "", spellcheck: "false", oninput: upd });
  const W = {
    name: I("ex. agence-lyon"), wan: ifSelect(wans.length ? wans : Object.keys(CFG["system interface"] || {}), wans[0], upd),
    lan: ifSelect(lans, lans[0], () => { W.lnet.value = netOf((CFG["system interface"][W.lan.value] || {}).ip); upd(); }),
    lnet: I("10.20.0.0/24"), gw: I("IP publique ou nom DNS du site distant"), rnet: I("192.168.50.0/24"),
    psk: I("20 caractères minimum"), objs: h("input", { type: "checkbox", checked: true, onchange: upd }),
    lid: I("vpn.mondomaine.fr"), grp: null, user: I("prenom.nom"), upw: h("input", { type: "password", autocomplete: "new-password", placeholder: "12 caractères minimum", oninput: upd }),
    pool1: I("", "10.99.0.10"), pool2: I("", "10.99.0.100"), dns: I(""),
  };
  W.lnet.value = netOf(((CFG["system interface"] || {})[lans[0]] || {}).ip);
  W.dns.value = String(((CFG["system interface"] || {})[lans[0]] || {}).ip || "").split("/")[0];
  const groups = Object.keys(CFG["user group"] || {});
  W.grp = h("select", { onchange: () => { newUser.classList.toggle("hidden", W.grp.value !== ""); upd(); } },
    h("option", { value: "" }, "Nouveau groupe « vpn-" + "utilisateurs »"), groups.map((g) => h("option", { value: g }, g)));
  const newUser = h("div", { class: "grid2" }, wizField("Premier utilisateur", W.user), wizField("Son mot de passe", W.upw));
  const gen = h("button", { class: "btn small", type: "button", onclick: () => { W.psk.value = randomKey(32); W.psk.type = "text"; upd(); } }, "Générer");
  const siteBox = h("div", {},
    h("fieldset", { class: "fsec" }, h("legend", {}, "Site distant"),
      wizField("Passerelle distante", W.gw, "Adresse publique du routeur d'en face."),
      wizField("Réseau distant", W.rnet, "Le réseau local du site d'en face.")),
    h("fieldset", { class: "fsec" }, h("legend", {}, "Authentification"),
      wizField("Clé pré-partagée", h("div", { class: "inline" }, W.psk, gen), "La même clé est à saisir sur le routeur d'en face. 20 caractères minimum.")));
  const remBox = h("div", { class: "hidden" },
    h("fieldset", { class: "fsec" }, h("legend", {}, "Authentification des utilisateurs"),
      wizField("Identité du routeur", W.lid, "Son nom DNS public : il est mis dans le certificat du routeur, que les clients vérifient."),
      wizField("Groupe d'utilisateurs", W.grp), newUser),
    h("fieldset", { class: "fsec" }, h("legend", {}, "Adresses données aux clients"),
      h("div", { class: "grid2" }, wizField("Début", W.pool1), wizField("Fin", W.pool2)),
      wizField("Serveur DNS", W.dns)));
  const cards = h("div", { class: "wiz-cards" });
  const card = (k, t, d, ic) => h("button", { type: "button", class: "wiz-card" + (k === kind ? " on" : ""), onclick: () => {
    kind = k; for (const c of cards.children) c.classList.toggle("on", c.dataset.k === k);
    siteBox.classList.toggle("hidden", k !== "site"); remBox.classList.toggle("hidden", k !== "remote"); upd();
  }, "data-k": k }, icon(ic), h("b", {}, t), h("span", {}, d));
  cards.append(card("site", "Site à site", "Relier deux sites par un tunnel permanent entre deux routeurs.", "net"),
               card("remote", "Accès distant", "Des PC et téléphones se connectent au réseau avec identifiant et mot de passe.", "users"));
  body.append(cards,
    h("fieldset", { class: "fsec" }, h("legend", {}, "Tunnel"),
      wizField("Nom", W.name, "15 caractères maximum : lettres, chiffres, - et _ (c'est aussi le nom de l'interface du tunnel)."),
      wizField("Interface WAN", W.wan)),
    siteBox, remBox,
    h("fieldset", { class: "fsec" }, h("legend", {}, "Réseau local"),
      wizField("Interface locale", W.lan), wizField("Réseau local", W.lnet),
      h("label", { class: "lrow" }, h("span", { class: "lt" }, "Créer les adresses, les politiques et la route", h("div", { class: "hint" }, "Recommandé : sans politique, rien ne passe dans le tunnel.")), W.objs)),
    h("details", { class: "sect" }, h("summary", {}, "Commandes CLI générées"), prev));
  function lines() {
    const n = W.name.value.trim(), wan = W.wan.value, lan = W.lan.value, ln = W.lnet.value.trim();
    if (!n) return ["# donner un nom au tunnel"];
    const L = ["config vpn ipsec phase1-interface", "    edit " + q(n)];
    if (kind === "site") {
      const rn = W.rnet.value.trim();
      L.push("        set type static", "        set interface " + q(wan), "        set remote-gw " + q(W.gw.value.trim()),
        "        set authmethod psk", "        set psksecret " + q(W.psk.value),
        "        config phase2", "            edit " + q(n), "                set src-subnet " + q(ln), "                set dst-subnet " + q(rn),
        "            next", "        end", "    next", "end");
      if (W.objs.checked) L.push(
        "config firewall address", "    edit " + q(n + "-local"), "        set subnet " + q(ln), "    next",
        "    edit " + q(n + "-distant"), "        set subnet " + q(rn), "    next", "end",
        "config router static", "    edit 0", "        set dst " + q(rn), "        set device " + q(n), "        set comment " + q("VPN " + n), "    next", "end",
        "config firewall policy",
        "    edit 0", "        set name " + q(n + " sortant"), "        set srcintf " + q(lan), "        set dstintf " + q(n),
        "        set srcaddr " + q(n + "-local"), "        set dstaddr " + q(n + "-distant"), "        set service ALL", "        set action accept", "    next",
        "    edit 0", "        set name " + q(n + " entrant"), "        set srcintf " + q(n), "        set dstintf " + q(lan),
        "        set srcaddr " + q(n + "-distant"), "        set dstaddr " + q(n + "-local"), "        set service ALL", "        set action accept", "    next", "end");
      return L;
    }
    let g = W.grp.value; const pre = [];
    if (!g) {
      g = "vpn-utilisateurs"; const u = W.user.value.trim();
      if (u) pre.push("config user local", "    edit " + q(u), "        set type password", "        set passwd " + q(W.upw.value), "    next", "end");
      pre.push("config user group", "    edit " + q(g), ...(u ? ["        set member " + q(u)] : []), "    next", "end");
    }
    L.push("        set type dynamic", "        set interface " + q(wan), "        set authmethod eap", "        set local-id " + q(W.lid.value.trim()),
      "        set groups " + q(g), "        set ipv4-start-ip " + q(W.pool1.value.trim()), "        set ipv4-end-ip " + q(W.pool2.value.trim()),
      ...(W.dns.value.trim() ? ["        set dns-server1 " + q(W.dns.value.trim())] : []),
      "        config phase2", "            edit " + q(n), "                set src-subnet " + q(ln), "            next", "        end", "    next", "end");
    if (W.objs.checked) L.push(
      "config firewall address", "    edit " + q(n + "-clients"), "        set type iprange", "        set start-ip " + q(W.pool1.value.trim()),
      "        set end-ip " + q(W.pool2.value.trim()), "    next", "    edit " + q(n + "-local"), "        set subnet " + q(ln), "    next", "end",
      "config firewall policy", "    edit 0", "        set name " + q(n + " vers LAN"), "        set srcintf " + q(n), "        set dstintf " + q(lan),
      "        set srcaddr " + q(n + "-clients"), "        set dstaddr " + q(n + "-local"), "        set service ALL", "        set action accept", "    next", "end");
    return [...pre, ...L];
  }
  function check() {
    const n = W.name.value.trim();
    if (!/^[A-Za-z][A-Za-z0-9_.-]{0,14}$/.test(n)) return "Nom du tunnel : 15 caractères maximum, commençant par une lettre.";
    if (used.has(n)) return "Ce nom est déjà pris par une interface ou un tunnel.";
    if (!netOf(W.lnet.value.trim())) return "Réseau local invalide (ex. 10.20.0.0/24).";
    if (kind === "site") {
      if (!W.gw.value.trim()) return "Indiquer la passerelle distante.";
      if (!netOf(W.rnet.value.trim())) return "Réseau distant invalide (ex. 192.168.50.0/24).";
      if (W.psk.value.length < 20) return "Clé pré-partagée : 20 caractères minimum (bouton Générer).";
    } else {
      if (!W.lid.value.trim()) return "Indiquer le nom DNS public du routeur.";
      if (!W.grp.value && W.user.value.trim() && W.upw.value.length < 12) return "Mot de passe de l'utilisateur : 12 caractères minimum.";
      if (ip2n(W.pool1.value.trim()) === null || ip2n(W.pool2.value.trim()) === null) return "Plage d'adresses des clients invalide.";
    }
    return "";
  }
  const err = h("p", { class: "err" });
  body.append(err);
  const acts = [h("button", { class: "btn", type: "button", onclick: closeDrawer }, "Annuler"),
    h("button", { class: "btn primary", type: "button", onclick: async () => {
      const e = check(); err.textContent = e; if (e) return;
      const n = W.name.value.trim();
      if (await sendCmds(lines(), "Tunnel " + n + " créé")) {
        closeDrawer();
        if (kind === "remote") toast("Tunnel " + n + " créé. Profil des clients : execute vpn profile " + n);
      }
    } }, "Créer le tunnel")];
  openDrawer("Assistant VPN IPsec", body, acts);
  upd();
}
/* ---------- creation d'interface : on choisit d'abord le type ---------- */
const IF_KINDS = [
  ["vlan", "VLAN", "Sous-interface 802.1Q sur un port ou un agrégat (un numéro de VLAN par réseau).", "net",
    { _ph: "ex. vlan10", _hint: "15 caractères maximum. Le numéro de VLAN et l'interface parente se règlent plus bas.", role: "lan", mode: "static", allowaccess: ["ping"] }],
  ["aggregate", "Agrégat (LACP)", "Plusieurs ports réunis en un seul lien 802.3ad, pour le débit et la redondance.", "link",
    { _ph: "ex. agg1", _hint: "15 caractères maximum. Les ports membres ne doivent porter ni IP ni politique.", "lacp-mode": "active", mode: "static" }],
  ["switch", "Pont (switch logiciel)", "Plusieurs ports dans le même réseau, comme un petit switch.", "grid",
    { _ph: "ex. lan-pont", _hint: "15 caractères maximum. Les ports membres ne doivent porter ni IP ni politique.", role: "lan", mode: "static" }],
  ["loopback", "Boucle locale", "Adresse interne toujours active (administration, routage dynamique).", "dot",
    { _ph: "ex. lo-admin", _hint: "15 caractères maximum.", mode: "static" }],
];
function ifaceWizard() {
  const body = h("div", { class: "wiz-cards" }, IF_KINDS.map(([k, t, d, ic, pre]) => h("button", { type: "button", class: "wiz-card",
    onclick: () => { closeDrawer(); editEntry("system interface", null, { ...pre, type: k, _title: "Nouvelle interface : " + t }); } }, icon(ic), h("b", {}, t), h("span", {}, d))));
  openDrawer("Nouvelle interface", h("div", {}, h("p", { class: "muted" }, "Les ports physiques existent déjà : cliquez dessus dans la liste pour les régler."), body),
    [h("button", { class: "btn", type: "button", onclick: closeDrawer }, "Fermer")]);
}
/* fiche d'un port ou d'un agregat : ce qui y est rattache, et ajout direct d'un VLAN */
function ifaceChildren(name) {
  const all = CFG["system interface"] || {};
  const vl = Object.entries(all).filter(([, e]) => e.type === "vlan" && e.interface === name);
  const agg = Object.entries(all).find(([, e]) => ["aggregate", "switch"].includes(e.type) && (e.member || []).includes(name));
  const vlanPre = IF_KINDS[0][4];
  return h("fieldset", { class: "fsec keep" }, h("legend", {}, "Rattaché à ce port"),
    agg ? h("p", { class: "hint" }, "Membre de l'agrégat ", h("a", { onclick: () => editEntry("system interface", agg[0]) }, agg[0]), " : l'adressage se règle sur l'agrégat.") : null,
    vl.length ? h("div", { class: "chips" }, vl.map(([k, e]) => h("button", { class: "btn small", type: "button", onclick: () => editEntry("system interface", k) }, k + " (VLAN " + e.vlanid + ")"))) : h("p", { class: "hint" }, "Aucun VLAN sur ce port."),
    isAdmin() ? h("div", {}, h("button", { class: "btn small primary", type: "button", onclick: () => { closeDrawer(); editEntry("system interface", null, { ...vlanPre, type: "vlan", interface: name, _title: "Nouveau VLAN sur " + ifLabel(name) }); } }, icon("plus"), "Ajouter un VLAN sur ce port")) : null);
}

/* ordre d'affichage des interfaces : chaque VLAN sous son parent, les membres sous leur agregat ou pont */
function ifaceOrder(rows) {
  const E = Object.fromEntries(rows), out = [], seen = new Set();
  const parentOf = {};
  for (const [k, e] of rows) {
    if (e.type === "vlan" && e.interface && E[e.interface]) parentOf[k] = e.interface;
    if (["aggregate", "switch"].includes(e.type)) for (const m of e.member || []) if (E[m]) parentOf[m] = k;
  }
  const kids = {};
  for (const [c, p] of Object.entries(parentOf)) (kids[p] = kids[p] || []).push(c);
  const add = (k, depth) => { if (seen.has(k)) return; seen.add(k); out.push([k, E[k], depth]); for (const c of (kids[k] || []).sort()) add(c, depth + 1); };
  for (const [k] of rows) if (!parentOf[k]) add(k, 0);
  for (const [k] of rows) add(k, 0);
  return out;
}

const WIZARDS = { "vpn ipsec phase1-interface": ["Assistant IPsec", ipsecWizard], "system interface": ["Ajouter : VLAN, agrégat LACP, pont…", ifaceWizard] };

/* ---------- bypass : etat reel du relais ---------- */
function bypassPanel() {
  const pre = h("pre", { class: "preview" }, "…");
  api("/api/cli", { lines: ["get system status"] }).then((r) => { pre.textContent = (r.out || []).filter((l) => l.startsWith("Bypass")).join("\n") || "?"; }).catch((e) => { pre.textContent = e.message; });
  return h("div", { class: "card" }, h("h3", {}, "État du relais"),
    h("p", { class: "muted" }, "En mode bypass, les deux ports de la paire sont reliés électriquement : le trafic passe sans être filtré. Hors tension, et pendant un redémarrage, le relais est toujours en bypass. Ne branchez pas les deux ports de la paire sur le même switch."),
    pre);
}

/* ---------- gestion centrale : etat et appairage avec TL-Manager ---------- */
function centralPanel() {
  const pre = h("pre", { class: "preview" }, "…");
  const code = h("input", { placeholder: "code à 6 chiffres affiché par TL-Manager", inputmode: "numeric", maxlength: 6, spellcheck: "false" });
  const refresh = async () => { try { const r = await api("/api/cli", { lines: ["execute central status"] }); pre.textContent = (r.out || []).join("\n"); } catch (e) { pre.textContent = e.message; } };
  refresh();
  return h("div", { class: "card" }, h("h3", {}, "Appairage avec TL-Manager"),
    h("ol", { class: "muted steps" },
      h("li", {}, "Activez la gestion centrale ci-dessus, et limitez-la à l'adresse de TL-Manager (Adresses autorisées)."),
      h("li", {}, "Ajoutez « central » à l'accès administratif de l'interface par laquelle TL-Manager arrive (LAN ou VPN de préférence)."),
      h("li", {}, "Ajoutez le routeur dans TL-Manager, puis saisissez ici le code qu'il affiche.")),
    isAdmin() ? h("div", { class: "toolbar" }, code,
      h("button", { class: "btn primary", type: "button", onclick: async () => { if (await sendCmds(["execute central accept " + code.value.trim()], "TL-Manager appairé")) refresh(); } }, "Valider l'appairage"),
      h("button", { class: "btn", type: "button", onclick: refresh }, "Actualiser"),
      h("button", { class: "btn danger", type: "button", onclick: async () => { if (confirm("Oublier TL-Manager ?") && await sendCmds(["execute central forget"], "Appairage supprimé")) refresh(); } }, "Oublier TL-Manager")) : null,
    pre);
}

/* ---------- vue d'une table ---------- */
function tableView(path) {
  const spec = SCH.schema[path];
  const main = $("#main");
  if (spec.module && !SCH.installed.includes(spec.module)) {
    main.append(h("div", { class: "banner" }, "Ce menu demande le module « " + spec.module + " ». ",
      isAdmin() ? h("button", { class: "btn small", type: "button", onclick: () => sendCmds(["execute module install " + spec.module], "Module installé") }, "Installer le module") : null));
  }
  if (spec.help) main.append(h("p", { class: "muted" }, spec.help));
  if (spec.kind !== "table") {
    const card = h("div", { class: "card" });
    const prev = h("pre", { class: "preview" });
    const before = full(spec, CFG[path]);
    const form = entryForm(path, spec, CFG[path], { onchange: () => { prev.textContent = cmds().join("\n") || "(aucun changement)"; } });
    const cmds = () => { const inner = diffLines(spec, before, form.values(), 4); return inner.length ? ["config " + path, ...inner, "end"] : []; };
    card.append(form.el, h("h3", { class: "sect" }, "Commandes CLI"), prev,
      isAdmin() ? h("div", { class: "modal-actions" }, h("button", { class: "btn primary", type: "button", onclick: () => sendCmds(cmds()) }, "Appliquer")) : null);
    main.append(card);
    if (path === "system central-management") main.append(centralPanel());
    if (path === "system bypass") main.append(bypassPanel());
    return;
  }
  const rows = Object.entries(CFG[path] || {});
  const cols = COLS[path] || Object.keys(spec.fields).slice(0, 5);
  const search = h("input", { placeholder: "Filtrer…", oninput: () => draw() });
  const tbody = h("tbody");
  const isPol = path === "firewall policy";
  let grouped = isPol && localStorage.getItem("tlr-pol-vue") !== "liste";
  const closed = new Set(JSON.parse(localStorage.getItem("tlr-pol-fermes") || "[]"));
  const grpKey = (v) => (v.srcintf || []).map(ifLabel).join(", ") + "  →  " + (v.dstintf || []).map(ifLabel).join(", ");
  const draw = () => {
    const f = search.value.toLowerCase();
    tbody.replaceChildren();
    let list = path === "system interface" ? ifaceOrder(rows) : rows.map(([k, e]) => [k, e, 0]);
    const index = Object.fromEntries(rows.map(([k], i) => [k, i]));
    const groups = [];
    if (grouped) {
      const by = new Map();
      for (const it of list) { const g = grpKey(full(spec, it[1])); if (!by.has(g)) { by.set(g, []); groups.push(g); } by.get(g).push(it); }
      list = groups.flatMap((g) => by.get(g).map((it) => [...it, g]));
    }
    let lastG = null;
    list.forEach(([k, e, depth, g]) => {
      const idx = index[k];
      const v = full(spec, e);
      const txt = (k + " " + cols.map((c) => shown(spec.fields[c], v[c])).join(" ")).toLowerCase();
      if (f && !txt.includes(f)) return;
      if (grouped && g !== lastG) {
        lastG = g;
        const n = list.filter((x) => x[3] === g).length;
        tbody.append(h("tr", { class: "grp" + (closed.has(g) ? " closed" : ""), onclick: () => {
          closed.has(g) ? closed.delete(g) : closed.add(g); localStorage.setItem("tlr-pol-fermes", JSON.stringify([...closed])); draw(); } },
          h("td", { colspan: cols.length + 2 }, icon("chev"), h("b", {}, g), h("span", { class: "pill tiny" }, String(n)))));
      }
      if (grouped && closed.has(g) && !f) return;
      const tr = h("tr", { class: "click" + (depth ? " sub d" + Math.min(depth, 3) : ""), onclick: () => editEntry(path, k) },
        h("td", {}, depth ? h("span", { class: "tree" }, "└") : null, path === "system interface" ? linkDot(k) : null, h("b", {}, k)),
        cols.map((c) => h("td", {}, cellFor(path, c, spec.fields[c], v[c]))),
        h("td", { class: "num", onclick: (ev) => ev.stopPropagation() },
          isAdmin() && spec.ordered && idx > 0 ? h("button", { class: "icon-btn", type: "button", title: "Monter", onclick: () => sendCmds(["config " + path, "move " + k + " before " + rows[idx - 1][0], "end"]) }, icon("up")) : null,
          isAdmin() && spec.ordered && idx < rows.length - 1 ? h("button", { class: "icon-btn", type: "button", title: "Descendre", onclick: () => sendCmds(["config " + path, "move " + k + " after " + rows[idx + 1][0], "end"]) }, icon("down")) : null,
          isAdmin() && !(path === "system interface" && SCH.ports.includes(k)) ? h("button", { class: "btn small danger", type: "button", onclick: () => { if (confirm("Supprimer " + k + " ?")) sendCmds(["config " + path, "delete " + q(k), "end"]); } }, "Supprimer") : null));
      tbody.append(tr);
    });
    if (!tbody.children.length) tbody.append(h("tr", {}, h("td", { colspan: cols.length + 2, class: "muted" }, "Aucune entrée.")));
  };
  draw();
  main.append(h("div", { class: "card" },
    h("div", { class: "toolbar" }, search,
      isAdmin() && WIZARDS[path] ? h("button", { class: "btn primary", type: "button", onclick: WIZARDS[path][1] }, icon("plus"), WIZARDS[path][0]) : null,
      isAdmin() && path !== "system interface" ? h("button", { class: "btn" + (WIZARDS[path] ? "" : " primary"), type: "button", onclick: () => editEntry(path, null) }, WIZARDS[path] ? "Création manuelle" : "Créer") : null,
      isPol ? segmented("pol-vue", [["groupes", "Par interfaces"], ["liste", "Liste"]], grouped ? "groupes" : "liste", (val) => {
        grouped = val === "groupes"; localStorage.setItem("tlr-pol-vue", val); draw(); }) : null,
      h("span", { class: "muted" }, rows.length + " entrée(s)")),
    h("div", { class: "tablewrap" }, h("table", {}, h("thead", {}, h("tr", {}, h("th", {}, fieldLabel(path, spec.key)), cols.map((c) => h("th", {}, fieldLabel(path, c))), h("th", {}))), tbody))));
}
function cellFor(path, c, f, v) {
  if (c === "action") return h("span", { class: "pill " + (v === "accept" ? "ok" : "off") }, valLabel(path, c, v));
  if (c === "status") {
    const on = v === "enable" || v === "up";
    return h("span", { class: "pill " + (on ? "ok" : "off") }, v === "enable" ? "Activé" : v === "disable" ? "Désactivé" : valLabel(path, c, v));
  }
  if (c === "nat") return v === "enable" ? h("span", { class: "pill info" }, "NAT") : "";
  if (c === "role") return v === "undefined" ? h("span", { class: "muted" }, "—") : h("span", { class: "pill role-" + v }, valLabel(path, c, v));
  if (c === "allowaccess") return h("span", { class: "muted" }, (v || []).map((x) => x.toUpperCase()).join(" · "));
  if (f && (f.type === "ipmask" || f.type === "net") && v === "0.0.0.0/0") return "";
  if (f && f.type === "enum") return valLabel(path, c, v);
  if (f && f.type === "bool") return v === "enable" ? "Oui" : "Non";
  if (f && (f.type === "ref" || f.type === "reflist")) return (Array.isArray(v) ? v : v ? [v] : []).map((x) => refLabel(f, x)).join(", ");
  return shown(f, v);
}
/* pastille d'etat du lien dans la liste des interfaces */
function linkDot(n) {
  const i = ST && (ST.interfaces || []).find((x) => x.name === n);
  if (!i) return null;
  return h("span", { class: "dot " + (i.link ? "up" : "down"), title: i.link ? "Lien actif" + (i.speed ? " · " + i.speed + " Mb/s" : "") : "Pas de lien" });
}

/* ---------- tableau de bord : widgets ---------- */
const HIST = [];          /* debit total des WAN : [{rx, tx}] sur 3 min */
let CPU = null, CPUPCT = null;
function widget(titleTxt, body, opts) {
  opts = opts || {};
  return h("section", { class: "wg" + (opts.wide ? " wide" : "") + (opts.full ? " full" : "") },
    h("div", { class: "wg-h" }, h("h3", {}, titleTxt), opts.link ? h("a", { class: "wg-a", onclick: () => go(opts.link) }, "Ouvrir") : null), body);
}
function ring(pct, label, sub, cls) {
  const r = 34, c = 2 * Math.PI * r, p = Math.max(0, Math.min(100, pct || 0));
  return h("div", { class: "ring" },
    s("svg", { viewBox: "0 0 84 84", class: "ring-s" },
      s("circle", { cx: 42, cy: 42, r, class: "ring-bg" }),
      s("circle", { cx: 42, cy: 42, r, class: "ring-v " + (cls || (p > 85 ? "bad" : p > 65 ? "warn" : "")), "stroke-dasharray": (c * p / 100).toFixed(1) + " " + c.toFixed(1), transform: "rotate(-90 42 42)" })),
    h("div", { class: "ring-t" }, h("b", {}, pct === null || pct === undefined ? "-" : Math.round(p) + " %"), h("span", {}, label)), sub ? h("div", { class: "ring-sub" }, sub) : null);
}
function lineChart(series, colors) {
  const W = 600, H = 170, max = Math.max(1, ...series.flat());
  const pts = (arr) => arr.map((v, i) => ((i / Math.max(1, arr.length - 1)) * W).toFixed(1) + "," + (H - 8 - (v / max) * (H - 24)).toFixed(1)).join(" ");
  const svg = s("svg", { viewBox: "0 0 " + W + " " + H, class: "chart", preserveAspectRatio: "none" },
    [0.25, 0.5, 0.75].map((y) => s("line", { x1: 0, x2: W, y1: H * y, y2: H * y, class: "g" })),
    series.map((arr, i) => arr.length > 1 ? [
      s("polygon", { points: "0," + H + " " + pts(arr) + " " + W + "," + H, fill: colors[i], "fill-opacity": ".12" }),
      s("polyline", { points: pts(arr), fill: "none", stroke: colors[i], "stroke-width": 2, "vector-effect": "non-scaling-stroke" })] : null).flat());
  return h("div", {}, svg, h("div", { class: "chart-leg" }, h("span", {}, h("i", { class: "c-rx" }), "Reçu ", fmtRate(series[0].at(-1))),
    h("span", {}, h("i", { class: "c-tx" }), "Envoyé ", fmtRate(series[1].at(-1))), h("span", { class: "muted" }, "échelle " + fmtRate(max))));
}
function faceplate() {
  const phys = ST.interfaces.filter((i) => i.type === "physical");
  const ports = h("div", { class: "ports" }, phys.map((i) => {
    const r = RATE[i.dev] || {};
    const cls = ["pp", i.link ? "up" : "down", i.status === "down" ? "dis" : "", i.link && i.speed > 0 && i.speed < 1000 ? "slow" : "", (r.rx || 0) + (r.tx || 0) > 8000 ? "act" : ""].join(" ");
    return h("div", { class: cls, title: i.name + (i.alias ? " (" + i.alias + ")" : "") + " : " + (i.link ? (i.speed > 0 ? i.speed + " Mb/s" : "lien") : "pas de lien") + " · " + (i.addr.join(" ") || "sans IP"),
      onclick: () => { if (CFG["system interface"][i.name]) editEntry("system interface", i.name); } },
      h("div", { class: "lagl" }, i.role === "wan" ? "WAN" : i.role === "lan" ? "LAN" : ""), h("div", { class: "rj" }, h("i", { class: "led l" }), h("i", { class: "led r" })),
      h("div", { class: "num" }, i.name));
  }));
  return h("div", {}, h("div", { class: "chassis" }, h("div", { class: "badge-c" }, h("img", { src: "/logo.svg", alt: "", class: "fp-logo" }), h("b", {}, ST.hostname), h("span", {}, "TL-RouterOS")), ports),
    h("div", { class: "legend" }, h("span", {}, h("i", { class: "c-ok" }), "lien 1 Gb/s et plus"), h("span", {}, h("i", { class: "c-warn" }), "lien lent"),
      h("span", {}, h("i", { class: "c-off" }), "pas de lien"), h("span", {}, h("i", { class: "c-bad" }), "désactivé")));
}
function statRow(pairs) { return h("dl", { class: "kv" }, pairs.filter(Boolean).map(([k, v]) => [h("dt", {}, k), h("dd", {}, v)])); }
function dashView() {
  const main = $("#main");
  if (!ST) { main.append(h("p", { class: "muted" }, "Chargement…")); return; }
  const memPct = ST.mem_total ? 100 - 100 * ST.mem_free / ST.mem_total : null;
  const sl = ST.slow || {};
  const g = full(SCH.schema["system global"], CFG["system global"]);
  const wans = ST.interfaces.filter((i) => i.role === "wan");
  const grid = h("div", { class: "wgrid" });
  grid.append(
    widget("Système", statRow([["Nom", h("b", {}, ST.hostname)], ["Version", "TL-RouterOS " + (ME && ME.version || "")],
      ["Disponibilité", fmtUp(ST.uptime)], ["Heure", new Date(ST.time * 1000).toLocaleString("fr-FR")],
      ["Fuseau", g.timezone || "-"], ["Retour arrière", g["rollback-timeout"] ? g["rollback-timeout"] + " s" : "-"]]), { link: "p-set" }),
    widget("Ressources", h("div", { class: "rings" }, ring(CPUPCT, "CPU", "charge " + ST.load), ring(memPct, "Mémoire", Math.round(ST.mem_free / 1024) + " Mo libres"),
      ring(ST.sessions === null ? null : Math.min(100, ST.sessions / 1000), "Sessions", (ST.sessions === null ? "-" : ST.sessions) + " suivies", "info"))),
    widget("Sécurité", h("div", { class: "tiles" },
      tile(sl.banned || 0, "IP bannies", sl.banned ? "warn" : "ok", "dash-sec"),
      tile(sl.ips ? (sl.ips.running ? sl.ips.alerts : "arrêté") : "off", "IPS" + (sl.ips ? " (" + (sl.ips.mode === "block" ? "blocage" : "détection") + ")" : ""), sl.ips ? (sl.ips.running ? (sl.ips.alerts ? "warn" : "ok") : "bad") : "", "p-ips"),
      tile((sl.feeds || []).filter((f) => f.status === "enable").length, "listes de menaces", "", "p-feed"),
      tile(sl.dnsfilter ? "actif" : "off", "filtrage DNS", sl.dnsfilter ? "ok" : "", "p-dnsf")), { link: "dash-sec" }),
    widget("VPN", h("div", { class: "tiles" },
      tile((sl.ipsec || []).filter((x) => /ESTABLISHED/.test(x.state)).length + " / " + Object.keys(CFG["vpn ipsec phase1-interface"] || {}).length, "IPsec établis", "", "p-vmon"),
      tile((sl.ssl || []).length, "connectés VPN SSL / OpenVPN", "", "p-vmon"),
      tile((sl.wg || []).filter((x) => x.age !== null && x.age < 180).length + " / " + (sl.wg || []).length, "pairs WireGuard actifs", "", "p-vmon")), { link: "p-vmon" }),
    widget("Interfaces", faceplate(), { wide: true, link: "p-if" }),
    widget("Débit Internet (WAN)", HIST.length > 1 ? lineChart([HIST.map((x) => x.rx), HIST.map((x) => x.tx)], ["#22d3ee", "#a78bfa"]) : h("p", { class: "muted" }, "Mesure en cours…"), { wide: true }),
    widget("Accès Internet", wans.length ? h("div", { class: "wan-list" }, wans.map((w) => {
      const lease = (ST.wan || {})[w.name] || {};
      const up = w.link && w.addr.length;
      return h("div", { class: "health " + (up ? "ok" : "warn") }, h("div", { class: "big" }, icon(up ? "ok" : "warn")),
        h("div", {}, h("b", {}, w.name + (w.alias ? " (" + w.alias + ")" : "")),
          h("div", { class: "muted" }, (w.addr.join(" ") || "pas d'adresse") + (lease.router ? " · passerelle " + lease.router : "")),
          h("div", { class: "muted" }, fmtRate(RATE[w.dev] && RATE[w.dev].rx) + " ↓  " + fmtRate(RATE[w.dev] && RATE[w.dev].tx) + " ↑")));
    })) : h("p", { class: "muted" }, "Aucune interface avec le rôle WAN."), { link: "p-sdwan" }),
    widget("Appareils (DHCP)", h("div", {}, h("div", { class: "big-n" }, String(ST.leases.filter((l) => l.trim()).length)), h("div", { class: "muted" }, "baux actifs")), { link: "p-dhcp" }));
  main.append(grid);
  if (ST.ddns && ST.ddns.length) main.append(widget("DNS dynamique",
    h("div", {}, ST.ddns.map((d) => h("p", {}, h("span", { class: "dot " + (d.ok ? "ok" : d.ok === false ? "off" : "") }), " ", d.domain, " → ", d.ip || "-", d.msg ? " (" + d.msg + ")" : "")))));
}
function tile(v, label, cls, link) { return h("div", { class: "tile " + (cls || ""), onclick: link ? () => go(link) : null }, h("b", {}, String(v)), h("span", {}, label)); }
function dashSecView() {
  const main = $("#main"); const sl = (ST && ST.slow) || {};
  main.append(h("div", { class: "wgrid" },
    widget("Bannissements automatiques", h("div", {}, h("div", { class: "big-n" }, String(sl.banned || 0)), h("p", { class: "muted" }, "IP bannies (balayage de ports, force brute SSH/VPN, inondation SYN). ",
      isAdmin() ? h("button", { class: "btn small", type: "button", onclick: () => sendCmds(["execute security unban all"], "Bannissements levés") }, "Tout débannir") : null)), { link: "p-dos" }),
    widget("IPS", sl.ips ? statRow([["État", h("span", { class: "pill " + (sl.ips.running ? "ok" : "off") }, sl.ips.running ? "actif" : "arrêté")],
      ["Mode", sl.ips.mode === "block" ? "blocage (en coupure)" : "détection"], ["Alertes récentes", String(sl.ips.alerts)]]) : h("p", { class: "muted" }, "IPS désactivé."), { link: "p-ips" }),
    widget("Listes de menaces", (sl.feeds || []).length ? h("div", { class: "tablewrap" }, h("table", {}, h("thead", {}, h("tr", {}, ["Liste", "Type", "Réseaux", "Mise à jour", "État"].map((x) => h("th", {}, x)))),
      h("tbody", {}, sl.feeds.map((f) => h("tr", {}, h("td", {}, h("b", {}, f.name)), h("td", {}, f.type), h("td", { class: "num" }, String(f.count)),
        h("td", {}, f.age === null ? "jamais" : "il y a " + Math.round(f.age / 60) + " min"), h("td", {}, cellFor("", "status", null, f.status))))))) : h("p", { class: "muted" }, "Aucune liste configurée."), { wide: true, link: "p-feed" }),
    widget("Mises à jour de sécurité", h("div", {}, h("p", { class: "muted" }, "Listes de menaces, filtrage DNS et règles IPS sont rafraîchis automatiquement."),
      isAdmin() ? h("button", { class: "btn small primary", type: "button", onclick: () => sendCmds(["execute security update"], "Mise à jour lancée") }, "Mettre à jour maintenant") : null))));
}
function dashNetView() {
  const main = $("#main");
  if (!ST) return;
  const byName = Object.fromEntries(ST.interfaces.map((i) => [i.name, i]));
  const tree = ifaceOrder(Object.entries(CFG["system interface"] || {}));
  const rows = [...tree.map(([k, , d]) => [byName[k], d]).filter(([i]) => i), ...ST.interfaces.filter((i) => !(CFG["system interface"] || {})[i.name]).map((i) => [i, 0])];
  main.append(h("div", { class: "toolbar" },
    isAdmin() ? h("button", { class: "btn primary", type: "button", onclick: ifaceWizard }, icon("plus"), "Ajouter : VLAN, agrégat LACP, pont…") : null,
    h("button", { class: "btn", type: "button", onclick: () => go("p-if") }, "Configurer les interfaces")));
  main.append(widget("Interfaces", h("div", { class: "tablewrap" }, h("table", {},
    h("thead", {}, h("tr", {}, ["Nom", "Rôle", "Adresse", "Lien", "Reçu", "Envoyé", "Débit ↓", "Débit ↑"].map((x) => h("th", {}, x)))),
    h("tbody", {}, rows.map(([i, depth]) => h("tr", { class: "click" + (depth ? " sub d" + Math.min(depth, 3) : ""), onclick: () => { if (CFG["system interface"][i.name]) editEntry("system interface", i.name); } },
      h("td", {}, depth ? h("span", { class: "tree" }, "└") : null, h("span", { class: "dot " + (i.link ? "ok" : i.status === "down" ? "" : "off") }), " ", h("b", {}, i.name), i.alias ? " " + i.alias : ""),
      h("td", {}, cellFor("system interface", "role", null, i.role)), h("td", { class: "mono" }, i.addr.join(" ")), h("td", {}, i.link ? (i.speed > 0 ? i.speed + " Mb/s" : "oui") : "non"),
      h("td", { class: "num" }, fmtBytes(i.rx)), h("td", { class: "num" }, fmtBytes(i.tx)),
      h("td", { class: "num" }, fmtRate(RATE[i.dev] && RATE[i.dev].rx)), h("td", { class: "num" }, fmtRate(RATE[i.dev] && RATE[i.dev].tx))))))), { full: true }));
}
function routesView() { $("#main").append(widget("Table de routage", h("pre", { class: "cfg" }, (ST && ST.routes || []).join("\n") || "-"), { full: true })); }
function leasesView() { $("#main").append(widget("Baux DHCP", ST && ST.leases.length ? h("pre", { class: "cfg" }, ST.leases.join("\n")) : h("p", { class: "muted" }, "Aucun bail."), { full: true })); }
function vpnMonView() {
  const main = $("#main"); const sl = (ST && ST.slow) || {};
  const tbl = (cols, rows) => rows.length ? h("div", { class: "tablewrap" }, h("table", {}, h("thead", {}, h("tr", {}, cols.map((c) => h("th", {}, c)))), h("tbody", {}, rows.map((r) => h("tr", {}, r.map((x) => h("td", {}, x))))))) : h("p", { class: "muted" }, "Rien pour l'instant.");
  const p1 = CFG["vpn ipsec phase1-interface"] || {};
  main.append(h("div", { class: "wgrid" },
    widget("Tunnels IPsec", tbl(["Tunnel", "Type", "Passerelle", "État"], Object.entries(p1).map(([n, e]) => {
      const sa = (sl.ipsec || []).find((x) => x.name === n);
      return [h("b", {}, n), e.type || "static", e["remote-gw"] || "(nomades)", h("span", { class: "pill " + (sa && /ESTABLISHED/.test(sa.state) ? "ok" : "off") }, sa ? sa.state.toLowerCase() : "fermé")];
    })), { wide: true, link: "p-ipsec" }),
    widget("Utilisateurs VPN SSL / OpenVPN", tbl(["Serveur", "Utilisateur", "Depuis", "Adresse VPN", "Connecté"], (sl.ssl || []).map((u) => [u.server, h("b", {}, u.user), u.from, u.vip, u.since])), { wide: true, link: "p-ssl" }),
    widget("WireGuard", tbl(["Interface", "Pair", "Dernier échange"], (sl.wg || []).map((p) => [p.if, h("span", { class: "mono" }, p.peer + "…"), p.age === null ? "jamais" : "il y a " + p.age + " s"])), { wide: true, link: "p-wg" }),
    isAdmin() ? widget("Profils clients", h("div", {}, h("p", { class: "muted" }, "Profil OpenVPN / VPN SSL d'un utilisateur (certificat personnel inclus), à donner par un canal sûr :"),
      h("pre", { class: "cfg" }, "execute vpn profile ssl <utilisateur>\nexecute vpn certificate <utilisateur>\nexecute vpn revoke openvpn <utilisateur>\nexecute vpn ca"),
      h("button", { class: "btn small", type: "button", onclick: () => openConsole("execute vpn profile ssl ") }, "Ouvrir la console")), { wide: true }) : null));
}
async function logView(kind) {
  const main = $("#main");
  const pre = h("pre", { class: "log" }, "Chargement…");
  const filt = h("input", { placeholder: "Filtrer…", oninput: () => show() });
  let lines = [];
  const show = () => { const f = filt.value.toLowerCase(); pre.textContent = lines.filter((l) => !f || l.toLowerCase().includes(f)).join("\n") || "(rien)"; pre.scrollTop = pre.scrollHeight; };
  const load = async () => { try { lines = (await api("/api/log?k=" + encodeURIComponent(kind))).split("\n"); } catch (e) { lines = [e.message]; } show(); };
  main.append(h("div", { class: "card" }, h("div", { class: "toolbar" }, filt, h("button", { class: "btn small", type: "button", onclick: load }, "Actualiser")), pre));
  load();
}

/* ---------- modules, configuration, console ---------- */
function modulesView() {
  const main = $("#main");
  main.append(h("div", { class: "card" }, h("p", { class: "muted" }, "Les modules sont des paquets en option, installés depuis le dépôt du routeur."),
    h("table", {}, h("tbody", {}, Object.entries(SCH.modules).map(([m, d]) => {
      const inst = SCH.installed.includes(m);
      return h("tr", {}, h("td", {}, h("b", {}, m)), h("td", {}, d.desc), h("td", {}, h("span", { class: "pill " + (inst ? "ok" : "") }, inst ? "installé" : "non installé")),
        h("td", { class: "num" }, isAdmin() ? h("button", { class: "btn small" + (inst ? " danger" : " primary"), type: "button",
          onclick: () => sendCmds(["execute module " + (inst ? "remove " : "install ") + m], inst ? "Module retiré" : "Module installé") }, inst ? "Retirer" : "Installer") : null));
    })))));
}
async function configView() {
  const main = $("#main");
  const pre = h("pre", { class: "cfg" }, "…");
  const file = h("input", { type: "file", accept: ".json,application/json" });
  main.append(h("div", { class: "card" }, h("div", { class: "card-h" }, h("h3", {}, "Sauvegarde"),
    h("div", { class: "r" }, h("a", { class: "btn", href: "/api/backup" }, "Télécharger la config"))),
    h("p", { class: "muted" }, "Fichier JSON : il contient les mots de passe et clés, à garder en lieu sûr.")),
    isAdmin() ? h("div", { class: "card" }, h("h3", {}, "Restaurer"), file,
      h("div", { class: "modal-actions" }, h("button", { class: "btn primary", type: "button", onclick: async () => {
        if (!file.files.length) return toast("Choisis un fichier", true);
        try {
          const data = JSON.parse(await file.files[0].text());
          if (!confirm("Remplacer toute la configuration ?")) return;
          const r = await api("/api/restore", data);
          if (r.error) return toast(r.error, true);
          toast("Configuration restaurée"); reload();
        } catch (e) { toast(e.message, true); }
      } }, "Restaurer"))) : null,
    isAdmin() ? h("div", { class: "card" }, h("h3", {}, "Actions"),
      h("div", { class: "toolbar" },
        h("button", { class: "btn", type: "button", onclick: () => { if (confirm("Redémarrer le routeur ?")) sendCmds(["execute reboot"], "Redémarrage…"); } }, "Redémarrer"),
        h("button", { class: "btn danger", type: "button", onclick: () => { if (confirm("Revenir à la configuration d'usine ? (admin / admin, LAN 10.20.0.1)")) sendCmds(["execute factoryreset"]); } }, "Config d'usine"))) : null,
    h("div", { class: "card" }, h("h3", {}, "Configuration (format CLI)"), pre));
  try { pre.textContent = await api("/api/show"); } catch (e) { pre.textContent = e.message; }
}
/* ---------- rendu ---------- */
function render() {
  buildNav();
  const p = pageOf(VIEW) || pageOf("dash");
  const key = tabKey();
  $("#crumb").replaceChildren(h("span", {}, p.group), icon("chev"), h("b", {}, p.title));
  document.title = p.title + " · " + (ST ? ST.hostname : "TL-RouterOS");
  const tabs = $("#tabs");
  tabs.replaceChildren(...(p.tabs.length > 1 ? p.tabs.map(([k, t], i) => {
    const n = SCH.schema[k] && SCH.schema[k].kind === "table" ? Object.keys(CFG[k] || {}).length : null;
    return h("button", { class: "tab" + (i === TAB ? " on" : ""), type: "button", onclick: () => go(VIEW, i) }, t, n !== null ? h("span", { class: "cnt" }, String(n)) : null);
  }) : []));
  tabs.classList.toggle("hidden", p.tabs.length < 2);
  const main = $("#main"); main.replaceChildren();
  if (ME && ME.weak) main.append(h("div", { class: "banner" }, "Le compte admin a encore le mot de passe d'usine. ",
    h("button", { class: "btn small", type: "button", onclick: () => editEntry("system admin", ME.user) }, "Le changer")));
  if (key === "dash") dashView();
  else if (key === "dash-sec") dashSecView();
  else if (key === "dash-net") dashNetView();
  else if (key === "routes") routesView();
  else if (key === "leases") leasesView();
  else if (key === "vpnmon") vpnMonView();
  else if (key.startsWith("log:")) logView(key.slice(4));
  else if (key === "modules") modulesView();
  else if (key === "config") configView();
  else if (SCH.schema[key]) tableView(key);
  else { VIEW = "dash"; TAB = 0; dashView(); }
}
const LIVE = new Set(["dash", "dash-sec", "dash-net", "routes", "leases", "vpnmon"]);

/* ---------- console CLI (panneau du bas, bouton >_) ---------- */
let CONS = null;
function openConsole(prefill) {
  const pane = $("#console");
  if (!CONS) {
    const term = h("pre", { class: "term" }, "Console TL-RouterOS. Une commande par ligne ; un bloc config … end s'envoie d'un coup. Ctrl+Entrée pour exécuter.\n");
    const ta = h("textarea", { rows: 3, class: "mono", spellcheck: "false", placeholder: "get system status" });
    const run = async () => {
      const lines = ta.value.split("\n").filter((l) => l.trim());
      if (!lines.length) return;
      term.textContent += "\n" + lines.map((l) => (ST ? ST.hostname : "") + " # " + l).join("\n") + "\n";
      try {
        const r = await api("/api/cli", { lines });
        term.textContent += (r.out || []).join("\n") + (r.errors && r.errors.length ? "\nErreur : " + r.errors.join("\n") : "") + "\n";
        ta.value = ""; reload(true).then(() => { if (!LIVE.has(tabKey())) render(); });
      } catch (e) { term.textContent += "Erreur : " + e.message + "\n"; }
      term.scrollTop = term.scrollHeight;
    };
    ta.addEventListener("keydown", (e) => { if (e.key === "Enter" && (e.ctrlKey || e.metaKey)) { e.preventDefault(); run(); } });
    CONS = { term, ta };
    pane.append(h("div", { class: "cons-h" }, h("b", {}, "Console CLI"), h("span", { class: "muted" }, "les commandes passent par le même retour arrière qu'en SSH"),
      h("div", { class: "r" }, h("button", { class: "btn small primary", type: "button", onclick: run }, "Exécuter"),
        h("button", { class: "icon-btn", type: "button", "aria-label": "Fermer", onclick: () => pane.classList.add("hidden") }, icon("x")))), term, ta);
  }
  pane.classList.remove("hidden");
  if (prefill) CONS.ta.value = prefill;
  CONS.ta.focus();
}

function pendingBar() {
  const p = ST && ST.pending;
  for (const id of ["#rb", "#rbOk", "#rbNo"]) $(id).classList.toggle("hidden", !p);
  if (p) $("#rb").textContent = "Non confirmé : retour arrière dans " + p + " s";
}
async function poll() {
  try {
    const st = await api("/api/status");
    if (PREV) {
      const dt = (st.time - PREV.time) || 1;
      for (const i of st.interfaces) {
        const o = PREV.interfaces.find((x) => x.dev === i.dev);
        if (o && i.rx !== undefined) RATE[i.dev] = { rx: Math.max(0, (i.rx - o.rx) * 8 / dt), tx: Math.max(0, (i.tx - o.tx) * 8 / dt) };
      }
    }
    PREV = st; ST = st;
    $("#hn").textContent = st.hostname;
    pendingBar();
    const wan = st.interfaces.filter((i) => i.role === "wan");
    HIST.push({ rx: wan.reduce((a, i) => a + ((RATE[i.dev] || {}).rx || 0), 0), tx: wan.reduce((a, i) => a + ((RATE[i.dev] || {}).tx || 0), 0) });
    while (HIST.length > 60) HIST.shift();
    if (st.cpu) { if (CPU) { const db = st.cpu[0] - CPU[0], dt = st.cpu[1] - CPU[1]; CPUPCT = dt > 0 ? 100 * db / dt : CPUPCT; } CPU = st.cpu; }
    if (LIVE.has(tabKey()) && !document.querySelector("#modal:not(.hidden)") && SCH) render();
  } catch (e) { /* hors ligne */ }
}
async function reload(quiet) {
  [CFG, SCH] = await Promise.all([api("/api/config"), api("/api/schema")]);
  await poll();
  if (!quiet) render();
}

/* ---------- connexion ---------- */
function showLogin() {
  $("#app").classList.add("hidden"); $("#login").classList.remove("hidden");
  clearInterval(TIMER);
}
async function start() {
  const me = await api("/api/me");
  $("#loginHost").textContent = "Connexion à " + me.hostname;
  if (!me.user) return showLogin();
  ME = me; CSRF = me.csrf;
  $("#login").classList.add("hidden"); $("#app").classList.remove("hidden");
  $("#who").textContent = me.user + (me.profile === "super_admin" ? "" : " (lecture)");
  $("#ver").textContent = "TL-RouterOS " + me.version;
  [VIEW, TAB] = parseHash();
  await reload();
  clearInterval(TIMER); TIMER = setInterval(poll, 3000);
}
document.addEventListener("DOMContentLoaded", () => {
  setTheme(document.documentElement.dataset.theme);
  $("#burger").append(icon("menu"));
  $("#burger").onclick = () => $("#side").classList.toggle("open");
  $("#themeBtn").onclick = () => setTheme(document.documentElement.dataset.theme === "light" ? "dark" : "light");
  const togLog = () => { $("#cmdlog").classList.toggle("min"); $("#logBtn").classList.remove("new"); };
  document.querySelector(".cmdlog-h").onclick = togLog; $("#logBtn").onclick = togLog;
  $("#modal").addEventListener("click", (e) => { if (e.target.id === "modal") closeDrawer(); });
  $("#logout").onclick = async () => { await api("/api/logout", {}); location.reload(); };
  $("#rbOk").onclick = async () => { await api("/api/confirm", {}); toast("Modifications confirmées et enregistrées"); poll(); };
  $("#rbNo").onclick = async () => { await api("/api/rollback", {}); toast("Modification annulée"); reload(); };
  $("#loginForm").onsubmit = async (e) => {
    e.preventDefault(); $("#loginErr").textContent = "";
    try {
      const r = await fetch("/api/login", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ user: $("#lu").value, pass: $("#lp").value }) });
      const d = await r.json();
      if (!r.ok) { $("#loginErr").textContent = d.error || "Refusé"; return; }
      $("#lp").value = ""; await start(); ME.weak = d.weak; render();
    } catch (err) { $("#loginErr").textContent = err.message; }
  };
  window.addEventListener("hashchange", () => { const [v, t] = parseHash(); if (v !== VIEW || t !== TAB) { VIEW = v; TAB = t; closeDrawer(); render(); } });
  $("#consBtn").onclick = () => { const c = $("#console"); if (c.classList.contains("hidden")) openConsole(); else c.classList.add("hidden"); };
  $("#navSearch").addEventListener("input", () => buildNav());
  document.addEventListener("keydown", (e) => { if (e.key === "/" && !/INPUT|TEXTAREA|SELECT/.test(document.activeElement.tagName)) { e.preventDefault(); $("#navSearch").focus(); } });
  start().catch(() => showLogin());
});
