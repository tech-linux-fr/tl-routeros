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
  menu: "M3 6h18M3 12h18M3 18h18", x: "M6 6l12 12M18 6L6 18", ok: "M20 6L9 17l-5-5",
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
  $("#cmdlog").classList.remove("min");
}
async function sendCmds(lines, okMsg) {
  if (!lines.length) { toast("Rien à changer"); return false; }
  logCmds(lines);
  try {
    const r = await api("/api/cli", { lines });
    if (r.errors && r.errors.length) { toast(r.errors.join(" | "), true); if (r.out && r.out.length) logCmds(r.out.map((x) => "# " + x)); return false; }
    if (r.out && r.out.length) logCmds(r.out.map((x) => "# " + x));
    toast(okMsg || (r.pending ? "Appliqué. Confirmé à ta prochaine action (sinon retour arrière dans " + r.pending + " s)." : "Appliqué et enregistré"));
    await reload();
    return true;
  } catch (e) { toast(e.message, true); return false; }
}

/* ---------- navigation (facon FortiGate : sections depliables, pages a onglets) ---------- */
/* une page = un ou plusieurs onglets ; un onglet = une table du schema ou une vue speciale */
const MENU = [
  ["Tableau de bord", "dash", [
    ["dash", "Statut", [["dash", "Statut"]]],
    ["dash-sec", "Sécurité", [["dash-sec", "Sécurité"]]],
    ["dash-net", "Réseau", [["dash-net", "Interfaces"], ["routes", "Routage"], ["leases", "Baux DHCP"]]]]],
  ["Réseau", "net", [
    ["p-if", "Interfaces", [["system interface", "Interfaces"], ["system zone", "Zones"]]],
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
  "system dhcp server": { "dns-server1": ["dns-service", ["specify"]], "dns-server2": ["dns-service", ["specify"]], "ntp-server1": ["ntp-service", ["specify"]] },
  "system ddns": { "ddns-url": ["ddns-server", ["custom"]], "ddns-zone": ["ddns-server", ["cloudflare"]], "monitor-interface": ["use-public-ip", ["disable"]] },
  "vpn ipsec phase1-interface": { "remote-gw": ["type", ["static"]], psksecret: ["authmethod", ["psk"]], "ipv4-start-ip": ["type", ["dynamic"]], "ipv4-end-ip": ["type", ["dynamic"]], "dns-server1": ["type", ["dynamic"]], groups: ["authmethod", ["eap"]] },
};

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
  if (f.type === "enum" || f.type === "bool") {
    const ch = f.type === "bool" ? ["enable", "disable"] : f.choices;
    inp = h("select", { id, onchange }, ch.map((c) => h("option", { value: c, selected: c === val }, c)));
  } else if (f.type === "ref") {
    const ns = names(f);
    inp = h("select", { id, onchange }, h("option", { value: "" }, "(aucune)"), ns.map((c) => h("option", { value: c, selected: c === val }, c)));
  } else if (f.type === "reflist" || (f.type === "list" && f.choices)) {
    const ns = f.type === "reflist" ? names(f) : f.choices;
    const box = h("div", { class: "chips", id });
    for (const c of ns) {
      const cb = h("input", { type: "checkbox", value: c, checked: (val || []).includes(c), onchange });
      box.append(h("label", { class: "chip" }, cb, c));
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
    if (opts && opts.onchange) opts.onchange(cur);
  }
  function current() {
    const o = { ...vals };
    for (const [k, el] of Object.entries(inputs)) o[k] = readInput(spec.fields[k], el);
    return o;
  }
  const main = COLS[path] || [];
  const adv = h("details", { class: "sect" }, h("summary", {}, "Options avancées"));
  for (const [k, f] of Object.entries(spec.fields)) {
    if (f.kind === "table") continue;
    const el = fieldInput(path, k, f, vals[k], refresh);
    inputs[k] = el;
    const lab = h("label", {}, k, el, f.help ? h("div", { class: "hint" }, f.help) : null);
    labels[k] = lab;
    (main.length && !main.includes(k) && !cond[k] && !["name", "comment", "comments", "description"].includes(k) ? adv : wrap).append(lab);
  }
  if (adv.children.length > 1) wrap.append(adv);
  // sous-tables
  const subs = {};
  for (const [k, f] of Object.entries(spec.fields)) {
    if (f.kind !== "table") continue;
    subs[k] = JSON.parse(JSON.stringify(vals[k] || {}));
    const box = h("div", { class: "sect" });
    const draw = () => {
      box.replaceChildren(h("h3", {}, k));
      const rows = Object.entries(subs[k]);
      const t = h("table", {}, h("thead", {}, h("tr", {}, h("th", {}, "nom"), Object.keys(f.fields).slice(0, 3).map((c) => h("th", {}, c)), h("th", {}))),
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
      area.append(h("label", {}, f.key || "nom", keyIn), form.el,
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
  return { el: wrap, values: () => ({ ...current(), ...subs }) };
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

function editEntry(path, key) {
  const spec = SCH.schema[path];
  const isTable = spec.kind === "table";
  const isNew = isTable && key === null;
  const before = full(spec, isTable ? (CFG[path] || {})[key] : CFG[path]);
  let keyIn = null;
  const prev = h("pre", { class: "preview" });
  const form = entryForm(path, spec, isTable ? (CFG[path] || {})[key] : CFG[path], { onchange: () => upd() });
  const lines = () => {
    const after = form.values();
    const inner = diffLines(spec, before, after, isTable ? 8 : 4);
    if (!isTable) return inner.length ? ["config " + path, ...inner, "end"] : [];
    let k = key;
    if (isNew) { k = keyIn.value.trim() || (spec.auto_id ? "0" : ""); }
    if (!k) return [];
    if (!inner.length && !isNew) return [];
    return ["config " + path, "    edit " + q(k), ...inner, "    next", "end"];
  };
  const upd = () => { prev.textContent = lines().join("\n") || "(aucun changement)"; };
  const body = h("div");
  if (isNew) {
    keyIn = h("input", { placeholder: spec.auto_id ? "0 = prochain numéro libre" : "nom", value: spec.auto_id ? "0" : "", oninput: upd });
    body.append(h("label", {}, spec.key, keyIn));
  }
  body.append(form.el, h("h3", { class: "sect" }, "Commandes CLI"), prev);
  const acts = [h("button", { class: "btn", type: "button", onclick: closeDrawer }, "Fermer")];
  if (isAdmin()) acts.push(h("button", { class: "btn primary", type: "button", onclick: async () => { if (await sendCmds(lines())) closeDrawer(); } }, "Appliquer"));
  openDrawer((isNew ? "Nouvelle entrée : " : "") + title(path) + (key ? " " + key : ""), body, acts);
  upd();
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
    return;
  }
  const rows = Object.entries(CFG[path] || {});
  const cols = COLS[path] || Object.keys(spec.fields).slice(0, 5);
  const search = h("input", { placeholder: "Filtrer…", oninput: () => draw() });
  const tbody = h("tbody");
  const draw = () => {
    const f = search.value.toLowerCase();
    tbody.replaceChildren();
    rows.forEach(([k, e], idx) => {
      const v = full(spec, e);
      const txt = (k + " " + cols.map((c) => shown(spec.fields[c], v[c])).join(" ")).toLowerCase();
      if (f && !txt.includes(f)) return;
      const tr = h("tr", { class: "click", onclick: () => editEntry(path, k) },
        h("td", {}, h("b", {}, k)),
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
    h("div", { class: "toolbar" }, search, isAdmin() ? h("button", { class: "btn primary", type: "button", onclick: () => editEntry(path, null) }, "Ajouter") : null,
      h("span", { class: "muted" }, rows.length + " entrée(s)")),
    h("div", { class: "tablewrap" }, h("table", {}, h("thead", {}, h("tr", {}, h("th", {}, spec.key), cols.map((c) => h("th", {}, c)), h("th", {}))), tbody))));
}
function cellFor(path, c, f, v) {
  if (c === "action") return h("span", { class: "pill " + (v === "accept" ? "ok" : "off") }, v);
  if (c === "status") return h("span", { class: "pill " + (v === "enable" || v === "up" ? "ok" : "off") }, v);
  if (c === "nat") return v === "enable" ? h("span", { class: "pill info" }, "NAT") : "";
  if (f && f.type === "ipmask" && v === "0.0.0.0/0") return "";
  return shown(f, v);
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
  main.append(widget("Interfaces", h("div", { class: "tablewrap" }, h("table", {},
    h("thead", {}, h("tr", {}, ["Nom", "Rôle", "Adresse", "Lien", "Reçu", "Envoyé", "Débit ↓", "Débit ↑"].map((x) => h("th", {}, x)))),
    h("tbody", {}, ST.interfaces.map((i) => h("tr", { class: "click", onclick: () => { if (CFG["system interface"][i.name]) editEntry("system interface", i.name); } },
      h("td", {}, h("span", { class: "dot " + (i.link ? "ok" : i.status === "down" ? "" : "off") }), " ", h("b", {}, i.name), i.alias ? " " + i.alias : ""),
      h("td", {}, i.role), h("td", { class: "mono" }, i.addr.join(" ")), h("td", {}, i.link ? (i.speed > 0 ? i.speed + " Mb/s" : "oui") : "non"),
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

/* ---------- console CLI (panneau du bas, comme le bouton >_ d'un FortiGate) ---------- */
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
  if (p) $("#rb").textContent = "Retour arrière dans " + p + " s";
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
  document.querySelector(".cmdlog-h").onclick = () => $("#cmdlog").classList.toggle("min");
  $("#modal").addEventListener("click", (e) => { if (e.target.id === "modal") closeDrawer(); });
  $("#logout").onclick = async () => { await api("/api/logout", {}); location.reload(); };
  $("#rbOk").onclick = async () => { await api("/api/confirm", {}); toast("Modification gardée"); poll(); };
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
