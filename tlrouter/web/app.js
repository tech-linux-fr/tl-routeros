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

/* ---------- navigation ---------- */
const NAV = [
  ["", [["dash", "Tableau de bord", "dash"]]],
  ["Réseau", [
    ["system interface", "Interfaces", "net"], ["system zone", "Zones", "net"], ["system dhcp server", "Serveur DHCP", "net"],
    ["system dns", "DNS", "net"], ["system dns-database", "Noms locaux", "net"], ["system dns-server", "DNS par interface", "net"],
    ["system ddns", "DNS dynamique", "net"], ["router static", "Routes statiques", "net"], ["router policy", "Routage par politique", "net"],
    ["system link-monitor", "Surveillance WAN", "net"]]],
  ["Pare-feu", [
    ["firewall policy", "Politiques", "fw"], ["firewall address", "Adresses", "fw"], ["firewall addrgrp", "Groupes d'adresses", "fw"],
    ["firewall service custom", "Services", "fw"], ["firewall service group", "Groupes de services", "fw"],
    ["firewall vip", "IP virtuelles (NAT)", "fw"], ["firewall ippool", "Pools NAT", "fw"], ["firewall shaper", "Limitation de débit", "fw"]]],
  ["VPN", [
    ["vpn wireguard", "WireGuard", "vpn"], ["vpn openvpn server", "OpenVPN", "vpn"], ["vpn ssl settings", "VPN SSL", "vpn"],
    ["vpn ipsec phase1-interface", "IPsec", "vpn"]]],
  ["Utilisateurs", [
    ["user local", "Utilisateurs", "users"], ["user group", "Groupes", "users"], ["user radius", "RADIUS", "users"], ["user ldap", "LDAP", "users"]]],
  ["Système", [
    ["system global", "Paramètres", "sys"], ["system admin", "Administrateurs", "sys"], ["system ntp", "NTP", "sys"],
    ["system snmp", "SNMP", "sys"], ["log syslogd setting", "Syslog", "sys"], ["system auto-backup", "Sauvegarde auto", "sys"],
    ["system central-management", "TL-Manager", "sys"], ["modules", "Modules", "sys"], ["config", "Configuration", "sys"],
    ["console", "Console CLI", "console"]]],
];
function title(view) { for (const [, items] of NAV) for (const [k, t] of items) if (k === view) return t; return view; }
function buildNav() {
  const nav = $("#nav"); nav.replaceChildren();
  for (const [g, items] of NAV) {
    if (g) nav.append(h("div", { class: "nav-g" }, g));
    for (const [k, t, ic] of items) {
      const mod = SCH && SCH.schema[k] && SCH.schema[k].module;
      const off = mod && !SCH.installed.includes(mod);
      nav.append(h("a", { class: (VIEW === k ? "on" : "") + (off ? " off" : ""), onclick: () => go(k) }, icon(ic), t, off ? h("span", { class: "pill tiny" }, "module") : null));
    }
  }
}
function go(v) { VIEW = v; location.hash = encodeURIComponent(v); $("#side").classList.remove("open"); closeDrawer(); render(); }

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

/* ---------- tableau de bord ---------- */
function dashView() {
  const main = $("#main");
  if (!ST) { main.append(h("p", { class: "muted" }, "Chargement…")); return; }
  const memPct = ST.mem_total ? Math.round(100 - 100 * ST.mem_free / ST.mem_total) : 0;
  main.append(h("div", { class: "grid" },
    kpi("Disponibilité", fmtUp(ST.uptime), "charge " + ST.load),
    kpi("Mémoire", memPct + " %", Math.round(ST.mem_free / 1024) + " Mo libres"),
    kpi("Sessions", ST.sessions === null ? "-" : ST.sessions, "connexions suivies"),
    kpi("Baux DHCP", ST.leases.length, "appareils")));
  // WAN
  const wans = ST.interfaces.filter((i) => i.role === "wan");
  main.append(h("div", { class: "card" }, h("div", { class: "card-h" }, h("h3", {}, "Accès Internet")),
    wans.length ? h("div", { class: "grid2" }, wans.map((w) => {
      const lm = Object.values(ST.linkmon || {})[0];
      const lease = (ST.wan || {})[w.name] || {};
      const up = w.link && w.addr.length;
      return h("div", { class: "health " + (up ? "ok" : "warn") }, h("div", { class: "big" }, icon(up ? "ok" : "warn")),
        h("div", {}, h("b", {}, w.name + (w.alias ? " (" + w.alias + ")" : "")),
          h("div", { class: "muted" }, (w.addr.join(" ") || "pas d'adresse") + (lease.router ? " · passerelle " + lease.router : "")),
          h("div", { class: "muted" }, fmtRate(RATE[w.dev] && RATE[w.dev].rx) + " ↓  " + fmtRate(RATE[w.dev] && RATE[w.dev].tx) + " ↑")));
    })) : h("p", { class: "muted" }, "Aucune interface avec le rôle WAN.")));
  // interfaces
  main.append(h("div", { class: "card" }, h("div", { class: "card-h" }, h("h3", {}, "Interfaces")),
    h("div", { class: "tablewrap" }, h("table", {},
      h("thead", {}, h("tr", {}, ["Nom", "Rôle", "Adresse", "Lien", "Reçu", "Envoyé", "Débit ↓", "Débit ↑"].map((x) => h("th", {}, x)))),
      h("tbody", {}, ST.interfaces.map((i) => h("tr", { class: "click", onclick: () => { if (CFG["system interface"][i.name]) editEntry("system interface", i.name); } },
        h("td", {}, h("span", { class: "dot " + (i.link ? "ok" : i.status === "down" ? "" : "off") }), " ", h("b", {}, i.name), i.alias ? " " + i.alias : ""),
        h("td", {}, i.role), h("td", { class: "mono" }, i.addr.join(" ")), h("td", {}, i.link ? (i.speed > 0 ? i.speed + " Mb/s" : "oui") : "non"),
        h("td", { class: "num" }, fmtBytes(i.rx)), h("td", { class: "num" }, fmtBytes(i.tx)),
        h("td", { class: "num" }, fmtRate(RATE[i.dev] && RATE[i.dev].rx)), h("td", { class: "num" }, fmtRate(RATE[i.dev] && RATE[i.dev].tx)))))))));
  main.append(h("div", { class: "grid2" },
    h("div", { class: "card" }, h("div", { class: "card-h" }, h("h3", {}, "Baux DHCP")),
      ST.leases.length ? h("pre", { class: "cfg" }, ST.leases.join("\n")) : h("p", { class: "muted" }, "Aucun bail.")),
    h("div", { class: "card" }, h("div", { class: "card-h" }, h("h3", {}, "Routes")), h("pre", { class: "cfg" }, ST.routes.join("\n")))));
  if (ST.ddns && ST.ddns.length) main.append(h("div", { class: "card" }, h("h3", {}, "DNS dynamique"),
    ST.ddns.map((d) => h("p", {}, h("span", { class: "dot " + (d.ok ? "ok" : d.ok === false ? "off" : "") }), " ", d.domain, " → ", d.ip || "-", d.msg ? " (" + d.msg + ")" : ""))));
}
function kpi(k, v, sub) { return h("div", { class: "kpi" }, h("div", { class: "k" }, k), h("div", { class: "v" }, String(v)), h("div", { class: "s" }, sub)); }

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
        h("button", { class: "btn danger", type: "button", onclick: () => { if (confirm("Revenir à la configuration d'usine ? (admin / admin, LAN 192.168.1.99)")) sendCmds(["execute factoryreset"]); } }, "Config d'usine"))) : null,
    h("div", { class: "card" }, h("h3", {}, "Configuration (format CLI)"), pre));
  try { pre.textContent = await api("/api/show"); } catch (e) { pre.textContent = e.message; }
}
function consoleView() {
  const main = $("#main");
  const term = h("pre", { class: "term" }, "Console TL-RouterOS. Une commande par ligne ; un bloc config … end s'envoie d'un coup.\n");
  const ta = h("textarea", { rows: 6, class: "mono", spellcheck: "false", placeholder: "get system status\nconfig system dns\n    set primary 1.1.1.1\nend" });
  const run = async () => {
    const lines = ta.value.split("\n").filter((l) => l.trim());
    if (!lines.length) return;
    term.textContent += "\n" + lines.map((l) => "# " + l).join("\n") + "\n";
    try {
      const r = await api("/api/cli", { lines });
      term.textContent += (r.out || []).join("\n") + (r.errors && r.errors.length ? "\nErreur : " + r.errors.join("\n") : "") + "\n";
      ta.value = ""; reload(true);
    } catch (e) { term.textContent += "Erreur : " + e.message + "\n"; }
    term.scrollTop = term.scrollHeight;
  };
  ta.addEventListener("keydown", (e) => { if (e.key === "Enter" && (e.ctrlKey || e.metaKey)) run(); });
  main.append(h("div", { class: "card" }, term, ta, h("div", { class: "modal-actions" }, h("span", { class: "muted" }, "Ctrl+Entrée"), h("button", { class: "btn primary", type: "button", onclick: run }, "Exécuter"))));
}

/* ---------- rendu ---------- */
function render() {
  buildNav();
  $("#title").textContent = title(VIEW);
  const main = $("#main"); main.replaceChildren();
  if (ME && ME.weak) main.append(h("div", { class: "banner" }, "Le compte admin a encore le mot de passe d'usine. ",
    h("button", { class: "btn small", type: "button", onclick: () => editEntry("system admin", ME.user) }, "Le changer")));
  if (VIEW === "dash") dashView();
  else if (VIEW === "modules") modulesView();
  else if (VIEW === "config") configView();
  else if (VIEW === "console") consoleView();
  else if (SCH.schema[VIEW]) tableView(VIEW);
  else { VIEW = "dash"; dashView(); }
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
    if (VIEW === "dash" && !document.querySelector("#modal:not(.hidden)")) render();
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
  VIEW = decodeURIComponent(location.hash.slice(1)) || "dash";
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
  window.addEventListener("hashchange", () => { const v = decodeURIComponent(location.hash.slice(1)); if (v && v !== VIEW) { VIEW = v; closeDrawer(); render(); } });
  start().catch(() => showLogin());
});
