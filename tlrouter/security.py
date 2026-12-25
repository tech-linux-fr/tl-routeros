# -*- coding: utf-8 -*-
"""
Protections legeres et IPS :
  - listes de reputation / pays (firewall threat-feed) chargees dans des sets nftables
  - filtrage DNS par listes (system dns-filter) traduit en directives dnsmasq
  - regles Suricata (ips settings) : telechargement, tri par categorie, mode block
Les telechargements sont faits par le gardien ; les fichiers en cache sont
relus a chaque application du pare-feu, sans reseau.
"""

import io
import ipaddress
import os
import re
import subprocess
import tarfile
import time
import urllib.request

CACHE = os.environ.get("TLR_CACHE", "/var/cache/tlrouter")
FEEDS = os.path.join(CACHE, "feeds")
DNSF = os.path.join(CACHE, "dnsfilter.conf")
IPSDIR = os.path.join(CACHE, "ips")
IPS_RULES = os.path.join(IPSDIR, "tlr.rules")
IPS_PID = "/run/tlr-suricata.pid"
IPS_LOG = "/var/log/suricata"
COUNTRY_URL = "https://www.ipdeny.com/ipblocks/data/aggregated/%s-aggregated.zone"
UA = "TL-RouterOS"
MAX_DOWNLOAD = 64 * 1024 * 1024


def download(url, timeout=60):
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        data = r.read(MAX_DOWNLOAD + 1)
    if len(data) > MAX_DOWNLOAD:
        raise ValueError("fichier trop gros : %s" % url)
    return data


def _write(path, data):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "wb" if isinstance(data, bytes) else "w") as f:
        f.write(data)
    os.replace(tmp, path)


# ---------------------------------------------------------------- listes d'IP

def parse_ip_list(text):
    """lignes 'a.b.c.d', 'a.b.c.d/nn', 'a.b.c.d ; commentaire', '# ...' -> reseaux fusionnes"""
    nets = []
    for line in text.splitlines():
        line = re.split(r"[#;]", line, 1)[0].strip()
        if not line:
            continue
        tok = line.split()[0]
        try:
            n = ipaddress.IPv4Network(tok, strict=False)
        except ValueError:
            continue
        if n.prefixlen == 0 or n.is_private and n.prefixlen < 8:
            continue
        nets.append(n)
    return [str(n) for n in ipaddress.collapse_addresses(nets)]


def feed_urls(f):
    if f["type"] == "country":
        return [COUNTRY_URL % cc.lower() for cc in f["country"]]
    return [f["url"]] if f["url"] else []


def feed_file(name):
    return os.path.join(FEEDS, name + ".txt")


def feed_age(name):
    try:
        return time.time() - os.path.getmtime(feed_file(name))
    except OSError:
        return None


def update_feed(name, f):
    """telecharge et met en cache ; renvoie le nombre de reseaux"""
    text = []
    for url in feed_urls(f):
        text.append(download(url).decode("utf-8", "replace"))
    nets = parse_ip_list("\n".join(text))
    _write(feed_file(name), "\n".join(nets) + "\n")
    return len(nets)


def cached_feed(name):
    try:
        with open(feed_file(name)) as fh:
            return [l.strip() for l in fh if l.strip()]
    except OSError:
        return []


def feed_load_script(c, setname):
    """commandes nft qui remplissent les sets des listes depuis le cache"""
    L = []
    for n, f in c.items("firewall threat-feed"):
        if f["status"] != "enable":
            continue
        s = setname("tf", n)
        L.append("flush set inet tlr %s" % s)
        nets = cached_feed(n)
        for i in range(0, len(nets), 2000):
            L.append("add element inet tlr %s { %s }" % (s, ", ".join(nets[i:i + 2000])))
    return "\n".join(L) + ("\n" if L else "")


def load_feeds(c, setname):
    script = feed_load_script(c, setname)
    if not script:
        return None
    r = subprocess.run(["nft", "-f", "-"], input=script, capture_output=True, text=True)
    return r.stderr.strip() if r.returncode else None


# ---------------------------------------------------------------- filtrage DNS

DOMAIN = re.compile(r"^(?=.{1,253}$)([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,62}$")
NOT_DOMAINS = {"localhost", "localhost.localdomain", "local", "broadcasthost", "ip6-localhost", "ip6-loopback"}


def parse_domains(text):
    """formats hosts (0.0.0.0 dom), domaines seuls, adblock (||dom^)"""
    out = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line[0] in "#!;[":
            continue
        line = line.split("#", 1)[0].strip()
        if line.startswith("||"):
            line = line[2:]
            if not line.endswith("^") or "/" in line or "*" in line:
                continue
            line = line[:-1]
        else:
            parts = line.split()
            if len(parts) >= 2 and re.fullmatch(r"[0-9.:a-fA-F]+", parts[0]):
                line = parts[1]
            elif len(parts) == 1:
                line = parts[0]
            else:
                continue
        d = line.lower().strip(".")
        if d.startswith("*."):
            d = d[2:]
        if d in NOT_DOMAINS or not DOMAIN.match(d):
            continue
        out.append(d)
    return out


def _minimize(domains):
    """retire les sous-domaines d'un domaine deja bloque (local=/x/ couvre les sous-domaines)"""
    keep = set()
    for d in sorted(set(domains), key=lambda x: x.count(".")):
        parts = d.split(".")
        if any(".".join(parts[i:]) in keep for i in range(1, len(parts) - 1)):
            continue
        keep.add(d)
    return sorted(keep)


def build_dnsfilter(df, texts):
    doms = []
    for t in texts:
        doms += parse_domains(t)
    doms += [d.lower().strip(".") for d in df["block-domain"]]
    allow = [d.lower().strip(".") for d in df["allow-domain"]]
    aset = set(allow)
    doms = [d for d in _minimize(doms) if d not in aset and not any(d.endswith("." + a) for a in aset)]
    doms = doms[:df["max-domains"]]
    L = ["# genere par TL-RouterOS (filtrage DNS) : %d domaines" % len(doms)]
    L += ["local=/%s/" % d for d in doms]
    # un domaine autorise sous un domaine bloque repart vers les DNS normaux
    L += ["server=/%s/#" % a for a in allow]
    return "\n".join(L) + "\n", len(doms)


def update_dnsfilter(df):
    texts = []
    errors = []
    for url in df["blocklist"]:
        try:
            texts.append(download(url).decode("utf-8", "replace"))
        except Exception as e:
            errors.append("%s : %s" % (url, e))
    if df["blocklist"] and not texts:
        raise RuntimeError("; ".join(errors))
    conf, n = build_dnsfilter(df, texts)
    _write(DNSF, conf)
    return n, errors


def dnsfilter_age():
    try:
        return time.time() - os.path.getmtime(DNSF)
    except OSError:
        return None


# ---------------------------------------------------------------- IPS (Suricata)

def ips_rules_from_tar(data, categories, block):
    """extrait les fichiers emerging-<categorie>.rules ; mode block : alert -> drop"""
    cats = set(categories)
    rules = []
    extra = {}
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:*") as tf:
        for m in tf.getmembers():
            if not m.isfile():
                continue
            base = os.path.basename(m.name)
            if base in ("classification.config", "reference.config"):
                extra[base] = tf.extractfile(m).read().decode("utf-8", "replace")
                continue
            mm = re.fullmatch(r"emerging-(.+)\.rules", base)
            if not mm or mm.group(1) not in cats:
                continue
            for line in tf.extractfile(m).read().decode("utf-8", "replace").splitlines():
                if not line.startswith("alert "):
                    continue
                if block and "flowbits:noalert" not in line:
                    line = "drop " + line[len("alert "):]
                rules.append(line)
    return rules, extra


def update_ips(ips):
    data = download(ips["rules-url"], timeout=120)
    rules, extra = ips_rules_from_tar(data, ips["categories"], ips["mode"] == "block")
    if not rules:
        raise RuntimeError("aucune regle trouvee pour ces categories")
    for k, v in extra.items():
        _write(os.path.join(IPSDIR, k), v)
    _write(IPS_RULES, "\n".join(rules) + "\n")
    return len(rules)


def ips_age():
    try:
        return time.time() - os.path.getmtime(IPS_RULES)
    except OSError:
        return None


def suricata_yaml(c, ips, devs):
    memcap = ips["memcap"]
    home = "[%s]" % ",".join(ips["home-net"])
    L = ["%YAML 1.1", "---", "# genere par TL-RouterOS",
         "vars:", "  address-groups:",
         '    HOME_NET: "%s"' % home,
         '    EXTERNAL_NET: "!$HOME_NET"']
    for v in ("HTTP_SERVERS", "SMTP_SERVERS", "SQL_SERVERS", "DNS_SERVERS", "TELNET_SERVERS",
              "DC_SERVERS", "DNP3_SERVER", "DNP3_CLIENT", "MODBUS_CLIENT", "MODBUS_SERVER",
              "ENIP_CLIENT", "ENIP_SERVER"):
        L.append('    %s: "$HOME_NET"' % v)
    L += ['    AIM_SERVERS: "$EXTERNAL_NET"',
          "  port-groups:",
          '    HTTP_PORTS: "80"', '    SHELLCODE_PORTS: "!80"', "    ORACLE_PORTS: 1521",
          "    SSH_PORTS: 22", "    DNP3_PORTS: 20000", "    MODBUS_PORTS: 502",
          '    FILE_DATA_PORTS: "[$HTTP_PORTS,110,143]"', "    FTP_PORTS: 21",
          "    GENEVE_PORTS: 6081", "    VXLAN_PORTS: 4789", "    TEREDO_PORTS: 3544",
          "default-log-dir: %s" % IPS_LOG,
          "default-rule-path: %s" % IPSDIR,
          "rule-files:", "  - tlr.rules",
          "classification-file: %s/classification.config" % IPSDIR,
          "reference-config-file: %s/reference.config" % IPSDIR,
          "outputs:",
          "  - eve-log:", "      enabled: yes", "      filetype: regular", "      filename: eve.json",
          "      types:", "        - alert", "        - drop:", "            alerts: yes",
          "logging:", "  default-log-level: notice", "  outputs:",
          "    - console:", "        enabled: no",
          "    - file:", "        enabled: yes", "        filename: %s/suricata.log" % IPS_LOG,
          "host-mode: router",
          "max-pending-packets: 1024",
          "detect:", "  profile: low", "  sgh-mpm-context: single",
          "flow:", "  memcap: %dmb" % max(16, memcap // 8), "  prealloc: 2000",
          "stream:", "  memcap: %dmb" % max(16, memcap // 4), "  checksum-validation: no",
          "  reassembly:", "    memcap: %dmb" % max(32, memcap // 3), "    depth: 1mb",
          "defrag:", "  memcap: %dmb" % max(8, memcap // 16),
          "host:", "  memcap: %dmb" % max(8, memcap // 16),
          "app-layer:", "  protocols:"]
    for p in ("http", "tls", "smtp", "ssh", "ftp", "smb"):
        L += ["    %s:" % p, "      enabled: yes"]
    L += ["    dns:", "      tcp:", "        enabled: yes", "      udp:", "        enabled: yes"]
    if ips["mode"] == "block":
        L += ["nfq:", "  mode: accept", "  fail-open: %s" % ("yes" if ips["fail-open"] == "enable" else "no")]
    else:
        L.append("af-packet:")
        for d in devs:
            L += ["  - interface: %s" % d, "    cluster-id: %d" % (90 + devs.index(d)),
                  "    cluster-type: cluster_flow", "    defrag: yes", "    use-mmap: yes",
                  "    ring-size: 2048"]
    return "\n".join(L) + "\n"


def ips_command(ips, devs, conf):
    cmd = ["suricata", "-c", conf, "--pidfile", IPS_PID, "-D"]
    if ips["mode"] == "block":
        cmd += ["-q", "0"]
    else:
        cmd += ["--af-packet"]
    return cmd
