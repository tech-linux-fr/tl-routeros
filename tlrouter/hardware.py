"""
Materiel particulier : relais de bypass et chien de garde des boitiers reseau.

On ne touche a la puce de gestion (Super I/O) que si le materiel est reconnu
avec certitude : identifiant de la puce ET adresses MAC du constructeur.
Ailleurs, rien n'est jamais ecrit.

Profil connu :
  ibase-ib831 : carte IBASE IB831 (VIA VX900, 4 x RTL8111, ex. StreamCore
  StreamGroomer SG250E), Super I/O Nuvoton W83667HG-B (ID b073) en 0x4e.
  GPIO33 (LDN 9, registre E4, bit 3) : 1 = bypass port3<->port4 (valeur
  du BIOS au demarrage), 0 = mode normal. Hors tension, le relais est en bypass.
"""

import glob
import os
import subprocess
import threading

LOCK = threading.Lock()

PROFILES = {
    "ibase-ib831": {
        "desc": "IBASE IB831 (VIA VX900, W83667HG-B)",
        "superio": (0x4e, 0xb073, (0x87, 0x87)),
        "oui": "00:03:2d",
        "pairs": {"port3-port4": {"ports": ("port3", "port4"), "ldn": 0x09, "reg": 0xe4, "bit": 3, "bypass": 1}},
        "watchdog": "w83627hf_wdt",
    },
}


class SuperIO:
    def __init__(self, base, key):
        self.base, self.key = base, key
        self.f = None

    def __enter__(self):
        self.f = os.open("/dev/port", os.O_RDWR)
        for v in self.key:
            self._out(self.base, v)
        return self

    def __exit__(self, *a):
        try:
            self._out(self.base, 0xaa)
        finally:
            os.close(self.f)

    def _out(self, port, v):
        os.lseek(self.f, port, 0)
        os.write(self.f, bytes([v]))

    def _in(self, port):
        os.lseek(self.f, port, 0)
        return os.read(self.f, 1)[0]

    def read(self, reg):
        self._out(self.base, reg)
        return self._in(self.base + 1)

    def write(self, reg, v):
        self._out(self.base, reg)
        self._out(self.base + 1, v)

    def ldn(self, n):
        self.write(0x07, n)


def _macs():
    out = []
    for p in glob.glob("/sys/class/net/*/address"):
        try:
            if os.path.exists(os.path.join(os.path.dirname(p), "device")):
                out.append(open(p).read().strip().lower())
        except OSError:
            pass
    return out


_CACHE = {}


def detect():
    """nom du profil reconnu, ou None (jamais d'ecriture ici : lecture de l'ID seulement)"""
    if "p" in _CACHE:
        return _CACHE["p"]
    found = None
    if os.path.exists("/dev/port") and os.geteuid() == 0 and not os.environ.get("TLR_ROOT"):
        macs = _macs()
        for name, p in PROFILES.items():
            if sum(m.startswith(p["oui"]) for m in macs) < len(next(iter(p["pairs"].values()))["ports"]):
                continue
            base, want, key = p["superio"]
            try:
                with LOCK, SuperIO(base, key) as s:
                    got = (s.read(0x20) << 8) | s.read(0x21)
            except OSError:
                continue
            if got == want:
                found = name
                break
    _CACHE["p"] = found
    return found


def bypass_state(profile=None):
    """{paire: 'bypass'|'normal'} ; {} si materiel inconnu"""
    name = profile or detect()
    if not name:
        return {}
    p = PROFILES[name]
    base, _, key = p["superio"]
    out = {}
    with LOCK, SuperIO(base, key) as s:
        for pair, d in p["pairs"].items():
            s.ldn(d["ldn"])
            bit = (s.read(d["reg"]) >> d["bit"]) & 1
            out[pair] = "bypass" if bit == d["bypass"] else "normal"
    return out


def set_bypass(mode, profile=None):
    """mode 'bypass' ou 'normal' pour toutes les paires ; renvoie l'etat obtenu ({} si inconnu)"""
    name = profile or detect()
    if not name:
        return {}
    p = PROFILES[name]
    base, _, key = p["superio"]
    with LOCK, SuperIO(base, key) as s:
        for pair, d in p["pairs"].items():
            s.ldn(d["ldn"])
            v = s.read(d["reg"])
            want = d["bypass"] if mode == "bypass" else 1 - d["bypass"]
            nv = (v | (1 << d["bit"])) if want else (v & ~(1 << d["bit"]) & 0xff)
            if nv != v:
                s.write(d["reg"], nv)
    return bypass_state(name)


def watchdog(enable, timeout=60, profile=None):
    """chien de garde materiel : si le routeur se bloque, la carte redemarre (et le BIOS remet le bypass)"""
    name = profile or detect()
    if not name:
        return False
    running = subprocess.run(["pgrep", "-f", "^watchdog .*/dev/watchdog"], capture_output=True).returncode == 0
    if enable:
        subprocess.run(["modprobe", PROFILES[name]["watchdog"]], capture_output=True)
        if not running:
            # busybox watchdog : nourrit /dev/watchdog toutes les 10 s, delai materiel = timeout
            subprocess.run(["watchdog", "-t", "10", "-T", str(int(timeout)), "/dev/watchdog"], capture_output=True)
    elif running:
        # SIGTERM : busybox ecrit 'V' (arret propre) avant de fermer, le chien de garde s'arrete
        subprocess.run(["pkill", "-TERM", "-f", "^watchdog .*/dev/watchdog"], capture_output=True)
    return True
