# -*- coding: utf-8 -*-
"""Modules facultatifs : paquets apk installes a la demande depuis le depot."""

import os
import subprocess

from .schema import MODULES
from .model import ETC

STATE = os.path.join(ETC, "modules")


def installed():
    env = os.environ.get("TLR_MODULES")
    if env is not None:
        return [m for m in env.split(",") if m]
    try:
        with open(STATE) as f:
            return [l.strip() for l in f if l.strip() in MODULES]
    except OSError:
        return []


def _save(mods):
    os.makedirs(ETC, exist_ok=True)
    with open(STATE, "w") as f:
        f.write("\n".join(sorted(set(mods))) + "\n")


def install(name, out=print):
    if name not in MODULES:
        raise KeyError("module inconnu : %s (modules : %s)" % (name, " ".join(MODULES)))
    need = MODULES[name].get("min-ram-mb")
    if need:
        from .apply import mem_total_mb
        mem = mem_total_mb()
        if mem and mem < need:
            raise RuntimeError("le module %s demande %d Mo de RAM, cette machine en a %d : "
                               "utiliser plutot les protections integrees (firewall threat-feed, "
                               "firewall dos-policy, system dns-filter)" % (name, need, mem))
    pkgs = MODULES[name]["apk"]
    if pkgs:
        out("Installation de %s ..." % " ".join(pkgs))
        r = subprocess.run(["apk", "add", "--no-progress"] + pkgs, capture_output=True, text=True)
        if r.returncode != 0:
            raise RuntimeError("apk : " + (r.stderr or r.stdout).strip())
    _save(installed() + [name])
    _persist()
    out("Module %s installe." % name)


def remove(name, config, out=print):
    from .schema import SCHEMA
    used = [p for p, s in SCHEMA.items() if s.get("module") == name and config.data.get(p)]
    if name == "captive-portal":
        used += ["system interface %s" % n for n, i in config.items("system interface")
                 if i["security-mode"] == "captive-portal"]
    if used:
        raise RuntimeError("module utilise par : %s" % ", ".join(used))
    need = MODULES[name].get("min-ram-mb")
    if need:
        from .apply import mem_total_mb
        mem = mem_total_mb()
        if mem and mem < need:
            raise RuntimeError("le module %s demande %d Mo de RAM, cette machine en a %d : "
                               "utiliser plutot les protections integrees (firewall threat-feed, "
                               "firewall dos-policy, system dns-filter)" % (name, need, mem))
    pkgs = MODULES[name]["apk"]
    if pkgs:
        subprocess.run(["apk", "del", "--no-progress"] + pkgs, capture_output=True)
    _save([m for m in installed() if m != name])
    _persist()
    out("Module %s retire." % name)


def _persist():
    """mode diskless : enregistrer la liste des paquets sur le support"""
    if os.path.exists("/sbin/lbu") or os.path.exists("/usr/sbin/lbu"):
        subprocess.run(["lbu", "commit", "-d"], capture_output=True)
