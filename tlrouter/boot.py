# -*- coding: utf-8 -*-
"""Demarrage : nommer les ports, appliquer la config, lancer le gardien."""

import json
import os
import subprocess

from . import txn
from .model import PORTS, ETC, RUN, Config, ConfError, discover_nics, factory, load_ports


def assign_ports(reset=False, verbose=False):
    """Fige l'ordre des cartes : port1..portN (par MAC). Les nouvelles cartes
    prennent les numeros suivants, les absentes gardent leur numero."""
    ports = {} if reset else load_ports()
    by_mac = {v["mac"]: k for k, v in ports.items()}
    nics = discover_nics()
    n = max([int(k[4:]) for k in ports] + [0])
    for nic in nics:
        if nic["mac"] in by_mac:
            continue
        n += 1
        name = "port%d" % n
        ports[name] = {"mac": nic["mac"], "driver": nic["driver"], "bus": nic["bus"]}
        by_mac[nic["mac"]] = name
    os.makedirs(ETC, exist_ok=True)
    with open(PORTS, "w") as f:
        json.dump(ports, f, indent=1)
    # renommer les cartes presentes
    present = {nic["mac"]: nic["kernel"] for nic in discover_nics()}
    for name, p in sorted(ports.items()):
        k = present.get(p["mac"])
        if k and k != name:
            subprocess.run(["ip", "link", "set", k, "down"], capture_output=True)
            r = subprocess.run(["ip", "link", "set", k, "name", name], capture_output=True, text=True)
            if verbose:
                print("%s -> %s %s" % (k, name, "ok" if r.returncode == 0 else r.stderr.strip()))
    if verbose:
        for name, p in sorted(ports.items(), key=lambda kv: int(kv[0][4:])):
            print("%-7s %s  %-10s %s" % (name, p["mac"], p["driver"], p["bus"]))
    return ports


def boot():
    os.makedirs(RUN, exist_ok=True)
    os.makedirs(os.path.join(RUN, "lease"), exist_ok=True)
    assign_ports()
    try:
        cfg = Config.load()
    except (OSError, ValueError, ConfError):
        cfg = factory()
        cfg.save()
        txn.log("aucune config : config d'usine")
    try:
        txn.commit(cfg, remote=False, out=lambda m: txn.log(m))
    except Exception as e:
        txn.log("config en erreur au demarrage (%s) : config d'usine en secours" % e)
        txn.commit(factory(), remote=False, out=lambda m: txn.log(m))
    return 0
