# -*- coding: utf-8 -*-
"""
tlrouter <commande>

  cli                       console d'administration (shell des comptes admin)
  cli -c "cmd" ["cmd"...]   executer des commandes (scripts)
  apply [--dry-run] [f]     appliquer la config enregistree (ou le fichier f)
  check [f]                 verifier une config
  show                      afficher la config au format CLI
  boot                      demarrage : ports, config, services
  guard                     gardien (service)
  web                       interface web HTTPS + portail captif (service)
  confirm | rollback        confirmer / annuler la modification en attente
  ports [--reset]           detecter les cartes reseau et les nommer port1..N
  dhcp-event <action>       appele par udhcpc
  ppp-up|ppp-down <args>    appele par pppd
  vpn-auth <serveur> <f>    authentification OpenVPN / VPN SSL
"""

import json
import os
import sys


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    cmd = argv.pop(0) if argv else "cli"
    from . import txn
    from .model import Config, ConfError

    if cmd == "cli":
        from . import cli
        if argv and argv[0] == "-c":
            lines = argv[1:] if len(argv) > 1 else sys.stdin.read().splitlines()
            return 1 if cli.batch(lines) else 0
        cli.interactive()
        return 0

    if cmd in ("apply", "check"):
        from . import apply as A
        from .check import validate
        dry = "--dry-run" in argv
        argv = [a for a in argv if a != "--dry-run"]
        c = Config.load(argv[0]) if argv else txn.running()
        errs = validate(c)
        if errs:
            print("\n".join("erreur : " + e for e in errs))
            return 1
        if cmd == "check":
            print("configuration valide")
            return 0
        if dry:
            A.DRY["on"] = True
            A.apply_all(c)
            print("\n".join(A.DRY["log"]))
            return 0
        res = txn.commit(c, remote=False)
        print("applique (%s)" % res)
        return 0

    if cmd == "show":
        from .cli import show_config
        print("\n".join(show_config(txn.running(), "full" in argv)))
        return 0

    if cmd == "boot":
        from . import boot
        return boot.boot()

    if cmd == "ports":
        from . import boot
        boot.assign_ports(reset="--reset" in argv, verbose=True)
        return 0

    if cmd == "guard":
        from .guard import Guard
        Guard().run()
        return 0

    if cmd == "web":
        from .web import serve
        serve()
        return 0

    if cmd == "confirm":
        print("confirme" if txn.confirm() else "rien en attente")
        return 0

    if cmd == "rollback":
        txn.rollback("manuel")
        return 0

    if cmd == "rollback-wait":
        txn.rollback_wait(argv[0], argv[1])
        return 0

    if cmd == "dhcp-event":
        from .guard import dhcp_event
        dhcp_event(argv[0] if argv else "")
        return 0

    if cmd in ("ppp-up", "ppp-down"):
        from .guard import ppp_event
        ppp_event(cmd == "ppp-up", argv)
        return 0

    if cmd == "vpn-auth":
        from .vpnauth import check_file
        return 0 if check_file(argv[0], argv[1]) else 1

    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main())
