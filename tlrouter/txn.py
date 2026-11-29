# -*- coding: utf-8 -*-
"""
Transactions : appliquer, confirmer, revenir en arriere.

  commit(cfg)   applique la config. Si rollback-timeout > 0 et que la session
                est distante, la config reste "en attente" : sans confirmation
                avant le delai, le routeur revient seul a la derniere config
                confirmee. Taper une commande dans la CLI ou cliquer dans le
                web confirme (la session est donc toujours joignable).
  confirm()     enregistre la config en attente sur le disque.
  rollback()    revient immediatement a la derniere config confirmee.
"""

import json
import os
import subprocess
import sys
import time
import uuid

from . import apply as A
from .check import validate
from .model import CONFIG, RUN, Config, ConfError, factory

RUNNING = os.path.join(RUN, "running.json")
PENDING = os.path.join(RUN, "pending.json")


def running():
    for p in (RUNNING, CONFIG):
        try:
            return Config.load(p)
        except (OSError, ValueError, ConfError):
            continue
    return factory()


def saved():
    try:
        return Config.load(CONFIG)
    except (OSError, ValueError, ConfError):
        return factory()


def pending():
    try:
        with open(PENDING) as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


def is_remote():
    return bool(os.environ.get("SSH_CONNECTION") or os.environ.get("TLR_REMOTE"))


def commit(cfg, remote=None, out=print):
    errs = validate(cfg)
    if errs:
        raise ConfError("\n".join(errs))
    remote = is_remote() if remote is None else remote
    with A.Lock():
        warnings = A.apply_all(cfg)
        cfg.save(RUNNING)
    for w in warnings:
        out("attention : " + w)
    timeout = cfg.get("system global")["rollback-timeout"]
    if remote and timeout > 0:
        token = uuid.uuid4().hex
        with open(PENDING, "w") as f:
            json.dump({"token": token, "deadline": time.time() + timeout}, f)
        _spawn_waiter(token, timeout)
        return "pending"
    confirm(quiet=True)
    return "saved"


def _spawn_waiter(token, timeout):
    if os.environ.get("TLR_NO_WAITER"):
        return
    subprocess.Popen([sys.executable, "-m", "tlrouter", "rollback-wait", token, str(timeout)],
                     start_new_session=True, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                     stderr=subprocess.DEVNULL, cwd="/")


def confirm(quiet=False):
    p = pending()
    try:
        os.unlink(PENDING)
    except OSError:
        pass
    cfg = running()
    cfg.save(CONFIG)
    persist()
    return p is not None


def persist():
    """mode diskless d'Alpine : ecrire la sauvegarde de /etc sur le support"""
    if os.path.exists("/sbin/lbu") or os.path.exists("/usr/sbin/lbu"):
        subprocess.run(["lbu", "commit", "-d"], capture_output=True)


def rollback(reason="manuel"):
    cfg = saved()
    try:
        os.unlink(PENDING)
    except OSError:
        pass
    with A.Lock():
        A.apply_all(cfg)
        cfg.save(RUNNING)
    log("retour arriere (%s) : derniere config confirmee re-appliquee" % reason)


def rollback_wait(token, timeout):
    time.sleep(int(timeout))
    p = pending()
    if p and p.get("token") == token:
        rollback("non confirme apres %ss" % timeout)


def log(msg):
    try:
        subprocess.run(["logger", "-t", "tlrouter", msg], capture_output=True)
    except OSError:
        pass
