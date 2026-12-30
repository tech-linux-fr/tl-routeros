# -*- coding: utf-8 -*-
"""
CLI de TL-RouterOS (config / edit / set / next / end).

  config system interface        entrer dans une table / un bloc
  edit port2                     ouvrir (ou creer) une entree
  set ip 192.168.1.1/24          regler un champ
  append allowaccess ssh         ajouter a une liste      unselect = retirer
  unset mtu                      revenir a la valeur par defaut
  next                           fermer l'entree
  end                            appliquer (avec retour arriere automatique)
  abort                          annuler les changements du bloc
  show / show full-configuration / get
  execute ... / diagnose ... / get system status ...

Les mots-cles s'abregent (conf sys int), '?' liste les choix, Tab complete.
"""

import ipaddress
import json
import os
import re
import shlex
import subprocess
import sys
import time

from . import schema as SC
from . import txn
from .model import (Config, ConfError, fmt_value, full_entry, is_table, parse_value, subtables,
                    defaults_of, quote, load_ports, dec, follow_subnet)
from .check import validate

VERSION = "1.2.5"


class CliError(Exception):
    pass


def match(word, choices, what="commande"):
    if word in choices:
        return word
    m = [c for c in choices if c.startswith(word)]
    if len(m) == 1:
        return m[0]
    if not m:
        raise CliError("%s inconnue : %s" % (what, word))
    raise CliError("%s ambigue : %s (%s)" % (what, word, " ".join(sorted(m))))


def resolve_path(tokens):
    """['sys', 'int', 'port1'] -> ('system interface', ['port1'])"""
    paths = SC.all_paths()
    words = [p.split() for p in paths]
    cand = list(range(len(paths)))
    used = 0
    for depth, tok in enumerate(tokens):
        level = sorted({words[i][depth] for i in cand if len(words[i]) > depth})
        if not level:
            break
        try:
            w = match(tok, level, "chemin")
        except CliError:
            if any(len(words[i]) == depth for i in cand):
                break
            raise
        cand = [i for i in cand if len(words[i]) > depth and words[i][depth] == w]
        used = depth + 1
        full = [i for i in cand if len(words[i]) == used]
        if full and (len(cand) == 1 or used == len(tokens)):
            return paths[full[0]], tokens[used:]
    full = [i for i in cand if len(words[i]) == used]
    if full:
        return paths[full[0]], tokens[used:]
    raise CliError("chemin incomplet : %s (suite possible : %s)" % (
        " ".join(tokens), " ".join(sorted({words[i][used] for i in cand if len(words[i]) > used}))))


# ---------------------------------------------------------------- affichage

def show_block(c, path, full=False, indent=0, only_key=None):
    spec = SC.SCHEMA[path]
    pad = " " * indent
    L = ["%sconfig %s" % (pad, path)]
    if is_table(spec):
        for k, e in c.data.get(path, {}).items():
            if only_key is not None and k != only_key:
                continue
            L += _show_entry(spec, k, e, full, indent + 4)
    else:
        L += _show_fields(spec, c.data.get(path, {}), full, indent + 4)
    L.append("%send" % pad)
    return L


def _show_entry(spec, key, e, full, indent):
    pad = " " * indent
    L = ['%sedit %s' % (pad, key if spec.get("auto_id") else quote(key) if " " in key else '"%s"' % key)]
    L += _show_fields(spec, e, full, indent + 4)
    L.append("%snext" % pad)
    return L


def _show_fields(spec, e, full, indent):
    pad = " " * indent
    L = []
    vals = full_entry(spec, e) if full else e
    for fname, fs in spec["fields"].items():
        if fs.get("kind") == SC.T:
            sub = e.get(fname, {})
            if sub or full:
                L.append("%sconfig %s" % (pad, fname))
                for k, se in sub.items():
                    L += _show_entry(fs, k, se, full, indent + 4)
                L.append("%send" % pad)
            continue
        if fname not in vals:
            continue
        v = vals[fname]
        if full or v != fs["default"]:
            if fs["type"] in ("list", "reflist") and not v:
                if full:
                    L.append("%sset %s" % (pad, fname))
                continue
            L.append("%sset %s %s" % (pad, fname, fmt_value(fs, v)))
    return L


def show_config(c, full=False):
    L = ["#config-version=TL-RouterOS-%s" % VERSION]
    for p in SC.all_paths():
        spec = SC.SCHEMA[p]
        if not full and not c.data.get(p):
            continue
        L += show_block(c, p, full)
    return L


# ---------------------------------------------------------------- session

class Frame:
    def __init__(self, path, spec, container, key=None, label=None):
        self.path = path          # chemin complet (pour les messages)
        self.spec = spec
        self.container = container  # dict : table (cle->entree) ou reglages
        self.key = key            # entree ouverte par edit
        self.label = label or path

    @property
    def entry(self):
        if is_table(self.spec):
            return self.container[self.key] if self.key is not None else None
        return self.container


class Session:
    def __init__(self, user="admin", profile="super_admin", out=print, remote=None, check=True):
        self.check = check        # False : import de fichier, controle global a la fin
        self.cfg = txn.running()
        self.frames = []
        self.snapshot = None
        self.user = user
        self.profile = profile
        self.out = out
        self.remote = remote
        self.my_pending = None
        self.hostname = self.cfg.get("system global")["hostname"]

    # -- invite
    def prompt(self):
        h = self.cfg.get("system global")["hostname"]
        if not self.frames:
            return "%s # " % h
        f = self.frames[-1]
        if f.key is not None:
            return "%s (%s) # " % (h, f.key)
        return "%s (%s) # " % (h, f.label.split()[-1])

    # -- confirmation implicite
    def touch(self):
        p = txn.pending()
        if p and self.my_pending and p.get("token") == self.my_pending:
            txn.confirm()
            self.my_pending = None

    # -- boucle
    def run_line(self, line):
        line = line.strip()
        if not line or line.startswith("#"):
            return True
        if line.endswith("?"):
            self.help(line[:-1])
            return True
        try:
            toks = shlex.split(line)
        except ValueError as e:
            raise CliError("guillemets non fermes")
        return self.dispatch(toks)

    def dispatch(self, toks):
        cmd = toks[0]
        if self.frames:
            f = self.frames[-1]
            if f.key is not None or not is_table(f.spec):
                choices = ["set", "unset", "append", "unselect", "show", "get", "next", "end", "abort", "config"]
            else:
                choices = ["edit", "delete", "move", "rename", "clone", "purge", "show", "get", "end", "abort"]
            c = match(cmd, choices)
            getattr(self, "c_" + c)(toks[1:])
            return True
        c = match(cmd, ["config", "show", "get", "execute", "diagnose", "start-shell", "exit", "quit"])
        if c == "start-shell":
            from . import execute
            return execute.start_shell(self) or True
        if c in ("exit", "quit"):
            return False
        getattr(self, "top_" + c)(toks[1:])
        return True

    def need_admin(self):
        if self.profile != "super_admin":
            raise CliError("droits insuffisants (profil %s)" % self.profile)

    # -- navigation
    def top_config(self, args):
        self.need_admin()
        if not args:
            raise CliError("config <chemin>   ex. config system interface")
        path, rest = resolve_path(args)
        spec = SC.SCHEMA[path]
        self.snapshot = self.cfg.copy()
        container = self.cfg.data.setdefault(path, {})
        self.frames = [Frame(path, spec, container)]
        if rest:
            raise CliError("argument en trop : %s" % " ".join(rest))

    def c_config(self, args):
        f = self.frames[-1]
        subs = subtables(f.spec)
        if not args or not subs:
            raise CliError("sous-tables : %s" % (" ".join(subs) or "aucune"))
        name = match(args[0], list(subs), "sous-table")
        container = f.entry.setdefault(name, {})
        self.frames.append(Frame(f.path + " " + name, subs[name], container, label=name))

    def c_edit(self, args):
        f = self.frames[-1]
        if len(args) != 1:
            raise CliError("edit <nom>")
        key = args[0]
        if f.spec.get("auto_id"):
            if not key.isdigit():
                raise CliError("identifiant numerique attendu (0 = prochain libre)")
            if key == "0":
                key = str(max([int(k) for k in f.container] + [0]) + 1)
        elif f.spec.get("keycheck"):
            from .model import check_word
            try:
                check_word(f.spec["keycheck"], key)
            except ConfError as e:
                raise CliError(str(e))
        if key not in f.container:
            f.container[key] = {}
            if f.path == "system interface" and key not in load_ports():
                f.container[key]["type"] = "vlan"
            self.out("nouvelle entree '%s' ajoutee" % key)
        f.key = key

    def c_next(self, args):
        f = self.frames[-1]
        if not is_table(f.spec):
            raise CliError("'next' sert a fermer une entree : utiliser 'end'")
        f.key = None

    def c_delete(self, args):
        f = self.frames[-1]
        if len(args) != 1:
            raise CliError("delete <nom>")
        key = args[0]
        if key not in f.container:
            raise CliError("entree introuvable : %s" % key)
        if len(self.frames) == 1:
            used = self.cfg.used_by(f.path, key)
            if used:
                raise CliError("entree utilisee par : %s" % ", ".join(used))
            if f.path == "system interface" and key in load_ports():
                raise CliError("une interface physique ne se supprime pas")
        del f.container[key]

    def c_purge(self, args):
        f = self.frames[-1]
        for k in list(f.container):
            if len(self.frames) == 1 and self.cfg.used_by(f.path, k):
                continue
            if f.path == "system interface" and k in load_ports():
                continue
            del f.container[k]

    def c_move(self, args):
        f = self.frames[-1]
        if len(args) != 3 or args[1] not in ("before", "after"):
            raise CliError("move <id> before|after <id>")
        a, where, b = args
        if a not in f.container or b not in f.container:
            raise CliError("entree introuvable")
        items = [(k, v) for k, v in f.container.items() if k != a]
        idx = [k for k, _ in items].index(b) + (1 if where == "after" else 0)
        items.insert(idx, (a, f.container[a]))
        f.container.clear()
        f.container.update(items)

    def c_rename(self, args):
        f = self.frames[-1]
        if len(args) != 3 or args[1] != "to":
            raise CliError("rename <ancien> to <nouveau>")
        a, _, b = args
        if a not in f.container or b in f.container:
            raise CliError("renommage impossible")
        if len(self.frames) == 1 and self.cfg.used_by(f.path, a):
            raise CliError("entree utilisee, renommage refuse")
        items = [((b if k == a else k), v) for k, v in f.container.items()]
        f.container.clear()
        f.container.update(items)

    def c_clone(self, args):
        f = self.frames[-1]
        if len(args) != 3 or args[1] != "to":
            raise CliError("clone <source> to <nouveau>")
        a, _, b = args
        if a not in f.container or b in f.container:
            raise CliError("clonage impossible")
        f.container[b] = json.loads(json.dumps(f.container[a]))

    # -- champs
    def _field(self, name):
        f = self.frames[-1]
        fields = {k: v for k, v in f.spec["fields"].items() if v.get("kind") != SC.T}
        n = match(name, list(fields), "champ")
        return f, n, fields[n]

    def c_set(self, args):
        if not args:
            raise CliError("set <champ> <valeur>")
        f, n, fs = self._field(args[0])
        try:
            v = parse_value(fs, args[1:], n)
        except ConfError as e:
            raise CliError(str(e))
        if fs["type"] == "ref" and v and v != "any":
            if v not in self.cfg.names([fs["target"]] + fs.get("extra", [])) and not self._vpn_if(v):
                raise CliError("%s : '%s' n'existe pas" % (n, v))
        if fs["type"] == "reflist":
            known = set(self.cfg.names([fs["target"]] + fs.get("extra", [])))
            for x in v:
                if x not in known and x != "any" and not self._vpn_if(x):
                    raise CliError("%s : '%s' n'existe pas" % (n, x))
        self._store(f, n, fs, v)

    def _vpn_if(self, name):
        return name in self.cfg.keys("vpn wireguard") or name in self.cfg.keys("vpn ipsec phase1-interface") \
            or name == "ssl.root"

    def _store(self, f, n, fs, v):
        if v == fs["default"]:
            f.entry.pop(n, None)
        else:
            f.entry[n] = v

    def c_unset(self, args):
        if len(args) != 1:
            raise CliError("unset <champ>")
        f, n, fs = self._field(args[0])
        f.entry.pop(n, None)

    def c_append(self, args):
        f, n, fs = self._field(args[0])
        if fs["type"] not in ("list", "reflist"):
            raise CliError("append ne marche que sur une liste")
        cur = full_entry(f.spec, f.entry)[n]
        self.c_set([n] + cur + [a for a in args[1:] if a not in cur])

    def c_unselect(self, args):
        f, n, fs = self._field(args[0])
        if fs["type"] not in ("list", "reflist"):
            raise CliError("unselect ne marche que sur une liste")
        cur = full_entry(f.spec, f.entry)[n]
        self._store(f, n, fs, [x for x in cur if x not in args[1:]])

    # -- affichage dans un bloc
    def c_show(self, args):
        f = self.frames[-1]
        full = bool(args and "full-configuration".startswith(args[0]))
        if f.key is not None:
            for l in _show_entry(f.spec, f.key, f.entry, full, 0):
                self.out(l)
        elif is_table(f.spec):
            self.out("config %s" % f.label)
            for k, e in f.container.items():
                for l in _show_entry(f.spec, k, e, full, 4):
                    self.out(l)
            self.out("end")
        else:
            self.out("config %s" % f.label)
            for l in _show_fields(f.spec, f.container, full, 4):
                self.out(l)
            self.out("end")

    def c_get(self, args):
        f = self.frames[-1]
        if f.key is None and is_table(f.spec):
            for k in f.container:
                self.out("== [ %s ]" % k)
            return
        e = full_entry(f.spec, f.entry)
        width = max(len(k) for k in e) + 1
        for k, fs in f.spec["fields"].items():
            if fs.get("kind") == SC.T:
                self.out("%s: %s" % (k.ljust(width), " ".join('"%s"' % x for x in e[k]) or "(vide)"))
                continue
            v = e[k]
            if fs["type"] == "secret" and v:
                v = "ENC ********"
            self.out("%s: %s" % (k.ljust(width), fmt_value(fs, v) if v != "" else ""))

    # -- fin de bloc
    def c_abort(self, args):
        if len(self.frames) > 1:
            self.frames.pop()
            return
        self.cfg = self.snapshot
        self.frames = []
        self.out("modifications annulees")

    def c_end(self, args):
        if len(self.frames) > 1:
            self.frames.pop()
            return
        f = self.frames[0]
        if not is_table(f.spec) or True:
            f.key = None
        # rien de change : on sort
        if self.snapshot and json.dumps(self.snapshot.data.get(f.path, {})) == json.dumps(self.cfg.data.get(f.path, {})):
            self.frames = []
            return
        if not self.check:
            self.frames = []
            return
        if self.snapshot and f.path == "system interface":
            for n in follow_subnet(self.snapshot, self.cfg):
                self.out("  (suit le nouveau reseau) " + n)
        errs = validate(self.cfg)
        self.refused = errs
        if errs:
            self.out("Modification refusee, corriger puis 'end' (ou 'abort') :")
            for e in errs:
                self.out("  - " + e)
            return
        try:
            res = txn.commit(self.cfg, remote=self.remote, out=self.out)
        except Exception as e:
            self.out("Echec de l'application : %s" % e)
            self.out("La configuration precedente est re-appliquee.")
            try:
                txn.rollback("echec application")
            except Exception:
                pass
            self.cfg = txn.running()
            self.frames = []
            return
        self.frames = []
        if res == "pending":
            p = txn.pending()
            self.my_pending = p and p.get("token")
            t = self.cfg.get("system global")["rollback-timeout"]
            self.out("Applique. Confirme automatiquement a la prochaine commande "
                     "(sinon retour arriere dans %d s)." % t)

    # ---------------------------------------------------------------- show / get
    def top_show(self, args):
        full = False
        if args and "full-configuration".startswith(args[-1]) and len(args[-1]) > 1:
            full = True
            args = args[:-1]
        if not args:
            for l in show_config(self.cfg, full):
                self.out(l)
            return
        path, rest = resolve_path(args)
        for l in show_block(self.cfg, path, full, only_key=rest[0] if rest else None):
            self.out(l)

    def top_get(self, args):
        from . import status
        if not args:
            raise CliError("get system status | get system interface physical | get router info routing-table all | ...")
        key = " ".join(args)
        handlers = status.GETTERS
        for pat, fn in handlers:
            if _abbrev_match(args, pat.split()):
                for l in fn(self.cfg):
                    self.out(l)
                return
        path, rest = resolve_path(args)
        spec = SC.SCHEMA[path]
        if is_table(spec):
            keys = rest or list(self.cfg.data.get(path, {}))
            for k in keys:
                e = self.cfg.get(path, k)
                if e is None:
                    raise CliError("entree introuvable : %s" % k)
                self.out("== [ %s ]" % k)
                for fk, v in e.items():
                    if isinstance(v, dict):
                        continue
                    self.out("%s: %s" % (fk, fmt_value(spec["fields"][fk], v)))
        else:
            for fk, v in self.cfg.get(path).items():
                self.out("%s: %s" % (fk, fmt_value(spec["fields"][fk], v)))

    def top_execute(self, args):
        from . import execute
        execute.run(self, args)

    def top_diagnose(self, args):
        from . import status
        status.diagnose(self, args)

    # ---------------------------------------------------------------- aide
    def help(self, partial):
        try:
            toks = shlex.split(partial)
        except ValueError:
            toks = partial.split()
        ending = partial.endswith(" ") or not partial
        for c, h in self.completions(toks, ending):
            self.out("%-28s %s" % (c, h))

    def completions(self, toks, ending):
        """liste (mot, aide) pour la position courante"""
        prefix = "" if ending else (toks[-1] if toks else "")
        done = toks if ending else toks[:-1]
        out = []
        if self.frames:
            f = self.frames[-1]
            in_entry = f.key is not None or not is_table(f.spec)
            if not done:
                cmds = (["set", "unset", "append", "unselect", "show", "get", "next", "end", "abort", "config"]
                        if in_entry else ["edit", "delete", "move", "rename", "clone", "purge", "show", "get", "end", "abort"])
                out = [(c, CMD_HELP.get(c, "")) for c in cmds]
            elif in_entry and done[0] in ("set", "unset", "append", "unselect") and len(done) == 1:
                out = [(k, v.get("help", "")) for k, v in f.spec["fields"].items() if v.get("kind") != SC.T]
            elif in_entry and done[0] == "config":
                out = [(k, "") for k in subtables(f.spec)]
            elif in_entry and done[0] in ("set", "append", "unselect") and len(done) >= 2:
                try:
                    _, n, fs = self._field(done[1])
                except CliError:
                    return []
                out = self._value_choices(fs)
            elif not in_entry and done[0] in ("edit", "delete", "move", "rename", "clone"):
                out = [(k, "") for k in f.container]
        else:
            if not done:
                out = [(c, CMD_HELP.get(c, "")) for c in ["config", "show", "get", "execute", "diagnose", "exit"]]
            elif done[0] in ("config", "show", "get") or "config".startswith(done[0]):
                depth = len(done) - 1
                words = set()
                for p in SC.all_paths():
                    w = p.split()
                    if len(w) > depth and all(w[i].startswith(done[i + 1]) for i in range(depth)):
                        words.add(w[depth])
                if done[0].startswith("g"):
                    from . import status
                    for pat, _ in status.GETTERS:
                        w = pat.split()
                        if len(w) > depth and all(w[i].startswith(done[i + 1]) for i in range(depth)):
                            words.add(w[depth])
                out = [(w, "") for w in sorted(words)]
            elif "execute".startswith(done[0]):
                from . import execute
                out = execute.completions(done[1:])
            elif "diagnose".startswith(done[0]):
                from . import status
                out = [(c, "") for c in status.DIAG_WORDS]
        return [(c, h) for c, h in out if c.startswith(prefix)]

    def _value_choices(self, fs):
        if fs["type"] in ("enum",):
            return [(c, "") for c in fs["choices"]]
        if fs["type"] == "bool":
            return [("enable", ""), ("disable", "")]
        if fs.get("choices"):
            return [(c, "") for c in fs["choices"]]
        if fs["type"] in ("ref", "reflist"):
            names = self.cfg.names([fs["target"]] + fs.get("extra", []))
            return [(n, "") for n in names]
        return [("<%s>" % fs["type"], fs.get("help", ""))]


CMD_HELP = {
    "config": "entrer dans un bloc de configuration", "show": "afficher la configuration",
    "get": "afficher l'etat ou les valeurs", "execute": "actions (ping, reboot, sauvegarde...)", "start-shell": "shell Alpine (root), si 'set admin-shell enable'",
    "diagnose": "diagnostic (sessions, capture...)", "exit": "quitter",
    "edit": "ouvrir ou creer une entree", "delete": "supprimer une entree", "move": "deplacer (ordre)",
    "rename": "renommer", "clone": "dupliquer", "purge": "tout supprimer", "set": "regler un champ",
    "unset": "remettre la valeur par defaut", "append": "ajouter a une liste", "unselect": "retirer d'une liste",
    "next": "fermer l'entree", "end": "appliquer et sortir", "abort": "annuler et sortir",
}


def _abbrev_match(args, pat):
    if len(args) != len(pat):
        return False
    return all(p.startswith(a) for a, p in zip(args, pat))


# ---------------------------------------------------------------- entree

def banner(c):
    g = c.get("system global")
    return "%s - TL-RouterOS %s" % (g["hostname"], VERSION)


def interactive(user=None, profile=None):
    user = user or os.environ.get("DOAS_USER") or os.environ.get("USER") or "admin"
    if profile is None:
        a = txn.running().get("system admin", user)
        profile = a["accprofile"] if a else ("super_admin" if os.geteuid() == 0 else "read_only")
    s = Session(user, profile)
    try:
        import readline

        def complete(text, state):
            buf = readline.get_line_buffer()
            try:
                toks = shlex.split(buf)
            except ValueError:
                toks = buf.split()
            ending = buf.endswith(" ") or not buf
            opts = [c + " " for c, _ in s.completions(toks, ending) if not c.startswith("<")]
            return opts[state] if state < len(opts) else None

        readline.set_completer(complete)
        readline.set_completer_delims(" ")
        readline.parse_and_bind("tab: complete")
        readline.parse_and_bind('"?": "?\n"') if False else None
    except ImportError:
        pass
    print(banner(s.cfg))
    p = txn.pending()
    if p:
        print("Attention : une modification attend confirmation ('execute confirm' pour la garder).")
    import signal

    class Idle(Exception):
        pass

    def _idle(signum, frame):
        raise Idle()

    signal.signal(signal.SIGALRM, _idle)
    while True:
        # deconnexion apres admintimeout minutes sans commande (une modif en attente n'est pas confirmee)
        signal.alarm(s.cfg.get("system global")["admintimeout"] * 60)
        try:
            line = input(s.prompt())
        except EOFError:
            print()
            break
        except KeyboardInterrupt:
            print()
            continue
        except Idle:
            print("\nDeconnexion apres %d min d'inactivite." % s.cfg.get("system global")["admintimeout"])
            break
        finally:
            signal.alarm(0)
        s.touch()
        try:
            if not s.run_line(line):
                break
        except CliError as e:
            print("Erreur : %s" % e)
        except ConfError as e:
            print("Erreur : %s" % e)


def batch(lines, remote=None, out=print):
    """execute un script de commandes ; renvoie le nombre d'erreurs"""
    s = Session(remote=remote, out=out)
    errors = 0
    for n, line in enumerate(lines, 1):
        try:
            if not s.run_line(line):
                break
        except (CliError, ConfError) as e:
            out("ligne %d : %s" % (n, e))
            errors += 1
    if s.frames:
        out("bloc non ferme par 'end' : modifications ignorees")
        errors += 1
    return errors
