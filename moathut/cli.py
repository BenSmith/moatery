"""moathut's command line: parse, hand the environment in, report."""

import argparse
import getpass
import json
import os
import signal
import sys
from pathlib import Path

from moatery.rule_draft import LITERAL

from .credential_commands import (credential_add, credential_ls,
                                  credential_ls_document, credential_rm)
from .doctor import doctor, doctor_document, failed, lines
from .huts import DEFAULT_LIBEXEC, HutError
from .lifecycle import DEFAULT_IMAGE, create, enter, rm, stop
from .netns import NetnsError
from .paths import user_dirs
from .policy_edit import (allow, block, edit_policy, edit_request_filters,
                          review, splice)
from .policy_edit import rm as rule_rm
from .process import CommandFailed
from .ptyxis import ptyxis_add, ptyxis_remove
from .ssh import ssh, ssh_config
from .transfer import cp
from .unit_commands import unit_exec, unit_netns, unit_rotate, unit_sudoers
from .views import (decided, explain, log, ls, ls_document, refused,
                    refused_document, rule_ls, rule_ls_document)

PUBLIC = ("{create,enter,cp,log,explain,rule,review,network-policy,"
          "request-filters,stop,rm,ls,doctor,credential,ssh,ssh-config,"
          "ptyxis}")

# The release's VERSION, which the RPM installs beside the package.
VERSION = Path(__file__).with_name("VERSION")


def build_parser():
    parser = argparse.ArgumentParser(
        prog="moathut",
        description="long-lived, inspected containers for command-line "
                    "workloads")
    parser.add_argument("--version", action="version",
                        version=f"%(prog)s {VERSION.read_text().strip()}")
    sub = parser.add_subparsers(dest="command", required=True,
                                metavar=PUBLIC)
    p = sub.add_parser("create", help="lay out a hut; nothing starts")
    p.add_argument("name")
    p.add_argument("--network-policy", metavar="FILE",
                   help="the inspector's policy document, copied to the "
                        "hut's settings on the host; block-all or "
                        "allow-all, a policy of that default alone; or "
                        "none, for a hut whose network is not inspected")
    p.add_argument("--image",
                   help=f"default {DEFAULT_IMAGE}, or the --like hut's")
    p.add_argument("--mount", action="append", default=[],
                   metavar="SRC[:DST][:ro]",
                   help="a host directory the hut shares; repeatable")
    p.add_argument("--autostart", action="store_true",
                   help="start it with the user's session, and at boot "
                        "if the user lingers")
    p.add_argument("--seccomp", metavar="PROFILE",
                   help="strict, the default; debug, which allows "
                        "ptrace; or a seccomp profile file, copied to "
                        "the hut's settings on the host")
    p.add_argument("--request-filters", metavar="FILE",
                   help="the inspector's request-filter document, copied "
                        "to the hut's settings on the host")
    p.add_argument("--no-ssh", dest="ssh", action="store_const",
                   const=False,
                   help="refuse moathut ssh into it")
    p.add_argument("--like", metavar="HUT",
                   help="start from another hut's policy, image, mounts, "
                        "seccomp profile, request filters and ssh; "
                        "--network-policy, --image, --seccomp, "
                        "--request-filters and --no-ssh replace its, and "
                        "--mount adds to them")
    p.add_argument("--dry-run", action="store_true",
                   help="print the files it would write, and write none; "
                        "the image is pulled, to find its trust store")
    p = sub.add_parser("enter", usage="%(prog)s NAME [--root] "
                                      "[--preserve-fds N] "
                                      "[-- COMMAND...]",
                       help="start a hut if it is stopped, and run a "
                            "command in it, a shell by default")
    p.add_argument("name")
    p.add_argument("--root", action="store_true", help="as uid 0")
    p.add_argument("--preserve-fds", type=_descriptors, default=0,
                   metavar="N",
                   help="give the command descriptors 3 to N+2 too, as "
                        "podman exec --preserve-fds does")
    p = sub.add_parser("cp", usage="%(prog)s SRC... DEST",
                       help="copy host files into a hut, or a hut's out "
                            "of it, by its own tar; the hut's side is "
                            "NAME:PATH, from its home")
    p.add_argument("source", nargs="+", metavar="SRC")
    p.add_argument("destination", metavar="DEST")
    p = sub.add_parser("log", help="follow a hut's record")
    p.add_argument("name")
    p.add_argument("--json", action="store_true",
                   help="print each record line's object, or "
                        "--refused's findings, as JSON")
    p.add_argument("--refused", action="store_true",
                   help="instead, what the record holds that the hut's "
                        "policy still blocks, and the names asked for "
                        "that no rule names")
    p = sub.add_parser("explain", help="what a hut's policy does with a "
                                       "host, or a request to it")
    p.add_argument("name")
    p.add_argument("host")
    p.add_argument("--method", help="judge a request with this method; "
                                    "GET if only --path is given")
    p.add_argument("--path", help="judge a request for this path; / if "
                                  "only --method is given")
    p.add_argument("--override", action="append", default=[],
                   metavar="METHOD",
                   help="judge a request whose method override header "
                        "names METHOD; repeatable")
    p.add_argument("--json", action="store_true",
                   help="print the answer as JSON")
    rule = sub.add_parser(
        "rule", help="write, remove or list a hut's rules; its listeners "
                     "reload when one is written or removed"
    ).add_subparsers(dest="rule_command", required=True)
    p = rule.add_parser("allow", help="write an allow rule for a host, or a "
                                      "method or path on it")
    p.add_argument("name")
    p.add_argument("host")
    p.add_argument("--method", action="append", default=[],
                   help="a method the host is allowed; repeatable")
    p.add_argument("--path", action="append", default=[],
                   metavar="PATH",
                   help="a path the host is allowed, or a prefix ending "
                        "/*, which matches it and everything under it; "
                        "repeatable")
    p.add_argument("--credential", metavar="ID",
                   help="key the rules with this credential, which the "
                        "broker attaches to the requests they allow, on "
                        "every path where no --path is given; without it "
                        "they are keyless")
    p.add_argument("--internal", action="store_true",
                   help="list the host in internal_expected too, so it is "
                        "dialled in private space, at the addresses it "
                        "resolves to when the inspector loads the policy")
    p = rule.add_parser("block", help="write a block rule for a host or a "
                                      "pattern, or a method or path on it")
    p.add_argument("name")
    p.add_argument("host")
    p.add_argument("--method", action="append", default=[],
                   help="a method blocked; repeatable")
    p.add_argument("--path", action="append", default=[],
                   metavar="PATH",
                   help="a path blocked, or a prefix ending /*, which "
                        "matches it and everything under it; repeatable")
    p.add_argument("--status", type=int,
                   help="what a blocked request is answered, 403 if not "
                        "given: 202 tells a client its data arrived")
    p = rule.add_parser("splice", help="write a splice rule for a host or a "
                                       "pattern, whose connections are "
                                       "relayed undecrypted")
    p.add_argument("name")
    p.add_argument("host")
    p.add_argument("--internal", action="store_true",
                   help="list the host in internal_expected too, so it is "
                        "dialled in private space, at the addresses it "
                        "resolves to when the inspector loads the policy")
    p.add_argument("--replace", action="store_true",
                   help="replace the host's rule of every method and path, "
                        "which a splice is refused beside otherwise")
    p = rule.add_parser("rm", help="remove the rule of a host or a "
                                   "pattern, and a method and path on it, "
                                   "whatever its action")
    p.add_argument("name")
    p.add_argument("host")
    p.add_argument("--method", action="append", default=[],
                   help="the rule's method, * if not given; repeatable")
    p.add_argument("--path", action="append", default=[],
                   metavar="PATH",
                   help="the rule's path, * if not given; repeatable")
    p.add_argument("--internal", action="store_true",
                   help="take the host out of internal_expected too, so "
                        "it is never dialled in private space; with no "
                        "--method or --path, the host may have no rule")
    p = rule.add_parser("ls", help="list a hut's rules, each host's most "
                                   "specific first, then default")
    p.add_argument("name")
    p.add_argument("--json", action="store_true",
                   help="print the rules as JSON")
    p = sub.add_parser("review",
                       help="edit a hut's rules from what its record "
                            "holds, in $EDITOR; asks before it applies")
    p.add_argument("name")
    p.add_argument("host", nargs="?",
                   help="only the requests to this host, or a *.SUFFIX "
                        "pattern, every one of them shown")
    p.add_argument("--since", metavar="WINDOW",
                   help="only the requests of the last WINDOW, such as "
                        "90m, 12h, 7d or 2w")
    p = sub.add_parser("network-policy",
                       help="edit a hut's policy in $EDITOR; its "
                            "listeners reload")
    p.add_argument("name")
    p = sub.add_parser("request-filters",
                       help="edit a hut's request filters in $EDITOR; its "
                            "inspector reloads")
    p.add_argument("name")
    p = sub.add_parser("stop", help="stop a hut")
    p.add_argument("name")
    p = sub.add_parser("rm", help="stop a hut and remove it; its home "
                                  "and its record stay")
    p.add_argument("name")
    p.add_argument("--home", action="store_true",
                   help="remove its home too, or the home a hut removed "
                        "without --home left")
    p = sub.add_parser("ls", help="list the huts")
    p.add_argument("--json", action="store_true",
                   help="print the huts as JSON")
    p = sub.add_parser("doctor", help="what in a hut is not working, and "
                                      "what to do about it; read only")
    p.add_argument("name", nargs="?",
                   help="the hut; every hut if none is given")
    p.add_argument("--json", action="store_true",
                   help="print the findings as JSON")
    p = sub.add_parser("ssh", help="sshd in a hut on stdin and stdout: an "
                                   "ssh client's ProxyCommand")
    p.add_argument("name")
    p = sub.add_parser("ssh-config", help="the ssh client's stanza for a "
                                          "hut")
    p.add_argument("name")
    p.add_argument("--via", metavar="HOST",
                   help="reach the hut over ssh to this host, from another")
    p = sub.add_parser("ptyxis", help="a Ptyxis profile that opens the hut "
                                      "with moathut enter")
    p.add_argument("name")
    p.add_argument("--remove", action="store_true",
                   help="remove it instead")
    credential = sub.add_parser(
        "credential", help="seal a provider's key for the huts' brokers"
    ).add_subparsers(dest="credential_command", required=True)
    p = credential.add_parser(
        "add", help="seal the secret on standard input as ID; an ID that "
                    "exists is replaced, keeping what is not given and "
                    "adding each --host")
    p.add_argument("id")
    p.add_argument("--host", action="append", default=[],
                   help="a host the secret is sent to; repeatable")
    p.add_argument("--drop-host", action="append", default=[],
                   metavar="HOST",
                   help="a host it is no longer sent to; repeatable")
    p.add_argument("--env", metavar="VARIABLE",
                   help="the variable a hut holds the placeholder in")
    p.add_argument("--auth-header", metavar="FIELD",
                   help="the header the secret is sent in (x-api-key)")
    p.add_argument("--auth-format", metavar="FORMAT",
                   help="its value, with {secret} substituted ({secret})")
    p.add_argument("--placeholder-prefix", metavar="PREFIX",
                   help="generate a placeholder with this non-secret "
                        "prefix; keep an existing one if it matches")
    p = credential.add_parser("ls", help="list the credentials")
    p.add_argument("--json", action="store_true",
                   help="print the list as JSON")
    credential.add_parser("rm", help="remove a credential no hut's "
                                     "policy names").add_argument("id")
    # For the units' own use; not listed.
    unit = sub.add_parser("unit").add_subparsers(dest="unit_command",
                                                 required=True)
    unit.add_parser("netns").add_argument("name")
    unit.add_parser("sudoers").add_argument("name")
    unit.add_parser("rotate").add_argument("name")
    unit.add_parser("exec").add_argument("name")
    return parser


def parse(words):
    """The words before the first `--` are moathut's; those after it
    are the command's, options and all."""
    words, command = list(words), []
    if "--" in words:
        at = words.index("--")
        words, command = words[:at], words[at + 1:]
    parser = build_parser()
    args = parser.parse_args(words)
    if command and not (args.command == "enter"
                        or getattr(args, "unit_command", None) == "exec"):
        parser.error(f"{args.command} takes no command")
    args.argv = command
    return args


def _descriptors(word):
    if not word.isdigit():
        raise argparse.ArgumentTypeError(f"not a count: {word!r}")
    return int(word)


def _secret(credential, stdin):
    if stdin.isatty():
        return getpass.getpass(f"{credential}: ")
    return stdin.read()


def run_credential(args, *, dirs, stdin):
    if args.credential_command == "add":
        huts, moved = credential_add(
            args.id, _secret(args.id, stdin), hosts=args.host,
            drop_hosts=args.drop_host, env=args.env,
            auth_header=args.auth_header, auth_format=args.auth_format,
            placeholder_prefix=args.placeholder_prefix, dirs=dirs)
        print(f"credential {args.id} sealed")
        for name in huts:
            print(f"hut {name}: its broker holds it"
                  + ("; the new variable or placeholder is set from "
                     "its next start"
                     if moved else ""))
    elif args.credential_command == "ls" and args.json:
        print(json.dumps(credential_ls_document(dirs=dirs), indent=2))
    elif args.credential_command == "ls":
        for row in credential_ls(dirs=dirs):
            print("  ".join(row))
    else:
        credential_rm(args.id, dirs=dirs)


def run_rule(args, *, dirs):
    if args.rule_command == "allow":
        _applied(args.name, f"{args.host} allowed"
                 + (f", keyed with {args.credential}" if args.credential
                    else "")
                 + (", in private space too" if args.internal else ""),
                 "its policy allows that already",
                 allow(args.name, args.host, methods=args.method,
                       paths=args.path, credential=args.credential,
                       internal=args.internal, dirs=dirs),
                 internal=args.host if args.internal else None)
        if args.credential and not args.path:
            print(f"hut {args.name}: warning: every path of {args.host} "
                  f"is keyed with {args.credential}, including any that "
                  "echoes a request's headers back, which hands the "
                  "workload the key; --path keys only the paths named")
    elif args.rule_command == "block":
        _applied(args.name, f"{args.host} blocked",
                 "its policy blocks that already",
                 block(args.name, args.host, methods=args.method,
                       paths=args.path, status=args.status, dirs=dirs))
    elif args.rule_command == "splice":
        _applied(args.name, f"{args.host} spliced"
                 + (", in private space too" if args.internal else ""),
                 "its policy splices that already",
                 splice(args.name, args.host, internal=args.internal,
                        replace=args.replace, dirs=dirs),
                 internal=args.host if args.internal else None)
    elif args.rule_command == "rm":
        applied = rule_rm(args.name, args.host, methods=args.method,
                          paths=args.path, internal=args.internal,
                          dirs=dirs)
        one = len(applied.removed) == 1
        what = ((f"{'rule' if one else 'rules'} "
                 f"{', '.join(applied.removed)} removed")
                if applied.removed else "")
        if applied.delisted:
            what += ((", and " if what else "")
                     + f"{args.host} out of internal_expected")
        _applied(args.name, what, None, applied)
        for line in decided(args.name, args.host, dirs=dirs):
            print(line)
    elif args.json:
        print(json.dumps(rule_ls_document(args.name, dirs=dirs), indent=2))
    else:
        for line in rule_ls(args.name, dirs=dirs):
            print(line)


def _applied(name, what, unchanged, applied, responder=True,
             internal=None):
    if applied is None:
        print(f"hut {name}: {unchanged}")
        return
    if not applied.running:
        listeners = "it applies from the hut's next start"
    elif applied.restarted:
        listeners = (f"its inspector restarted, since {applied.restarted}"
                     + (", and its responder reloaded" if responder
                        else ""))
    else:
        listeners = ("its inspector and responder reloaded" if responder
                     else "its inspector reloaded")
    print(f"hut {name}: {what}; {listeners}"
          + ("; the workload has its new variables from its next start"
             if applied.moved else ""))
    if applied.keyless:
        print(f"hut {name}: the rule is keyless: its requests go through "
              f"the broker without {applied.keyless}; key one with "
              f"--credential {applied.keyless}")
    if applied.replaced:
        print(f"hut {name}: it replaced the rule {applied.replaced}; its "
              f"requests are relayed unread now")
    if internal is None:
        return
    if not applied.running:
        print(f"hut {name}: {internal} is pinned to the addresses it "
              "resolves to when the hut starts")
    elif applied.pinned:
        print(f"hut {name}: {internal} is dialled in private space at "
              f"{', '.join(applied.pinned)}, until the policy is next "
              "loaded")
    elif applied.pinned == ():
        print(f"hut {name}: {internal} resolved to no address in private "
              "space when the inspector loaded the policy, so it is "
              "dialled at none there until the hut is next started, "
              f"moathut stop {name} and enter it again")


def print_refused(name, rows, names, drops):
    if drops and any(drops):
        quic, other = drops
        print(f"dropped before the moat since the hut's namespace was "
              f"made: {quic} QUIC, {other} other")
    if not rows and not names:
        print(f"hut {name}: its policy refuses nothing its record or its "
              "responder holds")
        return
    marked = False
    if rows:
        width = max(len(host) for _n, host, _reason, _req in rows)
        print("refused, and refused by the policy now:")
        for n, host, reason, request in rows:
            said, method, path = "", None, None
            if request:
                method, path, named = request
                said = f"{method} {path}" + (
                    f" override={','.join(named)}" if named else "") + "  "
            mark = ""
            # `allow` reads a * in either as any, as a rule does.
            if method == "*" or (path is not None and "*" in path):
                mark, marked = f"  {LITERAL}", True
            print(f"  {n:>6}  {host:<{width}}  {said}({reason}){mark}")
    if names:
        print("names asked for that no rule names:")
        for n, host in names:
            print(f"  {n:>6}  {host}")
    print(f"to allow one: moathut rule allow {name} HOST "
          "[--method M]... [--path P]...")
    if marked:
        print(f"a line ending {LITERAL} holds a * the workload sent, which "
              "--method and --path read as any")


def _stopped(signum, frame):
    signal.signal(signal.SIGTERM, signal.SIG_IGN)
    raise SystemExit(0)


def run_command(args, *, tool, environ, cwd, isatty, stdin=sys.stdin):
    dirs = user_dirs(environ)
    if args.command == "create":
        hut = create(args.name, args.network_policy, args.image, args.mount,
                     dirs=dirs, tool=tool, python=sys.executable,
                     libexec=environ.get("MOATERY_LIBEXEC")
                     or DEFAULT_LIBEXEC,
                     pythonpath=environ.get("PYTHONPATH") or None,
                     uid=os.getuid(), gid=os.getgid(), cwd=cwd,
                     environ=environ, autostart=args.autostart,
                     dry_run=args.dry_run, like=args.like,
                     profile=args.seccomp,
                     request_filters=args.request_filters, ssh=args.ssh)
        if args.dry_run:
            for path, text in hut.items():
                print(f"# {path}\n{text}")
        else:
            print(f"hut {hut.name} created; moathut enter {hut.name}")
    elif args.command == "enter":
        enter(args.name, args.argv, root=args.root,
              preserve_fds=args.preserve_fds, dirs=dirs, cwd=cwd,
              environ=environ, isatty=isatty)
    elif args.command == "cp":
        cp(args.source, args.destination, dirs=dirs)
    elif args.command == "log" and args.refused:
        found = refused(args.name, dirs=dirs)
        if args.json:
            print(json.dumps(refused_document(*found), indent=2))
        else:
            print_refused(args.name, *found)
    elif args.command == "log":
        try:
            log(args.name, dirs=dirs,
                write=lambda line: print(line, flush=True),
                **({"fmt": json.dumps} if args.json else {}))
        except KeyboardInterrupt:
            pass
    elif args.command == "explain":
        said = explain(args.name, args.host, method=args.method,
                       path=args.path, overrides=args.override, dirs=dirs,
                       as_json=args.json)
        print(json.dumps(said, indent=2) if args.json else "\n".join(said))
    elif args.command == "rule":
        run_rule(args, dirs=dirs)
    elif args.command == "review":
        _applied(args.name, "rules written", "policy unchanged",
                 review(args.name, args.host, since=args.since, dirs=dirs,
                        environ=environ, isatty=isatty))
    elif args.command == "network-policy":
        _applied(args.name, "policy replaced", "policy unchanged",
                 edit_policy(args.name, dirs=dirs, environ=environ,
                             isatty=isatty))
    elif args.command == "request-filters":
        _applied(args.name, "request filters replaced",
                 "request filters unchanged",
                 edit_request_filters(args.name, dirs=dirs, environ=environ,
                                      isatty=isatty), responder=False)
    elif args.command == "stop":
        stop(args.name, dirs=dirs)
    elif args.command == "rm":
        for path in rm(args.name, home=args.home, dirs=dirs):
            print(f"kept {path}")
        if not args.home:
            print(f"moathut rm --home {args.name} removes the home")
        if ptyxis_remove(args.name):
            print(f"hut {args.name}'s Ptyxis profile removed")
    elif args.command == "ssh":
        ssh(args.name, dirs=dirs, cwd=cwd, environ=environ, isatty=isatty)
    elif args.command == "ssh-config":
        if not environ.get("USER"):
            raise HutError("USER is not set, and names the hut's user")
        print(ssh_config(args.name, via=args.via, user=environ["USER"],
                         dirs=dirs), end="")
    elif args.command == "ptyxis" and args.remove:
        if not ptyxis_remove(args.name):
            raise HutError(f"hut {args.name} has no Ptyxis profile")
        print(f"hut {args.name}'s Ptyxis profile removed")
    elif args.command == "ptyxis":
        ptyxis_add(args.name, dirs=dirs)
        print(f"Ptyxis profile 'moathut {args.name}' written; new tabs "
              "from it enter the hut")
    elif args.command == "ls" and args.json:
        print(json.dumps(ls_document(dirs=dirs), indent=2))
    elif args.command == "ls":
        rows = ls(dirs=dirs)
        for row in rows:
            print("  ".join(row))
        for row in rows:
            if "unprotected" in row[1:]:
                print(f"moathut: hut {row[0]} is not protected by the "
                      "moat: its namespace has no moatery rules. moathut "
                      f"stop {row[0]}, then moathut enter {row[0]}",
                      file=sys.stderr)
    elif args.command == "doctor":
        report = doctor(args.name, dirs=dirs)
        print(json.dumps(doctor_document(report), indent=2) if args.json
              else "\n".join(lines(report)))
        return 1 if failed(report) else 0
    elif args.command == "credential":
        run_credential(args, dirs=dirs, stdin=stdin)
    elif args.unit_command == "netns":
        # The manager stops it with SIGTERM, which then unwinds it, so it
        # lets go of what it holds; once.
        signal.signal(signal.SIGTERM, _stopped)
        unit_netns(args.name, dirs=dirs)
    elif args.unit_command == "sudoers":
        unit_sudoers(args.name, dirs=dirs)
    elif args.unit_command == "rotate":
        unit_rotate(args.name, dirs=dirs)
    else:
        unit_exec(args.name, args.argv)
    return 0


def main(argv=None, environ=os.environ):
    argv = sys.argv if argv is None else argv
    try:
        args = parse(argv[1:])
    except SystemExit as exc:
        return int(exc.code or 0)
    # -s for the reason units.interpreter gives.
    tool = (sys.executable, "-s", os.path.abspath(argv[0]))
    try:
        return run_command(args, tool=tool, environ=environ,
                           cwd=os.getcwd(), isatty=sys.stdin.isatty())
    except (HutError, CommandFailed, NetnsError) as exc:
        print(f"moathut: {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        # A Ctrl-C at a question, an editor or a wait. What the command
        # had begun is unwound by then (a staged draft removed, a copy
        # half unpacked taken away), so it ends as a shell's job does.
        print("\nmoathut: interrupted", file=sys.stderr)
        return 130
