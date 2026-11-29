"""What each command does. The command line is cli's; everything here
takes its inputs as arguments, so the tests can hand them in."""

import contextlib
import fcntl
import json
import os
import posixpath
import random
import shlex
import shutil
import signal
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
from pathlib import Path, PurePosixPath
from typing import NamedTuple

from moatery.broker_profiles import (BROKER_DEFAULT_AUTH_FORMAT,
                                     BROKER_DEFAULT_AUTH_HEADER)
from moatery.inspect_document import (INSPECT_DIGEST_KEY,
                                      inspect_policy_digest)
from moatery.inspect_document import host_matches, rule_host
from moatery.inspect_explain import document as explain_document, report
from moatery.inspect_policy import load_policy, policy_from_document
from moatery.request_filter import (REQUEST_FILTERS_DIGEST_KEY,
                                    load_request_filters)
from moatery.sd_notify import notify_ready

from . import archive, credentials, document, ptyxis, record, seccomp
from . import rules as hut_rules
from .archive import ArchiveRefused
from .credentials import CredentialError, brokering, describe
from .document import RuleRefused
from .mounts import MountRefused, parse_mount, refuse
from .netns import (NetnsError, connect, drop_counts, exec_with_pid,
                    load_rules, make, netns_id, pod_pid, release,
                    rules_loaded)
from .paths import Hut, huts_root, credentials_root, described, sealed, \
    shares_root, valid_name
from .process import CommandFailed, run
from .units import (CA_VARIABLES, MARK_PATH, PROMPT_PATH, Settings,
                    containers_conf, interpreter, prompt, render,
                    resolve_static)

DEFAULT_IMAGE = "registry.fedoraproject.org/fedora-toolbox:45"
DEFAULT_LIBEXEC = "/usr/libexec/moatery"

# What `--network-policy` takes for a hut whose network is not inspected.
# A file of that name is given as ./none.
NO_POLICY = "none"

# The system bundles this knows, Fedora's first. The hut's is mounted
# over the first of these its image has.
TRUST_PATHS = ("/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
               "/etc/ssl/certs/ca-certificates.crt",
               "/etc/ssl/ca-bundle.pem")
HOST_BUNDLES = TRUST_PATHS + ("/etc/ssl/cert.pem",)

_FIRST_FILE = 'for p; do [ -f "$p" ] && { echo "$p"; exit 0; }; done; exit 1'

# The image's rule asks root's password of the wheel group; the user
# keep-id adds has no password and is in no group of the image's.
_SUDOERS = """\
set -e
u=$(id -nu "$1" 2>/dev/null) || u="#$1"
mkdir -p /etc/sudoers.d
printf '%s ALL=(ALL) NOPASSWD: ALL\\n' "$u" > /etc/sudoers.d/moathut
chmod 0440 /etc/sudoers.d/moathut
"""

PASSED_THROUGH = ("TERM", "COLORTERM", "LANG")

# "1" while the host enforces SELinux, which alone keeps a hut from
# connecting to the sockets the user's own processes serve in its mounts.
SELINUX_ENFORCE = Path("/sys/fs/selinux/enforce")

# What a credential's variable may not be: the hut sets these itself.
RESERVED = CA_VARIABLES + PASSED_THROUGH


class HutError(Exception):
    """A command refused, with the reason."""


def _hut(name, dirs):
    if not valid_name(name):
        raise HutError(f"{name!r}: a hut's name is lowercase letters, "
                       "digits and inner dashes, 48 at most")
    return Hut(name, dirs)


@contextlib.contextmanager
def _held(hut):
    """The hut's directory, locked: one start, removal, or change to its
    policy or request filters at a time, so a start that waited on a
    removal finds no hut, and a change that waited on another reads what
    that one wrote. Held across no editor or question, which would hold
    every other up. A hut with no directory has nothing to hold."""
    try:
        fd = os.open(hut.config, os.O_RDONLY | os.O_DIRECTORY)
    except FileNotFoundError:
        yield
        return
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)


# How many categories podman picks a container's two from.
CATEGORIES = 1024

_sample = random.SystemRandom().sample


def _free_level(dirs):
    """Two categories no hut has, its SELinux level."""
    taken = {settings.level for _, settings in _huts(dirs)}
    while True:
        level = "s0:c{},c{}".format(*sorted(_sample(range(CATEGORIES), 2)))
        if level not in taken:
            return level


def _existing(name, dirs):
    """The hut and its settings: a hut with no level is given one, which
    it runs at from its next start."""
    hut = _hut(name, dirs)
    if not hut.settings.exists():
        raise HutError(f"no hut {name}")
    settings = Settings.from_json(hut.settings.read_text())
    if settings.level is None:
        settings = settings._replace(level=_free_level(dirs))
        hut.settings.write_text(settings.to_json())
    return hut, settings


def _huts(dirs):
    for settings_file in sorted(huts_root(dirs).glob("*/hut.json")):
        yield (Hut(settings_file.parent.name, dirs),
               Settings.from_json(settings_file.read_text()))


def _warn(message):
    print(f"moathut: {message}", file=sys.stderr)


def _selinux_enforcing():
    try:
        return SELINUX_ENFORCE.read_text().strip() == "1"
    except OSError:
        return False


def _unenforced(name, settings, warn):
    if settings.mounts and not _selinux_enforcing():
        warn(f"SELinux is not enforcing on this host, so hut {name} can "
             "connect to every socket in its mounts, your own processes' "
             "included")


def _shared(name, mounts, policy, dirs):
    """(hut, source) for each other hut under another network policy,
    or none, sharing one of `mounts` that either may write: what one
    hut's workload leaves there, the other's can send where its own
    policy lets it. `policy` is the document's bytes, None for none."""
    for other, settings in _huts(dirs):
        if other.name == name:
            continue
        try:
            theirs = (other.policy.read_bytes() if settings.inspected
                      else None)
        except OSError:
            theirs = b""
        if theirs == policy:
            continue
        for mount in mounts:
            source = Path(mount.source)
            if any((source == Path(m.source)
                    or source.is_relative_to(m.source)
                    or Path(m.source).is_relative_to(source))
                   and not (mount.readonly and m.readonly)
                   for m in settings.mounts):
                yield other.name, settings.inspected, source
                break


def _program_env(environ, pythonpath):
    env = dict(environ)
    if pythonpath:
        env["PYTHONPATH"] = pythonpath
    return env


def _policy(path):
    try:
        return load_policy(path)
    except (OSError, ValueError) as exc:
        raise HutError(f"policy: {exc}") from None


def _inspected(name, dirs):
    """The hut and its settings, for a command that needs its network
    policy."""
    hut, settings = _existing(name, dirs)
    if not settings.inspected:
        raise HutError(f"hut {name} has no network policy: it was created "
                       f"with --network-policy {NO_POLICY}")
    return hut, settings


def _broker(policy, dirs, load=None):
    """The hut's broker, from its policy and the credentials it names."""
    try:
        broker = brokering(
            policy, load or (lambda c: credentials.read(dirs, c)))
    except CredentialError as exc:
        raise HutError(f"policy: {exc}") from None
    if broker and dirs.runtime is None:
        raise HutError("XDG_RUNTIME_DIR is not set, and a hut's broker "
                       "listens in it")
    return broker


# Written into a home that lacks them, as Fedora's /etc/skel has them:
# the login shell enter starts reads .bash_profile, which reads .bashrc,
# which puts ~/.local/bin on PATH, where an installer run in the hut puts
# its tools, and reads the hut's prompt, which bash would otherwise not.
_BASH_PROFILE = """\
[ -f ~/.bashrc ] && . ~/.bashrc
"""
_BASHRC = f"""\
[ -f /etc/bashrc ] && . /etc/bashrc
case ":$PATH:" in
*":$HOME/.local/bin:"*) ;;
*) PATH="$HOME/.local/bin:$HOME/bin:$PATH" ;;
esac
export PATH
[ -f {PROMPT_PATH} ] && . {PROMPT_PATH}
"""


def _written(hut, settings, broker):
    """Path to text, for each file the units are and each they read
    that is written with them: a hut's own seccomp profile is not, and
    stays as it was copied in."""
    written = {**render(hut, settings, broker),
               hut.prompt: prompt(hut, settings.inspected),
               hut.containers_conf: containers_conf(hut)}
    if settings.inspected:
        written[hut.resolve_static] = resolve_static(hut)
    if settings.seccomp is not None:
        try:
            written[hut.seccomp] = seccomp.render(settings.seccomp)
        except ValueError as exc:
            raise HutError(f"hut {hut.name}: {exc}") from None
    return written


# The states in which a unit holds what it started with.
_UP = ("active", "activating", "deactivating", "reloading")


def _running(hut, runner):
    return _state(hut.pod_service, runner) in _UP


def _write_units(hut, settings, broker, runner):
    """The hut's files as `_written` gives them, and the units it no
    longer has removed. While its pod runs, the files its namespace and
    its shells started with are kept: a reload would give the running
    pod a unit bound to a namespace unit that is not running, and the
    manager would stop it. `enter` writes them at its next start."""
    units = _written(hut, settings, broker)
    kept = ((hut.netns_file, hut.pod_file, hut.containers_conf, hut.prompt)
            if _running(hut, runner) else ())
    for path, text in units.items():
        if path in kept:
            continue
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
    for path in hut.unit_files:
        if path not in units and path not in kept:
            path.unlink(missing_ok=True)
    # The workload mounts it, and podman will not start a container with
    # a mount whose source is missing. Empty until the rules name the
    # namespace, which the hut reads as not knowing.
    hut.netns_mark.parent.mkdir(parents=True, exist_ok=True)
    hut.netns_mark.touch()


def _pull(image, runner):
    if runner(["podman", "image", "exists", image],
              check=False).returncode != 0:
        runner(["podman", "pull", "-q", image])


def _trust_path(image, runner):
    _pull(image, runner)
    found = runner(["podman", "run", "--rm", "--network", "none",
                    "--entrypoint", "/bin/sh", image, "-c", _FIRST_FILE,
                    "sh", *TRUST_PATHS], check=False)
    if found.returncode != 0:
        raise HutError(f"{image}: has none of the system trust stores "
                       f"this knows ({', '.join(TRUST_PATHS)})")
    return found.stdout.strip()


def _host_bundle():
    for path in HOST_BUNDLES:
        if os.path.isfile(path):
            return Path(path)
    raise HutError("the host has none of the system trust stores this "
                   f"knows ({', '.join(HOST_BUNDLES)})")


def _own_profile(given, cwd):
    """The text of a seccomp profile file, as podman will read it."""
    path = Path(cwd, given).expanduser()
    try:
        text = path.read_text()
        doc = json.loads(text)
    except OSError as exc:
        raise HutError(f"--seccomp {given}: {exc.strerror}; it is "
                       f"{' or '.join(seccomp.PROFILES)}, or a profile "
                       "file") from None
    except ValueError as exc:
        raise HutError(f"--seccomp {given}: {exc}") from None
    if not isinstance(doc, dict) or "defaultAction" not in doc:
        raise HutError(f"--seccomp {given}: a seccomp profile has a "
                       "defaultAction")
    return text


def create(name, policy_path, image, mount_specs, *, dirs, tool, python,
           libexec, pythonpath, uid, gid, cwd, environ, autostart=False,
           dry_run=False, like=None, profile=None, request_filters=None,
           runner=run, warn=_warn):
    """The hut; with dry_run, what would be written, path to text, and
    nothing is. A hut `like` another starts from its policy, image,
    mounts, seccomp profile and request filters: a policy, image,
    profile or filter document given replaces its, and a mount given
    joins its, replacing one at the same target. `profile` names one of
    seccomp's or a file, copied in; `request_filters`, a filter
    document, copied in. `policy_path` NO_POLICY makes a hut with no
    network policy, which has neither rules nor listeners nor filters;
    one like it is one too, unless given a policy."""
    hut = _hut(name, dirs)
    if hut.config.exists() or any(p.exists() for p in hut.unit_files):
        raise HutError(f"hut {name} exists")
    for kind in ("container", "pod"):
        if runner(["podman", kind, "exists", name],
                  check=False).returncode == 0:
            raise HutError(f"a {kind} named {name} exists")
    try:
        given = [(parse_mount(spec, cwd, dirs.home), "--mount")
                 for spec in mount_specs]
    except MountRefused as exc:
        raise HutError(f"--mount {exc}") from None
    inherited, own, filters = [], None, None
    if profile is not None and profile not in seccomp.PROFILES:
        own = _own_profile(profile, cwd)
    if like is not None:
        other, other_settings = _existing(like, dirs)
        if profile is None:
            profile = other_settings.seccomp
            if profile is None:
                own = other.seccomp.read_text()
        if policy_path is None:
            policy_path = (other.policy if other_settings.inspected
                           else NO_POLICY)
        image = image or other_settings.image
        if other_settings.filtered:
            filters = other.request_filters.read_text()
        targets = {mount.target for mount, _ in given}
        inherited = [(mount, f"hut {like}'s mount")
                     for mount in other_settings.mounts
                     if mount.target not in targets]
    if policy_path is None:
        raise HutError("create needs --network-policy FILE or --like HUT")
    if own is not None:
        profile = None
    elif profile is None:
        profile = seccomp.DEFAULT
    image = image or DEFAULT_IMAGE
    inspected = policy_path != NO_POLICY
    if request_filters is not None:
        if not inspected:
            raise HutError(f"--request-filters with --network-policy "
                           f"{NO_POLICY}: a hut whose network is not "
                           "inspected has no inspector to run them")
        try:
            filters = Path(cwd, request_filters).read_text()
        except OSError as exc:
            raise HutError(f"--request-filters {request_filters}: "
                           f"{exc.strerror}") from None
    elif not inspected:
        filters = None
    if inspected:
        policy = _policy(policy_path)
        broker = _broker(policy, dirs)
        host_bundle = _host_bundle()
        trust_path = _trust_path(image, runner)
    else:
        broker = host_bundle = trust_path = None
        _pull(image, runner)
    home_path = str(dirs.home)
    covered = tuple(path for path in (home_path, trust_path, PROMPT_PATH,
                                      MARK_PATH) if path is not None)
    for mount, origin in inherited + given:
        try:
            refuse(mount, dirs, covered)
        except MountRefused as exc:
            raise HutError(f"{origin} {exc}") from None
    mounts = tuple(mount for mount, _ in inherited + given)
    for other, policed, source in _shared(
            name, mounts, Path(policy_path).read_bytes() if inspected
            else None, dirs):
        warn(f"hut {other} shares {source}, under "
             + ("another network policy" if policed
                else f"--network-policy {NO_POLICY}")
             + ": what either hut's workload leaves there, the other's "
               "can send where its own policy lets it")
    if filters is not None:
        roots = _hut_writable(dirs) | {Path(os.path.realpath(m.source))
                                       for m in mounts if not m.readonly}
        with tempfile.TemporaryDirectory() as tmp:
            _checked_filters(filters, policy, roots, Path(tmp))
    settings = Settings(image=image, trust_path=trust_path,
                        home_path=home_path, uid=uid, gid=gid,
                        mounts=mounts, tool=tuple(tool), python=python,
                        libexec=str(libexec), pythonpath=pythonpath,
                        autostart=autostart, seccomp=profile,
                        level=_free_level(dirs), inspected=inspected,
                        filtered=filters is not None)
    _unenforced(name, settings, warn)
    if dry_run:
        return {**_written(hut, settings, broker),
                **({hut.seccomp: own} if own is not None else {}),
                **({hut.request_filters: filters}
                   if filters is not None else {})}
    home_existed = hut.home.exists()
    try:
        _lay_out(hut, settings, broker, policy_path, host_bundle, environ,
                 own, filters, runner)
    except BaseException:
        _discard(hut, home=not home_existed, runner=runner)
        raise
    return hut


def _lay_out(hut, settings, broker, policy_path, host_bundle, environ,
             own_profile, filters, runner):
    for path in (hut.config, hut.state, hut.logs, hut.home):
        path.mkdir(mode=0o700, parents=True, exist_ok=True)
    # The runtime makes a missing mount point, and each directory above
    # it, as the hut's root, which the user could not write in its own
    # home.
    for mount in settings.mounts:
        target = PurePosixPath(mount.target)
        if target.is_relative_to(settings.home_path):
            _home_dirs(hut.home, target.relative_to(settings.home_path))
    for name, text in ((".bashrc", _BASHRC),
                       (".bash_profile", _BASH_PROFILE)):
        _home_file(hut.home / name, text)
    if settings.inspected:
        hut.policy.write_bytes(Path(policy_path).read_bytes())
        hut.policy.chmod(0o600)
        if filters is not None:
            _private(hut.request_filters, filters)
        minted = runner([*interpreter(settings),
                         str(Path(settings.libexec) / "moat-mint-ca"),
                         "--name", hut.name, "--state-dir", str(hut.state)],
                        env=_program_env(environ, settings.pythonpath))
        ca = Path(minted.stdout.strip())
        hut.bundle.write_text(ca.read_text() + host_bundle.read_text())
        hut.bundle.chmod(0o644)
    if own_profile is not None:
        hut.seccomp.write_text(own_profile)
    _write_units(hut, settings, broker, runner)
    hut.settings.write_text(settings.to_json())
    runner(["systemctl", "--user", "daemon-reload"])
    for service in (hut.pod_service, hut.service):
        state = runner(["systemctl", "--user", "show", "-p", "LoadState",
                        "--value", service]).stdout.strip()
        if state != "loaded":
            raise HutError(f"quadlet did not generate {service} "
                           "(/usr/libexec/podman/quadlet -dryrun -user "
                           "says why)")


# A home kept from an earlier hut was that hut's workload to write, and
# what is written into it here is written as the user: a link the
# workload left is refused, never followed out of the home.

def _home_dirs(home, relative):
    path = home
    for part in relative.parts:
        path = path / part
        if path.is_symlink():
            raise HutError(f"{path} is a link, and a mount point in the "
                           "hut's home is not made through one")
        path.mkdir(exist_ok=True)


def _home_file(path, text):
    """`text` at `path` unless something is there, a link included."""
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o666)
    except FileExistsError:
        return
    with os.fdopen(fd, "w") as handle:
        handle.write(text)


def _units_to_stop(hut):
    """The namespace's unit stops the pod, and the pod what is bound to
    it; the pod is named too, for a hut whose units have no namespace's
    unit yet."""
    return [hut.pod_service] + [
        unit for unit, path in ((hut.netns_service, hut.netns_file),
                                (hut.broker_service, hut.broker_file))
        if path.exists()]


def _up(hut, runner):
    """The hut's units the manager runs, its files gone or not."""
    states = runner(["systemctl", "--user", "is-active", *hut.services],
                    check=False).stdout.split()
    return [unit for unit, state in zip(hut.services, states)
            if state in _UP]


def _discard(hut, *, home, runner):
    broker = hut.broker_file.exists()
    runner(["systemctl", "--user", "stop", *_units_to_stop(hut)],
           check=False)
    for path in hut.unit_files:
        path.unlink(missing_ok=True)
    runner(["systemctl", "--user", "daemon-reload"], check=False)
    # A start that is not an enter or a cp can cancel a stop the manager
    # has queued, and with the files gone what it started can only be
    # stopped.
    up = _up(hut, runner)
    if up:
        runner(["systemctl", "--user", "stop", *up], check=False)
    if broker:
        _clear_broker(hut, runner)
    runner(["systemctl", "--user", "reset-failed", *hut.services],
           check=False)
    runner(["podman", "pod", "rm", "-f", "-i", hut.name], check=False)
    if hut.dirs.runtime is not None:
        _let_go(hut, runner)
    shutil.rmtree(hut.config, ignore_errors=True)
    shutil.rmtree(hut.state, ignore_errors=True)
    if home:
        _remove_home(hut, runner)


def _let_go(hut, runner):
    """What the netns unit's holder lets go of when it is stopped, for a
    holder killed before it could: the bind, in podman's mount
    namespace, and the file; and the broker's directory, which the
    manager removes only for a unit it still has the file of."""
    if hut.namespace.exists():
        runner(["podman", "unshare", "umount", "-l", str(hut.namespace)],
               check=False)
        hut.namespace.unlink(missing_ok=True)
    shutil.rmtree(hut.runtime, ignore_errors=True)


def _remove_home(hut, runner):
    # The hut's other uids write in its home too: root by sudo, and the
    # runtime.
    runner(["podman", "unshare", "rm", "-rf", "--", str(hut.share)],
           check=False)


def _workdir(settings, cwd, root):
    cwd = Path(cwd).resolve()
    for mount in settings.mounts:
        if cwd.is_relative_to(mount.source):
            inner = PurePosixPath(mount.target) / cwd.relative_to(
                mount.source)
            return str(inner)
    return "/root" if root else settings.home_path


# The user's own shell if the image has it, then bash; podman's entry for
# the user names /bin/sh.
_SHELL = ('for s; do [ -n "$s" ] && [ -x "$s" ] && exec echo "$s"; done; '
          'getent passwd "$(id -u)" | cut -d: -f7')


def _login_shell(hut, user, environ, runner):
    shell = runner(["podman", "exec", "--user", user, hut.name, "sh", "-c",
                    _SHELL, "sh", environ.get("SHELL", ""), "/bin/bash"],
                   check=False).stdout.strip()
    return [shell or "/bin/sh", "-l"]


def _state(unit, runner):
    return runner(["systemctl", "--user", "is-active", unit],
                  check=False).stdout.strip()


def _broker_state(hut, runner):
    return _state(hut.broker_service, runner)


def _listeners(hut):
    """Each listener's unit, and what the hut's workload finds while it
    is not running."""
    return ((hut.inspect_service, "inspector",
             "its connections are refused"),
            (hut.resolve_service, "responder",
             "its names do not resolve"))


def _remove_tree(path):
    """A directory tree the user owns, whatever its modes."""
    try:
        os.chmod(path, 0o700)
    except FileNotFoundError:
        return
    for directory, inner, _ in os.walk(path):
        for name in inner:
            os.chmod(os.path.join(directory, name), 0o700)
    shutil.rmtree(path)


def _reset_broker(hut, runner):
    runner(["systemctl", "--user", "stop", hut.broker_service], check=False)
    _clear_broker(hut, runner)


def _clear_broker(hut, runner):
    """What systemd leaves when it stops a credentialed unit while the
    unit's credentials are being decrypted: the workspace, which every
    start after fails on, a restart after a restart, and those
    failures."""
    if hut.dirs.runtime is not None:
        _remove_tree(hut.dirs.runtime / "systemd" / "temporary-credentials"
                     / hut.broker_service)
    runner(["systemctl", "--user", "reset-failed", hut.broker_service],
           check=False)


def _refresh(hut, settings, dirs, runner):
    """A stopped hut's files written again if this moathut would write
    them otherwise, so its start is one this moathut made."""
    broker = (_broker(_policy(hut.policy), dirs) if settings.inspected
              else None)
    units = _written(hut, settings, broker)
    if any(not path.exists() or path.read_text() != text
           for path, text in units.items()) or any(
            path.exists() for path in hut.unit_files if path not in units):
        _write_units(hut, settings, broker, runner)
        runner(["systemctl", "--user", "daemon-reload"])


def _start(hut, settings, dirs, runner, warn):
    """The hut started if it is stopped, with its rules, its listeners
    and its broker, as enter and cp find it."""
    name = hut.name
    _unenforced(name, settings, warn)
    if not _running(hut, runner):
        _refresh(hut, settings, dirs, runner)
    if hut.broker_file.exists() and _broker_state(hut, runner) != "active":
        _reset_broker(hut, runner)
    try:
        runner(["systemctl", "--user", "start", hut.service])
    except CommandFailed as exc:
        raise HutError(f"hut {name} did not start ({exc}); see "
                       f"journalctl --user -u '{hut.unit}*'") from None
    if settings.inspected and not rules_loaded(pod_pid(name, runner),
                                               runner):
        raise HutError(f"hut {name}'s namespace has no moatery rules. "
                       f"moathut stop {name}, then enter it again")
    # Nothing requires them, so the workload starts without them.
    for unit, what, effect in _listeners(hut) if settings.inspected else ():
        if _state(unit, runner) == "active":
            continue
        runner(["systemctl", "--user", "reset-failed", unit], check=False)
        if runner(["systemctl", "--user", "start", unit],
                  check=False).returncode != 0:
            warn(f"hut {name}'s {what} did not start, and {effect} until "
                 f"it does; see journalctl --user -u {unit}")
    # Started again if it stopped; without it, a request with one of its
    # credentials is refused, not sent without.
    if hut.broker_file.exists() and runner(
            ["systemctl", "--user", "start", hut.broker_service],
            check=False).returncode != 0:
        warn(f"hut {name}'s broker did not start, and requests with its "
             f"credentials are refused; see journalctl --user -u "
             f"{hut.broker_service}")


def enter(name, command, *, root, dirs, cwd, environ, isatty,
          preserve_fds=0, runner=run, execvp=os.execvp, warn=_warn):
    with _held(_hut(name, dirs)):
        hut, settings = _existing(name, dirs)
        _start(hut, settings, dirs, runner, warn)
    uid, gid = (0, 0) if root else (settings.uid, settings.gid)
    user = f"{uid}:{gid}"
    command = list(command)
    if not command:
        command = _login_shell(hut, user, environ, runner)
    argv = ["podman", "exec", "-i", *(["-t"] if isatty else []),
            "--user", user, "--workdir", _workdir(settings, cwd, root)]
    if preserve_fds:
        argv += ["--preserve-fds", str(preserve_fds)]
    for variable in PASSED_THROUGH:
        if variable in environ:
            argv += ["--env", variable]
    execvp("podman", [*argv, name, *command])


def _in_hut(word):
    """(NAME, PATH) for a word naming a path in a hut, NAME:PATH, and None
    for a host path; one with a colon in it is given as ./PATH."""
    name, colon, path = word.partition(":")
    return (name, path) if colon and valid_name(name) else None


def _inside(settings, path):
    """A path in the hut, absolute: from its home, as from ~."""
    if path == "~" or path.startswith("~/"):
        path = path[2:]
    return posixpath.normpath(posixpath.join(settings.home_path, path))


def _named(names):
    if "" in names:
        raise HutError("cp copies a file or a directory, not /")
    for n in names:
        if names.count(n) > 1:
            raise HutError(f"cp is given two sources named {n}")


def _hut_writable(dirs):
    """Where a hut can write on the host, each real: every hut's home,
    and one kept from a removed hut, and every mount a hut has that is
    not read-only."""
    roots = {Path(os.path.realpath(shares_root(dirs)))}
    for _hut, settings in _huts(dirs):
        roots.update(Path(os.path.realpath(m.source))
                     for m in settings.mounts if not m.readonly)
    return roots


# How many links resolving one path may pass through, as the kernel's
# limit.
_HOPS = 40


def _lookups(path):
    """The directories resolving PATH looks a name up in, and where it
    ends, each real, as the kernel resolves them: a link is followed
    where it is met, and .. goes up from where the walk has got to."""
    pending = os.path.join(os.getcwd(), path).split("/")[::-1]
    current, looked, hops = "/", [], 0
    while pending:
        part = pending.pop()
        if part in ("", "."):
            continue
        if part == "..":
            current = os.path.dirname(current)
            continue
        looked.append(current)
        candidate = os.path.join(current, part)
        if not os.path.islink(candidate):
            current = candidate
            continue
        hops += 1
        if hops > _HOPS:
            raise HutError(f"{path}: too many links")
        target = os.readlink(candidate)
        if target.startswith("/"):
            current = "/"
        pending.extend(target.split("/")[::-1])
    return looked, current


_CP_ADVICE = "copy to and from a directory no hut can write"


def _apart(path, roots, *, holding=False, refuser="cp",
           advice=_CP_ADVICE):
    """PATH, real, if resolving it looks nothing up where a hut can
    write, nor ends there; with HOLDING, nor holds such a place. A hut
    could otherwise swap a link in on the way, and send what cp writes,
    or take what it reads, anywhere the user can reach."""
    looked, real = _lookups(path)
    for at in (*looked, real):
        for root in roots:
            if Path(at).is_relative_to(root):
                raise HutError(f"{refuser} refuses {path}: it is in or "
                               f"reached through {root}, where a hut can "
                               f"write; {advice}")
    for root in roots if holding else ():
        if root.is_relative_to(real):
            raise HutError(f"{refuser} refuses {path}: it holds {root}, "
                           "where a hut can write")
    return real


# How much of what the hut's tar says is kept to show.
_SAID = 4096


def _drain(pipe):
    """PIPE read to its end by a thread, which keeps its first bytes."""
    kept = bytearray()

    def read():
        with pipe:
            for chunk in iter(lambda: pipe.read(65536), b""):
                kept.extend(chunk[:max(0, _SAID - len(kept))])
    thread = threading.Thread(target=read, daemon=True)
    thread.start()
    return thread, kept


def _escaped(text):
    """TEXT with every character a terminal could act on written out."""
    return "".join(c if c.isprintable() else
                   f"\\x{ord(c):02x}" if ord(c) < 0x100 else
                   f"\\u{ord(c):04x}" for c in text)


def _said(name, drained, warn):
    """What the hut's tar said, which is the hut's to write: shown with
    nothing a terminal would act on. A tar that holds the pipe open
    past its exit is not waited for."""
    thread, kept = drained
    thread.join(5)
    for line in bytes(kept).decode("utf-8", "replace").splitlines():
        warn(f"hut {name}'s tar: {_escaped(line)}")


def _tar_failed(name, code):
    if code == 127:
        return f"hut {name}'s image has no tar, which cp runs in it"
    return f"hut {name}'s tar exited {code}" if code else None


def cp(sources, destination, *, dirs, runner=run, spawn=subprocess.Popen,
       warn=_warn):
    """Host files into a hut, or a hut's out of it, by the hut's own tar,
    run as its user: every path in the hut is the hut's to resolve, and
    what it sends is taken as a hut's."""
    *given, to = (_in_hut(word) for word in (*sources, destination))
    if to and not any(given):
        return _cp_in(to[0], sources, to[1], dirs=dirs, runner=runner,
                      spawn=spawn, warn=warn)
    if not to and all(given) and len({n for n, _ in given}) == 1:
        return _cp_out(given[0][0], [p for _, p in given], destination,
                       dirs=dirs, runner=runner, spawn=spawn, warn=warn)
    raise HutError("cp copies host files into a hut, or one hut's out of "
                   "it, with the hut's side NAME:PATH")


def _cp_in(name, sources, path, *, dirs, runner, spawn, warn):
    hut, settings = _existing(name, dirs)
    for source in sources:
        if not os.path.lexists(source):
            raise HutError(f"{source}: no such file or directory")
    names = [os.path.basename(os.path.abspath(s)) for s in sources]
    _named(names)
    roots = _hut_writable(dirs)
    for source in sources:
        _apart(source, roots, holding=True)
    with _held(hut):
        hut, settings = _existing(name, dirs)
        _start(hut, settings, dirs, runner, warn)
    user = f"{settings.uid}:{settings.gid}"
    target = _inside(settings, path)
    if runner(["podman", "exec", "--user", user, name, "test", "-d",
               target], check=False).returncode == 0:
        into = target
    elif len(sources) > 1 or path.endswith("/"):
        raise HutError(f"hut {name} has no directory {target}")
    else:
        into, base = posixpath.split(target)
        names = [base]
    tar = spawn(["podman", "exec", "-i", "--user", user, name, "tar", "-x",
                 "-f", "-", "-C", into], stdin=subprocess.PIPE,
                stderr=subprocess.PIPE)
    drained = _drain(tar.stderr)
    try:
        with tar.stdin:
            archive.pack(sources, names, tar.stdin, warn)
    except BrokenPipeError:
        pass  # its tar stopped reading, and its status says why
    except OSError as exc:
        tar.wait()
        _said(name, drained, warn)
        raise HutError(f"{exc.filename}: {exc.strerror}") from None
    code = tar.wait()
    _said(name, drained, warn)
    failed = _tar_failed(name, code)
    if failed:
        raise HutError(failed)


def _cp_out(name, paths, destination, *, dirs, runner, spawn, warn):
    hut, settings = _existing(name, dirs)
    targets = [_inside(settings, p) for p in paths]
    bases = [posixpath.basename(t) for t in targets]
    _named(bases)
    roots = _hut_writable(dirs)
    if os.path.isdir(destination):
        into, names = _apart(destination, roots), bases
    elif len(targets) > 1 or destination.endswith("/"):
        raise HutError(f"{destination}: no such directory")
    else:
        parent, last = os.path.split(os.path.join(os.getcwd(),
                                                  destination))
        into, names = _apart(parent, roots), [last]
    for n in names:
        if os.path.lexists(os.path.join(into, n)):
            raise HutError(f"{os.path.join(into, n)} exists, and cp puts "
                           "what a hut sends in place of nothing")
    if not os.path.isdir(into):
        raise HutError(f"{into}: no such directory")
    _start(hut, settings, dirs, runner, warn)
    user = f"{settings.uid}:{settings.gid}"
    for target, base, n in zip(targets, bases, names):
        tar = spawn(["podman", "exec", "--user", user, name, "tar", "-c",
                     "-h", "-f", "-", "-C", posixpath.dirname(target), "--",
                     base], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE)
        drained = _drain(tar.stderr)
        try:
            with tar.stdout:
                taken = archive.take(
                    tar.stdout, into, base, n,
                    lambda said: warn(f"hut {name} sent {said}"))
        except (ArchiveRefused, tarfile.TarError, OSError) as exc:
            code = tar.wait()
            _said(name, drained, warn)
            failed = _tar_failed(name, code)
            raise HutError(f"{target} in hut {name} is not copied: {exc}"
                           + (f"; {failed}" if failed else "")) from None
        code = tar.wait()
        _said(name, drained, warn)
        failed = _tar_failed(name, code)
        if failed:
            raise HutError(f"{failed}; what it sent is at {taken}")


def stop(name, *, dirs, runner=run):
    hut, _settings = _existing(name, dirs)
    runner(["systemctl", "--user", "stop", *_units_to_stop(hut)])


def rm(name, *, home, dirs, runner=run):
    """Remove the hut, or with `home`, the home a hut removed without it
    left behind."""
    hut = _hut(name, dirs)
    with _held(hut):
        if hut.settings.exists():
            _discard(hut, home=home, runner=runner)
        elif home and hut.share.exists():
            _remove_home(hut, runner)
        else:
            raise HutError(f"no hut {name}")
    up = _up(hut, runner)
    if up:
        raise HutError(f"hut {name} is removed but its units still run: "
                       f"systemctl --user stop {' '.join(up)}")
    if hut.dirs.runtime is not None and hut.namespace.exists():
        raise HutError(f"hut {name} is removed but its network namespace "
                       f"is held: podman unshare umount -l {hut.namespace}"
                       f"; rm {hut.namespace}")
    if home and hut.share.exists():
        raise HutError(f"hut {name} is removed but its home is not: "
                       f"podman unshare rm -rf {hut.share}")
    return [str(hut.logs)] + ([] if home else [str(hut.home)])


def _gsettings(runner, *args, check=True):
    return runner(["gsettings", *args], check=check)


def _has_ptyxis(runner):
    """Whether Ptyxis's schema is installed, where gsettings reads."""
    try:
        return _gsettings(runner, "list-keys", ptyxis.SCHEMA,
                          check=False).returncode == 0
    except FileNotFoundError:
        return False


def _ptyxis_get(runner, key):
    return ptyxis.parse_strings(
        _gsettings(runner, "get", ptyxis.SCHEMA, key).stdout)


def ptyxis_add(name, *, dirs, runner=run):
    """Write the hut's Ptyxis profile, or write it again."""
    _, settings = _existing(name, dirs)
    if not _has_ptyxis(runner):
        raise HutError("Ptyxis's settings are not installed here: no "
                       "gsettings, or no Ptyxis (a Ptyxis from Flatpak "
                       "keeps its own)")
    own = ptyxis.profile_uuid(name)
    listed = _ptyxis_get(runner, "profile-uuids")
    default = _ptyxis_get(runner, "default-profile-uuid")
    if not default or default[0] not in listed or default[0] == own:
        raise HutError("Ptyxis has no default profile of its own, so the "
                       "hut's would become it: open Ptyxis once, then "
                       "run this again")
    path = ptyxis.profile_path(name)
    for key, value in ptyxis.keys(settings, name):
        _gsettings(runner, "set", f"{ptyxis.PROFILE_SCHEMA}:{path}", key,
                   value)
    if own not in listed:
        _gsettings(runner, "set", ptyxis.SCHEMA, "profile-uuids",
                   ptyxis.strings([*listed, own]))


def ptyxis_remove(name, *, runner=run):
    """Remove the hut's Ptyxis profile; whether it had one."""
    _hut(name, None)
    if not _has_ptyxis(runner):
        return False
    own = ptyxis.profile_uuid(name)
    listed = _ptyxis_get(runner, "profile-uuids")
    if own not in listed:
        return False
    _gsettings(runner, "set", ptyxis.SCHEMA, "profile-uuids",
               ptyxis.strings([u for u in listed if u != own]))
    if _ptyxis_get(runner, "default-profile-uuid") == [own]:
        _gsettings(runner, "reset", ptyxis.SCHEMA, "default-profile-uuid")
    _gsettings(runner, "reset-recursively",
               f"{ptyxis.PROFILE_SCHEMA}:{ptyxis.profile_path(name)}")
    return True


def _running_pid(hut, runner):
    """Its pod's infra pid, or None with no pod running."""
    if runner(["podman", "pod", "exists", hut.name],
              check=False).returncode != 0:
        return None
    try:
        return pod_pid(hut.name, runner)
    except (CommandFailed, NetnsError):
        return None


def _unprotected(hut, runner):
    """Whether its pod runs in a namespace without the rules."""
    pid = _running_pid(hut, runner)
    return pid is not None and not rules_loaded(pid, runner)


def _drops(hut, runner):
    """(QUIC, other) its namespace's rules dropped, or None with no pod
    running in them."""
    pid = _running_pid(hut, runner)
    if pid is None or not rules_loaded(pid, runner):
        return None
    return drop_counts(pid, runner)


def _listed(dirs, runner):
    """(hut, settings, its unit's state, whether it is unprotected) for
    each hut."""
    for hut, settings in _huts(dirs):
        state = runner(["systemctl", "--user", "is-active", hut.service],
                       check=False).stdout.strip() or "unknown"
        yield (hut, settings, state,
               settings.inspected and _unprotected(hut, runner))


def ls(*, dirs, runner=run):
    return [(hut.name, state, settings.image)
            + ((f"seccomp:{settings.seccomp or 'own'}",)
               if settings.seccomp != seccomp.DEFAULT else ())
            + (("autostart",) if settings.autostart else ())
            + (() if settings.inspected
               else (f"network-policy:{NO_POLICY}",))
            + (("unprotected",) if unprotected else ())
            for hut, settings, state, unprotected in _listed(dirs, runner)]


def ls_document(*, dirs, runner=run):
    """What `ls` says, as a JSON object. `seccomp` is null for the hut's
    own profile."""
    return {"huts": [
        {"name": hut.name, "state": state, "image": settings.image,
         "seccomp": settings.seccomp or None,
         "autostart": settings.autostart, "inspected": settings.inspected,
         "unprotected": unprotected}
        for hut, settings, state, unprotected in _listed(dirs, runner)]}


def log(name, *, dirs, write=print, pause=time.sleep,
        fmt=record.format_line):
    hut, _settings = _inspected(name, dirs)
    record.follow(hut.record, write, pause=pause, fmt=fmt)


def refused(name, *, dirs, runner=run):
    """The refusals in the hut's record its policy would still make, the
    names its workload asked for that no rule names, and what its
    namespace dropped before the moat, None with the hut not running."""
    hut, _settings = _inspected(name, dirs)
    policy = _policy(hut.policy)
    docs = (doc for path in record.records(hut.record)
            for doc in record.lines(path))
    return (record.refusals(docs, policy),
            record.unlisted(hut.resolve_status, policy),
            _drops(hut, runner))


def refused_document(rows, names, drops):
    """What `refused` found, as a JSON object; null where the record
    names no host or reason, or for drops with the hut not running."""
    return {
        "dropped": None if drops is None else
        {"quic": drops[0], "other": drops[1]},
        "refused": [{"count": n,
                     "host": None if host == "-" else host,
                     "reason": None if reason == "-" else reason,
                     "method": request[0] if request else None,
                     "path": request[1] if request else None,
                     "overrides": list(request[2]) if request else []}
                    for n, host, reason, request in rows],
        "unlisted": [{"count": n, "name": name} for n, name in names]}


def explain(name, host, *, method=None, path=None, overrides=(), dirs,
            runner=run, as_json=False):
    """What the hut's policy and request filters do with HOST, and with a
    request to it if `method`, `path` or `overrides` is given, as lines,
    or as `inspect_explain.document` says it with `as_json`."""
    hut, _settings = _inspected(name, dirs)
    policy = _policy(hut.policy)
    if hut.request_filters.exists():
        try:
            policy = policy._replace(request_filters=load_request_filters(
                hut.request_filters, policy))
        except (OSError, ValueError) as exc:
            raise HutError(f"request filters: {exc}") from None
    try:
        host = document.host_name(host)
    except RuleRefused as exc:
        raise HutError(f"explain: {exc}") from None
    if path is not None and not path.startswith("/"):
        raise HutError(f"explain: --path {path!r} is a request's path, "
                       "which begins with /")
    for flag, value in (("--method", method), ("--path", path)):
        if value is not None and ("\r" in value or "\n" in value):
            raise HutError(f"explain: {flag} {value!r} is part of one "
                           "request line, on one line")
    for m in overrides:
        if not m.strip(" ,"):
            raise HutError(f"explain: --override {m!r} names no method")
        if "\r" in m or "\n" in m:
            raise HutError(f"explain: --override {m!r} is one header's "
                           "value, on one line")
    credential, credential_error = policy.credential_for(host), None
    if credential:
        try:
            credentials.read(dirs, credential)
        except CredentialError as exc:
            credential_error = str(exc)
    older = []
    # What is on disk is what a running inspector holds once it reloads.
    if _state(hut.inspect_service, runner) == "active":
        try:
            status = json.loads(hut.status.read_text())
        except (OSError, ValueError):
            status = None
        if isinstance(status, dict):
            older = [what for what, key, digest in (
                ("policy", INSPECT_DIGEST_KEY, policy.digest),
                ("request_filters", REQUEST_FILTERS_DIGEST_KEY,
                 policy.request_filters.digest))
                if key in status and status[key] != digest]
    if as_json:
        return explain_document(policy, host, method, path,
                                overrides=tuple(overrides),
                                credential_error=credential_error) | {
            "inspector_differs": older}
    lines = report(policy, host, method, path, overrides=tuple(overrides),
                   credential_error=credential_error)
    if older:
        said = " and ".join(w.replace("_", " ") for w in older)
        lines.append(f"  inspector   holds other {said} than the hut's on "
                     "disk, which this reads; it enforces these once it "
                     "reloads")
    return lines


def allow(name, host, *, methods, paths, credential=None, internal=False,
          dirs, runner=run, pause=time.sleep):
    """Widen the hut's policy for HOST and apply it, keyed with
    `credential` if given, and with HOST in `internal_expected` if
    `internal`. None if the policy allows it already."""
    with _held(_hut(name, dirs)):
        hut, settings = _inspected(name, dirs)
        policy = _policy(hut.policy)
        before = json.loads(hut.policy.read_text())
        try:
            host = document.host_name(host)
            doc = document.allow(before, policy, host, methods, paths,
                                 credential, internal)
        except RuleRefused as exc:
            raise HutError(f"allow: {exc}") from None
        if doc is None:
            return None
        applied = _put(hut, settings, doc, dirs, runner, pause)
    held = before.get("rules") or []
    if credential is None and any("credential" not in table
                                  for table in doc["rules"]
                                  if table not in held):
        applied = applied._replace(
            keyless=policy_from_document(doc).credential_for(host))
    if internal and applied.running:
        applied = applied._replace(pinned=_pinned(hut, host))
    return applied


def _pinned(hut, host):
    """The addresses the running inspector pinned HOST to, from its
    status file, or None if that does not say."""
    try:
        lists = json.loads(hut.status.read_text())["lists"]
        return tuple(lists["internal_addresses"][host])
    except (OSError, ValueError, KeyError, TypeError):
        return None


def block(name, host, *, methods, paths, status=None, dirs, runner=run,
          pause=time.sleep):
    """Narrow the hut's policy for HOST, a name or a pattern, and apply
    it. None if the policy blocks it so already."""
    with _held(_hut(name, dirs)):
        hut, settings = _inspected(name, dirs)
        policy = _policy(hut.policy)
        try:
            doc = document.block(json.loads(hut.policy.read_text()),
                                 policy, host, methods, paths, status)
        except RuleRefused as exc:
            raise HutError(f"block: {exc}") from None
        if doc is None:
            return None
        return _put(hut, settings, doc, dirs, runner, pause)


def _put(hut, settings, doc, dirs, runner, pause):
    """DOC checked, staged and applied as the policy of a hut held."""
    staged, broker = _checked(hut, document.dumps(doc), dirs)
    try:
        return _apply_policy(hut, settings, staged, broker, runner, pause)
    finally:
        staged.unlink(missing_ok=True)


def edit_policy(name, *, dirs, environ, isatty, runner=run,
                edit=subprocess.run, ask=input, pause=time.sleep):
    """Open a copy of the hut's policy in the user's editor, and apply it
    once it loads. A copy that does not is opened again, if there is a
    terminal to ask on. None if it came back unchanged."""
    hut, _settings = _inspected(name, dirs)
    before = _as_it_is(hut)
    checked = _edited(hut.config / ".policy.json.edit", before[0],
                      "the policy", lambda text: _checked(hut, text, dirs),
                      environ=environ, isatty=isatty, edit=edit, ask=ask)
    if checked is None:
        return None
    staged, broker = checked
    with _unchanged(name, dirs, before, staged) as (hut, settings):
        return _apply_policy(hut, settings, staged, broker, runner, pause)


def _as_it_is(hut):
    """The hut's policy and its request filters (None without), which its
    inspector reloads together, as they are on disk."""
    return (hut.policy.read_text(),
            hut.request_filters.read_text()
            if hut.request_filters.exists() else None)


@contextlib.contextmanager
def _unchanged(name, dirs, before, staged):
    """The hut, held, and its settings, as they are now, if its policy
    and request filters are still BEFORE, what a draft was made from
    and checked beside; refused if not, since a change while the editor
    was open would be lost under the draft, or not load beside it.
    STAGED, the draft checked, is gone after, moved into place or not."""
    try:
        with _held(_hut(name, dirs)):
            hut, settings = _inspected(name, dirs)
            now = _as_it_is(hut)
            if now != before:
                what = ("policy" if now[0] != before[0]
                        else "request filters")
                raise HutError(
                    f"the {what} changed while the draft was open, by an "
                    "allow or another edit; nothing was written, so run "
                    "it again to start from the hut as it is")
            yield hut, settings
    finally:
        staged.unlink(missing_ok=True)


def rules(name, narrow=None, *, dirs, environ, isatty, runner=run,
          edit=subprocess.run, ask=input, pause=time.sleep, write=print):
    """Open the hut's record, grouped by method, host and path, as a
    draft of rules; write the rules the edited draft spells, once they
    load, are replayed over the record and the user says yes. None if
    nothing was applied."""
    hut, _settings = _inspected(name, dirs)
    # Its question is asked at a terminal, and only there.
    if not isatty:
        raise HutError("rules needs a terminal, to ask before it applies; "
                       "moathut network-policy edits the policy without "
                       "one")
    if narrow is not None:
        try:
            narrow = rule_host(narrow)
        except ValueError as exc:
            raise HutError(f"rules: {exc}") from None
    before = _as_it_is(hut)
    try:
        doc = json.loads(before[0])
        policy = policy_from_document(doc)
    except ValueError as exc:
        raise HutError(f"policy: {exc}") from None
    grouped = hut_rules.groups(doc for path in record.records(hut.record)
                               for doc in record.lines(path))
    shown = grouped if narrow is None else [
        g for g in grouped if host_matches(narrow, g.host)]
    if not shown:
        write(f"hut {name}: its record holds no request"
              + ("" if narrow is None else f" to {narrow}"))
        return None
    text, drafted = hut_rules.draft(policy, grouped, narrow)

    def check(edited):
        try:
            new = hut_rules.written(doc, edited, drafted, grouped)
        except ValueError as exc:
            raise HutError(f"rules: {exc}") from None
        if new is None:
            return None
        return _checked(hut, document.dumps(new), dirs)
    checked = _edited(hut.config / ".rules.edit", text, "the policy",
                      check, environ=environ, isatty=isatty, edit=edit,
                      ask=ask)
    if checked is None:
        return None
    staged, broker = checked
    try:
        try:
            after = load_policy(staged)
        except (OSError, ValueError) as exc:
            raise HutError(f"policy: {exc}") from None
        for line in hut_rules.said(hut_rules.replay(policy, after,
                                                    grouped)):
            write(line)
        if ask("apply? [y/N] ").strip().lower() not in ("y", "yes"):
            return None
        with _unchanged(name, dirs, before, staged) as (hut, settings):
            return _apply_policy(hut, settings, staged, broker, runner,
                                 pause)
    finally:
        # Applied, it has been moved into place; otherwise it goes, an
        # interrupt at the question included.
        staged.unlink(missing_ok=True)


# What `request-filters` opens for a hut that has none.
_NO_FILTERS = '{"filters": []}\n'


def edit_request_filters(name, *, dirs, environ, isatty, runner=run,
                         edit=subprocess.run, ask=input, pause=time.sleep):
    """Open a copy of the hut's request filters in the user's editor, and
    apply it once it loads beside the hut's policy, as edit_policy does.
    A hut without them starts from a document with none. None if it came
    back unchanged."""
    hut, _settings = _inspected(name, dirs)
    before = _as_it_is(hut)

    def check(text):
        return _checked_filters(text, _policy(hut.policy),
                                _hut_writable(dirs), hut.config)
    staged = _edited(hut.config / ".request-filters.json.edit",
                     _NO_FILTERS if before[1] is None else before[1],
                     "the request filters", check, environ=environ,
                     isatty=isatty, edit=edit, ask=ask)
    if staged is None:
        return None
    with _unchanged(name, dirs, before, staged) as (hut, settings):
        return _apply_filters(hut, settings, staged, dirs, runner, pause)


def _edited(named, original, what, check, *, environ, isatty, edit, ask):
    """What CHECK gives the text the user's editor leaves in a copy of
    ORIGINAL, named after NAMED, opened again while CHECK refuses it and
    there is a terminal to ask on; None if it came back unchanged."""
    editor = shlex.split(environ.get("VISUAL") or environ.get("EDITOR")
                         or "vi")
    draft = _private_new(named.parent, named.name, original)
    try:
        while True:
            try:
                done = edit([*editor, str(draft)])
            except FileNotFoundError:
                raise HutError(f"no editor {editor[0]}: set VISUAL or "
                               f"EDITOR; {what} is unchanged") from None
            if done.returncode != 0:
                raise HutError(f"{editor[0]} exited {done.returncode}; "
                               f"{what} is unchanged")
            text = draft.read_text()
            if text == original:
                return None
            try:
                return check(text)
            except HutError as exc:
                if not isatty:
                    raise
                _warn(str(exc))
                if ask("edit it again? [Y/n] ").strip().lower() in ("n",
                                                                    "no"):
                    raise HutError(f"{what} is unchanged") from None
    finally:
        draft.unlink(missing_ok=True)


def _private(path, text):
    """Written as the user's alone from its creation."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as handle:
        handle.write(text)
    os.chmod(path, 0o600)


def _private_new(directory, name, text):
    """TEXT in a new file of the user's alone in DIRECTORY, NAME and a
    suffix no other file there has: two commands on one hut draft and
    stage apart."""
    fd, path = tempfile.mkstemp(prefix=f"{name}.", dir=directory)
    try:
        with os.fdopen(fd, "w") as handle:
            handle.write(text)
    except BaseException:
        os.unlink(path)
        raise
    return Path(path)


def _checked(hut, text, dirs):
    """The text staged beside the policy, loaded as the inspector will
    load it, and the broker it gives the hut; or raise, staging
    nothing."""
    staged = _private_new(hut.config, ".policy.json.new", text)
    try:
        try:
            policy = load_policy(staged)
        except (OSError, ValueError) as exc:
            raise HutError("policy: " + str(exc).replace(
                f"{staged}: ", "")) from None
        broker = _broker(policy, dirs)
        # The inspector reloads the two together, and refuses a pair
        # that does not load.
        if hut.request_filters.exists():
            try:
                load_request_filters(hut.request_filters, policy)
            except (OSError, ValueError) as exc:
                raise HutError(
                    "policy: the hut's request filters would not load "
                    "beside it: " + str(exc).replace(
                        f"{hut.request_filters}: ", "")) from None
    except BaseException:
        staged.unlink(missing_ok=True)
        raise
    return staged, broker


def _checked_filters(text, policy, roots, directory):
    """The filter document TEXT staged in DIRECTORY, loaded beside POLICY
    as the inspector will load it, with no `run` in or reached through
    ROOTS, where a hut can write and could replace the program; or
    raise, staging nothing."""
    staged = _private_new(directory, ".request-filters.json.new", text)
    try:
        try:
            filters = load_request_filters(staged, policy)
        except (OSError, ValueError) as exc:
            raise HutError("request filters: " + str(exc).replace(
                f"{staged}: ", "")) from None
        for entry in filters.filters:
            _apart(entry.run, roots, refuser="moathut",
                   advice="a filter's run, and what it runs, go where no "
                          "hut can write")
    except BaseException:
        staged.unlink(missing_ok=True)
        raise
    return staged


# How long a reload has to show in the inspector's status file, which it
# rewrites as soon as it has read the policy.
_RELOAD_WAIT = 5.0
_RELOAD_POLL = 0.1


class Applied(NamedTuple):
    """What a new policy did to a hut. `restarted` is why its inspector
    was restarted rather than reloaded, or None; `moved`, whether the
    workload's unit changed while it ran, which it has from its next
    start. `keyless` is the credential of a brokered host an `allow`
    wrote rules without, which the broker sends without its key;
    `pinned`, the addresses in private space the inspector pinned the
    host an `allow --internal` named to."""
    running: bool
    restarted: str | None = None
    moved: bool = False
    keyless: str | None = None
    pinned: tuple | None = None


def _apply_policy(hut, settings, staged, broker, runner, pause):
    """Put a checked policy in place, with the units its broker needs, and
    have the listeners read it if they are running: a reload, which cuts
    no connection, unless the inspector's unit or its `tls` changed."""
    units = render(hut, settings, broker)
    changed = {path for path, text in units.items()
               if not path.exists() or path.read_text() != text}
    gone = {path for path in hut.unit_files
            if path not in units and path.exists()}
    states = {unit: _state(unit, runner)
              for unit, _what, _effect in _listeners(hut)}
    running = any(state in ("active", "activating")
                  for state in states.values())
    text = staged.read_text()
    restart = None
    if hut.inspect_file in changed:
        restart = "its broker is " + ("new" if broker else "gone")
    elif _tls(hut.policy) != _tls(staged):
        restart = '"tls" changed'
    if hut.broker_file in gone:
        runner(["systemctl", "--user", "stop", hut.broker_service],
               check=False)
        _clear_broker(hut, runner)
    os.replace(staged, hut.policy)
    if changed or gone:
        _write_units(hut, settings, broker, runner)
        runner(["systemctl", "--user", "daemon-reload"])
    if not running:
        return Applied(False)
    broker_failed = False
    if broker and hut.broker_file in changed:
        _reset_broker(hut, runner)
        broker_failed = runner(
            ["systemctl", "--user", "start", hut.broker_service],
            check=False).returncode != 0
    # One activating reads the file when it has started.
    if states[hut.resolve_service] == "active":
        runner(["systemctl", "--user", "reload", hut.resolve_service],
               check=False)
    if restart is None and states[hut.inspect_service] == "active":
        runner(["systemctl", "--user", "reload", hut.inspect_service],
               check=False)
        if not _enforcing(hut, inspect_policy_digest(text), pause):
            restart = "it did not take the reload"
    if restart is not None:
        try:
            runner(["systemctl", "--user", "try-restart",
                    hut.inspect_service])
        except CommandFailed as exc:
            raise HutError(f"hut {hut.name}'s policy is replaced, but its "
                           f"inspector did not start again ({exc}); see "
                           f"journalctl --user -u {hut.inspect_service}"
                           ) from None
    if broker_failed:
        raise HutError(f"hut {hut.name}'s policy is replaced, but its broker "
                       "did not start, and requests with its credentials "
                       "are refused; see journalctl --user -u "
                       f"{hut.broker_service}")
    return Applied(True, restart,
                   hut.container_file in changed
                   and _state(hut.service, runner) == "active")


def _apply_filters(hut, settings, staged, dirs, runner, pause):
    """Put a checked filter document in place, and have the inspector
    read it if it is running: a reload, unless the hut had no filters,
    whose inspector was started without the flag that names them."""
    text = staged.read_text()
    state = _state(hut.inspect_service, runner)
    os.replace(staged, hut.request_filters)
    restart = None
    if not settings.filtered:
        settings = settings._replace(filtered=True)
        hut.settings.write_text(settings.to_json())
        _write_units(hut, settings, _broker(_policy(hut.policy), dirs),
                     runner)
        runner(["systemctl", "--user", "daemon-reload"])
        restart = "it had no request filters"
    if state not in ("active", "activating"):
        return Applied(False)
    if restart is None and state == "active":
        runner(["systemctl", "--user", "reload", hut.inspect_service],
               check=False)
        if not _enforcing(hut, inspect_policy_digest(text), pause,
                          REQUEST_FILTERS_DIGEST_KEY):
            restart = "it did not take the reload"
    if restart is not None:
        try:
            runner(["systemctl", "--user", "try-restart",
                    hut.inspect_service])
        except CommandFailed as exc:
            raise HutError(f"hut {hut.name}'s request filters are "
                           "replaced, but its inspector did not start "
                           f"again ({exc}); see journalctl --user -u "
                           f"{hut.inspect_service}") from None
    return Applied(True, restart)


def _tls(path):
    """The document's `tls`, or None for one that does not load, which
    the inspector refuses to reload into and _enforcing catches."""
    try:
        return load_policy(path).tls
    except (OSError, ValueError):
        return None


def _enforcing(hut, digest, pause, key=INSPECT_DIGEST_KEY):
    """Whether the inspector's status file names the digest under KEY,
    within _RELOAD_WAIT."""
    for _ in range(round(_RELOAD_WAIT / _RELOAD_POLL)):
        try:
            doc = json.loads(hut.status.read_text())
        except (OSError, ValueError):
            doc = None
        if isinstance(doc, dict) and doc.get(key) == digest:
            return True
        pause(_RELOAD_POLL)
    return False


def _naming(credential, dirs):
    """The huts whose policies name the credential, with their settings
    and policies."""
    for hut, settings in _huts(dirs):
        if not settings.inspected:
            continue
        policy = _policy(hut.policy)
        if any(c == credential for _, c in policy.credentials):
            yield hut, settings, policy


def _replace(path, data, mode=0o600):
    new = path.with_name(f".{path.name}.new")
    try:
        new.write_bytes(data)
        new.chmod(mode)
        os.replace(new, path)
    finally:
        new.unlink(missing_ok=True)


def credential_add(credential, secret, *, hosts, env, auth_header,
                   auth_format, dirs, runner=run, placeholder_prefix=None):
    """Seal the secret, or replace one sealed before: what is not given is
    kept, and so is the placeholder. The huts naming it are written
    again and their brokers restarted. An explicit prefix keeps a
    matching placeholder, or generates a new one. Returns their names
    and whether the variable or placeholder changed, which a running
    hut's workload has from its next start."""
    if not valid_name(credential):
        raise HutError(f"{credential!r}: a credential's id is lowercase "
                       "letters, digits and inner dashes, 48 at most")
    try:
        old = credentials.read(dirs, credential)
    except CredentialError:
        if not (hosts and env):
            raise HutError(f"credential {credential} is new, and needs "
                           "--host and --env") from None
        old = credentials.Credential(
            credential, (), env, BROKER_DEFAULT_AUTH_HEADER,
            BROKER_DEFAULT_AUTH_FORMAT, credentials.placeholder())
    try:
        fiction = old.placeholder
        if placeholder_prefix is not None:
            generated = credentials.placeholder(placeholder_prefix)
            if not fiction.startswith(placeholder_prefix):
                fiction = generated
        new = describe(credential, hosts or old.hosts, env or old.env,
                       auth_header or old.auth_header,
                       auth_format or old.auth_format, fiction,
                       secret.strip(), reserved=RESERVED)
    except CredentialError as exc:
        raise HutError(f"credential: {exc}") from None

    def load(c):
        return new if c == credential else credentials.read(dirs, c)

    huts = []
    for hut, settings, policy in _naming(credential, dirs):
        try:
            huts.append((hut, settings, _broker(policy, dirs, load)))
        except HutError as exc:
            raise HutError(f"hut {hut.name}: {exc}") from None
    credentials_root(dirs).mkdir(mode=0o700, parents=True, exist_ok=True)
    path = sealed(dirs, credential)
    staged = path.with_name(f".{path.name}.new")
    try:
        runner(["systemd-creds", "--user", "encrypt",
                f"--name={credential}", "-", str(staged)],
               input=secret.strip())
        staged.chmod(0o600)
        os.replace(staged, path)
    finally:
        staged.unlink(missing_ok=True)
    _replace(described(dirs, credential), new.to_json().encode())
    for hut, settings, broker in huts:
        _write_units(hut, settings, broker, runner)
    if huts:
        runner(["systemctl", "--user", "daemon-reload"])
    failed = []
    for hut, _, _ in huts:
        if _broker_state(hut, runner) in ("active", "activating"):
            _reset_broker(hut, runner)
            if runner(["systemctl", "--user", "start", hut.broker_service],
                      check=False).returncode != 0:
                failed.append(hut.name)
    if failed:
        raise HutError(f"credential {credential} is sealed, but the broker "
                       f"of {', '.join(failed)} did not start again; see "
                       "journalctl --user -u 'moathut-*-broker'")
    changed = (new.env, new.placeholder) != (old.env, old.placeholder)
    return [hut.name for hut, _, _ in huts], changed


def credential_ls(*, dirs):
    named = {}
    for hut, settings in _huts(dirs):
        if not settings.inspected:
            continue
        for _, credential in _policy(hut.policy).credentials:
            named.setdefault(credential, set()).add(hut.name)
    rows = []
    for path in sorted(credentials_root(dirs).glob("*.json")):
        c = credentials.read(dirs, path.stem)
        rows.append((c.id, c.env, ",".join(c.hosts),
                     ",".join(sorted(named.get(c.id, ()))) or "-"))
    return rows


def credential_rm(credential, *, dirs):
    if not valid_name(credential) or not described(dirs,
                                                    credential).exists():
        raise HutError(f"no credential {credential}")
    huts = [hut.name for hut, _, _ in _naming(credential, dirs)]
    if huts:
        raise HutError(f"credential {credential} is named by the policy of "
                       f"{', '.join(huts)}")
    sealed(dirs, credential).unlink(missing_ok=True)
    described(dirs, credential).unlink()


def _until_stopped():
    while True:
        signal.pause()


def unit_netns(name, *, dirs, runner=run, ready=notify_ready,
               wait=_until_stopped, fork=os.fork):
    """The hut's network namespace, made in the user namespace `podman
    unshare` is root in, as the netns unit runs it: connected by pasta,
    the rules in unless the hut has no network policy, and its name where
    the hut reads it, written in place, since the hut mounts the file and
    not the directory. What a holder killed left is let go first.

    Then a fork holds it, until `wait` returns or raises, and lets go;
    this process tells the manager the holder is the unit's main process
    and returns. podman exits with it, and the holder, the manager's
    child then, is one whose end the manager sees."""
    hut, settings = _existing(name, dirs)
    if dirs.runtime is None:
        raise HutError("XDG_RUNTIME_DIR is not set, and a hut's network "
                       "namespace is held in it")
    path = hut.namespace
    release(path, runner)
    try:
        make(path, runner)
        connect(path, runner)
        if settings.inspected:
            load_rules(path, runner)
        with open(hut.netns_mark, "w") as mark:
            mark.write(netns_id(path, runner) + "\n")
        holder = fork()
    except BaseException:
        release(path, runner)
        raise
    if holder:
        ready(main_pid=holder)
        return
    try:
        wait()
    finally:
        release(path, runner)


def unit_exec(name, argv, *, runner=run, execv=os.execv):
    exec_with_pid(name, argv, runner, execv)


def unit_rotate(name, *, dirs, runner=run):
    """The HUP to the main process alone: the unit's others are openssl
    mints under way, which it would end."""
    hut, _settings = _existing(name, dirs)
    if record.rotate(hut.record):
        runner(["systemctl", "--user", "kill", "--kill-whom=main", "-s",
                "HUP", hut.inspect_service], check=False)


def unit_sudoers(name, *, dirs, runner=run):
    _, settings = _existing(name, dirs)
    runner(["podman", "exec", "--user", "0", name, "sh", "-c", _SUDOERS,
            "sh", str(settings.uid)])
