"""What the commands share: finding a hut, holding it, writing its
units and starting it."""

import contextlib
import fcntl
import json
import os
import random
import shutil
import sys
import tempfile
from pathlib import Path

from moatery.inspect_policy import load_policy, policy_from_text
from moatery.request_filter import load_request_filters

from . import credentials, seccomp
from .credentials import CredentialError, brokering
from .netns import NetnsError, pod_pid, rules_loaded
from .paths import Hut, huts_root, shares_root, valid_name
from .process import CommandFailed
from .units import Settings, containers_conf, prompt, render, resolve_static


DEFAULT_LIBEXEC = "/usr/libexec/moatery"

# What `--network-policy` takes for a hut whose network is not inspected.
# A file of that name is given as ./none.
NO_POLICY = "none"

# The policies `--network-policy` takes by name, for a hut to start from:
# every request blocked, to allow what it needs from its refusals; or
# every request allowed, to draft rules from its record and block the
# rest. create writes them itself, so no file stands between the word
# and the hut's copy. A file of either name is given as ./block-all.
STARTER_POLICIES = {"block-all": "block", "allow-all": "allow"}

PASSED_THROUGH = ("TERM", "COLORTERM", "LANG")

# "1" while the host enforces SELinux, which alone keeps a hut from
# connecting to the sockets the user's own processes serve in its mounts.
SELINUX_ENFORCE = Path("/sys/fs/selinux/enforce")


class HutError(Exception):
    """A command refused, with the reason."""


def hut_named(name, dirs):
    if not valid_name(name):
        raise HutError(f"{name!r}: a hut's name is lowercase letters, "
                       "digits and inner dashes, 48 at most")
    return Hut(name, dirs)


@contextlib.contextmanager
def locked(hut):
    """The hut's directory, locked: one start, removal, or change to its
    policy or request filters at a time, so a start that waited on a
    removal finds no hut, and a change that waited on another reads what
    that one wrote. Held across no editor or question, which would hold
    every other up. A hut with no directory has nothing to hold. A wait
    is said, as nothing else shows why the command has not returned."""
    try:
        fd = os.open(hut.config, os.O_RDONLY | os.O_DIRECTORY)
    except FileNotFoundError:
        yield
        return
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            warn_stderr(f"waiting for another moathut command on hut "
                        f"{hut.name} to finish")
            fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)


# How many categories podman picks a container's two from.
CATEGORIES = 1024

_sample = random.SystemRandom().sample


def free_level(dirs):
    """Two categories no hut has, its SELinux level."""
    taken = {settings.level for _, settings in every_hut(dirs)}
    while True:
        level = "s0:c{},c{}".format(*sorted(_sample(range(CATEGORIES), 2)))
        if level not in taken:
            return level


def existing(name, dirs):
    """The hut and its settings: a hut with no level is given one, which
    it runs at from its next start."""
    hut = hut_named(name, dirs)
    if not hut.settings.exists():
        raise HutError(f"no hut {name}")
    settings = Settings.from_json(hut.settings.read_text())
    if settings.level is None:
        settings = settings._replace(level=free_level(dirs))
        hut.settings.write_text(settings.to_json())
    return hut, settings


def every_hut(dirs):
    for settings_file in sorted(huts_root(dirs).glob("*/hut.json")):
        yield (Hut(settings_file.parent.name, dirs),
               Settings.from_json(settings_file.read_text()))


def warn_stderr(message):
    print(f"moathut: {message}", file=sys.stderr)


def selinux_enforcing():
    try:
        return SELINUX_ENFORCE.read_text().strip() == "1"
    except OSError:
        return False


def warn_unenforced(name, settings, warn):
    if settings.mounts and not selinux_enforcing():
        warn(f"SELinux is not enforcing on this host, so hut {name} can "
             "connect to every socket in its mounts, your own processes' "
             "included")


def policy_at(path):
    try:
        return load_policy(path)
    except (OSError, ValueError) as exc:
        raise HutError(f"policy: {exc}") from None


def given_policy(source):
    """(the document's bytes, its Policy) for what `--network-policy`
    names: a starter's, or the file's, read once, so what is checked is
    what is copied."""
    if str(source) in STARTER_POLICIES:
        action = STARTER_POLICIES[str(source)]
        data = (json.dumps({"default": {"action": action}}, indent=2)
                + "\n").encode()
    else:
        try:
            data = Path(source).read_bytes()
        except OSError as exc:
            raise HutError(f"policy: {exc}") from None
    try:
        return data, policy_from_text(data.decode(), source)
    except ValueError as exc:
        raise HutError(f"policy: {exc}") from None


def filtered_policy(hut):
    """The hut's policy with its request filters, as its inspector loads
    them."""
    policy = policy_at(hut.policy)
    if hut.request_filters.exists():
        try:
            policy = policy._replace(request_filters=load_request_filters(
                hut.request_filters, policy))
        except (OSError, ValueError) as exc:
            raise HutError(f"request filters: {exc}") from None
    return policy


def inspected_hut(name, dirs):
    """The hut and its settings, for a command that needs its network
    policy."""
    hut, settings = existing(name, dirs)
    if not settings.inspected:
        raise HutError(f"hut {name} has no network policy: it was created "
                       f"with --network-policy {NO_POLICY}")
    return hut, settings


def broker_for(policy, dirs, load=None):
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


def rendered_files(hut, settings, broker):
    """Path to text, for each file the units are and each they read
    that is written with them: a hut's own seccomp profile is not, and
    stays as create copied it to the hut's settings."""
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
UP_STATES = ("active", "activating", "deactivating", "reloading")


def pod_running(hut, runner):
    return unit_state(hut.pod_service, runner) in UP_STATES


def write_units(hut, settings, broker, runner):
    """The hut's files as `rendered_files` gives them, and the units it no
    longer has removed. While its pod runs, the files its namespace and
    its shells started with are kept: a reload would give the running
    pod a unit bound to a namespace unit that is not running, and the
    manager would stop it. `enter` writes them at its next start."""
    units = rendered_files(hut, settings, broker)
    kept = ((hut.netns_file, hut.pod_file, hut.containers_conf, hut.prompt)
            if pod_running(hut, runner) else ())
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


def running_pid(hut, runner):
    """Its pod's infra pid, or None with no pod running."""
    if runner(["podman", "pod", "exists", hut.name],
              check=False).returncode != 0:
        return None
    try:
        return pod_pid(hut.name, runner)
    except (CommandFailed, NetnsError):
        return None


def unprotected(hut, runner):
    """Whether its pod runs in a namespace without the rules."""
    pid = running_pid(hut, runner)
    return pid is not None and not rules_loaded(pid, runner)


def unit_state(unit, runner):
    return runner(["systemctl", "--user", "is-active", unit],
                  check=False).stdout.strip()


def broker_state(hut, runner):
    return unit_state(hut.broker_service, runner)


def listeners(hut):
    """Each listener's unit, and what the hut's workload finds while it
    is not running."""
    return ((hut.inspect_service, "inspector",
             "its connections are refused"),
            (hut.resolve_service, "responder",
             "its names do not resolve"))


def remove_tree(path):
    """A directory tree the user owns, whatever its modes."""
    try:
        os.chmod(path, 0o700)
    except FileNotFoundError:
        return
    for directory, inner, _ in os.walk(path):
        for name in inner:
            os.chmod(os.path.join(directory, name), 0o700)
    shutil.rmtree(path)


def reset_broker(hut, runner):
    runner(["systemctl", "--user", "stop", hut.broker_service], check=False)
    clear_broker(hut, runner)


def clear_broker(hut, runner):
    """What systemd leaves when it stops a credentialed unit while the
    unit's credentials are being decrypted: the workspace, which every
    start after fails on, a restart after a restart, and those
    failures."""
    if hut.dirs.runtime is not None:
        remove_tree(hut.dirs.runtime / "systemd" / "temporary-credentials"
                    / hut.broker_service)
    runner(["systemctl", "--user", "reset-failed", hut.broker_service],
           check=False)


def _refresh(hut, settings, dirs, runner):
    """A stopped hut's files written again if this moathut would write
    them otherwise, so its start is one this moathut made."""
    broker = (broker_for(policy_at(hut.policy), dirs) if settings.inspected
              else None)
    units = rendered_files(hut, settings, broker)
    if any(not path.exists() or path.read_text() != text
           for path, text in units.items()) or any(
            path.exists() for path in hut.unit_files if path not in units):
        write_units(hut, settings, broker, runner)
        runner(["systemctl", "--user", "daemon-reload"])


def start_hut(hut, settings, dirs, runner, warn):
    """The hut started if it is stopped, with its rules, its listeners
    and its broker, as enter and cp find it."""
    name = hut.name
    warn_unenforced(name, settings, warn)
    if not pod_running(hut, runner):
        _refresh(hut, settings, dirs, runner)
    if hut.broker_file.exists() and broker_state(hut, runner) != "active":
        reset_broker(hut, runner)
    # A start of a running unit still queues a job, which waits on every
    # unit the hut's is ordered after, and the lock is held until it ends.
    try:
        if unit_state(hut.service, runner) != "active":
            runner(["systemctl", "--user", "start", hut.service])
    except CommandFailed as exc:
        raise HutError(f"hut {name} did not start ({exc}); see "
                       f"journalctl --user -u '{hut.unit}*'") from None
    if settings.inspected and not rules_loaded(pod_pid(name, runner),
                                               runner):
        raise HutError(f"hut {name}'s namespace has no moatery rules. "
                       f"moathut stop {name}, then enter it again")
    # Nothing requires them, so the workload starts without them.
    for unit, what, effect in listeners(hut) if settings.inspected else ():
        if unit_state(unit, runner) == "active":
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


def hut_writable(dirs):
    """Where a hut can write on the host, each real: every hut's home,
    and one kept from a removed hut, and every mount a hut has that is
    not read-only."""
    roots = {Path(os.path.realpath(shares_root(dirs)))}
    for hut_named, settings in every_hut(dirs):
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


def apart(path, roots, *, holding=False, refuser="cp",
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


def private_new(directory, name, text):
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


def checked_filters(text, policy, roots, directory):
    """The filter document TEXT staged in DIRECTORY, loaded beside POLICY
    as the inspector will load it, with no `run` in or reached through
    ROOTS, where a hut can write and could replace the program; or
    raise, staging nothing."""
    staged = private_new(directory, ".request-filters.json.new", text)
    try:
        try:
            filters = load_request_filters(staged, policy)
        except (OSError, ValueError) as exc:
            raise HutError("request filters: " + str(exc).replace(
                f"{staged}: ", "")) from None
        for entry in filters.filters:
            apart(entry.run, roots, refuser="moathut",
                  advice="a filter's run, and what it runs, go where no "
                  "hut can write")
    except BaseException:
        staged.unlink(missing_ok=True)
        raise
    return staged
