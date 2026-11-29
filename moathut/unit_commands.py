"""moathut unit: the commands a hut's units run."""

import os
import signal

from moatery.sd_notify import notify_ready

from . import record
from .huts import HutError, existing
from .netns import connect, exec_with_pid, load_rules, make, netns_id, release
from .process import run


# The image's rule asks root's password of the wheel group; the user
# keep-id adds has no password and is in no group of the image's.
_SUDOERS = """\
set -e
u=$(id -nu "$1" 2>/dev/null) || u="#$1"
mkdir -p /etc/sudoers.d
printf '%s ALL=(ALL) NOPASSWD: ALL\\n' "$u" > /etc/sudoers.d/moathut
chmod 0440 /etc/sudoers.d/moathut
"""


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
    hut, settings = existing(name, dirs)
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
    hut, _settings = existing(name, dirs)
    if record.rotate(hut.record):
        runner(["systemctl", "--user", "kill", "--kill-whom=main", "-s",
                "HUP", hut.inspect_service], check=False)


def unit_sudoers(name, *, dirs, runner=run):
    _, settings = existing(name, dirs)
    runner(["podman", "exec", "--user", "0", name, "sh", "-c", _SUDOERS,
            "sh", str(settings.uid)])
