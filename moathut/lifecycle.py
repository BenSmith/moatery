"""moathut create, enter, stop and rm."""

import json
import os
import shutil
import tempfile
from pathlib import Path, PurePosixPath

from . import seccomp
from .huts import (HutError, NO_POLICY, PASSED_THROUGH, UP_STATES, broker_for,
                   checked_filters, clear_broker, every_hut, existing,
                   free_level, hut_named, hut_writable, locked, policy_at,
                   rendered_files, start_hut, warn_stderr, warn_unenforced,
                   write_units)
from .mounts import MountRefused, parse_mount, refuse
from .process import run
from .units import MARK_PATH, PROMPT_PATH, Settings, interpreter


DEFAULT_IMAGE = "registry.fedoraproject.org/fedora-toolbox:45"

# The system bundles this knows, Fedora's first. The hut's is mounted
# over the first of these its image has.
TRUST_PATHS = ("/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
               "/etc/ssl/certs/ca-certificates.crt",
               "/etc/ssl/ca-bundle.pem")
HOST_BUNDLES = TRUST_PATHS + ("/etc/ssl/cert.pem",)

BASH = "/bin/bash"
SSHD = "/usr/sbin/sshd"

_FIRST_FILE = 'for p; do [ -f "$p" ] && { echo "$p"; exit 0; }; done; exit 1'


def _shared(name, mounts, policy, dirs):
    """(hut, source) for each other hut under another network policy,
    or none, sharing one of `mounts` that either may write: what one
    hut's workload leaves there, the other's can send where its own
    policy lets it. `policy` is the document's bytes, None for none."""
    for other, settings in every_hut(dirs):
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


def _has_bash(image, runner):
    """Whether the image has bash, for the user's passwd entry: sshd and
    an IDE's terminal start its shell, and podman's is /bin/sh."""
    return runner(["podman", "run", "--rm", "--network", "none",
                   "--entrypoint", "/bin/sh", image, "-c",
                   f"test -x {BASH}"], check=False).returncode == 0


def _has_sshd(image, runner):
    return runner(["podman", "run", "--rm", "--network", "none",
                   "--entrypoint", "/bin/sh", image, "-c",
                   f"test -x {SSHD}"], check=False).returncode == 0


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
           ssh=None, runner=run, warn=warn_stderr):
    """The hut; with dry_run, what would be written, path to text, and
    nothing is. A hut `like` another starts from its policy, image,
    mounts, seccomp profile, request filters and ssh: a policy, image,
    profile, filter document or ssh given replaces its, and a mount given
    joins its, replacing one at the same target. `profile` names one of
    seccomp's or a file; `request_filters`, a filter document. A file
    given is copied to the hut's settings, which the hut cannot reach,
    and not read again. `policy_path` NO_POLICY makes a hut with no
    network policy, which has neither rules nor listeners nor filters;
    one like it is one too, unless given a policy."""
    hut = hut_named(name, dirs)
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
        other, other_settings = existing(like, dirs)
        if profile is None:
            profile = other_settings.seccomp
            if profile is None:
                own = other.seccomp.read_text()
        if policy_path is None:
            policy_path = (other.policy if other_settings.inspected
                           else NO_POLICY)
        image = image or other_settings.image
        if ssh is None:
            ssh = other_settings.ssh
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
        policy = policy_at(policy_path)
        broker = broker_for(policy, dirs)
        host_bundle = _host_bundle()
        trust_path = _trust_path(image, runner)
    else:
        broker = host_bundle = trust_path = None
        _pull(image, runner)
    home_path = str(dirs.home)
    user = environ.get("USER")
    passwd = (f"{user}:*:{uid}:{gid}::{home_path}:{BASH}"
              if user and _has_bash(image, runner) else None)
    group = f"{user}:x:{gid}:" if user else None
    if ssh is not False and not _has_sshd(image, runner):
        warn(f"{image} has no {SSHD}: moathut ssh to hut {name} fails "
             "until the image has openssh-server")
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
        roots = hut_writable(dirs) | {Path(os.path.realpath(m.source))
                                      for m in mounts if not m.readonly}
        with tempfile.TemporaryDirectory() as tmp:
            checked_filters(filters, policy, roots, Path(tmp))
    settings = Settings(image=image, trust_path=trust_path,
                        home_path=home_path, uid=uid, gid=gid,
                        mounts=mounts, tool=tuple(tool), python=python,
                        libexec=str(libexec), pythonpath=pythonpath,
                        autostart=autostart, seccomp=profile,
                        level=free_level(dirs), inspected=inspected,
                        filtered=filters is not None,
                        ssh=ssh is not False, passwd=passwd,
                        group=group)
    warn_unenforced(name, settings, warn)
    if dry_run:
        return {**rendered_files(hut, settings, broker),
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
    write_units(hut, settings, broker, runner)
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
            if state in UP_STATES]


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
        clear_broker(hut, runner)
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


def enter(name, command, *, root, dirs, cwd, environ, isatty,
          preserve_fds=0, runner=run, execvp=os.execvp, warn=warn_stderr):
    with locked(hut_named(name, dirs)):
        hut, settings = existing(name, dirs)
        start_hut(hut, settings, dirs, runner, warn)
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


def stop(name, *, dirs, runner=run):
    hut, _settings = existing(name, dirs)
    runner(["systemctl", "--user", "stop", *_units_to_stop(hut)])


def rm(name, *, home, dirs, runner=run):
    """Remove the hut, or with `home`, the home a hut removed without it
    left behind."""
    hut = hut_named(name, dirs)
    with locked(hut):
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


def _private(path, text):
    """Written as the user's alone from its creation."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as handle:
        handle.write(text)
    os.chmod(path, 0o600)
