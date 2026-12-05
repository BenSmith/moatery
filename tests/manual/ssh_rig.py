#!/usr/bin/env python3
"""ssh_rig.py — an ssh client into a hut through `moathut ssh`.

docs/MOATHUT.md, **ssh** and **ssh-config**: a client with a key the
hut has never seen, connecting by the stanza `ssh-config` prints, to a
hut whose image has openssh-server. Run on the proving host as an
ordinary user, from a checkout:

    python3 tests/manual/ssh_rig.py [--keep] [--any-key-unset]
                                    [--tcp-forwarding]
                                    [--no-ssh-unchecked] [--sh-passwd]

The tool is the checkout's bin/moathut running the checkout's
programs, or, with MOATERY_LIBEXEC=/usr/libexec/moatery, the installed
moathut; the stanza's `moathut` is found on PATH, where the rig puts a
wrapper for that tool. It reaches example.com, which the policy
allows, and example.net, which it does not, over the host's network.

THE ROWS

  session   the stanza's client gets a shell as the hut's user, with the
            hut's SSL_CERT_FILE; an interactive login is bash.
  terminal  the user's passwd shell, started interactive and not as a
            login, as an IDE's backend starts its terminal, is bash and
            shows the hut's mark.
  outward   -R, a TCP port and a unix socket, fails to forward; -A gives
            the session no agent socket; each with a control that the
            same connection without the flag works.
  forward   -L to example.com through the hut is answered by it, and -L
            to example.net is refused 403 by the inspector, whose record
            says blocked: what is forwarded into the hut leaves it by
            the hut's policy.
  refused   a hut made --no-ssh: moathut ssh exits non-zero, saying
            --no-ssh, and did not start the hut. A hut whose image has
            no sshd: it says the image needs openssh-server.
  selinux   no AVC was logged during the rows but the listeners'
            accepted nnp_transition.

Break flags, each of which must turn its rows red:

  --any-key-unset     the script without its AuthorizedKeysCommand:
                      session red.
  --tcp-forwarding    AllowTcpForwarding yes: outward's -R red.
  --no-ssh-unchecked  moathut ssh does not check the setting: refused
                      red.
  --sh-passwd         create keeps podman's /bin/sh as the login shell:
                      session's login row and terminal red.

Every moathut the rig runs, the stanza's included, is a wrapper that
puts the break's sitecustomize on PYTHONPATH.
"""

import argparse
import json
import os
import shlex
import socket
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import riglib  # noqa: E402
from riglib import CHECKOUT, LIBEXEC, PROGRAM_ENV, report, row, run, say  # noqa: E402,E501

sys.path.insert(0, str(CHECKOUT))
from moathut.paths import Hut, user_dirs  # noqa: E402

BASE = "registry.fedoraproject.org/fedora-toolbox:45"
BARE = "registry.fedoraproject.org/fedora:45"
TAG = f"localhost/moathut-ssh-rig:{os.getpid()}"
HUT, OFF, NOSSHD = "sshrig", "sshrig-off", "sshrig-bare"
ALLOWED, BLOCKED = "example.com", "example.net"
STATE = riglib.RIG / f"ssh-{os.getpid()}"
AUDIT_LOG = "/var/log/audit/audit.log"
ACCEPTED_AVC = ("{ nnp_transition }", 'comm="python3"',
                "scontext=unconfined_u:unconfined_r:unconfined_t:",
                "tcontext=unconfined_u:unconfined_r:container_runtime_t:")

if os.environ.get("MOATERY_LIBEXEC"):
    TOOL, TOOL_ENV = ["moathut"], dict(os.environ)
else:
    TOOL = [sys.executable, str(CHECKOUT / "bin" / "moathut")]
    TOOL_ENV = {**os.environ, **PROGRAM_ENV, "MOATERY_LIBEXEC": str(LIBEXEC)}

BREAKS = {
    "any_key_unset": """
from moathut import ssh
ssh.SCRIPT = ssh.SCRIPT.replace(
    '    -o "AuthorizedKeysCommand /bin/echo %t %k" \\\\\\n', '')
assert "AuthorizedKeysCommand /" not in ssh.SCRIPT
""",
    "tcp_forwarding": """
from moathut import ssh
assert "AllowTcpForwarding=local" in ssh.SCRIPT
ssh.SCRIPT = ssh.SCRIPT.replace("AllowTcpForwarding=local",
                                "AllowTcpForwarding=yes")
""",
    "no_ssh_unchecked": """
from moathut import ssh, lifecycle
ssh._ssh_hut = lifecycle.existing
""",
    "sh_passwd": """
from moathut import lifecycle
has = lifecycle._image_has
lifecycle._image_has = lambda image, path, runner: (
    path != lifecycle.BASH and has(image, path, runner))
""",
}


def hut(*args, timeout=180, **kw):
    """moathut by the wrapper, with nothing on its stdin unless given."""
    kw.setdefault("stdin", subprocess.DEVNULL)
    return run([str(STATE / "bin" / "moathut"), *args], check=False,
               env=CLIENT_ENV, timeout=timeout, **kw)


def client(*args, command="true", timeout=60, **kw):
    """The ssh client by the stanza alone, with the rig's fresh key."""
    kw.setdefault("stdin", subprocess.DEVNULL)
    return run(["ssh", "-F", str(STATE / "config"),
                "-i", str(STATE / "client"),
                "-o", f"UserKnownHostsFile={STATE / 'known_hosts'}",
                "-o", "StrictHostKeyChecking=accept-new",
                "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes",
                "-o", "ConnectTimeout=60",
                *args, f"moathut-{HUT}",
                *([] if command is None else [command])],
               check=False, env=CLIENT_ENV, timeout=timeout, **kw)


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def through(host):
    """curl to host:443 by a -L forward of the stanza's client: the
    status, and the forward's own stderr."""
    port = free_port()
    forward = subprocess.Popen(
        ["ssh", "-F", str(STATE / "config"), "-i", str(STATE / "client"),
         "-o", f"UserKnownHostsFile={STATE / 'known_hosts'}",
         "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes",
         "-o", "ExitOnForwardFailure=yes", "-N",
         "-L", f"127.0.0.1:{port}:{host}:443", f"moathut-{HUT}"],
        env=CLIENT_ENV, stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
    try:
        deadline = time.monotonic() + 60
        while time.monotonic() < deadline and forward.poll() is None:
            try:
                socket.create_connection(("127.0.0.1", port), 1).close()
                break
            except OSError:
                time.sleep(0.5)
        # The inspector presents the hut's CA, which the host does not
        # hold; the status is what is measured.
        got = run(["curl", "-sk", "-o", "/dev/null", "-w", "%{http_code}",
                   "--max-time", "30", "--connect-to",
                   f"{host}:443:127.0.0.1:{port}", f"https://{host}/"],
                  check=False, timeout=60, stdin=subprocess.DEVNULL)
        return got.stdout.strip()
    finally:
        forward.terminate()
        try:
            forward.wait(10)
        except subprocess.TimeoutExpired:
            forward.kill()


def records(record):
    if not record.exists():
        return []
    return [json.loads(ln) for ln in record.read_text().splitlines()
            if ln.strip()]


def audit_size():
    got = riglib.sudo(["stat", "-c", "%s", AUDIT_LOG], check=False)
    return int(got.stdout) if got.returncode == 0 else None


def avcs_since(mark):
    got = riglib.sudo(["tail", "-c", f"+{mark + 1}", AUDIT_LOG],
                      check=False, text=False)
    if got.returncode:
        return None
    return [ln for ln in got.stdout.decode(errors="replace").splitlines()
            if "avc:" in ln and not all(p in ln for p in ACCEPTED_AVC)]


def material(breaks):
    say("material")
    STATE.mkdir(parents=True)
    run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f",
         str(STATE / "client")])
    (STATE / "Containerfile").write_text(
        f"FROM {BASE}\nRUN dnf -y install openssh-server && dnf clean all\n")
    say(f"  building {TAG}")
    run(["podman", "build", "-q", "-t", TAG, str(STATE)], timeout=900,
        stdin=subprocess.DEVNULL)
    for image in (BARE,):
        if run(["podman", "image", "exists", image],
               check=False).returncode:
            run(["podman", "pull", "-q", image], timeout=900)
    (STATE / "policy.json").write_text(json.dumps({
        "default": {"action": "block"},
        "rules": [{"method": "*", "host": ALLOWED, "path": "*",
                   "action": "allow"}]}) + "\n")
    bin_dir = STATE / "bin"
    bin_dir.mkdir()
    site = STATE / "site"
    site.mkdir()
    (site / "sitecustomize.py").write_text(
        "".join(BREAKS[b] for b in breaks))
    wrapper = bin_dir / "moathut"
    env = {"MOATERY_LIBEXEC": TOOL_ENV["MOATERY_LIBEXEC"]} \
        if "MOATERY_LIBEXEC" in TOOL_ENV else {}
    pythonpath = ":".join(
        [str(site)] + ([TOOL_ENV["PYTHONPATH"]]
                       if TOOL_ENV.get("PYTHONPATH") else []))
    wrapper.write_text(
        "#!/bin/sh\n"
        + "".join(f"export {k}={shlex.quote(v)}\n" for k, v in env.items())
        + f"export PYTHONPATH={shlex.quote(pythonpath)}\n"
        + f"exec {shlex.join(TOOL)} \"$@\"\n")
    wrapper.chmod(0o755)
    return bin_dir


def create():
    say("create")
    policy = str(STATE / "policy.json")
    for name, image, extra in ((HUT, TAG, []), (OFF, TAG, ["--no-ssh"]),
                               (NOSSHD, BARE, [])):
        made = hut("create", name, "--network-policy", policy,
                   "--image", image, *extra, timeout=600)
        if made.returncode:
            sys.exit(f"create {name}: {made.stderr.strip()}")
    stanza = hut("ssh-config", HUT)
    if stanza.returncode:
        sys.exit(f"ssh-config: {stanza.stderr.strip()}")
    (STATE / "config").write_text(stanza.stdout)
    say("  " + stanza.stdout.replace("\n", "\n  ").rstrip())


def session_rows():
    say("session")
    user = os.environ.get("USER")
    want_ca = hut("enter", HUT, "--", "printenv", "SSL_CERT_FILE")
    got = client(command='printf "%s|%s" "$(id -un)" "$SSL_CERT_FILE"',
                 timeout=300)
    row("session: the stanza's client gets a shell as the hut's user, "
        "with the hut's SSL_CERT_FILE",
        got.returncode == 0 and want_ca.returncode == 0
        and got.stdout == f"{user}|{want_ca.stdout.strip()}",
        f"rc={got.returncode} said {got.stdout!r}, want "
        f"{user}|{want_ca.stdout.strip()}; {got.stderr.strip()[-200:]}")
    # Fedora's sh is bash too: the shell is told by its name, -sh as
    # sshd starts it, bash once the prompt has turned it.
    login = client("-tt", command=None, stdin=None,
                   input='printf "S=%s\\n" "$0"; exit\n')
    said = [ln.strip() for ln in login.stdout.splitlines()
            if ln.startswith("S=")]
    row("session: an interactive login is bash",
        login.returncode == 0 and said and said[-1].endswith("bash"),
        f"rc={login.returncode} {said[-1:] or login.stdout[-160:]!r}")


def terminal_rows():
    say("terminal")
    # What JetBrains' ijent does: the passwd entry's shell, as `SHELL -i`.
    got = hut("enter", HUT, "--", "sh", "-c",
              'exec "$(getent passwd "$(id -u)" | cut -d: -f7)" -i',
              stdin=None,
              input='printf "S=%s|%s\\n" "$0" "$PS1"; exit\n')
    said = [ln for ln in got.stdout.splitlines() if ln.startswith("S=")]
    shell, _, ps1 = (said[-1][2:] if said else "").partition("|")
    row("terminal: the passwd shell, interactive and not a login, is bash "
        "with the hut's mark",
        shell.endswith("bash") and f"\u2b22 {HUT}" in ps1,
        f"rc={got.returncode} shell {shell!r}, prompt {ps1[:60]!r}; "
        f"{got.stderr.strip()[-120:]}")


def outward_rows():
    say("outward")
    control = client("-o", "ExitOnForwardFailure=yes")
    row("outward: control, the same client with no forward",
        control.returncode == 0, f"rc={control.returncode} "
        f"{control.stderr.strip()[-160:]}")
    for label, flag in (("TCP", "0:127.0.0.1:9"),
                        ("unix socket", f"/tmp/moathut-ssh-rig-{os.getpid()}"
                                        ":127.0.0.1:9")):
        got = client("-o", "ExitOnForwardFailure=yes", "-R", flag)
        row(f"outward: -R of a {label} fails to forward",
            got.returncode != 0 and "forwarding failed" in got.stderr,
            f"rc={got.returncode} {got.stderr.strip()[-160:]}")
    agent = subprocess.run(["ssh-agent", "-s"], capture_output=True,
                           text=True, check=True)
    env = dict(CLIENT_ENV)
    for line in agent.stdout.split(";"):
        key, _, value = line.strip().partition("=")
        if key in ("SSH_AUTH_SOCK", "SSH_AGENT_PID"):
            env[key] = value
    try:
        got = run(["ssh", "-F", str(STATE / "config"),
                   "-i", str(STATE / "client"),
                   "-o", f"UserKnownHostsFile={STATE / 'known_hosts'}",
                   "-o", "BatchMode=yes", "-A", f"moathut-{HUT}",
                   'printf %s "${SSH_AUTH_SOCK:-none}"'],
                  check=False, env=env, timeout=60,
                  stdin=subprocess.DEVNULL)
    finally:
        run(["kill", env.get("SSH_AGENT_PID", "")], check=False)
    row("outward: -A gives the session no agent socket",
        got.returncode == 0 and got.stdout == "none",
        f"rc={got.returncode} {got.stdout!r} {got.stderr.strip()[-120:]}")


def forward_rows():
    say("forward")
    record = Hut(HUT, user_dirs(TOOL_ENV)).record
    before = len(records(record))
    allowed = through(ALLOWED)
    row(f"forward: -L to {ALLOWED}, which the policy allows, is answered "
        "through the hut", allowed.startswith(("2", "3")),
        f"status {allowed}")
    blocked = through(BLOCKED)
    deadline = time.monotonic() + 10
    while True:
        new = [r for r in records(record)[before:]
               if r.get("host") == BLOCKED]
        if new or time.monotonic() > deadline:
            break
        time.sleep(0.5)
    row(f"forward: -L to {BLOCKED} is refused by the inspector, and "
        "recorded blocked",
        blocked == "403" and any(r.get("decision") == "blocked"
                                 for r in new),
        f"status {blocked}, records {[r.get('decision') for r in new]}")


def refused_rows():
    say("refused")
    off = Hut(OFF, user_dirs(TOOL_ENV))
    wrapper = str(STATE / "bin" / "moathut")
    got = run([wrapper, "ssh", OFF], check=False, env=CLIENT_ENV,
              timeout=180, stdin=subprocess.DEVNULL)
    state = run(["systemctl", "--user", "is-active", off.pod_service],
                check=False).stdout.strip()
    row("refused: moathut ssh into a --no-ssh hut exits non-zero, saying "
        "so, and starts nothing",
        got.returncode != 0 and "--no-ssh" in got.stderr
        and state != "active",
        f"rc={got.returncode} {got.stderr.strip()[-160:]}; pod {state}")
    bare = run([wrapper, "ssh", NOSSHD], check=False, env=CLIENT_ENV,
               timeout=300, stdin=subprocess.DEVNULL)
    row("refused: a hut whose image has no sshd is named as needing "
        "openssh-server",
        bare.returncode != 0 and "needs openssh-server" in bare.stderr,
        f"rc={bare.returncode} {bare.stderr.strip()[-200:]}")


def teardown(keep):
    if keep:
        say(f"kept: huts {HUT}, {OFF}, {NOSSHD}; image {TAG}; {STATE}")
        return
    say("teardown")
    for name in (HUT, OFF, NOSSHD):
        hut("rm", "--home", name, timeout=300)
    run(["podman", "rmi", "-f", TAG], check=False, timeout=120)
    run(["rm", "-rf", str(STATE)], check=False)


def main():
    global CLIENT_ENV
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--keep", action="store_true")
    for name in BREAKS:
        parser.add_argument("--" + name.replace("_", "-"),
                            action="store_true")
    args = parser.parse_args()
    breaks = [b for b in BREAKS if getattr(args, b)]
    riglib.preflight(["podman", "ssh", "ssh-keygen", "ssh-agent", "curl"],
                     [])
    for name in (HUT, OFF, NOSSHD):
        if Hut(name, user_dirs(TOOL_ENV)).settings.exists():
            sys.exit(f"hut {name} exists: a rig left it; moathut rm --home "
                     f"{name}")
    mark = audit_size()
    try:
        bin_dir = material(breaks)
        CLIENT_ENV = {**os.environ,
                      "PATH": f"{bin_dir}:{os.environ['PATH']}"}
        CLIENT_ENV.pop("SSH_AUTH_SOCK", None)
        create()
        session_rows()
        terminal_rows()
        outward_rows()
        forward_rows()
        refused_rows()
        avcs = None if mark is None else avcs_since(mark)
        row("selinux: no AVC but the accepted one during the rows",
            avcs == [], "unreadable" if avcs is None else
            str(avcs[:3]) if avcs else "none")
    finally:
        teardown(args.keep)
    flags = ", ".join("--" + b.replace("_", "-") for b in breaks)
    return report(f"{flags} must turn rows red" if flags else None)


CLIENT_ENV = {}

if __name__ == "__main__":
    sys.exit(main())
