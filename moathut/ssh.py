"""moathut ssh: an sshd in the hut on an ssh client's ProxyCommand, for
an IDE's remote development; and the client's stanza for it."""

from .huts import HutError
from .lifecycle import enter, existing
from .process import run

# Run by `moathut enter` as the hut's user, with the hut's name and
# image as $1 and $2: sshd on the connection's stdin and stdout, so
# nothing in the hut listens, and configured here alone, so nothing in
# the hut configures it. Any key is accepted, as the host's sshd and
# moathut enter were the check. The host key is the hut's own, made on
# first use; a connection that raced this one may make it first, and
# ssh-keygen must not ask, on the connection's stdin, to overwrite it.
# Sessions start with a fresh environment: carry the hut's own (its CA
# and credential variables) into them, leaving behind what a later
# shell or program would load as code, and a value a newline would cut
# short in SetEnv. Nothing is forwarded back out of the hut, and what is
# forwarded into it connects from the hut, through its policy.
SCRIPT = r"""
if [ ! -x /usr/sbin/sshd ]; then
    echo "moathut: hut $1 has no /usr/sbin/sshd: its image, $2, needs" \
        "openssh-server" >&2
    exit 1
fi
key=${HOME:?}/.config/moathut/ssh_host_ed25519
if [ ! -f "$key" ]; then
    mkdir -p "${key%/*}" &&
        ssh-keygen -q -t ed25519 -N "" -C "" -f "$key.$$" </dev/null >&2 &&
        ln "$key.$$" "$key" 2>/dev/null
    rm -f "$key.$$" "$key.$$.pub"
    [ -f "$key" ] || exit
fi
newline='
'
set --
for v in $(env | sed -n 's/^\([A-Za-z_][A-Za-z0-9_]*\)=.*/\1/p'); do
    case $v in
    HOME|PATH|PWD|SHLVL|_|TERM|SHELL|USER|LOGNAME) continue ;;
    BASH_ENV|ENV|LD_*|NODE_OPTIONS|PERL5LIB|PYTHONSTARTUP|PROMPT_COMMAND)
        continue ;;
    esac
    value=$(printenv "$v") || continue
    case $value in *"$newline"*) continue ;; esac
    value=$(printf '%s' "$value" | sed 's/[\\"]/\\&/g')
    set -- "$@" "\"$v=$value\""
done
[ -x /usr/bin/bash ] && set -- "$@" '"SHELL=/usr/bin/bash"'
exec /usr/sbin/sshd -i -f /dev/null -h "$key" \
    -o PidFile=none \
    -o PasswordAuthentication=no -o KbdInteractiveAuthentication=no \
    -o AuthorizedKeysFile=none \
    -o "AuthorizedKeysCommand /usr/bin/echo %t %k" \
    -o "AuthorizedKeysCommandUser $(id -un)" \
    -o AllowAgentForwarding=no -o AllowTcpForwarding=local \
    -o AllowStreamLocalForwarding=local \
    -o X11Forwarding=no -o PermitTunnel=no \
    -o "Subsystem sftp internal-sftp" \
    ${1:+-o "SetEnv $*"}
"""


def _ssh_hut(name, dirs):
    hut, settings = existing(name, dirs)
    if not settings.ssh:
        raise HutError(f"hut {name} was created --no-ssh, and refuses "
                       "moathut ssh")
    return hut, settings


def ssh(name, *, dirs, cwd, environ, isatty, runner=run, **kw):
    """sshd in the hut on stdin and stdout, for a client's
    ProxyCommand."""
    if isatty:
        raise HutError(f"moathut ssh is an ssh client's ProxyCommand; "
                       f"moathut ssh-config {name} prints the client's "
                       "stanza")
    _hut, settings = _ssh_hut(name, dirs)
    enter(name, ["sh", "-c", SCRIPT, "moathut-ssh", name, settings.image],
          root=False, dirs=dirs, cwd=cwd, environ=environ, isatty=False,
          runner=runner, **kw)


def ssh_config(name, *, via, user, dirs):
    """The client's stanza: `moathut ssh` here, or over ssh to `via`."""
    _ssh_hut(name, dirs)
    proxy = f"moathut ssh {name}"
    if via is not None:
        proxy = f"ssh -T -a -x {via.replace('%', '%%')} {proxy}"
    return (f"Host moathut-{name}\n"
            f"    User {user}\n"
            f"    ProxyCommand {proxy}\n")
