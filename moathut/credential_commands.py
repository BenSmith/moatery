"""moathut credential: sealing, listing and removing credentials."""

import os

from moatery.broker_profiles import (BROKER_DEFAULT_AUTH_FORMAT,
                                     BROKER_DEFAULT_AUTH_HEADER,
                                     normalize_host)

from . import credentials
from .credentials import CredentialError, describe
from .huts import (HutError, PASSED_THROUGH, broker_for, broker_state,
                   every_hut, policy_at, reset_broker, warn_stderr,
                   write_units)
from .paths import credentials_root, described, sealed, valid_name
from .process import run
from .units import CA_VARIABLES


# What a credential's variable may not be: the hut sets these itself.
RESERVED = CA_VARIABLES + PASSED_THROUGH


def _naming(credential, dirs):
    """The huts whose policies name the credential, with their settings
    and policies. A hut whose policy does not load is passed over unless
    its broker's unit holds the credential: that unit cannot be written
    again until the policy loads."""
    for hut, settings in every_hut(dirs):
        if not settings.inspected:
            continue
        try:
            policy = policy_at(hut.policy)
        except HutError as exc:
            if _unit_loads(hut, credential):
                raise HutError(
                    f"hut {hut.name}: {exc}; its broker holds "
                    f"{credential}, so fix it first with moathut "
                    f"network-policy {hut.name}") from None
            continue
        if any(c == credential for _, c in policy.credentials):
            yield hut, settings, policy


def _unit_loads(hut, credential):
    return credential in _unit_credentials(hut)


def _unit_credentials(hut):
    """The credentials the hut's broker's unit loads, as it was last
    written."""
    try:
        text = hut.broker_file.read_text()
    except FileNotFoundError:
        return set()
    key = "LoadCredentialEncrypted="
    return {line[len(key):].split(":", 1)[0]
            for line in text.splitlines() if line.startswith(key)}


def _replace(path, data, mode=0o600):
    new = path.with_name(f".{path.name}.new")
    try:
        new.write_bytes(data)
        new.chmod(mode)
        os.replace(new, path)
    finally:
        new.unlink(missing_ok=True)


def credential_add(credential, secret, *, hosts, env, auth_header,
                   auth_format, dirs, runner=run, placeholder_prefix=None,
                   drop_hosts=()):
    """Seal the secret, or replace one sealed before: `hosts` are added
    to its hosts and `drop_hosts` taken from them, what else is not given
    is kept, and so is the placeholder. The huts naming it are written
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
    dropped = {normalize_host(host): host for host in drop_hosts}
    unheld = [host for normal, host in dropped.items()
              if normal not in old.hosts]
    if unheld:
        raise HutError(f"credential: --drop-host {unheld[0]!r} is not one "
                       f"of {credential}'s hosts")
    try:
        fiction = old.placeholder
        if placeholder_prefix is not None:
            generated = credentials.placeholder(placeholder_prefix)
            if not fiction.startswith(placeholder_prefix):
                fiction = generated
        kept = [host for host in old.hosts if host not in dropped]
        new = describe(credential, kept + list(hosts), env or old.env,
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
            huts.append((hut, settings, broker_for(policy, dirs, load)))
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
        write_units(hut, settings, broker, runner)
    if huts:
        runner(["systemctl", "--user", "daemon-reload"])
    failed = []
    for hut, _, _ in huts:
        if broker_state(hut, runner) in ("active", "activating"):
            reset_broker(hut, runner)
            if runner(["systemctl", "--user", "start", hut.broker_service],
                      check=False).returncode != 0:
                failed.append(hut.name)
    if failed:
        raise HutError(f"credential {credential} is sealed, but the broker "
                       f"of {', '.join(failed)} did not start again; see "
                       "journalctl --user -u 'moathut-*-broker'")
    changed = (new.env, new.placeholder) != (old.env, old.placeholder)
    return [hut.name for hut, _, _ in huts], changed


def credential_ls(*, dirs, warn=warn_stderr):
    return [(c.id, c.env, ",".join(c.hosts), ",".join(huts) or "-")
            for c, huts in _listed(dirs, warn)]


def credential_ls_document(*, dirs, warn=warn_stderr):
    """What `credential ls` says, as a JSON object."""
    return {"credentials": [
        {"id": c.id, "env": c.env, "hosts": list(c.hosts), "huts": huts}
        for c, huts in _listed(dirs, warn)]}


def _listed(dirs, warn):
    """Each credential and the huts naming it. A hut whose policy does
    not load is counted by the credentials its broker's unit loads, with
    a warning."""
    named = {}
    for hut, settings in every_hut(dirs):
        if not settings.inspected:
            continue
        try:
            held = {c for _, c in policy_at(hut.policy).credentials}
        except HutError as exc:
            warn(f"hut {hut.name}: {exc}; listed by what its broker holds")
            held = _unit_credentials(hut)
        for credential in held:
            named.setdefault(credential, set()).add(hut.name)
    for path in sorted(credentials_root(dirs).glob("*.json")):
        c = credentials.read(dirs, path.stem)
        yield c, sorted(named.get(c.id, ()))


def _named_by(credential, dirs, warn):
    """The huts that keep the credential, each name with whether it is
    its broker's unit alone that does: a hut whose policy does not load
    keeps it if that unit loads it; one whose unit does not is warned
    about and passed over."""
    for hut, settings in every_hut(dirs):
        if not settings.inspected:
            continue
        try:
            policy = policy_at(hut.policy)
        except HutError as exc:
            if _unit_loads(hut, credential):
                yield hut.name, True
            else:
                warn(f"hut {hut.name}: {exc}; its broker does not hold "
                     f"{credential}")
            continue
        if any(c == credential for _, c in policy.credentials):
            yield hut.name, False


def credential_rm(credential, *, dirs, warn=warn_stderr):
    if not valid_name(credential) or not described(dirs,
                                                    credential).exists():
        raise HutError(f"no credential {credential}")
    keeping = list(_named_by(credential, dirs, warn))
    named = [name for name, by_unit in keeping if not by_unit]
    held = [name for name, by_unit in keeping if by_unit]
    why = []
    if named:
        why.append(f"named by the policy of {', '.join(named)}")
    if len(held) == 1:
        why.append(f"held by the broker of {held[0]}, whose policy does not "
                   f"load; fix it first with moathut network-policy {held[0]}")
    elif held:
        why.append(f"held by the brokers of {', '.join(held)}, whose policies "
                   "do not load; fix each first with moathut network-policy "
                   "NAME")
    if why:
        raise HutError(f"credential {credential} is {'; and '.join(why)}")
    sealed(dirs, credential).unlink(missing_ok=True)
    described(dirs, credential).unlink()
