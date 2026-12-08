"""moathut doctor: what in a hut is not working, and what to do about it.
Read only: nothing is fixed, probed or restarted.

Each row is a function of what was read, so its verdict holds without a
host; `gather` does the reading."""

import json
import time
from typing import NamedTuple

from moatery.egress_ca import ca_cert_path
from moatery.egress_mint import pem_fingerprint
from moatery.egress_record import (DROP_BROKER_UNREACHABLE, DROP_MISDIRECTED,
                                   DROP_MISDIRECTED_LISTED, DROP_NOT_HTTP,
                                   DROP_NOT_HTTP_POLICY, DROP_READINGS_SPLIT)
from moatery.egress_status import OTHER_KEY
from moatery.inspect_document import INSPECT_DIGEST_KEY
from moatery.request_filter import REQUEST_FILTERS_DIGEST_KEY

from . import credentials
from .credentials import CredentialError
from .huts import (HutError, UP_STATES, every_hut, filtered_policy,
                   hut_named, listeners, policy_at, selinux_enforcing,
                   unit_state, unprotected)
from .paths import sealed
from .process import run

OK, WARN, FAIL = "ok", "warn", "fail"

# A hut's CA is renewed only by `moathut rm` keeping the home, then
# `create`, so the warning starts a year out.
CA_WARN_SECONDS = 365 * 86400

# The drop reasons that point at a cause, and the cause.
CAUSES = (
    ((DROP_NOT_HTTP, DROP_NOT_HTTP_POLICY),
     "a client spoke something other than HTTP on port 80 or 443"),
    ((DROP_MISDIRECTED, DROP_MISDIRECTED_LISTED),
     "a request's Host was not the name its TLS session was opened to"),
    ((DROP_READINGS_SPLIT,),
     "a path with two readings that the rules decide apart: moathut "
     "explain {name} HOST --path PATH shows both"),
    ((DROP_BROKER_UNREACHABLE,),
     "the inspector could not reach the credential broker: systemctl "
     "--user status {broker}"),
)


class Row(NamedTuple):
    check: str
    verdict: str
    detail: str
    subject: str | None = None


class Readings(NamedTuple):
    """What doctor read of one hut. `status` is the inspector's status
    document, None with its unit not active; `status_error` says why a
    running inspector's could not be read. `policy_error` is the policy
    or request filters' refusal, with the digests then empty; of a stopped
    hut, `unstartable` says it is the policy's, which its start reads too,
    and not only its inspector."""
    hut: object
    state: str
    inspected: bool
    units: tuple = ()
    unprotected: bool = False
    policy_error: str | None = None
    policy_digest: str = ""
    filters_digest: str = ""
    status: dict | None = None
    status_error: str | None = None
    ca: str | None = None
    bundle: str | None = None
    credentials: tuple = ()
    unstartable: bool = False


def gather(hut, settings, dirs, runner):
    state = unit_state(hut.service, runner) or "unknown"
    if not settings.inspected:
        return Readings(hut, state, False)
    if state not in UP_STATES:
        # Its start writes the units from the policy, so fails without
        # one; its inspector loads the request filters as well.
        try:
            policy_at(hut.policy)
        except HutError as exc:
            return Readings(hut, state, True, policy_error=str(exc),
                            unstartable=True)
        try:
            filtered_policy(hut)
        except HutError as exc:
            return Readings(hut, state, True, policy_error=str(exc))
        return Readings(hut, state, True)
    units = [(hut.netns_service, "namespace",
              "the hut has no network namespace")]
    units += [(unit, what, symptom.replace("its ", "the hut's ", 1))
              for unit, what, symptom in listeners(hut)]
    if hut.broker_file.exists():
        units.append((hut.broker_service, "broker",
                      "keyed requests are refused, the broker unreachable"))
    units = tuple((unit, what, unit_state(unit, runner) or "unknown",
                   symptom) for unit, what, symptom in units)
    policy_error, policy_digest, filters_digest, keyed = None, "", "", ()
    try:
        policy = filtered_policy(hut)
    except HutError as exc:
        policy_error = str(exc)
    else:
        policy_digest = policy.digest
        filters_digest = policy.request_filters.digest
        keyed = tuple(dict.fromkeys(c for _, c in policy.credentials))
    status = status_error = None
    states = {unit: state for unit, _, state, _ in units}
    if states[hut.inspect_service] == "active":
        try:
            status = json.loads(hut.status.read_text())
        except (OSError, ValueError) as exc:
            status_error = str(exc)
        else:
            if not isinstance(status, dict):
                status, status_error = None, "not a JSON object"
    return Readings(
        hut, state, True, units=units,
        unprotected=unprotected(hut, runner), policy_error=policy_error,
        policy_digest=policy_digest, filters_digest=filters_digest,
        status=status, status_error=status_error,
        ca=pem_fingerprint(ca_cert_path(hut.state)),
        bundle=pem_fingerprint(hut.bundle),
        credentials=tuple((c, _credential_error(dirs, c)) for c in keyed))


def _credential_error(dirs, credential):
    try:
        credentials.read(dirs, credential)
    except CredentialError as exc:
        return str(exc)
    if not sealed(dirs, credential).exists():
        return (f"credential {credential} is described but not sealed: "
                f"moathut credential add {credential}")
    return None


def state_row(r):
    name = r.hut.name
    if r.state == "failed":
        return Row("state", FAIL, f"{r.hut.service} failed: journalctl "
                   f"--user -u {r.hut.service} says why; moathut enter "
                   f"{name} starts it again")
    if r.state == "unknown":
        return Row("state", FAIL, "systemctl --user could not say whether "
                   f"{r.hut.service} runs: run doctor as the hut's user, "
                   "in a session of theirs")
    if r.state not in UP_STATES:
        return Row("state", OK, "stopped")
    return Row("state", OK, r.state)


def unit_rows(r):
    for unit, what, state, symptom in r.units:
        if state == "active":
            yield Row(what, OK, f"{unit} active", unit)
        elif state in UP_STATES:
            yield Row(what, WARN, f"{unit} {state}", unit)
        else:
            yield Row(what, FAIL, f"{unit} {state}: {symptom}; "
                      f"systemctl --user restart {unit}, and journalctl "
                      f"--user -u {unit} says why it stopped", unit)


def namespace_row(r):
    name = r.hut.name
    if r.unprotected:
        return Row("protected", FAIL, "its namespace has no moatery rules: "
                   f"moathut stop {name}, then moathut enter {name}")
    return Row("protected", OK, "its namespace has the moatery rules")


def status_row(r):
    if r.status_error is not None:
        return Row("status", FAIL, "the inspector's status file is "
                   f"unreadable: {r.status_error}")
    return None


def digest_rows(r):
    if r.policy_error is not None:
        yield Row("policy", FAIL, f"{r.policy_error}: the inspector "
                  "will not load it; moathut network-policy "
                  f"{r.hut.name} edits it")
        return
    if r.status is None:
        return
    for check, key, digest in (
            ("policy", INSPECT_DIGEST_KEY, r.policy_digest),
            ("request_filters", REQUEST_FILTERS_DIGEST_KEY,
             r.filters_digest)):
        what = check.replace("_", " ")
        if r.status.get(key) == digest:
            yield Row(check, OK, f"the inspector enforces the {what} on "
                      "disk")
        else:
            yield Row(check, FAIL, f"the inspector enforces other {what} "
                      "than the hut's on disk: systemctl --user reload "
                      f"{r.hut.inspect_service}")


def ca_rows(r, now):
    rebuild = (f"moathut rm {r.hut.name}, keeping its home, then moathut "
               "create")
    if r.ca is None:
        yield Row("ca", FAIL, f"no readable CA at {ca_cert_path(r.hut.state)}"
                  f": {rebuild}")
        return
    if r.bundle != r.ca:
        yield Row("ca", FAIL, f"the hut's trust bundle {r.hut.bundle} does "
                  "not begin with its CA, so it trusts a CA the inspector "
                  f"does not sign with: {rebuild}")
        return
    mint = r.status.get("mint") if r.status else None
    ca = mint.get("ca") if isinstance(mint, dict) else None
    if not isinstance(ca, dict):
        yield Row("ca", OK, "the trust bundle begins with the hut's CA")
        return
    if ca.get("sha256") is None:
        yield Row("ca", WARN, "the inspector cannot read its CA")
    elif ca["sha256"] != r.ca:
        yield Row("ca", FAIL, "the inspector signs with a CA other than "
                  f"the one the hut trusts: {rebuild}")
        return
    else:
        yield Row("ca", OK, "the hut trusts the CA the inspector signs "
                  "with")
    not_after = ca.get("not_after")
    if not isinstance(not_after, (int, float)):
        yield Row("ca_expiry", WARN, "the inspector cannot read when its "
                  "CA expires")
        return
    when = time.strftime("%Y-%m-%d", time.gmtime(not_after))
    if not_after <= now:
        yield Row("ca_expiry", FAIL, f"the CA expired {when}, so the hut's "
                  f"HTTPS fails: {rebuild}")
    elif not_after - now < CA_WARN_SECONDS:
        yield Row("ca_expiry", WARN, f"the CA expires {when}: {rebuild}")
    else:
        yield Row("ca_expiry", OK, f"the CA expires {when}")


def credential_rows(r):
    for credential, error in r.credentials:
        if error is None:
            yield Row("credential", OK, f"{credential} sealed", credential)
        else:
            yield Row("credential", FAIL, error, credential)
    unauthorized = r.status.get("credential_unauthorized") if r.status \
        else None
    if isinstance(unauthorized, int) and unauthorized > 0:
        # per_credential counts every keyed request, refused or not, so
        # of several credentials it cannot say which key was refused.
        used = r.status.get("per_credential")
        named = (sorted(set(used) - {OTHER_KEY})
                 if isinstance(used, dict) else [])
        whose = (f"; the key of {named[0]}" if len(named) == 1
                 else f"; the key of one of {', '.join(named)}" if named
                 else "")
        yield Row("unauthorized", WARN, f"{unauthorized} keyed requests "
                  "answered 401 or 403 since the inspector started: a key "
                  f"the provider refuses{whose}")


def drop_rows(r):
    reasons = r.status.get("drop_reasons") if r.status else None
    if not isinstance(reasons, dict):
        return
    caused = set()
    for keys, cause in CAUSES:
        caused.update(keys)
        count = sum(reasons.get(k, 0) for k in keys)
        if count:
            yield Row("drops", WARN, f"{count} refused since the inspector "
                      f"started, {keys[0]}: "
                      + cause.format(name=r.hut.name,
                                     broker=r.hut.broker_service), keys[0])
    rest = sum(n for k, n in reasons.items()
               if k not in caused and isinstance(n, int))
    if rest:
        yield Row("drops", OK, f"{rest} refused otherwise since the "
                  f"inspector started: moathut log {r.hut.name} --refused")


def rows(r, now):
    """The rows for one hut's readings."""
    first = state_row(r)
    yield first
    if r.state not in UP_STATES:
        if r.inspected and r.policy_error is not None:
            effect = ("the hut will not start" if r.unstartable else
                      "the hut starts without its inspector, which refuses "
                      "every request until it loads them")
            yield Row("policy", FAIL, f"{r.policy_error}: {effect}; moathut "
                      f"network-policy {r.hut.name} edits it")
        return
    if not r.inspected:
        yield Row("inspected", OK, "not inspected: created with "
                  "--network-policy none")
        return
    yield from unit_rows(r)
    yield namespace_row(r)
    found = status_row(r)
    if found:
        yield found
    yield from digest_rows(r)
    yield from ca_rows(r, now)
    yield from credential_rows(r)
    yield from drop_rows(r)


def host_rows(enforcing):
    if enforcing:
        return [Row("selinux", OK, "enforcing")]
    return [Row("selinux", WARN, "not enforcing on this host, so a hut can "
                "connect to every socket in its mounts, your own "
                "processes' included")]


def doctor(name=None, *, dirs, runner=run, now=time.time,
           enforcing=selinux_enforcing):
    """(hut name, its rows) for the hut NAME, or for every hut, in ls
    order; then the host's rows."""
    found = list(every_hut(dirs))
    if name is not None:
        hut_named(name, dirs)
        found = [(h, s) for h, s in found if h.name == name]
        if not found:
            raise HutError(f"no hut {name}")
    at = now()
    return ([(hut.name, list(rows(gather(hut, settings, dirs, runner), at)))
             for hut, settings in found], host_rows(enforcing()))


def failed(report):
    huts, host = report
    return any(row.verdict == FAIL
               for row in [*host, *(r for _, found in huts for r in found)])


def lines(report):
    huts, host = report
    for title, found in [*((f"hut {n}", f) for n, f in huts),
                         ("this host", host)]:
        yield title
        for row in found:
            yield f"  {row.verdict.upper():<4}  {row.check:<15}  {row.detail}"


def doctor_document(report):
    """`doctor` as a JSON object; `subject` is the unit, credential or
    drop reason a row is about, or null."""
    huts, host = report
    return {"huts": [{"name": name, "rows": [r._asdict() for r in found]}
                     for name, found in huts],
            "host": [r._asdict() for r in host],
            "failed": failed(report)}
