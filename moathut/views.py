"""moathut ls, log, explain and rule ls: what a hut is and does, read
only."""

import json
import time

from moatery.inspect_document import (INSPECT_DIGEST_KEY, host_within,
                                      rule_host)
from moatery.inspect_explain import document as explain_document, report
from moatery.inspect_explain import rule_action, rule_document
from moatery.request_filter import REQUEST_FILTERS_DIGEST_KEY
from moatery.rule_writes import RuleRefused, host_name

from . import credentials, record, seccomp
from .credentials import CredentialError
from .huts import (HutError, NO_POLICY, every_hut, filtered_policy,
                   inspected_hut, policy_at, running_pid, unit_state,
                   unprotected)
from .netns import drop_counts, rules_loaded
from .rule_wording import edit_policy, remove_rule
from .process import run


def _drops(hut, runner):
    """(QUIC, other) its namespace's rules dropped, or None with no pod
    running in them."""
    pid = running_pid(hut, runner)
    if pid is None or not rules_loaded(pid, runner):
        return None
    return drop_counts(pid, runner)


def _listed(dirs, runner):
    """(hut, settings, its unit's state, whether it is unprotected) for
    each hut."""
    for hut, settings in every_hut(dirs):
        state = runner(["systemctl", "--user", "is-active", hut.service],
                       check=False).stdout.strip() or "unknown"
        yield (hut, settings, state,
               settings.inspected and unprotected(hut, runner))


def ls(*, dirs, runner=run):
    return [(hut.name, state, settings.image)
            + ((f"seccomp:{settings.seccomp or 'own'}",)
               if settings.seccomp != seccomp.DEFAULT else ())
            + (("autostart",) if settings.autostart else ())
            + (() if settings.inspected
               else (f"network-policy:{NO_POLICY}",))
            + (("unprotected",) if exposed else ())
            for hut, settings, state, exposed in _listed(dirs, runner)]


def ls_document(*, dirs, runner=run):
    """What `ls` says, as a JSON object. `seccomp` is null for the hut's
    own profile; `ssh` is false for `create --no-ssh`."""
    return {"huts": [
        {"name": hut.name, "state": state, "image": settings.image,
         "seccomp": settings.seccomp or None,
         "autostart": settings.autostart, "inspected": settings.inspected,
         "unprotected": exposed, "ssh": settings.ssh}
        for hut, settings, state, exposed in _listed(dirs, runner)]}


def log(name, *, dirs, write=print, pause=time.sleep,
        fmt=record.format_line):
    hut, _settings = inspected_hut(name, dirs)
    record.follow(hut.record, write, pause=pause, fmt=fmt)


def refused(name, *, dirs, runner=run):
    """The refusals in the hut's record its policy would still make, the
    names its workload asked for that no rule names, and what its
    namespace dropped before the moat, None with the hut not running."""
    hut, _settings = inspected_hut(name, dirs)
    policy = policy_at(hut.policy)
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
    hut, _settings = inspected_hut(name, dirs)
    policy = filtered_policy(hut)
    try:
        host = host_name(host, edit_policy=edit_policy(name))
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
    if unit_state(hut.inspect_service, runner) == "active":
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


def _rows(rules):
    width = max(len(rule.name) for rule in rules)
    return [f"  {rule.name:<{width}}  {rule_action(rule)}" for rule in rules]


def _listed_rules(policy):
    """The policy's rules by host, `*` last, each host's most specific
    first, then default."""
    ranked = sorted(policy.rules, key=lambda rule: rule.rank, reverse=True)
    return sorted(ranked, key=lambda rule: (
        rule.host == "*", rule.host.removeprefix("*."))) + [policy.default]


def rule_ls(name, *, dirs):
    hut, _settings = inspected_hut(name, dirs)
    policy = policy_at(hut.policy)
    lines = _rows(_listed_rules(policy))
    if policy.tls == "splice":
        lines.append('  tls "splice": nothing is decrypted')
    if policy.internal_expected:
        lines.append("  internal_expected  "
                     + ", ".join(policy.internal_expected))
    return lines


def rule_ls_document(name, *, dirs):
    """What `rule ls` says, as a JSON object: each rule as `explain
    --json` gives it, default last."""
    hut, _settings = inspected_hut(name, dirs)
    policy = policy_at(hut.policy)
    return {"tls": policy.tls,
            "rules": [rule_document(r) for r in _listed_rules(policy)],
            "internal_expected": list(policy.internal_expected)}


def decided(name, host, *, dirs):
    """What decides HOST, a name or a pattern, in the hut's policy as it
    is on disk: the rules every name it matches is matched by, most
    specific first, then default; and a note for a name still in
    `internal_expected` that no rule names."""
    hut, _settings = inspected_hut(name, dirs)
    policy = policy_at(hut.policy)
    host = rule_host(host)
    matching = sorted((r for r in policy.rules if host_within(r.host, host)),
                      key=lambda r: r.rank, reverse=True)
    lines = [f"{host} is decided by, most specific first:",
             *_rows(matching + [policy.default])]
    if host in policy.internal_expected and not policy.named(host):
        lines.append(f"{host} is in internal_expected still, though no "
                     f"rule names it; {remove_rule(name)} {host} "
                     "--internal takes it out")
    return lines
