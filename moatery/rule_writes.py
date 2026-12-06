"""What an allow, a block or a splice of a host writes into a policy
document, for a program that writes or suggests rules for a person, as
moathut's `allow`, `block` and `splice` do.

Each writes a rule for each method and path it is given, `*` for the one
not given, replacing a rule with the same method, host and path; a path
holding `%2F` with the rule for its other reading too, saying the same,
since a request whose readings are decided differently is blocked. Which
rule then decides a request is the document's ranking (POLICY.md, "Which
rule decides"), so a rule written here never edits a broader one.
"""

import json

from .inspect_document import (BLOCK_STATUS, host_within,
                               hostname_bad_character, hostname_empty_label,
                               hostname_odd_address, normalize_hostname,
                               parse_rule, path_readings, rule_host,
                               rule_method, rule_path)


class RuleRefused(ValueError):
    """A rule the document cannot say."""


def host_name(text, *, edit_policy):
    """A host name as a rule names one, or raise: a pattern is the
    document's to hold, written with `edit_policy`, the calling program's
    command that edits the whole policy."""
    host = normalize_hostname(text)
    if (not host or hostname_bad_character(host)
            or hostname_empty_label(host)):
        raise RuleRefused(f"{text!r} is not a host name; a pattern is "
                           f"written with {edit_policy}")
    address = hostname_odd_address(host)
    if address is not None:
        raise RuleRefused(f"{text!r} is the address {address} spelt "
                           f"otherwise; it is written {address}")
    return host


def allow(doc, policy, host, methods=(), paths=(), credential=None,
          internal=False, *, edit_policy):
    """The document with HOST allowed, or None if every rule asked for is
    an allow already. `doc` is the parsed document and `policy` the same
    document loaded; `host` is a host_name. With `credential`, the rules
    are keyed with it; without, they are keyless, on a brokered host too,
    but for a keyed allow asked for again, which keeps its key. With
    `internal`, HOST is in `internal_expected` too. `edit_policy` is as
    host_name's.
    """
    if policy.tls == "splice":
        raise RuleRefused(
            "the document's tls is \"splice\", under which nothing is "
            "decrypted and a name let through is spliced: write a splice "
            f"rule with {edit_policy}")
    held = policy.credential_for(host)
    if credential is not None and held not in (None, credential):
        raise RuleRefused(
            f"{host} is brokered with {held}, and its broker sends one "
            f"credential: --credential {held}, or none for a keyless rule")
    written = _written(doc, policy, host, methods, paths, "allow",
                       credential=credential)
    return _listed(doc, policy, written, host) if internal else written


def _listed(doc, policy, written, host):
    """`written`, or `doc` if None, with HOST in `internal_expected`; or
    `written` as it is if HOST is listed already."""
    if host in policy.internal_expected:
        return written
    written = written or json.loads(json.dumps(doc))
    written["internal_expected"] = [*(doc.get("internal_expected") or []),
                                    host]
    return written


def block(doc, policy, host, methods=(), paths=(), status=None):
    """The document with HOST blocked, answered `status` (403 if None),
    or None if every rule asked for is that block already. `host` is a
    name or a pattern: a block sends nothing anywhere. Where the
    document allows only a block of every method and path, under tls
    `splice` or inside a splice rule's host, the loader says so."""
    try:
        host = rule_host(host)
    except ValueError as exc:
        raise RuleRefused(str(exc)) from None
    return _written(doc, policy, host, methods, paths, "block",
                    BLOCK_STATUS if status is None else status)


def splice(doc, policy, host, internal=False, *, edit_policy):
    """The document with HOST spliced, or None if it is so already, and
    listed if `internal`. A splice is one rule, of every method and path:
    its connections are relayed undecrypted, by name alone. HOST is a
    name or a pattern, but never `*`, which is the document's `tls`
    "splice". A rule at or inside HOST could never run beside it but for
    a block of a whole name, which is decided by name too: each one is
    named and the splice refused, to delete them first with
    `edit_policy`, the calling program's command that edits the whole
    policy. A rule of every method and path of HOST itself is replaced,
    as allow and block replace one. With `internal`, HOST, a name, is
    in `internal_expected` too.
    """
    try:
        host = rule_host(host)
    except ValueError as exc:
        raise RuleRefused(str(exc)) from None
    if host == "*":
        raise RuleRefused(
            "a splice of every host is the document's tls \"splice\", "
            f"written with {edit_policy}")
    if internal and host.startswith("*."):
        raise RuleRefused(
            f"internal_expected holds names, never a pattern such as "
            f"{host}")
    for rule in policy.rules:
        if (rule.action == "splice" and rule[:3] != ("*", host, "*")
                and host_within(rule.host, host)):
            raise RuleRefused(
                f"{host} is inside splice {rule.name}, spliced already")
    unread = [rule.name for rule in policy.rules
              if host_within(host, rule.host)
              and rule[:3] != ("*", host, "*")
              and not (rule.action == "block" and rule.whole_host)]
    if unread:
        one = len(unread) == 1
        raise RuleRefused(
            f"{'rule' if one else 'rules'} {', '.join(unread)} "
            f"{'is' if one else 'are'} at or inside {host}, which a splice "
            f"leaves unread: only a block of a whole name may stay beside "
            f"it. Delete {'it' if one else 'them'} first, with "
            f"{edit_policy}")
    written = _written(doc, policy, host, (), (), "splice")
    return _listed(doc, policy, written, host) if internal else written


def _written(doc, policy, host, methods, paths, action, status=None,
             credential=None):
    try:
        methods = list(dict.fromkeys(rule_method(m) for m in methods))
        paths = list(dict.fromkeys(rule_path(p) for p in paths))
    except ValueError as exc:
        raise RuleRefused(str(exc)) from None
    pairs = [[(m, host, reading) for reading in path_readings(p)]
             for m in methods or ["*"] for p in paths or ["*"]]
    wanted = dict.fromkeys((key for pair in pairs for key in pair),
                           (action, status, credential))
    held = {rule[:3]: rule.said for rule in policy.rules}
    if action == "allow" and credential is None:
        keyed_allows = {key for key, said in held.items()
                        if said[0] == "allow" and said[2] is not None}
        for key in kept_keys(pairs, keyed_allows):
            wanted[key] = ("allow", None, policy.credential_for(host))
    if all(held.get(key) == said for key, said in wanted.items()):
        return None
    doc = json.loads(json.dumps(doc))
    tables = [table for table in doc.get("rules") or []
              if _key(table) not in wanted]
    for (m, h, p), (_action, _status, keyed) in wanted.items():
        table = {"method": m, "host": h, "path": p, "action": action}
        if status not in (None, BLOCK_STATUS):
            table["status"] = status
        if keyed is not None:
            table["credential"] = keyed
        tables.append(table)
    doc["rules"] = tables
    return doc


def kept_keys(pairs, keyed):
    """The rules of `pairs`, the rules written for each path, one per
    reading, that a keyless allow keeps a key on: each in `keyed`, the
    keyed allows it is written over, and every other reading of a path
    one of them reads, since readings that say differently block the
    request."""
    kept = {key for pair in pairs for key in pair if key in keyed}
    while grown := {key for pair in pairs if kept.intersection(pair)
                    for key in pair} - kept:
        kept |= grown
    return kept


def _key(table):
    """A rule table's method, host and path, as the loader reads them;
    None for one it would refuse, which is left for it to refuse."""
    try:
        return parse_rule(table)[:3]
    except ValueError:
        return None
