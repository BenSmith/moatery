"""The hut's copy of the policy document, and what `allow` writes into it.

`allow` writes an allow rule for each method and path it is given, `*`
for the one not given, replacing a rule with the same method, host and
path. Which rule then decides a request is the document's ranking
(POLICY.md, "Which rule decides"), so a rule written here never edits a
broader one.
"""

import json

from moatery.inspect_document import (hostname_bad_character,
                                      hostname_empty_label,
                                      normalize_hostname, parse_rule,
                                      rule_method, rule_path)


class AllowRefused(ValueError):
    """An allow that would send a key further than it names, or that the
    document cannot say."""


def host_name(text):
    """A host name as a rule names one, or raise: a pattern is the
    document's to hold, written with `moathut network-policy`."""
    host = normalize_hostname(text)
    if (not host or hostname_bad_character(host)
            or hostname_empty_label(host)):
        raise AllowRefused(f"{text!r} is not a host name; a pattern is "
                           "written with moathut network-policy NAME")
    return host


def allow(doc, policy, host, methods=(), paths=()):
    """The document with HOST allowed, or None if every rule asked for is
    an allow already. `doc` is the parsed document and `policy` the same
    document loaded; `host` is a host_name."""
    if policy.tls == "splice":
        raise AllowRefused(
            "the document's tls is \"splice\", under which nothing is "
            "decrypted and a name let through is spliced: write a splice "
            "rule with moathut network-policy NAME")
    credential = policy.credential_for(host)
    if credential and (not paths or "*" in paths):
        raise AllowRefused(
            f"{host} is brokered with {credential}, and a rule of every "
            "path sends the key to every path: give --path a path or a "
            "prefix")
    try:
        methods = list(dict.fromkeys(rule_method(m) for m in methods))
        paths = list(dict.fromkeys(rule_path(p) for p in paths))
    except ValueError as exc:
        raise AllowRefused(str(exc)) from None
    wanted = [(m, host, p) for m in methods or ["*"]
              for p in paths or ["*"]]
    held = {rule[:3]: rule.action for rule in policy.rules}
    if all(held.get(key) == "allow" for key in wanted):
        return None
    doc = json.loads(json.dumps(doc))
    tables = [table for table in doc.get("rules") or []
              if _key(table) not in wanted]
    tables += [{"method": m, "host": h, "path": p, "action": "allow"}
               for m, h, p in wanted]
    doc["rules"] = tables
    return doc


def _key(table):
    """A rule table's method, host and path, as the loader reads them;
    None for one it would refuse, which is left for it to refuse."""
    try:
        return parse_rule(table)[:3]
    except ValueError:
        return None


def dumps(doc):
    return json.dumps(doc, indent=2) + "\n"
