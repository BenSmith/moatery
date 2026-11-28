"""What a hut's policy and request filters do with one host, and with one
request to it, decided by the inspector's own parser and Policy methods."""

from moatery.http_framing import RequestUnreadable
from moatery.http_request import parse_request
from moatery.http_target import SCHEME_HTTP, SCHEME_HTTPS
from moatery.inspect_document import (host_matches, loosen_path,
                                      method_readings)
from moatery.inspect_policy import readings
from moatery.request_filter import FILTER_BODY_MAX


def _action(rule):
    """A rule's action as `moathut rules` shows it: a block with its
    status, and a keyed allow with its credential."""
    if rule.action == "block":
        return f"block {rule.status}"
    if rule.credential:
        return f"{rule.action} credential={rule.credential}"
    return rule.action


def _table(rules, decides=None):
    """One line per rule, its name and its action, the one that decides
    marked."""
    width = max(len(rule.name) for rule in rules)
    return [f"                {rule.name:<{width}}  {_action(rule)}"
            + ("  <- decides" if rule == decides else "")
            for rule in rules]


def _verdict(decision):
    if decision.blocked:
        return f"blocked, {decision.status}: {decision.reason}"
    if decision.keyed:
        return f"allowed, keyed with {decision.credential}"
    if decision.credential:
        return (f"allowed, keyless: through the broker without "
                f"{decision.credential}")
    return "allowed"


def _hello(policy, host, sole):
    """How a ClientHello for the name is decided, as lines."""
    if sole is None:
        return ["  tls         terminated, its requests decided one by one"
                + ("" if policy.may_allow(host)
                   else "; none could be allowed, so its origin is never "
                        "dialled")]
    by = "default" if sole.default else f"rule {sole.name}"
    if sole.action == "splice":
        return [f"  tls         spliced, by {by}",
                "              over https it is checked by name alone, and "
                "a ClientHello carrying ECH",
                "              (a browser's GREASE included) is refused; "
                "over http its requests are read"]
    if sole.action == "block":
        if policy.tls == "splice":
            return [f"  tls         closed after its ClientHello, by {by}"]
        return [f"  tls         every request blocked, {sole.status}, by "
                f"{by}: answered through a handshake, its origin never "
                "dialled"]
    return [f"  tls         terminated, every request allowed by {by}"
            + (f", keyed with {sole.credential}" if sole.credential
               else "")]


# What explain says of the GET a HEAD reads as, when a HEAD rule decides
# it alone, and when the HEAD rule is the less specific.
GET_NOT_CONSULTED = "GET not consulted: decided by its own HEAD rule"
HEAD_OUTRANKED = "HEAD rule outranked by GET rule"


def _judge(policy, host, method, path, scheme, overrides=()):
    """(the parsed request or None, its decision or None, the verdict) for
    one request on one plane, in the order the inspector asks. Each
    override is sent as an X-HTTP-Method-Override header."""
    head = (f"{method} {path} HTTP/1.1\r\nHost: {host}\r\n"
            + "".join(f"X-HTTP-Method-Override: {m}\r\n" for m in overrides)
            + "\r\n").encode()
    try:
        req = parse_request(head, scheme)
    except RequestUnreadable as exc:
        return None, None, f"refused, 400: {exc}"
    decision = policy.decide(req.method, req.host, req.path, req.overrides)
    verdict = _verdict(decision)
    run = policy.request_filters.filter_for(req.host)
    if not decision.blocked and run is not None:
        verdict += (f", then a body goes through {run}, which may refuse "
                    "or rewrite it")
    return req, decision, verdict


def report(policy, host, method=None, path=None, *, overrides=(),
           credential_error=None):
    """The report's lines. `host` is a normalised name; a request is
    judged when `method`, `path` or `overrides` is given, GET and /
    standing in for the one not. `overrides` are the methods its
    override headers name. `credential_error` says why the credential
    the host is brokered with cannot be read, if it cannot."""
    matching = sorted((r for r in policy.rules if host_matches(r.host, host)),
                      key=lambda r: r.rank, reverse=True)
    internal = host in policy.internal_expected
    sole = policy.sole(host)
    lines = [host]
    if matching:
        lines.append(f"  rules       {len(matching)} match"
                     f"{'es' if len(matching) == 1 else ''} it, most "
                     "specific first, then default:")
    else:
        lines.append("  rules       none match it, so default decides:")
    lines += _table(matching + [policy.default])
    lines.append("  listed      " + (
        "yes" if policy.listed(host)
        else "no: no rule names it, so the responder counts it unlisted"))
    lines += _hello(policy, host, sole)
    spliced = sole is not None and sole.action == "splice"
    readable = not spliced and policy.tls == "inspect"
    credential = policy.credential_for(host)
    if not credential:
        lines.append("  credential  none")
    elif credential_error:
        lines.append(f"  credential  {credential}, which the broker "
                     f"cannot attach: {credential_error}")
    else:
        lines.append(f"  credential  {credential}, which the broker "
                     "attaches to a request a rule naming it decides;")
        lines.append(f"              every other request to {host} goes "
                     "through the broker without it")
    run = policy.request_filters.filter_for(host)
    if run is None:
        lines.append("  filter      none")
    else:
        lines.append(f"  filter      {run}, on each request with a body a "
                     "rule allows"
                     + ("" if readable else " over http; https is spliced"))
        lines.append(f"              a body over {FILTER_BODY_MAX >> 20} "
                     "MiB, a Content-Encoding or an Upgrade is "
                     "refused unread")
    lines.append("  internal    " + (
        "in internal_expected: in private space, only at the addresses "
        "pinned at load" if internal
        else "none: never dialled at an address in private space"))
    if method is not None or path is not None or overrides:
        lines += _request(policy, host, method or "GET", path or "/",
                          None if readable else sole, overrides)
    return lines


def _readings(policy, req):
    """(method reading, path label, matching rules, note) for each pair
    of readings decide asks about that is worth a table: every method
    reading's, every encoded slash's, and a loose one where its rules
    differ from those of the reading it loosens. The GET a HEAD reads as
    carries a note where a HEAD rule decides the HEAD, and no rules
    where that rule decides it alone."""
    named = (req.method,) + req.overrides
    shown, exact = [], {}
    for reading, loose in readings(req.path):
        by = policy.deciding_methods(req.method, req.host, reading, loose,
                                     req.overrides)
        for method in method_readings(req.method, req.overrides):
            matching = policy.matching(method, req.host, reading, loose)
            note = None
            if method == "GET" and method not in named:
                if method not in by:
                    matching, note = None, GET_NOT_CONSULTED
                elif by["HEAD"].method == "HEAD" and not by["HEAD"].default:
                    note = HEAD_OUTRANKED
            if not loose:
                exact[(method, loosen_path(reading))] = (matching, note)
                shown.append((method, reading, matching, note))
            elif (matching, note) != exact[(method, reading)]:
                shown.append((method, f"loosely {reading}", matching, note))
    return shown


def _request(policy, host, method, path, unread, overrides=()):
    """The lines for one request: each reading's matching rules, the one
    deciding marked, and what happens to it on each plane that reads
    it. `unread` is the rule that decides its https connections by name
    alone, where one does."""
    readable = unread is None
    req, decision, verdict = _judge(policy, host, method, path,
                                    SCHEME_HTTPS if readable
                                    else SCHEME_HTTP, overrides)
    said = f"{method} {path}"
    if req is None:
        return [f"  request     {said}: {verdict}"]
    if req.overrides:
        said += " overriding as " + ", ".join(req.overrides)
    shown = _readings(policy, req)
    labels = list(dict.fromkeys(label for _m, label, _r, _n in shown))
    methods = {m for m, _l, _r, _n in shown}
    if labels != [path]:
        said += " (matched " + " and ".join(
            label.replace("loosely ", "loosely as ") if label.startswith(
                "loosely ") else f"as {label}"
            for label in labels) + ")"
    lines = [f"  request     {said}"]
    for m, label, matching, note in shown:
        if len(shown) > 1:
            lines.append(f"              {m} {label}:" if len(methods) > 1
                         else f"              {label}:")
        if note:
            lines.append(f"                {note}")
        if matching:
            lines += _table(matching, matching[0])
    if readable:
        lines.append(f"              {verdict}")
        return lines
    if unread.action == "splice":
        lines.append("              over https: not read, the connection "
                     "is spliced")
    else:
        lines.append("              over https: not read, the connection "
                     "is closed after its ClientHello")
    lines.append(f"              over http: {verdict}")
    return lines


def _rule(rule):
    return {"name": rule.name, "method": rule.method, "host": rule.host,
            "path": rule.path, "action": rule.action, "status": rule.status,
            "credential": rule.credential, "default": rule.default}


def _decision(decision):
    return {"action": decision.action, "status": decision.status,
            "reason": decision.reason, "rule": decision.rule.name,
            "rule_split": decision.rule_split and decision.rule_split.name,
            "credential": decision.credential, "keyed": decision.keyed}


def _tls(policy, sole):
    """How a ClientHello for the name is decided, as `_hello` says it:
    what becomes of the connection, and the rule deciding every request
    to the name, if one does."""
    if sole is None:
        connection = "terminated"
    elif sole.action == "splice":
        connection = "spliced"
    elif sole.action == "block" and policy.tls == "splice":
        connection = "closed"
    else:
        connection = "terminated"
    return {"connection": connection,
            "by": None if sole is None else sole.name}


# The notes `_readings` gives, as the document names them.
_NOTES = {GET_NOT_CONSULTED: "get_not_consulted",
          HEAD_OUTRANKED: "head_outranked"}


def _request_document(policy, host, method, path, unread, overrides):
    readable = unread is None
    req, decision, verdict = _judge(policy, host, method, path,
                                    SCHEME_HTTPS if readable
                                    else SCHEME_HTTP, overrides)
    doc = {"method": method, "path": path,
           "overrides": list(req.overrides if req else overrides),
           "refused": None if req else verdict.split(": ", 1)[1],
           "readings": [], "decision": None}
    if req is None:
        return doc
    for m, label, matching, note in _readings(policy, req):
        loose = label.startswith("loosely ")
        doc["readings"].append({
            "method": m, "path": label.removeprefix("loosely "),
            "loose": loose, "note": _NOTES.get(note),
            "rules": [r.name for r in matching or ()],
            "decides": matching[0].name if matching else None})
    doc["decision"] = _decision(decision)
    return doc


def document(policy, host, method=None, path=None, *, overrides=(),
             credential_error=None):
    """What `report` says, as a JSON object: the same Policy methods
    asked, so the two agree."""
    matching = sorted((r for r in policy.rules if host_matches(r.host, host)),
                      key=lambda r: r.rank, reverse=True)
    sole = policy.sole(host)
    spliced = sole is not None and sole.action == "splice"
    readable = not spliced and policy.tls == "inspect"
    credential = policy.credential_for(host)
    run = policy.request_filters.filter_for(host)
    doc = {
        "host": host,
        "rules": [_rule(r) for r in matching + [policy.default]],
        "listed": policy.listed(host),
        "reads_https": readable,
        "may_allow": policy.may_allow(host),
        "tls": _tls(policy, sole),
        "credential": {"id": credential, "error": credential_error}
        if credential else None,
        "filter": None if run is None else {"run": run},
        "internal_expected": [p for p in policy.internal_expected
                              if p == host],
        "request": None}
    if method is not None or path is not None or overrides:
        doc["request"] = _request_document(
            policy, host, method or "GET", path or "/",
            None if readable else sole, tuple(overrides))
    return doc
