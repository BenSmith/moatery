"""What a hut's policy and request filters do with one host, and with one
request to it, decided by the inspector's own parser and Policy methods."""

from moatery.http_framing import RequestUnreadable
from moatery.http_request import parse_request
from moatery.http_target import SCHEME_HTTP, SCHEME_HTTPS
from moatery.inspect_document import (host_matches, hostname_match,
                                      loosen_path)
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


def _judge(policy, host, method, path, scheme):
    """(the parsed request or None, its decision or None, the verdict) for
    one request on one plane, in the order the inspector asks."""
    head = f"{method} {path} HTTP/1.1\r\nHost: {host}\r\n\r\n".encode()
    try:
        req = parse_request(head, scheme)
    except RequestUnreadable as exc:
        return None, None, f"refused, 400: {exc}"
    decision = policy.decide(req.method, req.host, req.path)
    verdict = _verdict(decision)
    run = policy.request_filters.filter_for(req.host)
    if not decision.blocked and run is not None:
        verdict += (f", then a body goes through {run}, which may refuse "
                    "or rewrite it")
    return req, decision, verdict


def report(policy, host, method=None, path=None, *, credential_error=None):
    """The report's lines. `host` is a normalised name; a request is
    judged when `method` or `path` is given, GET and / standing in for
    the one not. `credential_error` says why the credential the host is
    brokered with cannot be read, if it cannot."""
    matching = sorted((r for r in policy.rules if host_matches(r.host, host)),
                      key=lambda r: r.rank, reverse=True)
    internal = [p for p in policy.internal_expected
                if hostname_match(host, (p,))]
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
    if internal:
        lines.append(f"  internal    expected in private space, by: "
                     f"{', '.join(internal)}")
    if method is not None or path is not None:
        lines += _request(policy, host, method or "GET", path or "/",
                          None if readable else sole)
    return lines


def _readings(policy, req):
    """(label, matching rules) for each reading decide asks about that
    is worth a table: every encoded slash's, and a loose one where its
    rules differ from those of the reading it loosens."""
    shown, exact = [], {}
    for reading, loose in readings(req.path):
        matching = policy.matching(req.method, req.host, reading, loose)
        if not loose:
            exact[loosen_path(reading)] = matching
            shown.append((reading, matching))
        elif matching != exact[reading]:
            shown.append((f"loosely {reading}", matching))
    return shown


def _request(policy, host, method, path, unread):
    """The lines for one request: each reading's matching rules, the one
    deciding marked, and what happens to it on each plane that reads
    it. `unread` is the rule that decides its https connections by name
    alone, where one does."""
    readable = unread is None
    req, decision, verdict = _judge(policy, host, method, path,
                                    SCHEME_HTTPS if readable
                                    else SCHEME_HTTP)
    said = f"{method} {path}"
    if req is None:
        return [f"  request     {said}: {verdict}"]
    shown = _readings(policy, req)
    if [label for label, _m in shown] != [path]:
        said += " (matched " + " and ".join(
            label.replace("loosely ", "loosely as ") if label.startswith(
                "loosely ") else f"as {label}"
            for label, _m in shown) + ")"
    lines = [f"  request     {said}"]
    for label, matching in shown:
        if len(shown) > 1:
            lines.append(f"              {label}:")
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
