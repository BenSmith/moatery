"""An inspector's record, grouped by request, as a draft of rules for a
person to edit; the rules an edited draft spells; and what they would
change. moathut's `rules` is one program built on it.

The draft's notes name the calling program's commands, from its
Wording.

Every line's action and its `decided by` come from the policy, by the
inspector's own `decide` and `sole`, never from the record: what was done
then is the record's, and what would be done now is this.
"""

from collections import Counter, defaultdict
from typing import NamedTuple

from .inspect_document import (BLOCK_STATUS, host_matches, parse_rule,
                               path_readings)
from .inspect_policy import readings
from .rule_writes import kept_keys

# How many of one host's groups under one rule a whole draft shows; the
# rest fold into one `#` line, which writes nothing. A draft narrowed to
# a host shows every line.
FOLD = 20

# What follows `n` on a line whose group has overrides.
_OVERRIDE = "override="

# What a draft's host line, whose requests no one rule decides, shows as
# its action.
PER_REQUEST = "?"

_HEADER = ("action", "method", "host", "path", "n", "decided by")


class Wording(NamedTuple):
    """The calling program's commands, as a draft's notes and refusals
    name them."""

    # Edits the whole policy, for a rule no request in the record needs.
    edit_policy: str
    # Writes one rule from the command line, for a line the draft cannot.
    write_rule: str
    # Writes a rule keyed with a credential.
    keyed_rule: str
    # The draft for one host, which shows every line.
    one_host: str


def line_overrides(doc):
    """A record line's method overrides, as `decide` takes them: () where
    it has none, or holds anything but a list of names."""
    found = doc.get("method_override")
    if not isinstance(found, list) or not all(
            isinstance(m, str) and m for m in found):
        return ()
    return tuple(found)


class Group(NamedTuple):
    """The record's lines for one method, host, path and set of method
    overrides; a line with a host alone (a splice, a close, a bump) has
    method and path None. `forwarded` is how many of the `n` were read on
    port 80, where a splice rule's requests are read and allowed."""

    method: str | None
    host: str
    path: str | None
    n: int
    forwarded: int = 0
    overrides: tuple = ()

    @property
    def fields(self):
        return (self.method or "-", self.host, self.path or "-")

    @property
    def literal(self):
        return literal(self.method, self.host, self.path)


# What a draft's line ends with where the request holds a `*` or `-` a
# rule reads as any.
LITERAL = "literal"


def literal(method, host, path):
    """Whether a request's method, host or path holds a `*` or `-` the
    workload sent where a rule spelt with the same words reads it as
    any: a method `*` or `-`, a host `-`, or a `*` in the path, such as
    `/admin/*`, which is a prefix in a rule. A host line has method and
    path None."""
    return (method in ("*", "-") or host == "-"
            or (path is not None and "*" in path))


def groups(docs):
    """The record's groups, sorted by host, then path, then method."""
    counts, forwarded = Counter(), Counter()
    for doc in docs:
        host = doc.get("host")
        if not isinstance(host, str) or not host:
            continue
        method, path = doc.get("method"), doc.get("path")
        if isinstance(method, str) and method and isinstance(path, str):
            key = (method, host, path, line_overrides(doc))
            forwarded[key] += doc.get("mode") == "forward"
        else:
            key = (None, host, None, ())
        counts[key] += 1
    return sorted((Group(*key[:3], n, forwarded[key], key[3])
                   for key, n in counts.items()),
                  key=lambda g: (g.host, g.path or "", g.method or "",
                                 g.overrides))


def word(action, status):
    """An action as a draft spells it: `allow`, `splice`, `block` for a
    403, and a block's status for any other."""
    if action != "block":
        return action
    return "block" if status == BLOCK_STATUS else str(status)


def deciding(policy, group):
    """(the draft's action word, the deciding rules) for a group, as the
    policy decides it now."""
    if group.method is None:
        sole = policy.sole(group.host)
        if sole is None:
            return PER_REQUEST, ()
        return word(sole.action, sole.status), (sole,)
    d = policy.decide(group.method, group.host, group.path,
                      group.overrides)
    return word(d.action, d.status), (d.rule,) + (
        (d.rule_split,) if d.rule_split else ())


def decided(policy, group):
    """(the draft's action word, the deciding rules' names) for a group,
    as the policy decides it now."""
    action, rules = deciding(policy, group)
    return action, tuple(rule.name for rule in rules)


def _by(group, rules):
    """The `decided by` column: each deciding rule but the group's own
    line, and each one's credential."""
    return " ".join(
        " ".join(([] if _own(group, rule.name) else [rule.name])
                 + ([f"credential={rule.credential}"] if rule.credential
                    else []))
        for rule in rules).strip()


def _own(group, name):
    """Whether a rule's name is the group's own line."""
    return not group.literal and name == " ".join(
        "*" if f == "-" else f for f in group.fields)


def draft(policy, all_groups, narrow=None, *, wording):
    """The draft's text, and its lines as ((action, method, host, path)
    words, overrides), which a line left alone repeats. `narrow` is a
    host or pattern the draft is limited to; `wording` names the
    commands its notes point to."""
    shown = [g for g in all_groups
             if narrow is None or host_matches(narrow, g.host)]
    rows, folded, original = [], defaultdict(list), set()
    by_rule = defaultdict(list)
    for g in shown:
        action, names = decided(policy, g)
        by_rule[(g.host, names[:1])].append((g, action, names))
    keep = set()
    fold = FOLD if narrow is None else None
    for (host, names), members in by_rule.items():
        members = sorted(members, key=lambda m: -m[0].n)
        keep.update(m[0] for m in members[:fold])
        if fold is not None and len(members) > fold:
            folded[host].append(
                f"# {len(members) - FOLD} more under "
                f"{names[0] if names else 'their own requests'}")
    any_folded = bool(folded)
    for g in shown:
        if g not in keep:
            continue
        action, rules = deciding(policy, g)
        by = _by(g, rules) if rules else "each request"
        if g.overrides:
            by = f"{_OVERRIDE}{','.join(g.overrides)}  {by}".rstrip()
        if g.literal:
            # A comment: its words would write a wider rule than it shows.
            rows.append(((f"# {action}", *g.fields), g.n,
                         f"{by}  {LITERAL}".lstrip()))
            continue
        rows.append(((action, *g.fields), g.n, by))
        original.add(((action, *g.fields), g.overrides))
    # The header's `# ` is the action column's, so a line's words sit
    # under their headings.
    heads = ("# " + _HEADER[0],) + _HEADER[1:4]
    widths = [max([len(heads[i])] + [len(r[0][i]) for r in rows])
              for i in range(4)]
    nwidth = max([1] + [len(str(r[1])) for r in rows])
    lines = ["  ".join(h.ljust(w) for h, w in zip(heads, widths))
             + f"  {'n':>{nwidth}}  {_HEADER[5]}"]
    last_host = None
    for words, n, by in rows:
        host = words[2]
        if last_host is not None and host != last_host:
            lines += folded.pop(last_host, [])
        last_host = host
        lines.append(("  ".join(f.ljust(w) for f, w in zip(words, widths))
                      + f"  {n:>{nwidth}}  {by}").rstrip())
    if last_host is not None:
        lines += folded.pop(last_host, [])
    for rest in folded.values():
        lines += rest
    lines.append("#")
    lines.append("# Change a line's action, or widen its host (to *.SUFFIX)")
    lines.append("# or path (to a PREFIX/*) or any of the three (to *), and")
    lines.append("# it is written as a rule. A line left alone or deleted")
    lines.append("# writes nothing. An action is allow, block (a 403), a")
    lines.append("# block's status (202), or splice; - is *.")
    lines.append("# A rule written here is keyless: a credential is given")
    lines.append(f"# with {wording.keyed_rule}.")
    if any(g.overrides for g in shown if g in keep):
        lines.append("# A line with override= is decided with those methods")
        lines.append("# too, but writes a rule for the method as sent alone.")
    if any_folded:
        lines.append("# A `# N more` line writes nothing; the draft for")
        lines.append(f"# one host, {wording.one_host}, shows every line.")
    if any(g.literal for g in shown if g in keep):
        lines.append(f"# A line ending {LITERAL} holds a * or - the workload")
        lines.append("# sent, which a rule reads as any, so it writes")
        lines.append(f"# nothing: {wording.write_rule} writes a rule.")
    return "\n".join(lines) + "\n", original


def _rule_of(words, all_groups, wording):
    """The rule a changed line spells, as a table, or ValueError."""
    action, method, host, path = ("*" if w == "-" else w for w in words)
    table = {"method": method, "host": host, "path": path}
    if action.isdigit():
        table.update(action="block", status=int(action))
    else:
        table["action"] = action
    rule = parse_rule(table)
    if not any(_covers(rule, g) for g in all_groups):
        raise ValueError(
            f"{' '.join(words)}: rule {rule.name} matches no request in "
            f"the record; a rule for requests never seen is written with "
            f"{wording.edit_policy}")
    return rule


def _covers(rule, group):
    if group.method is None:
        return rule.whole_host and host_matches(rule.host, group.host)
    return any(rule.matches(group.method, group.host, reading, loose)
               for reading, loose in readings(group.path))


def written(doc, text, original, all_groups, *, wording):
    """The document with the rules the edited draft `text` spells, or
    None if it spells none; ValueError naming a line refused. `original`
    is the draft's own lines' words and overrides; `wording` is
    draft's."""
    rules, pairs = {}, []
    for number, line in enumerate(text.splitlines(), 1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        words = stripped.split()
        if len(words) < 4:
            raise ValueError(
                f"line {number}: {stripped!r} is not ACTION METHOD HOST "
                f"PATH")
        # A group with overrides shares its words with the group without.
        named = (tuple(words[5].removeprefix(_OVERRIDE).split(","))
                 if len(words) > 5 and words[5].startswith(_OVERRIDE)
                 else ())
        words = tuple(words[:4])
        if (words, named) in original:
            continue
        try:
            rule = _rule_of(words, all_groups, wording)
        except ValueError as exc:
            raise ValueError(f"line {number}: {exc}") from None
        made = [rule]
        split = path_readings(rule.path)[-1]
        if split != rule.path:
            made.append(rule._replace(path=split))
        pairs.append([r[:3] for r in made])
        for r in made:
            held = rules.get(r[:3])
            if held is not None and held[1:] != (r.action, r.status):
                raise ValueError(
                    f"line {number}: rule {r.name} is written {held[0]} "
                    f"and {word(r.action, r.status)}; one method, host "
                    f"and path is one rule")
            rules[r[:3]] = (word(r.action, r.status), r.action, r.status)
    if not rules:
        return None
    doc = dict(doc)
    tables, keys, keyed = [], {}, set()
    for table in doc.get("rules") or []:
        try:
            rule = parse_rule(table)
        except ValueError:
            tables.append(table)
            continue
        if rule[:3] not in rules:
            tables.append(table)
        elif rule.action == "allow" and rule.credential:
            keys[rule.host] = rule.credential
            keyed.add(rule[:3])
    kept = kept_keys(pairs, keyed)
    for (method, host, path), (_w, action, status) in rules.items():
        table = {"method": method, "host": host, "path": path,
                 "action": action}
        if action == "block" and status != BLOCK_STATUS:
            table["status"] = status
        if action == "allow" and (method, host, path) in kept:
            table["credential"] = keys[host]
        tables.append(table)
    doc["rules"] = tables
    return doc


def outcome(policy, group, forwarded=False):
    """What happens to a group's requests: `allowed`, `allowed with ID`
    where the broker keys them, `blocked STATUS`, `spliced`, or, for a
    host line no one rule decides, `per request`. `forwarded` asks of
    its requests read on port 80, which a splice rule allows. An allowed
    request's status is the origin's, which no replay can know."""
    if group.method is None:
        sole = policy.sole(group.host)
        if sole is None:
            return "per request"
        if sole.action == "splice":
            return "spliced"
        if sole.action != "allow":
            return f"blocked {sole.status}"
        return _allowed(sole.credential)
    d = policy.decide(group.method, group.host, group.path,
                      group.overrides)
    if d.blocked:
        return f"blocked {d.status}"
    if d.action == "splice" and not forwarded:
        return "spliced"
    return _allowed(d.rule.credential)


def _allowed(credential):
    return f"allowed with {credential}" if credential else "allowed"


def replay(before, after, all_groups):
    """(n, method, where, before, after) for each group whose outcome
    the new policy changes, the most frequent first. A group's lines
    read on port 80 are replayed apart, `where` beginning `http://`."""
    changed = []
    for g in all_groups:
        for n, forwarded in ((g.n - g.forwarded, False),
                             (g.forwarded, True)):
            if not n:
                continue
            was = outcome(before, g, forwarded)
            now = outcome(after, g, forwarded)
            if was != now:
                where = ("http://" if forwarded else "") + g.host + (
                    g.path or "")
                method = (g.method or "-") + (
                    f" override={','.join(g.overrides)}" if g.overrides
                    else "")
                changed.append((n, method, where, was, now))
    return sorted(changed, key=lambda c: (-c[0], c[2], c[1]))


def said(changes, width=48):
    """The replay as lines."""
    if not changes:
        return ["no request in the record would be decided differently"]
    nwidth = max(len(str(c[0])) for c in changes)
    mwidth = max(len(c[1]) for c in changes)
    lines = []
    for n, method, where, was, now in changes:
        if len(where) > width:
            where = where[:width - 3] + "..."
        lines.append(f"{n:>{nwidth}}  {method:<{mwidth}}  {where:<{width}}"
                     f"  {was} -> {now}")
    return lines
