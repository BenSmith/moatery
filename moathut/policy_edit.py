"""moathut rule allow, block, splice and rm, review, network-policy and
request-filters: a hut's policy changed, checked and applied."""

import contextlib
import json
import os
import shlex
import subprocess
import time
from typing import NamedTuple

from moatery.inspect_document import INSPECT_DIGEST_KEY, inspect_policy_digest
from moatery.inspect_document import host_matches, rule_host
from moatery.inspect_policy import load_policy, policy_from_document
from moatery.request_filter import (REQUEST_FILTERS_DIGEST_KEY,
                                    load_request_filters)
from moatery.rule_draft import draft as draft_rules
from moatery.rule_draft import groups as record_groups
from moatery.rule_draft import replay, said
from moatery.rule_draft import written as drafted_rules
from moatery.rule_writes import RuleRefused, host_name
from moatery.rule_writes import allow as allow_rules
from moatery.rule_writes import block as block_rules
from moatery.rule_writes import remove as remove_rules
from moatery.rule_writes import splice as splice_rules

from . import record
from .huts import (HutError, broker_for, checked_filters, clear_broker,
                   hut_named, hut_writable, inspected_hut, listeners, locked,
                   policy_at, private_new, reset_broker, unit_state,
                   warn_stderr, write_units)
from .process import CommandFailed, run
from .rule_wording import edit_policy as edit_policy_command
from .rule_wording import remove_rule as remove_rule_command
from .rule_wording import wording
from .units import render


def allow(name, host, *, methods, paths, credential=None, internal=False,
          dirs, runner=run, pause=time.sleep):
    """Widen the hut's policy for HOST and apply it, keyed with
    `credential` if given, and with HOST in `internal_expected` if
    `internal`. None if the policy allows it already."""
    with locked(hut_named(name, dirs)):
        hut, settings = inspected_hut(name, dirs)
        policy = policy_at(hut.policy)
        before = json.loads(hut.policy.read_text())
        try:
            host = host_name(host, edit_policy=edit_policy_command(name))
            doc = allow_rules(before, policy, host, methods, paths,
                              credential, internal,
                              edit_policy=edit_policy_command(name))
        except RuleRefused as exc:
            raise HutError(f"rule allow: {exc}") from None
        if doc is None:
            return None
        applied = _put(hut, settings, doc, dirs, runner, pause)
    held = before.get("rules") or []
    if credential is None and any("credential" not in table
                                  for table in doc["rules"]
                                  if table not in held):
        applied = applied._replace(
            keyless=policy_from_document(doc).credential_for(host))
    if internal and applied.running:
        applied = applied._replace(pinned=_pinned(hut, host))
    return applied


def _pinned(hut, host):
    """The addresses the running inspector pinned HOST to, from its
    status file, or None if that does not say."""
    try:
        lists = json.loads(hut.status.read_text())["lists"]
        return tuple(lists["internal_addresses"][host])
    except (OSError, ValueError, KeyError, TypeError):
        return None


def block(name, host, *, methods, paths, status=None, dirs, runner=run,
          pause=time.sleep):
    """Narrow the hut's policy for HOST, a name or a pattern, and apply
    it. None if the policy blocks it so already."""
    with locked(hut_named(name, dirs)):
        hut, settings = inspected_hut(name, dirs)
        policy = policy_at(hut.policy)
        try:
            doc = block_rules(json.loads(hut.policy.read_text()),
                              policy, host, methods, paths, status)
        except RuleRefused as exc:
            raise HutError(f"rule block: {exc}") from None
        if doc is None:
            return None
        return _put(hut, settings, doc, dirs, runner, pause)


def splice(name, host, *, internal=False, replace=False, dirs,
           runner=run, pause=time.sleep):
    """Splice HOST, a name or a pattern, in the hut's policy, with HOST
    in `internal_expected` if `internal`, and apply it. None if it is
    spliced so already. A rule of every method and path of HOST itself,
    whose requests a splice would leave unread, is replaced only with
    `replace`, and named in `replaced`."""
    with locked(hut_named(name, dirs)):
        hut, settings = inspected_hut(name, dirs)
        policy = policy_at(hut.policy)
        try:
            doc = splice_rules(json.loads(hut.policy.read_text()), policy,
                               host, internal,
                               edit_policy=edit_policy_command(name),
                               remove_rule=remove_rule_command(name))
        except RuleRefused as exc:
            raise HutError(f"rule splice: {exc}") from None
        if doc is None:
            return None
        replaced = next((_rule_line(rule) for rule in policy.rules
                         if rule[:3] == ("*", rule_host(host), "*")
                         and rule.action != "splice"), None)
        if replaced and not replace:
            raise HutError(f"rule splice: {rule_host(host)} has the rule "
                           f"{replaced}, which a splice replaces, leaving "
                           f"its requests unread; --replace replaces it")
        applied = _put(hut, settings, doc, dirs, runner, pause)
        applied = applied._replace(replaced=replaced)
    if internal and applied.running:
        applied = applied._replace(pinned=_pinned(hut, rule_host(host)))
    return applied


def rm(name, host, *, methods, paths, internal=False, dirs, runner=run,
       pause=time.sleep):
    """Remove the hut's rules for HOST of each method and path, and with
    `internal` HOST from `internal_expected`, and apply it; the names of
    the rules removed are in `removed`, and whether HOST left
    `internal_expected` in `delisted`."""
    with locked(hut_named(name, dirs)):
        hut, settings = inspected_hut(name, dirs)
        try:
            doc, removed, delisted = remove_rules(
                json.loads(hut.policy.read_text()), policy_at(hut.policy),
                host, methods, paths, internal)
        except RuleRefused as exc:
            raise HutError(f"rule rm: {exc}") from None
        applied = _put(hut, settings, doc, dirs, runner, pause)
    return applied._replace(removed=tuple(removed), delisted=delisted)


def _rule_line(rule):
    """A rule as a policy draft writes it: a block with its status, an
    allow with its credential."""
    action = (f"block {rule.status}" if rule.action == "block"
              else f"allow credential={rule.credential}" if rule.credential
              else rule.action)
    return f"{rule.name} {action}"


def _dumps(doc):
    return json.dumps(doc, indent=2) + "\n"


def _put(hut, settings, doc, dirs, runner, pause):
    """DOC checked, staged and applied as the policy of a hut held."""
    staged, broker = _checked(hut, _dumps(doc), dirs)
    try:
        return _apply_policy(hut, settings, staged, broker, runner, pause)
    finally:
        staged.unlink(missing_ok=True)


def edit_policy(name, *, dirs, environ, isatty, runner=run,
                edit=subprocess.run, ask=input, pause=time.sleep):
    """Open a copy of the hut's policy in the user's editor, and apply it
    once it loads. A copy that does not is opened again, if there is a
    terminal to ask on. None if it came back unchanged."""
    hut, _settings = inspected_hut(name, dirs)
    before = _as_it_is(hut)
    checked = _edited(hut.config / ".policy.json.edit", before[0],
                      "the policy", lambda text: _checked(hut, text, dirs),
                      environ=environ, isatty=isatty, edit=edit, ask=ask)
    if checked is None:
        return None
    staged, broker = checked
    with _unchanged(name, dirs, before, staged) as (hut, settings):
        return _apply_policy(hut, settings, staged, broker, runner, pause)


def _as_it_is(hut):
    """The hut's policy and its request filters (None without), which its
    inspector reloads together, as they are on disk."""
    return (hut.policy.read_text(),
            hut.request_filters.read_text()
            if hut.request_filters.exists() else None)


@contextlib.contextmanager
def _unchanged(name, dirs, before, staged):
    """The hut, held, and its settings, as they are now, if its policy
    and request filters are still BEFORE, what a draft was made from
    and checked beside; refused if not, since a change while the editor
    was open would be lost under the draft, or not load beside it.
    STAGED, the draft checked, is gone after, moved into place or not."""
    try:
        with locked(hut_named(name, dirs)):
            hut, settings = inspected_hut(name, dirs)
            now = _as_it_is(hut)
            if now != before:
                what = ("policy" if now[0] != before[0]
                        else "request filters")
                raise HutError(
                    f"the {what} changed while the draft was open, by an "
                    "allow or another edit; nothing was written, so run "
                    "it again to start from the hut as it is")
            yield hut, settings
    finally:
        staged.unlink(missing_ok=True)


def review(name, narrow=None, *, since=None, dirs, environ, isatty,
          runner=run, edit=subprocess.run, ask=input, pause=time.sleep,
          write=print, now=time.time):
    """Open the hut's record, grouped by method, host and path, as a
    draft of rules; write the rules the edited draft spells, once they
    load, are replayed over the record and the user says yes. None if
    nothing was applied. `since`, a window such as `7d`, limits the
    record to its last lines, the replay included."""
    hut, _settings = inspected_hut(name, dirs)
    # Its question is asked at a terminal, and only there.
    if not isatty:
        raise HutError("review needs a terminal, to ask before it applies; "
                       "moathut network-policy edits the policy without "
                       "one")
    if narrow is not None:
        try:
            narrow = rule_host(narrow)
        except ValueError as exc:
            raise HutError(f"review: {exc}") from None
    start = None
    if since is not None:
        try:
            start = now() - record.window(since)
        except ValueError as exc:
            raise HutError(f"review: --since {exc}") from None
    before = _as_it_is(hut)
    try:
        doc = json.loads(before[0])
        policy = policy_from_document(doc)
    except ValueError as exc:
        raise HutError(f"policy: {exc}") from None
    docs = (doc for path in record.records(hut.record)
            for doc in record.lines(path))
    if start is not None:
        docs = record.since(docs, start)
    grouped = record_groups(docs)
    shown = grouped if narrow is None else [
        g for g in grouped if host_matches(narrow, g.host)]
    if not shown:
        write(f"hut {name}: its record holds no request"
              + ("" if narrow is None else f" to {narrow}")
              + ("" if since is None else f" in the last {since}"))
        return None
    text, drafted = draft_rules(policy, grouped, narrow, wording=wording(name))

    def check(edited):
        try:
            new = drafted_rules(doc, edited, drafted, grouped,
                                wording=wording(name))
        except ValueError as exc:
            raise HutError(f"review: {exc}") from None
        if new is None:
            return None
        return _checked(hut, _dumps(new), dirs)
    checked = _edited(hut.config / ".review.edit", text, "the policy",
                      check, environ=environ, isatty=isatty, edit=edit,
                      ask=ask)
    if checked is None:
        return None
    staged, broker = checked
    try:
        try:
            after = load_policy(staged)
        except (OSError, ValueError) as exc:
            raise HutError(f"policy: {exc}") from None
        for line in said(replay(policy, after, grouped)):
            write(line)
        if _answer(ask, "apply? [y/N] ") not in ("y", "yes"):
            return None
        with _unchanged(name, dirs, before, staged) as (hut, settings):
            return _apply_policy(hut, settings, staged, broker, runner,
                                 pause)
    finally:
        # Applied, it has been moved into place; otherwise it goes, an
        # interrupt at the question included.
        staged.unlink(missing_ok=True)


# What `request-filters` opens for a hut that has none.
_NO_FILTERS = '{"filters": []}\n'


def edit_request_filters(name, *, dirs, environ, isatty, runner=run,
                         edit=subprocess.run, ask=input, pause=time.sleep):
    """Open a copy of the hut's request filters in the user's editor, and
    apply it once it loads beside the hut's policy, as edit_policy does.
    A hut without them starts from a document with none. None if it came
    back unchanged."""
    hut, _settings = inspected_hut(name, dirs)
    before = _as_it_is(hut)

    def check(text):
        return checked_filters(text, policy_at(hut.policy),
                               hut_writable(dirs), hut.config)
    staged = _edited(hut.config / ".request-filters.json.edit",
                     _NO_FILTERS if before[1] is None else before[1],
                     "the request filters", check, environ=environ,
                     isatty=isatty, edit=edit, ask=ask)
    if staged is None:
        return None
    with _unchanged(name, dirs, before, staged) as (hut, settings):
        return _apply_filters(hut, settings, staged, dirs, runner, pause)


def _edited(named, original, what, check, *, environ, isatty, edit, ask):
    """What CHECK gives the text the user's editor leaves in a copy of
    ORIGINAL, named after NAMED, opened again while CHECK refuses it and
    there is a terminal to ask on; None if it came back unchanged."""
    editor = shlex.split(environ.get("VISUAL") or environ.get("EDITOR")
                         or "vi")
    draft = private_new(named.parent, named.name, original)
    try:
        while True:
            try:
                done = edit([*editor, str(draft)])
            except FileNotFoundError:
                raise HutError(f"no editor {editor[0]}: set VISUAL or "
                               f"EDITOR; {what} is unchanged") from None
            if done.returncode != 0:
                raise HutError(f"{editor[0]} exited {done.returncode}; "
                               f"{what} is unchanged")
            text = draft.read_text()
            if text == original:
                return None
            try:
                return check(text)
            except HutError as exc:
                if not isatty:
                    raise
                warn_stderr(str(exc))
                if _answer(ask, "edit it again? [Y/n] ") in ("n", "no"):
                    raise HutError(f"{what} is unchanged") from None
    finally:
        draft.unlink(missing_ok=True)


def _answer(ask, question):
    """The answer to a question, lowered; at the end of the input, no:
    nothing more is coming to say yes with, and a question asked again
    would get the same."""
    try:
        return ask(question).strip().lower()
    except EOFError:
        print()
        return "n"


def _checked(hut, text, dirs):
    """The text staged beside the policy, loaded as the inspector will
    load it, and the broker it gives the hut; or raise, staging
    nothing."""
    staged = private_new(hut.config, ".policy.json.new", text)
    try:
        try:
            policy = load_policy(staged)
        except (OSError, ValueError) as exc:
            raise HutError("policy: " + str(exc).replace(
                f"{staged}: ", "")) from None
        broker = broker_for(policy, dirs)
        # The inspector reloads the two together, and refuses a pair
        # that does not load.
        if hut.request_filters.exists():
            try:
                load_request_filters(hut.request_filters, policy)
            except (OSError, ValueError) as exc:
                raise HutError(
                    "policy: the hut's request filters would not load "
                    "beside it: " + str(exc).replace(
                        f"{hut.request_filters}: ", "")) from None
    except BaseException:
        staged.unlink(missing_ok=True)
        raise
    return staged, broker


# How long a reload has to show in the inspector's status file, which it
# rewrites as soon as it has read the policy.
_RELOAD_WAIT = 5.0
_RELOAD_POLL = 0.1


class Applied(NamedTuple):
    """What a new policy did to a hut. `restarted` is why its inspector
    was restarted rather than reloaded, or None; `moved`, whether the
    workload's unit changed while it ran, which it has from its next
    start. `keyless` is the credential of a brokered host an `allow`
    wrote rules without, which the broker sends without its key;
    `pinned`, the addresses in private space the inspector pinned the
    host a `rule allow --internal` named to; `replaced`, the rule a
    `splice --replace` took the place of; `removed`, the rules a
    `rule rm` removed, and whether it took the host out of
    `internal_expected`."""
    running: bool
    restarted: str | None = None
    moved: bool = False
    keyless: str | None = None
    pinned: tuple | None = None
    replaced: str | None = None
    removed: tuple = ()
    delisted: bool = False


def _apply_policy(hut, settings, staged, broker, runner, pause):
    """Put a checked policy in place, with the units its broker needs, and
    have the listeners read it if they are running: a reload, which cuts
    no connection, unless the inspector's unit or its `tls` changed."""
    units = render(hut, settings, broker)
    changed = {path for path, text in units.items()
               if not path.exists() or path.read_text() != text}
    gone = {path for path in hut.unit_files
            if path not in units and path.exists()}
    states = {unit: unit_state(unit, runner)
              for unit, _what, _effect in listeners(hut)}
    running = any(state in ("active", "activating")
                  for state in states.values())
    text = staged.read_text()
    restart = None
    if hut.inspect_file in changed:
        restart = "its broker is " + ("new" if broker else "gone")
    elif _tls(hut.policy) != _tls(staged):
        restart = '"tls" changed'
    if hut.broker_file in gone:
        runner(["systemctl", "--user", "stop", hut.broker_service],
               check=False)
        clear_broker(hut, runner)
    os.replace(staged, hut.policy)
    if changed or gone:
        write_units(hut, settings, broker, runner)
        runner(["systemctl", "--user", "daemon-reload"])
    if not running:
        return Applied(False)
    broker_failed = False
    if broker and hut.broker_file in changed:
        reset_broker(hut, runner)
        broker_failed = runner(
            ["systemctl", "--user", "start", hut.broker_service],
            check=False).returncode != 0
    # One activating reads the file when it has started.
    if states[hut.resolve_service] == "active":
        runner(["systemctl", "--user", "reload", hut.resolve_service],
               check=False)
    if restart is None and states[hut.inspect_service] == "active":
        runner(["systemctl", "--user", "reload", hut.inspect_service],
               check=False)
        if not _enforcing(hut, inspect_policy_digest(text), pause):
            restart = "it did not take the reload"
    if restart is not None:
        try:
            runner(["systemctl", "--user", "try-restart",
                    hut.inspect_service])
        except CommandFailed as exc:
            raise HutError(f"hut {hut.name}'s policy is replaced, but its "
                           f"inspector did not start again ({exc}); see "
                           f"journalctl --user -u {hut.inspect_service}"
                           ) from None
    if broker_failed:
        raise HutError(f"hut {hut.name}'s policy is replaced, but its broker "
                       "did not start, and requests with its credentials "
                       "are refused; see journalctl --user -u "
                       f"{hut.broker_service}")
    return Applied(True, restart,
                   hut.container_file in changed
                   and unit_state(hut.service, runner) == "active")


def _apply_filters(hut, settings, staged, dirs, runner, pause):
    """Put a checked filter document in place, and have the inspector
    read it if it is running: a reload, unless the hut had no filters,
    whose inspector was started without the flag that names them."""
    text = staged.read_text()
    state = unit_state(hut.inspect_service, runner)
    os.replace(staged, hut.request_filters)
    restart = None
    if not settings.filtered:
        settings = settings._replace(filtered=True)
        hut.settings.write_text(settings.to_json())
        write_units(hut, settings, broker_for(policy_at(hut.policy), dirs),
                    runner)
        runner(["systemctl", "--user", "daemon-reload"])
        restart = "it had no request filters"
    if state not in ("active", "activating"):
        return Applied(False)
    if restart is None and state == "active":
        runner(["systemctl", "--user", "reload", hut.inspect_service],
               check=False)
        if not _enforcing(hut, inspect_policy_digest(text), pause,
                          REQUEST_FILTERS_DIGEST_KEY):
            restart = "it did not take the reload"
    if restart is not None:
        try:
            runner(["systemctl", "--user", "try-restart",
                    hut.inspect_service])
        except CommandFailed as exc:
            raise HutError(f"hut {hut.name}'s request filters are "
                           "replaced, but its inspector did not start "
                           f"again ({exc}); see journalctl --user -u "
                           f"{hut.inspect_service}") from None
    return Applied(True, restart)


def _tls(path):
    """The document's `tls`, or None for one that does not load, which
    the inspector refuses to reload into and _enforcing catches."""
    try:
        return load_policy(path).tls
    except (OSError, ValueError):
        return None


def _enforcing(hut, digest, pause, key=INSPECT_DIGEST_KEY):
    """Whether the inspector's status file names the digest under KEY,
    within _RELOAD_WAIT."""
    for _ in range(round(_RELOAD_WAIT / _RELOAD_POLL)):
        try:
            doc = json.loads(hut.status.read_text())
        except (OSError, ValueError):
            doc = None
        if isinstance(doc, dict) and doc.get(key) == digest:
            return True
        pause(_RELOAD_POLL)
    return False
