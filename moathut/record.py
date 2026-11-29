"""A hut's record: a line as a person reads it, the record followed as
it is written, the refusals the hut's policy still makes, and its
rotation."""

import datetime
import gzip
import json
import re
import os
import shutil
import time
from collections import Counter

from moatery.egress_record import (
    DROP_BLOCKED, DROP_CLOSED_AT_RELOAD, DROP_READINGS_SPLIT,
    DROP_SPLICED_SINCE, SUSPECT_REASONS,
)

# The reasons a rule gives, which the policy on disk is asked again.
_DECIDED = (DROP_BLOCKED, DROP_READINGS_SPLIT)

# How far back the first lines are looked for: a line is under a
# kilobyte.
_TAIL_BYTES = 256 * 1024

# Rotated well short of the inspector's cap (RECORD_MAX_BYTES), past
# which it writes nothing until the record is rotated. KEEP are kept
# besides it, all but the newest compressed.
ROTATE_BYTES = 32 * 1024 * 1024
KEEP = 4


def rotated(path, n):
    return path.with_name(f"{path.name}.{n}" + (".gz" if n > 1 else ""))


def records(path):
    """The record's files that exist, the oldest first."""
    older = (rotated(path, n) for n in range(KEEP, 0, -1))
    return [p for p in older if p.exists()] + [path]


def rotate(path, max_bytes=ROTATE_BYTES):
    """Move the record aside if it is past max_bytes, shifting the kept
    ones and dropping the oldest; True if it did, and then the inspector
    is to reopen it. The newest kept is compressed only at the rotation
    after: a write under way as it moved lands in it."""
    try:
        if path.stat().st_size < max_bytes:
            return False
    except FileNotFoundError:
        return False
    rotated(path, KEEP).unlink(missing_ok=True)
    for n in range(KEEP - 1, 1, -1):
        if rotated(path, n).exists():
            os.replace(rotated(path, n), rotated(path, n + 1))
    if rotated(path, 1).exists():
        _compress(rotated(path, 1), rotated(path, 2))
    os.replace(path, rotated(path, 1))
    return True


def _compress(source, target):
    staged = target.with_name(f".{target.name}.new")
    try:
        fd = os.open(staged, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with open(source, "rb") as raw, os.fdopen(fd, "wb") as out, \
                gzip.GzipFile(filename="", mode="wb", fileobj=out) as z:
            shutil.copyfileobj(raw, z)
        os.replace(staged, target)
    finally:
        staged.unlink(missing_ok=True)
    source.unlink()


def lines(path):
    """The record's lines, parsed; a line being written is skipped."""
    opener = gzip.open if path.suffix == ".gz" else open
    try:
        handle = opener(path, "rb")
    except FileNotFoundError:
        return
    with handle:
        for raw in handle:
            doc = _parse(raw)
            if doc is not None:
                yield doc


# A --since window: a count of minutes, hours, days or weeks.
_WINDOW = re.compile(r"([1-9][0-9]*)([mhdw])")
_UNIT = {"m": 60, "h": 3600, "d": 86400, "w": 7 * 86400}


def window(text):
    """A window such as `90m`, `12h`, `7d` or `2w`, in seconds, or
    ValueError."""
    found = _WINDOW.fullmatch(text)
    if found is None:
        raise ValueError(f"{text!r} is not a window such as 90m, 12h, 7d "
                         "or 2w")
    return int(found[1]) * _UNIT[found[2]]


def since(docs, start):
    """The lines written at or after `start`, epoch seconds; a line
    without a readable `ts` is not known to be, so is left out."""
    for doc in docs:
        ts = doc.get("ts")
        try:
            at = datetime.datetime.fromisoformat(ts).timestamp()
        except (TypeError, ValueError):
            continue
        if at >= start:
            yield doc


def _parse(raw):
    try:
        doc = json.loads(raw)
    except ValueError:
        return None
    return doc if isinstance(doc, dict) else None


def overrides(doc):
    """A line's method overrides, as `decide` takes them: () where it has
    none, or holds anything but a list of names."""
    found = doc.get("method_override")
    if not isinstance(found, list) or not all(
            isinstance(m, str) and m for m in found):
        return ()
    return tuple(found)


def format_line(doc):
    status = doc.get("status")
    what = doc.get("method") or doc.get("mode") or "-"
    where = (doc.get("host") or "-") + (doc.get("path") or "")
    text = (f"{doc.get('ts') or '-'}  {doc.get('decision') or '-':<7} "
            f"{'-' if status is None else status:>3}  {what:<7} {where}")
    if doc.get("reason"):
        text += f"  ({doc['reason']})"
    if doc.get("reason") in SUSPECT_REASONS:
        text += "  suspect"
    if doc.get("credential"):
        text += f"  [{doc['credential']}]"
    if doc.get("rule"):
        text += f"  rule={doc['rule']}"
    if doc.get("rule_split"):
        text += f"  rule_split={doc['rule_split']}"
    if overrides(doc):
        text += f"  override={','.join(overrides(doc))}"
    return text


def follow(path, write, *, last=20, pause=time.sleep, interval=0.5,
           fmt=format_line):
    """Write the record's last lines, then each line as it is written,
    until interrupted, each through `fmt`. A record rotated away is
    followed into the new one from its start."""
    handle, inode, partial, first = None, None, b"", True
    try:
        while True:
            if handle is None:
                try:
                    handle = open(path, "rb")
                except FileNotFoundError:
                    first = False
                    pause(interval)
                    continue
                inode, partial = os.fstat(handle.fileno()).st_ino, b""
                if first:
                    for doc in _tail(handle, last):
                        write(fmt(doc))
                    first = False
            chunk = handle.read()
            if chunk:
                *complete, partial = (partial + chunk).split(b"\n")
                for raw in complete:
                    doc = _parse(raw)
                    if doc is not None:
                        write(fmt(doc))
                continue
            try:
                now = os.stat(path)
            except FileNotFoundError:
                now = None
            if (now is None or now.st_ino != inode
                    or now.st_size < handle.tell()):
                handle.close()
                handle = None
                continue
            pause(interval)
    finally:
        if handle is not None:
            handle.close()


def _tail(handle, count):
    size = os.fstat(handle.fileno()).st_size
    start = max(0, size - _TAIL_BYTES)
    handle.seek(start)
    raws = handle.read().split(b"\n")
    # The first piece is a line's end unless the read began at the start,
    # and the last is empty or a line being written.
    raws = raws[(1 if start else 0):-1]
    parsed = [doc for doc in map(_parse, raws) if doc is not None]
    return parsed[-count:] if count else []


def refusals(docs, policy):
    """(count, host, reason, request) for each refusal in the record that
    the policy would still make, the most frequent first. `request` is
    (method, path, overrides) of a request a rule blocked, and () for
    every other reason. A rule's block is asked of the policy on disk
    again: a request by `decide`, a connection blocked at its ClientHello
    by `sole`, or by `may_allow` where its requests are decided one by
    one. A request answered 421 because a splice rule now decides its
    name is none, and neither is a relay closed at a reload: the guest
    dials again, and that dial is decided and recorded itself."""
    counts = Counter()
    for doc in docs:
        if (doc.get("decision") != "blocked"
                or doc.get("reason") in (DROP_SPLICED_SINCE,
                                         DROP_CLOSED_AT_RELOAD)):
            continue
        host, reason = doc.get("host"), doc.get("reason") or "-"
        method, path = doc.get("method"), doc.get("path")
        request = ()
        if reason in _DECIDED:
            if not host:
                continue
            if method and path is not None:
                named = overrides(doc)
                if not policy.decide(method, host, path, named).blocked:
                    continue
                request = (method, path, named)
            else:
                sole = policy.sole(host)
                if sole is None:
                    if policy.may_allow(host):
                        continue
                elif sole.action != "block":
                    continue
        counts[(host or "-", reason, request)] += 1
    return sorted(((n, *key) for key, n in counts.items()),
                  key=lambda row: (-row[0], row[1:]))


def unlisted(status_path, policy):
    """The names the responder was asked for that no rule named, with
    their counts, less those a request could now be allowed to
    (`may_allow`); empty if it has written no status."""
    try:
        doc = json.loads(status_path.read_text())
    except (OSError, ValueError):
        return []
    names = doc.get("unlisted_names") if isinstance(doc, dict) else None
    if not isinstance(names, dict):
        return []
    return sorted(((n, name) for name, n in names.items()
                   if isinstance(n, int) and not policy.may_allow(name)),
                  key=lambda row: (-row[0], row[1]))
