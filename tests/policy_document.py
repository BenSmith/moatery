"""The inspector's policy document, written by hand for the tests.

moatery ships the READER of the document (moatery/inspect_policy.py) and not a
writer: whatever configures a workload renders one, in whatever grammar it
has. The tests still need a writer to test the reader against -- a listener
reading a key nothing writes is a policy that loads clean and decides
nothing -- so this is one.

A rule is spelt as the record shows it, `METHOD HOST PATH ACTION`, with a
block's status after it where it names one: `"POST *.datadoghq.com
/api/v2/logs block 202"`, and an allow's credential as `credential=ID`:
`"GET api.github.com /repos/* allow credential=gh"`. Nothing here
translates another grammar: a test says what it allows in the words the
reader takes.
"""

from moatery.inspect_document import TLS_DEFAULT
from moatery.inspect_policy import policy_from_document


def rule(text: str) -> dict:
    """One rule's table from its spelling."""
    words = text.split()
    table = {}
    if words and words[-1].startswith("credential="):
        table["credential"] = words.pop().partition("=")[2]
    if len(words) not in (4, 5):
        raise ValueError(f"{text!r} is not METHOD HOST PATH ACTION [STATUS]"
                         f" [credential=ID]")
    table.update(zip(("method", "host", "path", "action"), words))
    if len(words) == 5:
        table["status"] = int(words[4])
    return table


def default_table(text: str) -> dict:
    """`default` from `allow`, `block` or `block STATUS`."""
    words = text.split()
    table = {"action": words[0]}
    if len(words) == 2:
        table["status"] = int(words[1])
    return table


def policy_document(*rules, default="block", tls=TLS_DEFAULT,
                    internal_expected=None) -> dict:
    """One policy document, as a writer would render it."""
    doc = {"tls": tls, "default": default_table(default),
           "rules": [rule(r) for r in rules]}
    if internal_expected:
        doc["internal_expected"] = list(internal_expected)
    return doc


def policy(*rules, **kwargs):
    """The Policy the inspector holds for that document: read by the
    loader's own reading, so a rule it refuses is refused here too."""
    return policy_from_document(policy_document(*rules, **kwargs))
