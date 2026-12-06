"""moathut's commands, as moatery's rule_writes and rule_draft name them
in a refusal or a draft's notes, each for the hut at hand."""

from moatery.rule_draft import Wording


def edit_policy(name):
    """What edits the hut's whole policy, as a refusal names it."""
    return f"moathut network-policy {name}"


def wording(name):
    return Wording(
        edit_policy=edit_policy(name),
        write_rule="moathut allow or block",
        keyed_rule="moathut allow --credential or network-policy",
        one_host=f"moathut rules {name} HOST",
    )
