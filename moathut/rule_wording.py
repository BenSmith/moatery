"""moathut's commands, as moatery's rule_writes and rule_draft name them
in a refusal or a draft's notes, each for the hut at hand."""

from moatery.rule_draft import Wording


def edit_policy(name):
    """What edits the hut's whole policy, as a refusal names it."""
    return f"moathut network-policy {name}"


def remove_rule(name):
    """What removes one of the hut's rules, as a refusal names it."""
    return f"moathut rule rm {name}"


def wording(name):
    return Wording(
        edit_policy=edit_policy(name),
        write_rule="moathut rule allow or block",
        keyed_rule="moathut rule allow --credential or network-policy",
        one_host=f"moathut review {name} HOST",
    )
