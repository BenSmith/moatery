"""moathut's commands, as moatery's rule_writes and rule_draft name them
in a refusal or a draft's notes."""

from moatery.rule_draft import Wording

# What edits a hut's whole policy, as a refusal names it.
EDIT_POLICY = "moathut network-policy NAME"

WORDING = Wording(
    edit_policy="moathut network-policy",
    write_rule="moathut allow or block",
    keyed_rule="moathut allow --credential or network-policy",
    one_host="moathut rules NAME HOST",
)
