"""The loaded policy: what the loader refuses, and the questions every
plane and every replay asks of it -- decide, sole, may_allow and listed.

`Policy.decide` is the one answer to what happens to a request. The
listener, `moathut explain`, `log --refused` and `moathut rules` all ask
it, so these are the answers all four give.
"""

import itertools
import json
import os
import random
import tempfile
import unittest

from moatery.inspect_document import (
    DROP_BLOCKED, DROP_CREDENTIAL_UNNAMED, DROP_READINGS_SPLIT,
    inspect_policy_digest, normalise_path,
)
from moatery.inspect_policy import load_policy, policy_from_document
from tests.policy_document import policy, policy_document


def refused(doc):
    with unittest.TestCase().assertRaises(ValueError) as caught:
        policy_from_document(doc)
    return str(caught.exception)


class TestLoading(unittest.TestCase):

    def test_the_retired_keys_say_what_a_document_is(self):
        for key in ("hosts", "policy", "splice"):
            with self.subTest(key=key):
                message = refused({key: [], "default": {"action": "block"}})
                self.assertIn(repr(key), message)
                self.assertIn("'rules'", message)
                self.assertIn("POLICY.md", message)

    def test_a_retired_key_is_named_before_an_unknown_one(self):
        message = refused({"hosts": [], "hots": []})
        self.assertIn("'hosts'", message)
        self.assertNotIn("'hots'", message)

    def test_an_unknown_key(self):
        message = refused({"default": {"action": "block"}, "rule": []})
        self.assertIn("'rule'", message)

    def test_a_missing_default(self):
        self.assertIn("'default' is missing", refused({"rules": []}))

    def test_missing_rules_are_none(self):
        loaded = policy_from_document({"default": {"action": "allow"}})
        self.assertEqual(loaded.rules, ())
        self.assertEqual(loaded.default.action, "allow")

    def test_an_unknown_tls(self):
        self.assertIn("'tls'", refused({"tls": "bump",
                                        "default": {"action": "block"}}))

    def test_a_rule_refused_is_named(self):
        message = refused(policy_document("* a.example /a//b allow"))
        self.assertIn("rule * a.example /a//b", message)
        self.assertIn("'/a/b'", message)

    def test_the_file_and_its_digest(self):
        text = json.dumps(policy_document("* a.example * allow"))
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "policy.json")
            with open(path, "w") as f:
                f.write(text)
            loaded = load_policy(path)
            self.assertEqual(loaded.digest, inspect_policy_digest(text))
            with open(path, "w") as f:
                f.write('{"hosts": []}')
            with self.assertRaises(ValueError) as caught:
                load_policy(path)
            self.assertTrue(str(caught.exception).startswith(path))

    def test_internal_expected_is_normalised(self):
        loaded = policy(internal_expected=["Git.Internal."])
        self.assertEqual(loaded.internal_expected, ("git.internal",))


class TestLoadingCredentials(unittest.TestCase):

    def test_a_name_and_its_credential(self):
        loaded = policy("* API.GitHub.com /repos/* allow",
                        credentials={"API.GitHub.com.": " gh "})
        self.assertEqual(loaded.credentials, (("api.github.com", "gh"),))
        self.assertEqual(loaded.credential_for("api.github.com"), "gh")
        self.assertIsNone(loaded.credential_for("github.com"))

    def test_a_pattern_is_refused(self):
        for key in ("*.github.com", "*"):
            with self.subTest(key=key):
                self.assertIn("is a pattern", refused(policy_document(
                    credentials={key: "gh"})))

    def test_not_a_name(self):
        self.assertIn("'credentials'", refused(policy_document(
            credentials={"a b": "gh"})))

    def test_not_a_credentials_id(self):
        for value in ("", "  ", 3, None, ["gh"]):
            with self.subTest(value=value):
                self.assertIn("not a credential's id", refused(
                    policy_document(credentials={"a.example": value})))

    def test_one_name_twice_once_normalised(self):
        self.assertIn("twice", refused(policy_document(
            credentials={"a.example": "x", "A.example.": "y"})))

    def test_a_name_a_splice_covers(self):
        self.assertIn("splice * *.apple.com *", refused(policy_document(
            "* *.apple.com * splice",
            credentials={"api.apple.com": "k"})))

    def test_under_tls_splice(self):
        self.assertIn("tls 'splice'", refused(policy_document(
            "* a.example * splice", tls="splice",
            credentials={"a.example": "k"})))

    def test_not_a_table(self):
        self.assertIn("not a table", refused(
            dict(policy_document(), credentials=[["a.example", "k"]])))


class TestDecide(unittest.TestCase):

    POLICY = policy(
        "* forge.local /ben/customs.git/* allow",
        "POST forge.local /ben/customs.git/git-receive-pack block",
        "POST *.datadoghq.com /api/v2/logs block 202",
        "* *.apple.com * splice",
        "* tracking.apple.com * block",
        "* api.github.com /repos/* allow",
        "* *.github.com * allow",
        credentials={"api.github.com": "gh"})

    def decide(self, method, host, path):
        return self.POLICY.decide(method, host, path)

    def test_an_allow(self):
        d = self.decide("GET", "forge.local", "/ben/customs.git/info/refs")
        self.assertEqual((d.action, d.status, d.reason, d.credential),
                         ("allow", None, None, None))
        self.assertEqual(d.rule.name, "* forge.local /ben/customs.git/*")
        self.assertIsNone(d.rule_split)
        self.assertFalse(d.blocked)

    def test_a_block_gives_its_status(self):
        d = self.decide("POST", "forge.local",
                        "/ben/customs.git/git-receive-pack")
        self.assertEqual((d.action, d.status, d.reason),
                         ("block", 403, DROP_BLOCKED))
        d = self.decide("POST", "http-intake.logs.us5.datadoghq.com",
                        "/api/v2/logs")
        self.assertEqual((d.status, d.rule.name),
                         (202, "POST *.datadoghq.com /api/v2/logs"))

    def test_no_rule_is_default(self):
        d = self.decide("GET", "unknown.example", "/")
        self.assertEqual((d.status, d.reason, d.rule.name),
                         (403, DROP_BLOCKED, "default"))

    def test_a_splice_decides_a_cleartext_request_as_an_allow(self):
        d = self.decide("GET", "gs.apple.com", "/")
        self.assertEqual(d.action, "splice")
        self.assertFalse(d.blocked)

    def test_a_brokered_name_allowed_by_its_own_rule(self):
        d = self.decide("GET", "api.github.com", "/repos/x")
        self.assertEqual((d.action, d.credential), ("allow", "gh"))

    def test_a_brokered_name_allowed_by_a_pattern_is_blocked(self):
        """`* *.github.com * allow` matches api.github.com, but a key only
        goes where a rule naming it allows it."""
        policy_ = policy("* api.github.com /repos/* allow",
                         "* *.github.com /user allow",
                         credentials={"api.github.com": "gh"})
        d = policy_.decide("GET", "api.github.com", "/user")
        self.assertEqual(d.rule.name, "* *.github.com /user")
        self.assertEqual((d.status, d.reason, d.credential),
                         (403, DROP_CREDENTIAL_UNNAMED, None))

    def test_a_brokered_name_allowed_by_default_is_blocked(self):
        open_ = policy(default="allow", credentials={"api.github.com": "gh"})
        d = open_.decide("GET", "api.github.com", "/")
        self.assertEqual((d.action, d.status, d.reason, d.credential),
                         ("block", 403, DROP_CREDENTIAL_UNNAMED, None))
        self.assertEqual(d.rule.name, "default")

    def test_a_brokered_name_whose_split_reading_a_pattern_allows(self):
        policy_ = policy("* api.github.com /repos/a%2Fb allow",
                         "* *.github.com /repos/* allow",
                         credentials={"api.github.com": "gh"})
        d = policy_.decide("GET", "api.github.com", "/repos/a%2Fb")
        self.assertEqual((d.reason, d.rule_split.name),
                         (DROP_CREDENTIAL_UNNAMED, "* *.github.com /repos/*"))

    def test_readings_decided_differently_are_blocked(self):
        d = self.decide("GET", "forge.local", "/ben/customs.git%2Fx")
        self.assertEqual((d.action, d.status, d.reason),
                         ("block", 403, DROP_READINGS_SPLIT))
        self.assertEqual(d.rule.name, "default")
        self.assertEqual(d.rule_split.name,
                         "* forge.local /ben/customs.git/*")

    def test_readings_two_blocks_decide_by_status(self):
        policy_ = policy("* a.example /a%2Fb block 202",
                         "* a.example /a/* block")
        d = policy_.decide("GET", "a.example", "/a%2Fb")
        self.assertEqual((d.status, d.reason), (403, DROP_READINGS_SPLIT))

    def test_readings_two_rules_deciding_alike_change_nothing(self):
        policy_ = policy("* a.example /a%2Fb allow", "* a.example /a/* allow")
        d = policy_.decide("GET", "a.example", "/a%2Fb")
        self.assertEqual(d.action, "allow")
        self.assertEqual((d.rule.name, d.rule_split.name),
                         ("* a.example /a%2Fb", "* a.example /a/*"))

    def test_readings_one_rule_has_no_split(self):
        policy_ = policy("* a.example * allow")
        d = policy_.decide("GET", "a.example", "/a%2Fb")
        self.assertIsNone(d.rule_split)

    def test_a_block_holds_for_every_spelling_of_its_path(self):
        """An origin that ignores a trailing slash, `;params` or case
        serves these as the block's path; the prefix allow above it
        decides them as written, so they are refused."""
        block = "POST forge.local /ben/customs.git/git-receive-pack"
        for path in ("/ben/customs.git/git-receive-pack/",
                     "/ben/customs.git/git-receive-pack;x",
                     "/ben/customs.git/git-receive-pack%3Bx",
                     "/ben/customs.git/Git-Receive-Pack"):
            with self.subTest(path=path):
                d = self.decide("POST", "forge.local", path)
                self.assertEqual((d.action, d.status, d.reason),
                                 ("block", 403, DROP_READINGS_SPLIT))
                self.assertEqual(d.rule_split.name, block)
        # Nothing allows this spelling as written, so `default` blocks it.
        d = self.decide("POST", "forge.local",
                        "/Ben/customs.git/git-receive-pack")
        self.assertEqual((d.reason, d.rule.name), (DROP_BLOCKED, "default"))

    def test_a_block_holds_for_a_spelling_with_an_encoded_slash_too(self):
        """Four readings: as written, split, and each loosened. Two
        decided alike by different allows say nothing of the block that
        decides the last."""
        nested = policy("* forge.local * allow", "* forge.local /ben/* allow",
                        "POST forge.local /ben/customs.git/git-receive-pack "
                        "block")
        open_ = policy("* forge.local /ben/customs.git/* allow",
                       "POST forge.local /ben/customs.git/git-receive-pack "
                       "block", default="allow")
        for policy_, path in (
                (nested, "/ben%2Fcustoms.git/Git-Receive-Pack"),
                (nested, "/ben%2Fcustoms.git/git-receive-pack/"),
                (open_, "/ben/customs.git%2Fgit-receive-pack;x"),
                (open_, "/ben/customs.git%2FGit-Receive-Pack")):
            with self.subTest(path=path):
                d = policy_.decide("POST", "forge.local", path)
                self.assertEqual((d.action, d.reason),
                                 ("block", DROP_READINGS_SPLIT))
                self.assertEqual(
                    d.rule_split.name,
                    "POST forge.local /ben/customs.git/git-receive-pack")

    def test_a_loose_reading_with_no_rule_to_tell_changes_nothing(self):
        for path in ("/ben/customs.git/info/refs/",
                     "/ben/customs.git/Info/Refs;x"):
            with self.subTest(path=path):
                d = self.decide("GET", "forge.local", path)
                self.assertEqual((d.action, d.rule_split), ("allow", None))

    def test_a_prefix_block_holds_for_every_spelling(self):
        open_ = policy("* a.example /admin/* block", default="allow")
        for path in ("/Admin/users", "/admin;x/users", "/ADMIN"):
            with self.subTest(path=path):
                self.assertTrue(open_.decide("GET", "a.example",
                                             path).blocked)

    def test_a_rule_for_a_spelling_decides_it(self):
        """The record's draft writes a request's own spelling: allowing
        it agrees with its loose reading, so it is allowed."""
        policy_ = policy("* api.github.com /repos/ben/* allow",
                         "GET api.github.com /repos/Ben/x allow")
        d = policy_.decide("GET", "api.github.com", "/repos/Ben/x")
        self.assertEqual(d.action, "allow")

    def test_matching_ends_in_default(self):
        names = [r.name for r in self.POLICY.matching(
            "GET", "api.github.com", "/repos/x")]
        self.assertEqual(names, ["* api.github.com /repos/*",
                                 "* *.github.com *", "default"])


class TestSoleAndListed(unittest.TestCase):

    POLICY = TestDecide.POLICY

    def sole(self, host):
        rule = self.POLICY.sole(host)
        return None if rule is None else rule.name

    def test_a_splice(self):
        self.assertEqual(self.sole("gs.apple.com"), "* *.apple.com *")

    def test_a_block_inside_a_splice(self):
        self.assertEqual(self.sole("tracking.apple.com"),
                         "* tracking.apple.com *")

    def test_default_where_no_rule_matches(self):
        self.assertEqual(self.sole("unknown.example"), "default")

    def test_none_where_requests_are_decided_one_by_one(self):
        self.assertIsNone(self.sole("forge.local"))
        self.assertIsNone(self.sole("http-intake.logs.datadoghq.com"))
        self.assertIsNone(self.sole("api.github.com"))

    def test_the_most_specific_host_decides(self):
        """A whole-name rule for a name beats every pattern, whatever their
        paths: host comes first."""
        policy_ = policy("* a.example * allow", "POST *.example /x block")
        self.assertEqual(policy_.sole("a.example").name, "* a.example *")
        self.assertIsNone(policy_.sole("b.example"))
        self.assertEqual(policy_.sole("b.other").name, "default")

    def test_a_pattern_with_one_whole_name_rule(self):
        self.assertEqual(self.sole("www.github.com"), "* *.github.com *")

    def test_listed(self):
        self.assertTrue(self.POLICY.listed("forge.local"))
        self.assertTrue(self.POLICY.listed("gs.apple.com"))
        self.assertTrue(self.POLICY.listed("a.datadoghq.com"))
        self.assertFalse(self.POLICY.listed("unknown.example"))

    def test_a_star_names_no_one(self):
        open_ = policy("* * * allow", "GET * /x block")
        self.assertFalse(open_.listed("a.example"))

    def test_named_is_the_exact_host(self):
        self.assertTrue(self.POLICY.named("forge.local"))
        self.assertFalse(self.POLICY.named("www.github.com"))
        self.assertTrue(self.POLICY.named("*.github.com"))

    def test_splice_hosts(self):
        self.assertEqual(self.POLICY.splice_hosts, ("*.apple.com",))

    def test_the_summary(self):
        self.assertEqual(
            self.POLICY.summary,
            "tls=inspect default=block:403 rules=7 splice=1 credentials=1 "
            "internal_expected=0")
        self.assertIn("default=allow ", policy(default="allow").summary)


class TestMayAllow(unittest.TestCase):

    def test_the_telemetry_example_is_never_dialled(self):
        policy_ = policy("POST *.datadoghq.com /api/v2/logs block 202")
        self.assertFalse(policy_.may_allow("http-intake.datadoghq.com"))

    def test_an_allow_at_any_level(self):
        policy_ = policy("GET a.example /x allow", "* *.example * block")
        self.assertTrue(policy_.may_allow("a.example"))
        self.assertFalse(policy_.may_allow("b.example"))

    def test_a_whole_name_block_stops_the_walk(self):
        policy_ = policy("* a.example * block", "* *.example * allow")
        self.assertFalse(policy_.may_allow("a.example"))
        self.assertTrue(policy_.may_allow("b.example"))

    def test_a_partial_block_does_not(self):
        policy_ = policy("POST a.example * block", "* *.example * allow")
        self.assertTrue(policy_.may_allow("a.example"))

    def test_past_every_level_default_decides(self):
        self.assertTrue(policy("POST a.example * block",
                               default="allow").may_allow("a.example"))
        self.assertFalse(policy("POST a.example * block").may_allow(
            "a.example"))


# --- Randomised: may_allow against a brute-force answer ---

HOSTS = ("a.b.example.com", "b.example.com", "example.com", "*.example.com",
         "*.b.example.com", "*.com", "*")
PATHS = ("/", "/a", "/a/b", "/a/*", "/a/b/*", "/x%2Fy", "*")
METHODS = ("GET", "POST", "*")
ACTIONS = ("allow", "block", "block 202")
NAMES = ("a.b.example.com", "c.a.b.example.com", "b.example.com",
         "c.b.example.com", "example.com", "x.example.com", "other.com",
         "other.org")


def requests(rules):
    """Every method a rule names plus one none does, and every path a
    rule's path stands for plus one none does: each region of the
    request space the rules divide it into."""
    methods = {r.method for r in rules if r.method != "*"} | {"PATCH"}
    paths = {"/unnamed", "/x/y"}
    for r in rules:
        if r.path == "*":
            continue
        if r.path.endswith("/*"):
            paths |= {r.path[:-2], r.path[:-2] + "/zz"}
        else:
            paths.add(r.path)
    return itertools.product(sorted(methods), sorted(paths))


class TestMayAllowAgainstBruteForce(unittest.TestCase):

    SEED = 20261125
    ROUNDS = 400

    def test_it_never_says_false_for_a_host_something_allows(self):
        rng = random.Random(self.SEED)
        said_false = 0
        for round_ in range(self.ROUNDS):
            chosen = {}
            for _ in range(rng.randint(0, 8)):
                key = (rng.choice(METHODS), rng.choice(HOSTS),
                       rng.choice(PATHS))
                chosen[key] = f"{' '.join(key)} {rng.choice(ACTIONS)}"
            policy_ = policy(*chosen.values(),
                             default=rng.choice(("allow", "block")))
            for name in NAMES:
                if policy_.may_allow(name):
                    continue
                said_false += 1
                for method, path in requests(policy_.rules):
                    decision = policy_.decide(method, name, path)
                    self.assertTrue(
                        decision.blocked,
                        f"seed {self.SEED} round {round_}: may_allow "
                        f"says no request to {name} is allowed, and "
                        f"{method} {path} is, by {decision.rule.name}")
        # A check that never saw a False would pass for a may_allow that
        # always says True.
        self.assertGreater(said_false, self.ROUNDS)


# --- Randomised: no spelling of a blocked path is allowed ---

LOOSE_PATHS = ("/a", "/A", "/a/", "/a;v=1", "/a/b", "/a/B", "/a/b/",
               "/a/b/c", "/a/*", "/A/*", "/a;v=1/*", "/a/b/*", "*")


def spellings(path):
    """Paths some origin serves as `path`: with a trailing slash, with
    `;params`, in other cases, and with a slash encoded, each normalised
    as a request's is."""
    found = {path, path.upper(), path.lower(), path.swapcase(),
             path + ";x", path.rstrip("/") + "/"}
    for spelt in list(found):
        for i, ch in enumerate(spelt):
            if ch == "/" and 0 < i < len(spelt) - 1:
                found.add(spelt[:i] + "%2F" + spelt[i + 1:])
    return {normalise_path(p) for p in found}


class TestSpellingsAgainstBruteForce(unittest.TestCase):

    SEED = 20261125
    ROUNDS = 400

    def test_a_path_a_rule_blocks_is_blocked_however_spelt(self):
        rng = random.Random(self.SEED)
        split = refused = 0
        for round_ in range(self.ROUNDS):
            chosen = {}
            for _ in range(rng.randint(1, 8)):
                key = (rng.choice(METHODS), "a.example",
                       rng.choice(LOOSE_PATHS))
                chosen[key] = f"{' '.join(key)} {rng.choice(ACTIONS)}"
            try:
                policy_ = policy(*chosen.values(),
                                 default=rng.choice(("allow", "block")))
            except ValueError as exc:
                # Rules a loose reading cannot tell apart that decide
                # differently.
                self.assertIn("differ only by case", str(exc))
                refused += 1
                continue
            paths = {p.replace("*", "zz") if p != "*" else "/zz"
                     for p in LOOSE_PATHS} | {"/a", "/a/b"}
            for method, path in itertools.product(("GET", "POST"), paths):
                # A path refused because its readings disagree may be
                # another spelling's, which a rule of its own allows.
                if policy_.decide(method, "a.example",
                                  path).reason != DROP_BLOCKED:
                    continue
                for spelt in spellings(path):
                    d = policy_.decide(method, "a.example", spelt)
                    split += d.reason == DROP_READINGS_SPLIT
                    self.assertTrue(
                        d.blocked,
                        f"seed {self.SEED} round {round_}: {method} {path} "
                        f"is blocked by rule and {spelt} allowed, by "
                        f"{d.rule.name}")
        # A check that never met a rule the spelling steps around would
        # pass with no loose reading at all.
        self.assertGreater(split, self.ROUNDS)
        self.assertLess(refused, self.ROUNDS // 2)


if __name__ == "__main__":
    unittest.main()
