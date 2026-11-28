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
    DROP_BLOCKED, DROP_READINGS_SPLIT, OVERRIDES_MAX,
    inspect_policy_digest, matching_rules, method_overrides,
    method_readings, normalise_path,
)
from moatery.inspect_policy import (
    load_policy, policy_from_document, readings,
)
from tests.policy_document import policy, policy_document


def refused(doc):
    with unittest.TestCase().assertRaises(ValueError) as caught:
        policy_from_document(doc)
    return str(caught.exception)


class TestLoading(unittest.TestCase):

    def test_an_unknown_key(self):
        """Named, with the keys the document takes, so a misspelt one is
        not read as absent."""
        for key in ("rule", "hosts", "splice"):
            with self.subTest(key=key):
                message = refused({"default": {"action": "block"}, key: []})
                self.assertIn(repr(key), message)
                self.assertIn("default, rules", message)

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

    def test_a_rule_and_its_credential(self):
        loaded = policy("* API.GitHub.com. /repos/* allow",
                        "GET api.github.com /repos/* allow credential=gh")
        self.assertEqual(loaded.rules[1].credential, "gh")
        self.assertIsNone(loaded.rules[0].credential)
        self.assertEqual(loaded.credentials, (("api.github.com", "gh"),))
        self.assertEqual(loaded.credential_for("api.github.com"), "gh")
        self.assertIsNone(loaded.credential_for("github.com"))

    def test_an_every_path_rule_may_carry_one(self):
        loaded = policy("* api.github.com * allow credential=gh")
        self.assertEqual(loaded.credential_for("api.github.com"), "gh")

    def test_the_id_is_stripped(self):
        doc = policy_document("* a.example * allow")
        doc["rules"][0]["credential"] = " gh "
        self.assertEqual(policy_from_document(doc).credentials,
                         (("a.example", "gh"),))

    def test_on_a_block_or_a_splice(self):
        for text in ("* a.example /x block credential=gh",
                     "* a.example * splice credential=gh"):
            with self.subTest(text=text):
                message = refused(policy_document(text))
                self.assertIn("rule * a.example", message)
                self.assertIn("sends nothing keyed", message)

    def test_on_default(self):
        doc = policy_document()
        doc["default"] = {"action": "allow", "credential": "gh"}
        self.assertIn("'default' has 'credential'", refused(doc))

    def test_on_a_pattern(self):
        for host in ("*.github.com", "*"):
            with self.subTest(host=host):
                message = refused(policy_document(
                    f"* {host} * allow credential=gh"))
                self.assertIn(f"rule * {host} *", message)
                self.assertIn("is a pattern", message)

    def test_not_a_credentials_id(self):
        for value in ("", "  ", 3, None, ["gh"]):
            with self.subTest(value=value):
                doc = policy_document("* a.example * allow")
                doc["rules"][0]["credential"] = value
                self.assertIn("not a credential's id", refused(doc))

    def test_an_id_that_is_not_a_token(self):
        """The id is sent to the broker as a header's value."""
        for value in ("clé", "a\r\nX-Other: 1", "a b", "gh:1"):
            with self.subTest(value=value):
                doc = policy_document("* a.example * allow")
                doc["rules"][0]["credential"] = value
                self.assertIn("header's value", refused(doc))

    def test_one_host_two_credentials(self):
        message = refused(policy_document(
            "GET a.example /x allow credential=x",
            "POST a.example /y allow credential=y"))
        self.assertIn("two credentials", message)
        self.assertIn("GET a.example /x", message)

    def test_one_host_one_credential_on_two_rules(self):
        loaded = policy("GET a.example /x allow credential=k",
                        "POST a.example /y allow credential=k")
        self.assertEqual(loaded.credentials, (("a.example", "k"),))

    def test_a_name_a_splice_covers(self):
        self.assertIn("splice * *.apple.com *", refused(policy_document(
            "* *.apple.com * splice",
            "* api.apple.com /x allow credential=k")))

    def test_under_tls_splice(self):
        """Every rule there is a splice or a block, and neither sends
        anything keyed; an allow is refused for itself."""
        self.assertIn("sends nothing keyed", refused(policy_document(
            "* a.example * splice credential=k", tls="splice")))
        self.assertIn("tls 'splice'", refused(policy_document(
            "* a.example * allow credential=k", tls="splice")))

    def test_the_old_table_is_an_unknown_key(self):
        self.assertIn("'credentials'", refused(
            dict(policy_document(), credentials={"a.example": "k"})))

    def test_loose_twins_differing_by_credential(self):
        """A request to either has a loose reading the other decides, so
        whether it is keyed would be the origin's choice."""
        self.assertIn("differ only by case", refused(policy_document(
            "GET a.example /x allow credential=k",
            "GET a.example /X allow")))


class TestDecide(unittest.TestCase):

    POLICY = policy(
        "* forge.local /ben/customs.git/* allow",
        "POST forge.local /ben/customs.git/git-receive-pack block",
        "POST *.datadoghq.com /api/v2/logs block 202",
        "* *.apple.com * splice",
        "* tracking.apple.com * block",
        "* api.github.com /repos/* allow credential=gh",
        "* *.github.com * allow")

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
        self.assertEqual((d.action, d.credential, d.keyed),
                         ("allow", "gh", True))

    def test_an_unbrokered_allow_is_not_keyed(self):
        d = self.decide("GET", "www.github.com", "/")
        self.assertEqual((d.action, d.credential, d.keyed),
                         ("allow", None, False))

    def test_keyed_and_keyless_on_one_host(self):
        policy_ = policy("* api.github.com * allow",
                         "GET api.github.com /repos/* allow credential=gh")
        keyed = policy_.decide("GET", "api.github.com", "/repos/x")
        keyless = policy_.decide("GET", "api.github.com", "/user")
        self.assertEqual((keyed.action, keyed.credential, keyed.keyed),
                         ("allow", "gh", True))
        self.assertEqual((keyless.action, keyless.credential,
                          keyless.keyed), ("allow", "gh", False))

    def test_a_brokered_name_allowed_by_a_pattern_is_keyless(self):
        """`* *.github.com /user allow` matches api.github.com; it goes to
        the broker, which sends it without the key no rule gave it."""
        policy_ = policy("* api.github.com /repos/* allow credential=gh",
                         "* *.github.com /user allow")
        d = policy_.decide("GET", "api.github.com", "/user")
        self.assertEqual(d.rule.name, "* *.github.com /user")
        self.assertEqual((d.action, d.reason, d.credential, d.keyed),
                         ("allow", None, "gh", False))

    def test_a_brokered_name_allowed_by_default_is_keyless(self):
        open_ = policy("GET api.github.com /repos/* allow credential=gh",
                       default="allow")
        d = open_.decide("GET", "api.github.com", "/")
        self.assertEqual((d.action, d.credential, d.keyed),
                         ("allow", "gh", False))
        self.assertEqual(d.rule.name, "default")

    def test_readings_split_on_credential_are_blocked(self):
        """One reading keyed and one keyless: the origin's choice of
        reading would decide whether the key went."""
        policy_ = policy("* api.github.com * allow",
                         "* api.github.com /repos/* allow credential=gh")
        d = policy_.decide("GET", "api.github.com", "/repos%2Fx")
        self.assertEqual((d.action, d.status, d.reason, d.keyed),
                         ("block", 403, DROP_READINGS_SPLIT, False))
        self.assertEqual((d.rule.name, d.rule_split.name),
                         ("* api.github.com *", "* api.github.com /repos/*"))

    def test_a_brokered_name_whose_split_reading_a_pattern_allows(self):
        policy_ = policy("* api.github.com /repos/a%2Fb allow credential=gh",
                         "* *.github.com /repos/* allow")
        d = policy_.decide("GET", "api.github.com", "/repos/a%2Fb")
        self.assertEqual((d.reason, d.rule_split.name),
                         (DROP_READINGS_SPLIT, "* *.github.com /repos/*"))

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

    def test_a_block_holds_for_an_escape_of_a_character_in_its_path(self):
        """An origin that decodes `%3A` and `%40` before it routes serves
        these as the block's path; the allow above it decides them as
        sent, so they are refused."""
        policy_ = policy("* h /v1/* allow",
                         "POST h /v1/models/m:generate block",
                         "* h /@evil/* block", "* h * allow")
        for method, path, block in (
                ("POST", "/v1/models/m%3Agenerate",
                 "POST h /v1/models/m:generate"),
                ("POST", "/v1/models/M%3Agenerate/",
                 "POST h /v1/models/m:generate"),
                ("GET", "/%40evil/pkg", "* h /@evil/*"),
                ("GET", "/%40evil%2Fpkg", "* h /@evil/*")):
            with self.subTest(path=path):
                d = policy_.decide(method, "h", normalise_path(path))
                self.assertEqual((d.action, d.reason),
                                 ("block", DROP_READINGS_SPLIT))
                self.assertEqual(d.rule_split.name, block)

    def test_an_escape_no_rule_tells_from_its_character_changes_nothing(
            self):
        policy_ = policy("* h * allow", "GET h /a:b allow")
        for path in ("/a%3Ab", "/x%40y", "/a%3Ab%2Fc"):
            with self.subTest(path=path):
                self.assertEqual(policy_.decide("GET", "h", path).action,
                                 "allow")

    def test_the_readings_as_sent_first(self):
        self.assertEqual(
            [r for r, loose in readings("/a%3Ab%2Fc") if not loose],
            ["/a%3Ab%2Fc", "/a:b%2Fc", "/a%3Ab/c", "/a:b/c"])
        self.assertEqual(readings("/a"), (("/a", False), ("/a", True)))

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
# Every one of them on a name, where a credential may go.
NAMED_ACTIONS = ACTIONS + ("allow credential=k",)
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


# --- Randomised: no spelling of a path is decided otherwise ---

LOOSE_PATHS = ("/a", "/A", "/a/", "/a;v=1", "/a/b", "/a/B", "/a/b/",
               "/a/b/c", "/a/*", "/A/*", "/a;v=1/*", "/a/b/*", "/a:b",
               "/@a/*", "*")

# Characters an origin decodes from an escape before it routes.
ESCAPED = {":": "%3A", "@": "%40", ";": "%3B"}


def spellings(path):
    """Paths some origin serves as `path`: with a trailing slash, with
    `;params`, in other cases, and with a slash or another character
    encoded, each normalised as a request's is."""
    found = {path, path.upper(), path.lower(), path.swapcase(),
             path + ";x", path.rstrip("/") + "/"}
    for spelt in list(found):
        for i, ch in enumerate(spelt):
            if ch == "/" and 0 < i < len(spelt) - 1:
                found.add(spelt[:i] + "%2F" + spelt[i + 1:])
            if ch in ESCAPED:
                found.add(spelt[:i] + ESCAPED[ch] + spelt[i + 1:])
    return {normalise_path(p) for p in found}


class TestSpellingsAgainstBruteForce(unittest.TestCase):

    SEED = 20261125
    ROUNDS = 400

    def test_a_path_is_decided_alike_or_blocked_however_spelt(self):
        """A path a rule blocks is blocked in every spelling, and one it
        allows is allowed keyed as it is, or blocked: never keyed where
        the path as written is keyless, or keyless where it is keyed."""
        rng = random.Random(self.SEED)
        split = refused = keyed = 0
        for round_ in range(self.ROUNDS):
            chosen = {}
            for _ in range(rng.randint(1, 8)):
                key = (rng.choice(METHODS), "a.example",
                       rng.choice(LOOSE_PATHS))
                chosen[key] = f"{' '.join(key)} {rng.choice(NAMED_ACTIONS)}"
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
                written = policy_.decide(method, "a.example", path)
                if written.reason == DROP_READINGS_SPLIT:
                    continue
                keyed += written.keyed
                for spelt in spellings(path):
                    d = policy_.decide(method, "a.example", spelt)
                    split += d.reason == DROP_READINGS_SPLIT
                    if d.blocked:
                        continue
                    self.assertEqual(
                        (written.blocked, written.keyed), (False, d.keyed),
                        f"seed {self.SEED} round {round_}: {method} {path} "
                        f"is {_shown(written)} and {spelt} {_shown(d)}, by "
                        f"{d.rule.name}")
        # A check that never met a rule the spelling steps around would
        # pass with no loose reading at all, and one that never met a
        # keyed path would pass with no credential.
        self.assertGreater(split, self.ROUNDS)
        self.assertGreater(keyed, self.ROUNDS)
        self.assertLess(refused, self.ROUNDS // 2)


# --- A method's readings ---

class TestMethodOverrides(unittest.TestCase):

    def test_each_header_is_read(self):
        for name in ("x-http-method-override", "x-http-method",
                     "x-method-override"):
            with self.subTest(name=name):
                self.assertEqual(method_overrides(((name, "delete"),), ""),
                                 ("DELETE",))

    def test_other_headers_are_not(self):
        self.assertEqual(method_overrides(
            (("x-other-method", "DELETE"), ("method", "PUT")), ""), ())

    def test_a_comma_list_and_repeats_are_every_element(self):
        headers = (("x-http-method-override", "PUT, delete"),
                   ("x-http-method-override", "PATCH"),
                   ("x-method-override", ", ,GET"))
        self.assertEqual(method_overrides(headers, ""),
                         ("PUT", "DELETE", "PATCH", "GET"))

    def test_method_in_the_query(self):
        self.assertEqual(method_overrides((), "a=1&_method=delete&b"),
                         ("DELETE",))
        self.assertEqual(method_overrides((), "_method=%64elete"),
                         ("DELETE",))
        self.assertEqual(method_overrides((), "%5Fmethod=PUT&_method=x"),
                         ("PUT", "X"))

    def test_spellings_an_origin_reads_as_the_name_are_read(self):
        """A CGI-style origin reads `_` in a header name as `-`, and PHP
        a query key's space, `.` or `[` as `_`, leading spaces dropped;
        some parsers split a query on `;`."""
        self.assertEqual(method_overrides(
            (("x_http_method_override", "DELETE"),), ""), ("DELETE",))
        for query in (".method=DELETE", "[method=DELETE", "+_method=DELETE",
                      "%20.method=DELETE", "a=1;_method=DELETE"):
            with self.subTest(query=query):
                self.assertEqual(method_overrides((), query), ("DELETE",))

    def test_each_is_named_once(self):
        self.assertEqual(method_overrides(
            (("x-http-method", "delete, DELETE"),), "_method=delete"),
            ("DELETE",))

    def test_more_than_a_client_sends_is_refused(self):
        """Each is asked of every rule, for every reading of the path."""
        names = ",".join(f"M{i}" for i in range(OVERRIDES_MAX))
        self.assertEqual(len(method_overrides(
            (("x-http-method", names),), "")), OVERRIDES_MAX)
        with self.assertRaisesRegex(ValueError, "more than"):
            method_overrides((("x-http-method", names + ",X"),), "")

    def test_other_query_keys_are_not(self):
        self.assertEqual(method_overrides((), "method=DELETE&_methods=PUT"),
                         ())

    def test_an_empty_one_names_nothing(self):
        self.assertEqual(method_overrides(
            (("x-http-method", ""),), "_method=&_method"), ())

    def test_a_value_not_a_token_is_refused(self):
        for headers, query in (((("x-http-method", "DE LETE"),), ""),
                               ((("x-http-method", "DELETE;x"),), ""),
                               ((), "_method=DE%20LETE"),
                               ((), "_method=DE+LETE"),
                               ((), "_method=%C3%A9"),
                               # Uppercased, these would be tokens.
                               ((), "_method=%C5%BF"),
                               ((), "_method=%C3%9F")):
            with self.subTest(headers=headers, query=query):
                with self.assertRaises(ValueError):
                    method_overrides(headers, query)


class TestMethodReadings(unittest.TestCase):

    def test_as_sent_then_overrides_folded(self):
        self.assertEqual(method_readings("POST", ("DELETE", "POST",
                                                  "DELETE")),
                         ("POST", "DELETE"))

    def test_head_reads_as_get(self):
        self.assertEqual(method_readings("HEAD"), ("HEAD", "GET"))
        self.assertEqual(method_readings("GET", ("HEAD",)), ("GET", "HEAD"))

    def test_an_override_of_head_reads_as_get_too(self):
        self.assertEqual(method_readings("POST", ("HEAD",)),
                         ("POST", "HEAD", "GET"))


class TestDecideMethods(unittest.TestCase):
    """HEAD, which many origins run as GET, and the overrides that ask an
    origin to run another method: each is a reading of the method, and
    readings decided differently are blocked, as a path's are."""

    RULES = ("GET h.example /admin/* block", "DELETE h.example /repo/* block",
             "* h.example /repo/* allow")
    POLICY = policy(*RULES, default="allow")

    def decide(self, method, path, overrides=(), policy_=None):
        return (policy_ or self.POLICY).decide(method, "h.example", path,
                                               overrides)

    def assertSplit(self, d, rule, rule_split):
        self.assertEqual((d.action, d.status, d.reason),
                         ("block", 403, DROP_READINGS_SPLIT))
        self.assertEqual((d.rule.name, d.rule_split.name), (rule, rule_split))

    def test_a_get_block(self):
        d = self.decide("GET", "/admin/u")
        self.assertEqual((d.status, d.reason, d.rule.name),
                         (403, DROP_BLOCKED, "GET h.example /admin/*"))

    def test_a_head_where_get_is_blocked(self):
        self.assertSplit(self.decide("HEAD", "/admin/u"),
                         "default", "GET h.example /admin/*")

    def test_a_head_where_get_is_allowed(self):
        d = self.decide("HEAD", "/repo/r")
        self.assertEqual((d.action, d.rule.name, d.rule_split),
                         ("allow", "* h.example /repo/*", None))

    def test_an_override_header_naming_a_blocked_method(self):
        self.assertSplit(self.decide("POST", "/repo/x", ("DELETE",)),
                         "* h.example /repo/*", "DELETE h.example /repo/*")

    def test_an_override_in_the_query(self):
        overrides = method_overrides((), "_method=delete")
        self.assertSplit(self.decide("POST", "/repo/x", overrides),
                         "* h.example /repo/*", "DELETE h.example /repo/*")

    def test_an_override_naming_an_allowed_method(self):
        self.assertEqual(self.decide("POST", "/repo/x", ("PUT",)).action,
                         "allow")

    def test_an_override_of_head(self):
        self.assertEqual(self.decide("POST", "/repo/x", ("HEAD",)).action,
                         "allow")

    def test_an_override_in_the_body_is_not_seen(self):
        """`_method` in a form body is not read: the documented gap."""
        self.assertEqual(self.decide("POST", "/repo/x").action, "allow")

    def test_a_head_rule_as_specific_as_the_get_rule_decides(self):
        policy_ = policy(*self.RULES, "HEAD h.example /admin/* allow",
                         default="allow")
        d = self.decide("HEAD", "/admin/u", policy_=policy_)
        self.assertEqual((d.action, d.rule.name, d.rule_split),
                         ("allow", "HEAD h.example /admin/*", None))

    def test_a_head_rule_broader_than_the_get_rule_does_not(self):
        policy_ = policy(*self.RULES, "HEAD h.example * allow",
                         default="allow")
        self.assertSplit(self.decide("HEAD", "/admin/u", policy_=policy_),
                         "HEAD h.example *", "GET h.example /admin/*")

    def test_a_head_rule_ranks_by_host_then_path(self):
        """As every rule does: a HEAD rule for a name outranks a GET rule
        for a pattern above it, whatever their paths; one for a pattern
        is outranked by a GET rule for the name."""
        policy_ = policy("GET *.h.example /admin/* block",
                         "HEAD a.h.example * allow", default="allow")
        d = policy_.decide("HEAD", "a.h.example", "/admin/u")
        self.assertEqual((d.action, d.rule.name, d.rule_split),
                         ("allow", "HEAD a.h.example *", None))
        policy_ = policy("GET a.h.example * block",
                         "HEAD *.h.example /admin/* allow", default="allow")
        d = policy_.decide("HEAD", "a.h.example", "/admin/u")
        self.assertSplit(d, "HEAD *.h.example /admin/*", "GET a.h.example *")

    def test_a_head_rule_decides_a_loose_reading(self):
        """`/Admin/u` is `/admin/u` loosened, where the HEAD rule and the
        GET rule rank level."""
        narrow = policy("GET h.example /admin/* block",
                        "HEAD h.example /admin/* allow", default="allow")
        broad = policy("GET h.example /admin/* block",
                       "HEAD h.example * allow", default="allow")
        self.assertEqual(self.decide("HEAD", "/Admin/u",
                                     policy_=narrow).action, "allow")
        self.assertSplit(self.decide("HEAD", "/Admin/u", policy_=broad),
                         "HEAD h.example *", "GET h.example /admin/*")

    def test_a_head_rule_decides_an_encoded_slash_reading(self):
        narrow = policy("GET h.example /a/b block",
                        "HEAD h.example /a/b allow", default="allow")
        prefix = policy("GET h.example /a/b block",
                        "HEAD h.example /a/* allow", default="allow")
        self.assertEqual(self.decide("HEAD", "/a%2Fb",
                                     policy_=narrow).action, "allow")
        self.assertSplit(self.decide("HEAD", "/a%2Fb", policy_=prefix),
                         "default", "GET h.example /a/b")

    def test_a_get_sent_or_named_is_decided_beside_a_head_rule(self):
        """Only the GET a HEAD reads as is left out: one the request names
        is its own reading."""
        policy_ = policy("GET h.example /admin/* block",
                         "HEAD h.example /admin/* allow", default="allow")
        self.assertSplit(self.decide("GET", "/admin/u", ("HEAD",),
                                     policy_=policy_),
                         "GET h.example /admin/*", "HEAD h.example /admin/*")
        self.assertSplit(self.decide("HEAD", "/admin/u", ("GET",),
                                     policy_=policy_),
                         "HEAD h.example /admin/*", "GET h.example /admin/*")

    def test_a_head_split_on_credential(self):
        """HEAD keyed by a rule of every method, its GET keyless by a GET
        rule: the origin's choice of handler would decide whether the key
        went."""
        policy_ = policy("* h.example /keyed/* allow credential=c",
                         "GET h.example /keyed/* allow")
        self.assertSplit(self.decide("HEAD", "/keyed/x", policy_=policy_),
                         "* h.example /keyed/*", "GET h.example /keyed/*")
        d = self.decide("GET", "/keyed/x", policy_=policy_)
        self.assertEqual((d.action, d.keyed), ("allow", False))

    def test_default_deciding_the_head_never_leaves_the_get_out(self):
        policy_ = policy("GET h.example /admin/* block", default="allow")
        by = policy_.deciding_methods("HEAD", "h.example", "/admin/u")
        self.assertEqual([r.name for r in by.values()],
                         ["default", "GET h.example /admin/*"])


# --- Randomised: decide against a brute force over method readings ---

READING_METHODS = ("GET", "HEAD", "POST", "DELETE")
READING_RULE_PATHS = ("/a", "/a/*", "/a/b", "/a/b/*", "*")
READING_PATHS = ("/a", "/a/b", "/a%2Fb", "/A/b", "/a/b/", "/c")


def brute_split(policy_, method, host, path, overrides):
    """(the rule deciding the first pair, whether some pair of readings
    decides differently from it, whether the path's readings alone did,
    whether a HEAD rule left a GET out), from matching_rules alone."""
    sent = (method,) + overrides
    methods = list(dict.fromkeys(
        sent + (("GET",) if "HEAD" in sent else ())))
    decided, as_sent, dropped = [], [], False
    for reading, loose in readings(path):
        by = {}
        for m in methods:
            found = matching_rules(policy_.rules, m, host, reading, loose)
            by[m] = found[0] if found else policy_.default
        as_sent.append(by[method])
        head = by.get("HEAD")
        if (head is not None and "GET" not in sent and not head.default
                and head.method == "HEAD"
                and head.ranked(loose)[:2] >= by["GET"].ranked(loose)[:2]):
            del by["GET"]
            dropped = True
        decided += by.values()
    first = decided[0]
    return (first, any(r.said != first.said for r in decided),
            any(r.said != first.said for r in as_sent), dropped)


class TestMethodReadingsAgainstBruteForce(unittest.TestCase):

    SEED = 20261126
    ROUNDS = 400

    def test_decide_blocks_exactly_when_some_pair_disagrees(self):
        rng = random.Random(self.SEED)
        by_method = dropped = 0
        for round_ in range(self.ROUNDS):
            chosen = {}
            for _ in range(rng.randint(1, 6)):
                key = (rng.choice(READING_METHODS + ("*",)), "a.example",
                       rng.choice(READING_RULE_PATHS))
                chosen[key] = f"{' '.join(key)} {rng.choice(NAMED_ACTIONS)}"
            policy_ = policy(*chosen.values(),
                             default=rng.choice(("allow", "block")))
            for method, path in itertools.product(READING_METHODS,
                                                  READING_PATHS):
                overrides = tuple(rng.sample(
                    ("GET", "HEAD", "DELETE", "PUT"), rng.randint(0, 2)))
                first, split, path_split, drop = brute_split(
                    policy_, method, "a.example", path, overrides)
                d = policy_.decide(method, "a.example", path, overrides)
                said = (f"seed {self.SEED} round {round_}: {method} {path} "
                        f"overrides={overrides}")
                self.assertEqual(d.reason == DROP_READINGS_SPLIT, split,
                                 said)
                self.assertEqual(d.rule, first, said)
                if not split:
                    self.assertEqual(d.blocked, first.action == "block",
                                     said)
                by_method += split and not path_split
                dropped += drop
        # A check that never met a split only a method's readings make, or
        # a GET a HEAD rule left out, would pass without either.
        self.assertGreater(by_method, self.ROUNDS)
        self.assertGreater(dropped, self.ROUNDS)


def _shown(decision):
    if decision.blocked:
        return "blocked"
    return "allowed keyed" if decision.keyed else "allowed keyless"


if __name__ == "__main__":
    unittest.main()
