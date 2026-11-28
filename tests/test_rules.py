"""Rules: their grammar, what each matches, and which one decides.

Everything here is inspect_document's, which the listener and every writer
of the document share, so a refusal tested here is one the loader gives and
one moathut gives before it writes.
"""

import fnmatch
import itertools
import random
import unittest

from moatery.inspect_document import (
    BLOCK_STATUS, DEFAULT_NAME, Rule, host_matches, host_within,
    loose_rule_path, loosen_path, matching_rules, parse_default,
    parse_rule, parse_rules, path_matches, path_readings, rule_host,
    rule_method, rule_path,
)


def rule(method, host, path, action="allow", **extra):
    return {"method": method, "host": host, "path": path,
            "action": action, **extra}


def deciding(rules, method, host, path):
    found = matching_rules(rules, method, host, path)
    return found[0].name if found else None


class TestWhatARuleMatches(unittest.TestCase):

    def test_a_name_matches_only_itself(self):
        self.assertTrue(host_matches("api.github.com", "api.github.com"))
        self.assertFalse(host_matches("api.github.com", "x.api.github.com"))
        self.assertFalse(host_matches("github.com", "api.github.com"))

    def test_a_suffix_pattern_matches_under_it_at_any_depth(self):
        self.assertTrue(host_matches("*.github.com", "api.github.com"))
        self.assertTrue(host_matches("*.github.com", "a.b.github.com"))

    def test_a_suffix_pattern_never_matches_its_own_name(self):
        self.assertFalse(host_matches("*.github.com", "github.com"))

    def test_a_suffix_pattern_matches_on_a_label_boundary(self):
        """`*.github.com` is not `*github.com`: `evilgithub.com` is
        someone else's name."""
        self.assertFalse(host_matches("*.github.com", "evilgithub.com"))

    def test_a_star_matches_any_host(self):
        self.assertTrue(host_matches("*", "example.com"))

    def test_a_prefix_matches_its_directory_and_under_it(self):
        self.assertTrue(path_matches("/ben/customs.git/*",
                                     "/ben/customs.git"))
        self.assertTrue(path_matches("/ben/customs.git/*",
                                     "/ben/customs.git/"))
        self.assertTrue(path_matches("/ben/customs.git/*",
                                     "/ben/customs.git/info/refs"))

    def test_a_prefix_matches_on_a_segment_boundary(self):
        self.assertFalse(path_matches("/ben/customs.git/*",
                                      "/ben/customs.gitx"))

    def test_an_exact_path_matches_only_itself(self):
        self.assertTrue(path_matches("/a", "/a"))
        self.assertFalse(path_matches("/a", "/a/"))
        self.assertFalse(path_matches("/a", "/a/b"))

    def test_a_star_matches_any_path(self):
        self.assertTrue(path_matches("*", "/"))
        self.assertTrue(path_matches("*", "/a/b"))

    def test_a_named_method_matches_only_itself(self):
        r = parse_rule(rule("post", "a.example", "*"))
        self.assertTrue(r.matches("POST", "a.example", "/"))
        self.assertFalse(r.matches("GET", "a.example", "/"))

    def test_the_default_matches_everything(self):
        d = parse_default({"action": "block"}, "inspect")
        self.assertTrue(d.matches("GET", "a.example", "/x"))

    def test_an_encoded_slash_is_matched_both_ways(self):
        """A rule matches each reading alone, so the two readings of one
        path can be decided by two rules, which Policy.decide refuses."""
        rules = [parse_rule(rule("*", "a.example", "/a/*")),
                 parse_rule(rule("*", "a.example", "/a%2Fb", "block"))]
        self.assertEqual(path_readings("/a%2Fb"), ("/a%2Fb", "/a/b"))
        self.assertEqual(
            [deciding(rules, "GET", "a.example", p)
             for p in path_readings("/a%2Fb")],
            ["* a.example /a%2Fb", "* a.example /a/*"])

    def test_a_loose_reading(self):
        for path, loose in (("/a/", "/a"), ("/A/B", "/a/b"),
                            ("/a;v=1/b", "/a/b"), ("/a%3Bv=1", "/a"),
                            ("/a/;x/b", "/a/b"), ("/", "/"),
                            ("/a%2Fb", "/a%2fb")):
            with self.subTest(path=path):
                self.assertEqual(loosen_path(path), loose)

    def test_a_rule_path_loosened(self):
        for path, loose in (("*", "*"), ("/A/*", "/a/*"), ("/a/", "/a"),
                            ("/;x/*", "*"), ("/a;v=1/*", "/a/*")):
            with self.subTest(path=path):
                self.assertEqual(loose_rule_path(path), loose)

    def test_a_loose_reading_is_matched_against_loose_paths(self):
        r = parse_rule(rule("POST", "forge.local",
                            "/ben/customs.git/git-receive-pack", "block"))
        for path in ("/ben/customs.git/git-receive-pack/",
                     "/Ben/customs.git/git-receive-pack",
                     "/ben/customs.git/git-receive-pack;x"):
            with self.subTest(path=path):
                self.assertFalse(r.matches("POST", "forge.local", path))
                self.assertTrue(r.matches("POST", "forge.local",
                                          loosen_path(path), loose=True))

    def test_a_loose_reading_ranks_by_loose_paths(self):
        """`/a;xxxxxxxx/*` is longer than `/a/b/*` as written, and
        shorter loosened, where it is `/a/*`."""
        rules = [parse_rule(rule("*", "a.example", "/a;xxxxxxxx/*")),
                 parse_rule(rule("*", "a.example", "/a/b/*", "block"))]
        found = matching_rules(rules, "GET", "a.example", "/a/b/c", True)
        self.assertEqual([r.name for r in found],
                         ["* a.example /a/b/*", "* a.example /a;xxxxxxxx/*"])



class TestWhichRuleDecides(unittest.TestCase):

    def test_host_comes_first(self):
        """A name beats a pattern however specific the pattern's path: a
        block on `/x` under `*.github.com` never reaches `api.github.com`,
        which a rule of its own allows."""
        rules = [parse_rule(rule("*", "api.github.com", "*")),
                 parse_rule(rule("*", "*.github.com", "/x", "block"))]
        self.assertEqual(deciding(rules, "GET", "api.github.com", "/x"),
                         "* api.github.com *")
        self.assertEqual(deciding(rules, "GET", "www.github.com", "/x"),
                         "* *.github.com /x")

    def test_a_longer_suffix_beats_a_shorter(self):
        rules = [parse_rule(rule("*", "*.com", "*")),
                 parse_rule(rule("*", "*.github.com", "*", "block")),
                 parse_rule(rule("*", "*", "*", "block"))]
        self.assertEqual(deciding(rules, "GET", "a.github.com", "/"),
                         "* *.github.com *")
        self.assertEqual(deciding(rules, "GET", "a.gitlab.com", "/"),
                         "* *.com *")
        self.assertEqual(deciding(rules, "GET", "a.org", "/"), "* * *")

    def test_then_path_exact_then_longer_prefix(self):
        rules = [parse_rule(rule("*", "h.example", "*")),
                 parse_rule(rule("*", "h.example", "/a/*", "block")),
                 parse_rule(rule("*", "h.example", "/a/b/*")),
                 parse_rule(rule("*", "h.example", "/a/b/c", "block"))]
        self.assertEqual(deciding(rules, "GET", "h.example", "/z"),
                         "* h.example *")
        self.assertEqual(deciding(rules, "GET", "h.example", "/a/z"),
                         "* h.example /a/*")
        self.assertEqual(deciding(rules, "GET", "h.example", "/a/b/z"),
                         "* h.example /a/b/*")
        self.assertEqual(deciding(rules, "GET", "h.example", "/a/b/c"),
                         "* h.example /a/b/c")

    def test_then_a_named_method(self):
        rules = [parse_rule(rule("*", "h.example", "/p")),
                 parse_rule(rule("POST", "h.example", "/p", "block"))]
        self.assertEqual(deciding(rules, "POST", "h.example", "/p"),
                         "POST h.example /p")
        self.assertEqual(deciding(rules, "GET", "h.example", "/p"),
                         "* h.example /p")

    def test_the_order_of_the_file_never_matters(self):
        rules = [parse_rule(rule("*", "forge.local", "/r.git/*")),
                 parse_rule(rule("POST", "forge.local",
                                 "/r.git/git-receive-pack", "block")),
                 parse_rule(rule("*", "*", "*", "block"))]
        for order in itertools.permutations(rules):
            self.assertEqual(
                deciding(order, "POST", "forge.local",
                         "/r.git/git-receive-pack"),
                "POST forge.local /r.git/git-receive-pack")

    def test_no_rule_matching_is_none(self):
        rules = [parse_rule(rule("*", "a.example", "*"))]
        self.assertEqual(matching_rules(rules, "GET", "b.example", "/"), [])

    def test_the_default_ranks_below_every_rule(self):
        d = parse_default({"action": "allow"}, "inspect")
        widest = parse_rule(rule("*", "*", "*", "block"))
        self.assertLess(d.rank, widest.rank)
        self.assertEqual(d.name, DEFAULT_NAME)


class TestReadingARule(unittest.TestCase):

    def refused(self, table, *words):
        with self.assertRaises(ValueError) as caught:
            parse_rule(table)
        for word in words:
            self.assertIn(word, str(caught.exception))
        return str(caught.exception)

    def test_a_rule_is_normalised(self):
        self.assertEqual(
            parse_rule(rule("get", "API.GitHub.com.", "/a/*")),
            Rule("GET", "api.github.com", "/a/*", "allow", None))

    def test_its_name_is_its_three_fields(self):
        self.assertEqual(parse_rule(rule("*", "*.x.com", "*")).name,
                         "* *.x.com *")

    def test_a_block_without_a_status_is_a_403(self):
        self.assertEqual(parse_rule(rule("*", "a", "*", "block")).status,
                         BLOCK_STATUS)
        self.assertEqual(BLOCK_STATUS, 403)

    def test_a_block_keeps_its_status(self):
        self.assertEqual(
            parse_rule(rule("*", "a", "*", "block", status=202)).status,
            202)

    def test_an_allow_and_a_splice_have_no_status(self):
        self.assertIsNone(parse_rule(rule("*", "a", "*")).status)
        self.assertIsNone(parse_rule(rule("*", "a", "*", "splice")).status)

    def test_not_a_table(self):
        self.refused(["*", "a", "*", "allow"], "not a table")

    def test_an_unknown_key(self):
        self.refused(rule("*", "a", "*", methods=["GET"]), "'methods'")

    def test_an_allow_takes_a_credential(self):
        self.assertEqual(
            parse_rule(rule("*", "a", "*", credential="gh")).credential,
            "gh")
        self.assertIsNone(parse_rule(rule("*", "a", "*")).credential)

    def test_each_of_the_four_is_stated(self):
        for key in ("method", "host", "path", "action"):
            table = rule("*", "a", "*")
            del table[key]
            with self.subTest(key=key):
                self.refused(table, repr(key))

    def test_a_method(self):
        for bad in ("", "G ET", "G*T", "GET\n", 5, None):
            with self.subTest(method=bad):
                with self.assertRaises(ValueError):
                    rule_method(bad)
        self.assertEqual(rule_method("purge"), "PURGE")

    def test_a_host_wildcard_other_than_a_leading_label(self):
        for bad in ("a.*.com", "*a.com", "a*.com", "*.*.com", "a.com.*",
                    "**.com"):
            with self.subTest(host=bad):
                with self.assertRaises(ValueError) as caught:
                    rule_host(bad)
                self.assertIn("*", str(caught.exception))

    def test_a_host_spelt_with_what_no_name_is(self):
        for bad in ("a?.com", "[ab].com", "a b.com", "a/b", "*.a?.com",
                    "a'.com"):
            with self.subTest(host=bad):
                with self.assertRaises(ValueError):
                    rule_host(bad)

    def test_a_host_with_an_empty_label(self):
        for bad in ("a..com", ".a.com", "*..com", "*.a..com"):
            with self.subTest(host=bad):
                with self.assertRaises(ValueError) as caught:
                    rule_host(bad)
                self.assertIn("empty label", str(caught.exception))

    def test_a_leading_star_with_no_name_after_it(self):
        """`*.` normalises as a name with a root dot, to `*`: taken, it
        would be a rule for every host where one name's was meant."""
        for bad in ("*.", " *. ", "*.\t"):
            with self.subTest(host=bad):
                with self.assertRaises(ValueError) as caught:
                    rule_host(bad)
                self.assertIn("followed by a name", str(caught.exception))
        self.assertEqual(rule_host(" * "), "*")
        self.assertEqual(rule_host("*.a.com."), "*.a.com")

    def test_an_address_spelt_other_than_as_four_decimal_numbers(self):
        """The resolver reads each of these as 127.0.0.1, so a rule for
        one spelling would leave the address open by the others."""
        for bad in ("127.1", "2130706433", "0x7f.0.0.1", "0X7F000001",
                    "0177.0.0.1", "127.0.0.01", "127.000.0.1"):
            with self.subTest(host=bad):
                with self.assertRaises(ValueError) as caught:
                    rule_host(bad)
                self.assertIn("written '127.0.0.1'", str(caught.exception))
        with self.assertRaises(ValueError) as caught:
            rule_host("0")
        self.assertIn("written '0.0.0.0'", str(caught.exception))
        for good in ("127.0.0.1", "169.254.169.254", "10.0.0.5",
                     "1.2.3.4.5", "256.1.1.1.example", "x.127.1"):
            with self.subTest(host=good):
                self.assertEqual(rule_host(good), good)

    def test_no_host(self):
        for bad in ("", "  ", None, 3):
            with self.subTest(host=bad):
                with self.assertRaises(ValueError):
                    rule_host(bad)

    def test_a_path_not_beginning_with_a_slash(self):
        for bad in ("a/b", "", "**", "%2F"):
            with self.subTest(path=bad):
                with self.assertRaises(ValueError):
                    rule_path(bad)

    def test_a_path_holding_whitespace_a_query_or_a_fragment(self):
        for bad, word in (("/a b", "' '"), ("/a\tb", "'\\t'"),
                          ("/a?x=1", "query"), ("/a#b", "fragment"),
                          ("/a\x00", "'\\x00'")):
            with self.subTest(path=bad):
                with self.assertRaises(ValueError) as caught:
                    rule_path(bad)
                self.assertIn(word, str(caught.exception))

    def test_a_star_anywhere_but_a_final_slash_star(self):
        for bad in ("/repos/*/pulls", "/a*", "/a/b*", "/*/a/*", "/a/**"):
            with self.subTest(path=bad):
                with self.assertRaises(ValueError) as caught:
                    rule_path(bad)
                self.assertIn("*", str(caught.exception))

    def test_a_star_inside_says_what_to_write(self):
        with self.assertRaises(ValueError) as caught:
            rule_path("/repos/*/pulls")
        self.assertIn("/repos/*", str(caught.exception))
        self.assertIn("blocks under it", str(caught.exception))

    def test_slash_star_is_written_star(self):
        with self.assertRaises(ValueError) as caught:
            rule_path("/*")
        self.assertIn("written *", str(caught.exception))

    def test_a_prefix_ending_in_a_slash(self):
        with self.assertRaises(ValueError) as caught:
            rule_path("/a//*")
        self.assertIn("'/a/*'", str(caught.exception))
        with self.assertRaises(ValueError) as caught:
            rule_path("//*")
        self.assertIn("'*'", str(caught.exception))

    def test_a_path_normalise_path_would_change_gives_the_form(self):
        for bad, form in (("/a/./b", "'/a/b'"), ("/a//b", "'/a/b'"),
                          ("/%7euser", "'/~user'"), ("/a%2fb", "'/a%2Fb'"),
                          ("/a/../b/*", "'/b/*'"), ("/a/.", "'/a/'"),
                          ("/a/./*", "'/a/*'")):
            with self.subTest(path=bad):
                with self.assertRaises(ValueError) as caught:
                    rule_path(bad)
                self.assertIn(form, str(caught.exception))

    def test_an_escape_origins_decode_is_written_decoded(self):
        """A request's decoded reading is matched against the rule, so a
        rule spelt with the escape would match only the request that
        sent it."""
        for bad, form in (("/v1/m%3Agenerate", "'/v1/m:generate'"),
                          ("/%40types/*", "'/@types/*'"),
                          ("/a%2Cb%3Dc", "'/a,b=c'"),
                          ("/a%3Bb", "'/a;b'"),
                          ("/a%7Bb%7D", "'/a{b}'")):
            with self.subTest(path=bad):
                with self.assertRaises(ValueError) as caught:
                    rule_path(bad)
                self.assertIn(form, str(caught.exception))
        with self.assertRaises(ValueError) as caught:
            rule_path("/a%2Ab")
        self.assertIn("%2A", str(caught.exception))
        for good in ("/a%20b", "/a%25b", "/a%3Fb", "/a%23b", "/a%00b",
                     "/caf%C3%A9", "/v1/m:generate", "/@types/*"):
            with self.subTest(path=good):
                self.assertEqual(rule_path(good), good)

    def test_a_path_normalise_path_refuses(self):
        for bad in ("/a\\b", "/a/..;/b", "/a%zz", "/v2/..%2Fadmin"):
            with self.subTest(path=bad):
                with self.assertRaises(ValueError):
                    rule_path(bad)

    def test_a_path_that_is_not_ascii_gives_its_encoded_form(self):
        """A request's head is ASCII, so a path spelt otherwise would
        match nothing."""
        for bad, form in (("/café", "'/caf%C3%A9'"),
                          ("/café/*", "'/caf%C3%A9/*'")):
            with self.subTest(path=bad):
                with self.assertRaises(ValueError) as caught:
                    rule_path(bad)
                self.assertIn(form, str(caught.exception))

    def test_a_prefix_whose_stem_ends_in_an_encoded_slash(self):
        """Read split, every path under it has an empty segment, which is
        refused before any rule is asked, so it is its stem alone."""
        with self.assertRaises(ValueError) as caught:
            rule_path("/a%2F/*")
        self.assertIn("written '/a%2F'", str(caught.exception))

    def test_paths_that_are_written_as_they_are_read(self):
        for good in ("/", "/a", "/a/", "/a/*", "/ben/customs.git/*",
                     "/a%2Fb", "/a;b", "/~user", "*"):
            with self.subTest(path=good):
                self.assertEqual(rule_path(good), good)

    def test_an_action_not_in_the_three(self):
        self.refused(rule("*", "a", "*", "pipe"), "'pipe'")
        self.refused(rule("*", "a", "*", "Allow"), "'Allow'")

    def test_a_status_on_an_allow_or_a_splice(self):
        for action in ("allow", "splice"):
            with self.subTest(action=action):
                self.refused(rule("*", "a", "*", action, status=403),
                             "status")

    def test_a_status_that_is_not_an_int(self):
        for bad in (True, False, "403", 403.0, None):
            with self.subTest(status=bad):
                self.refused(rule("*", "a", "*", "block", status=bad),
                             "not a status code")

    def test_a_status_outside_2xx_4xx_and_5xx(self):
        for bad in (100, 199, 300, 302, 399, 600, 0, -1):
            with self.subTest(status=bad):
                self.refused(rule("*", "a", "*", "block", status=bad),
                             "1xx")
        for good in (200, 202, 204, 299, 400, 403, 451, 599):
            with self.subTest(status=good):
                self.assertEqual(parse_rule(
                    rule("*", "a", "*", "block", status=good)).status,
                    good)

    def test_a_refusal_names_the_rule(self):
        message = self.refused(rule("GET", "a.example", "/x y"))
        self.assertIn("rule GET a.example /x y", message)


class TestReadingTheDefault(unittest.TestCase):

    def test_an_allow_or_a_block(self):
        self.assertEqual(parse_default({"action": "allow"}, "inspect"),
                         Rule("*", "*", "*", "allow", None, default=True))
        self.assertEqual(
            parse_default({"action": "block", "status": 202},
                          "inspect").status, 202)
        self.assertEqual(
            parse_default({"action": "block"}, "inspect").status, 403)

    def test_never_a_splice(self):
        with self.assertRaises(ValueError) as caught:
            parse_default({"action": "splice"}, "inspect")
        self.assertIn("splice names no rule names", str(caught.exception))

    def test_refusals(self):
        for bad in ({}, {"action": "deny"}, {"action": "allow",
                                             "status": 200},
                    {"action": "block", "status": 301},
                    {"action": "block", "reason": "x"}, "block",
                    {"action": "block", "credential": "gh"}):
            with self.subTest(default=bad):
                with self.assertRaises(ValueError):
                    parse_default(bad, "inspect")

    def test_under_tls_splice_it_is_a_bare_block(self):
        self.assertEqual(
            parse_default({"action": "block"}, "splice").action, "block")
        for bad in ({"action": "allow"},
                    {"action": "block", "status": 403}):
            with self.subTest(default=bad):
                with self.assertRaises(ValueError) as caught:
                    parse_default(bad, "splice")
                self.assertIn("tls 'splice'", str(caught.exception))


class TestReadingTheRules(unittest.TestCase):

    def refused(self, tables, *words, tls="inspect"):
        with self.assertRaises(ValueError) as caught:
            parse_rules(tables, tls)
        for word in words:
            self.assertIn(word, str(caught.exception))

    def test_not_a_list(self):
        self.refused({"method": "*"}, "not a list")

    def test_one_method_host_and_path_twice(self):
        self.refused([rule("*", "a.example", "/x"),
                      rule("*", "a.example", "/x", "block")],
                     "* a.example /x", "twice")

    def test_twice_once_normalised(self):
        self.refused([rule("get", "A.example.", "/x"),
                      rule("GET", "a.example", "/x")], "twice")

    def test_two_rules_a_loose_reading_cannot_tell_apart(self):
        for a, b in (("/x", "/X"), ("/x", "/x/"), ("/x", "/x;v=1"),
                     ("/x/*", "/X/*")):
            with self.subTest(a=a, b=b):
                self.refused([rule("*", "a.example", a),
                              rule("*", "a.example", b, "block")],
                             f"* a.example {a}", f"* a.example {b}",
                             "case, ;params or a trailing /")
        self.refused([rule("*", "a.example", "/x", "block"),
                      rule("*", "a.example", "/X", "block", status=404)],
                     "decide differently")

    def test_two_rules_a_loose_reading_cannot_tell_apart_deciding_alike(
            self):
        parse_rules([rule("*", "a.example", "/x", "block"),
                     rule("*", "a.example", "/X/", "block")], "inspect")

    def test_loose_twins_whose_methods_overlap(self):
        """GET is under *: `GET /admin/Keys` would decide GET's loose
        readings of the block's path."""
        self.refused([rule("GET", "a.example", "/admin/Keys"),
                      rule("*", "a.example", "/admin/keys", "block")],
                     "GET a.example /admin/Keys", "* a.example /admin/keys")

    def test_a_method_rule_under_a_rule_of_one_path(self):
        parse_rules([rule("GET", "a.example", "/x"),
                     rule("*", "a.example", "/x", "block")], "inspect")

    def test_loose_twins_of_other_methods_or_shapes(self):
        parse_rules([rule("GET", "a.example", "/x"),
                     rule("POST", "a.example", "/X", "block"),
                     rule("*", "a.example", "/x/*", "block")], "inspect")

    def test_a_refusal_names_the_rule_by_its_place_when_it_must(self):
        self.refused([rule("*", "a", "*"), {"method": "*", "host": 3}],
                     "rule 1")

    def test_a_splice_of_a_method_or_a_path(self):
        self.refused([rule("GET", "a.example", "*", "splice")],
                     "never decrypted")
        self.refused([rule("*", "a.example", "/x", "splice")],
                     "never decrypted")

    def test_a_splice_of_every_host_under_inspect(self):
        self.refused([rule("*", "*", "*", "splice")], "tls 'splice'")

    def test_a_rule_at_or_inside_a_splice(self):
        """Beside `*.apple.com`, rules for `api.apple.com`,
        `*.cdn.apple.com` and `*.apple.com` itself are refused."""
        splice = rule("*", "*.apple.com", "*", "splice")
        for inside in (rule("*", "api.apple.com", "*"),
                       rule("GET", "api.apple.com", "*", "block"),
                       rule("*", "*.cdn.apple.com", "*"),
                       rule("*", "*.apple.com", "/x"),
                       rule("*", "*.cdn.apple.com", "*", "splice")):
            with self.subTest(rule=inside):
                self.refused([splice, inside], "inside splice")
                self.refused([inside, splice], "inside splice")

    def test_a_whole_host_block_inside_a_splice_is_taken(self):
        rules = parse_rules(
            [rule("*", "*.apple.com", "*", "splice"),
             rule("*", "tracking.apple.com", "*", "block"),
             rule("*", "*.ads.apple.com", "*", "block", status=202)],
            "inspect")
        self.assertEqual(len(rules), 3)

    def test_a_broader_rule_beside_a_splice_is_taken(self):
        rules = parse_rules(
            [rule("*", "*.apple.com", "*", "splice"),
             rule("*", "*.com", "/x"),
             rule("*", "*", "*", "block"),
             rule("*", "apple.com", "*")],
            "inspect")
        self.assertEqual(len(rules), 4)

    def test_under_tls_splice_an_allow_is_told_to_write_splice(self):
        self.refused([rule("*", "a.example", "*")], "write 'splice'",
                     tls="splice")

    def test_under_tls_splice_a_method_or_a_path(self):
        self.refused([rule("GET", "a.example", "*", "block")],
                     "method and path", tls="splice")
        self.refused([rule("*", "a.example", "/x", "block")],
                     "method and path", tls="splice")

    def test_under_tls_splice_a_status(self):
        self.refused([rule("*", "a.example", "*", "block", status=403)],
                     "no status", tls="splice")

    def test_under_tls_splice_a_splice_of_every_host_is_taken(self):
        rules = parse_rules([rule("*", "*", "*", "splice"),
                             rule("*", "bad.example", "*", "block")],
                            "splice")
        self.assertEqual(len(rules), 2)

    def test_none_is_none(self):
        self.assertEqual(parse_rules([], "inspect"), ())


class TestHostWithin(unittest.TestCase):

    def test_the_cases(self):
        self.assertTrue(host_within("*.apple.com", "*.apple.com"))
        self.assertTrue(host_within("*.apple.com", "api.apple.com"))
        self.assertTrue(host_within("*.apple.com", "a.b.apple.com"))
        self.assertTrue(host_within("*.apple.com", "*.cdn.apple.com"))
        self.assertTrue(host_within("*", "*.apple.com"))
        self.assertTrue(host_within("a.apple.com", "a.apple.com"))
        self.assertFalse(host_within("*.apple.com", "apple.com"))
        self.assertFalse(host_within("*.apple.com", "*.com"))
        self.assertFalse(host_within("*.apple.com", "*"))
        self.assertFalse(host_within("*.apple.com", "xapple.com"))
        self.assertFalse(host_within("a.apple.com", "*.a.apple.com"))


# --- Randomised: the ranking against a brute-force answer ---

HOSTS = ("example.com", "b.example.com", "a.b.example.com", "*.example.com",
         "*.b.example.com", "*.a.b.example.com", "*.com", "*", "other.org",
         "*.org")
PATHS = ("/", "/a", "/a/", "/a/b", "/a/b/c", "/a/*", "/a/b/*", "/a/b/c/*",
         "/x", "/x/*", "*")
METHODS = ("GET", "POST", "*")
REQUEST_HOSTS = ("example.com", "b.example.com", "a.b.example.com",
                 "c.a.b.example.com", "x.example.com", "other.org",
                 "elsewhere.net")
REQUEST_PATHS = ("/", "/a", "/a/", "/a/b", "/a/b/c", "/a/b/c/d", "/x",
                 "/x/y", "/ax", "/q")
REQUEST_METHODS = ("GET", "POST", "PUT")


def brute_matches(r, method, host, path):
    """Whether a rule matches, by fnmatch rather than by the code under
    test. fnmatch's `*` crosses dots and slashes, which is what `*.d` and
    `P/*` mean once the bare `P` is added."""
    if r.method != "*" and r.method != method:
        return False
    if r.host != "*" and not fnmatch.fnmatchcase(host, r.host):
        return False
    if r.path == "*":
        return True
    if r.path.endswith("/*"):
        return (path == r.path[:-2]
                or fnmatch.fnmatchcase(path, r.path))
    return path == r.path


def _kind(value, pattern_prefix):
    if value == "*":
        return 0
    if value.startswith(pattern_prefix) or value.endswith(pattern_prefix):
        return 1
    return 2


def more_specific(a, b):
    """Whether `a` outranks `b`, asked one field at a time, as "Which rule
    decides" words it, and not by the rank tuple."""
    for x, y, mark in ((a.host, b.host, "*."), (a.path, b.path, "/*")):
        if x == y:
            continue
        kx, ky = _kind(x, mark), _kind(y, mark)
        if kx != ky:
            return kx > ky
        if len(x) != len(y):
            return len(x) > len(y)
        raise AssertionError(f"{a.name} and {b.name} rank level")
    if a.method != b.method:
        return b.method == "*"
    raise AssertionError(f"{a.name} and {b.name} are one rule")


class TestRankingAgainstBruteForce(unittest.TestCase):

    SEED = 20261125
    ROUNDS = 400

    def test_matching_rules_is_the_pairwise_order(self):
        rng = random.Random(self.SEED)
        for round_ in range(self.ROUNDS):
            tables, actions = {}, {}
            for _ in range(rng.randint(1, 14)):
                key = (rng.choice(METHODS), rng.choice(HOSTS),
                       rng.choice(PATHS))
                # Rules whose paths differ only loosely decide alike, or
                # the document is refused.
                action = actions.setdefault(
                    (key[1], loose_rule_path(key[2])),
                    rng.choice(("allow", "block")))
                tables[key] = rule(*key, action)
            rules = parse_rules(list(tables.values()), "inspect")
            for method, host, path in itertools.product(
                    REQUEST_METHODS, REQUEST_HOSTS, REQUEST_PATHS):
                found = matching_rules(rules, method, host, path)
                where = (f"seed {self.SEED} round {round_}: "
                         f"{method} {host}{path}")
                self.assertEqual(
                    set(found),
                    {r for r in rules
                     if brute_matches(r, method, host, path)}, where)
                for a, b in itertools.combinations(found, 2):
                    self.assertTrue(more_specific(a, b),
                                    f"{where}: {a.name} before {b.name}")
                self.assertEqual(len({r.rank for r in found}), len(found),
                                 f"{where}: two rules rank level")


if __name__ == "__main__":
    unittest.main()
