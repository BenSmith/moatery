#!/usr/bin/env python3
"""What moatery.inspect_explain says of a policy: `report`'s lines and
`document`'s object, and the paths docs/INTERFACE.md publishes for the
object."""

import unittest

from moatery.inspect_document import RequestFilter, RequestFilters
from moatery.inspect_explain import document as explain_document, report
from moatery.inspect_policy import policy_from_document
from tests.policy_document import policy_document
from tests.test_interface import _assert_paths, status_paths


class TestExplain(unittest.TestCase):
    """The report answers with the inspector's own Policy methods, so what
    it says of a host is what the inspector does with it."""

    DOC = policy_document(
        "* pypi.org * allow", "* *.github.com * allow",
        "* *.pythonhosted.org * splice", "* git.internal * splice",
        "POST api.x /v1/* allow credential=k", "* api.x /models allow",
        "POST *.datadoghq.com /api/v2/logs block 202",
        internal_expected=["git.internal"])

    def _policy(self, doc=None):
        return policy_from_document(doc or self.DOC)

    def _report(self, host, method=None, path=None, doc=None):
        return "\n".join(report(self._policy(doc), host, method, path))

    def test_the_document_says_what_becomes_of_the_connection(self):
        """`tls.by` is the rule `sole` names, and a splice decides a
        request over http with its own action: forwarded."""
        splice = policy_document("* pypi.org * splice", tls="splice")
        for host, doc, want in (
                ("pypi.org", None, ("terminated", "* pypi.org *")),
                ("api.x", None, ("terminated", None)),
                ("nothing.example", None, ("terminated", "default")),
                ("files.pythonhosted.org", None,
                 ("spliced", "* *.pythonhosted.org *")),
                ("evil.example", splice, ("closed", "default"))):
            with self.subTest(host=host):
                said = explain_document(self._policy(doc), host)
                self.assertEqual(
                    (said["tls"]["connection"], said["tls"]["by"]), want)
        said = explain_document(self._policy(), "files.pythonhosted.org",
                                "GET", "/x")
        self.assertFalse(said["reads_https"])
        self.assertEqual(said["request"]["decision"]["action"], "splice")

    def test_a_host_a_pattern_allows(self):
        said = self._report("api.github.com", "DELETE", "/repos")
        self.assertIn("rules       1 matches it, most specific first, then "
                      "default:\n"
                      "                * *.github.com *  allow\n"
                      "                default           block 403", said)
        self.assertIn("listed      yes", said)
        self.assertIn("tls         terminated, every request allowed by "
                      "rule * *.github.com *", said)
        self.assertIn("credential  none", said)
        self.assertIn("request     DELETE /repos\n"
                      "                * *.github.com *  allow  <- decides\n"
                      "                default           block 403\n"
                      "              allowed", said)

    def test_a_host_its_rules_decide_one_by_one(self):
        said = self._report("api.x")
        self.assertIn("rules       2 match it", said)
        self.assertIn("* api.x /models   allow", said)
        self.assertIn("POST api.x /v1/*  allow credential=k", said)
        self.assertIn("tls         terminated, its requests decided one by "
                      "one", said)
        self.assertIn("credential  k, which the broker attaches", said)
        self.assertIn("every other request to api.x goes through the "
                      "broker without it", said)
        self.assertNotIn("  request ", said)
        for method, path, verdict in (
                ("POST", "/v1/m", "allowed, keyed with k"),
                ("GET", "/models", "allowed, keyless: through the broker without k"),
                ("GET", "/v1/m", "blocked, 403: blocked by rule"),
                ("POST", "/v1/a/../m?q=/x", "allowed, keyed with k")):
            with self.subTest(method=method, path=path):
                said = self._report("api.x", method, path)
                self.assertIn(f"request     {method} {path}", said)
                self.assertTrue(said.endswith(f"\n              {verdict}"))
        said = self._report("api.x", "POST", "/v1/../admin")
        self.assertIn("POST /v1/../admin (matched as /admin)", said)
        self.assertIn("default  block 403  <- decides", said)
        self.assertTrue(said.endswith("blocked, 403: blocked by rule"))
        self.assertIn("POST /v1/..;/admin: refused, 400: the segment",
                      self._report("api.x", "POST", "/v1/..;/admin"))
        self.assertTrue(self._report("api.x", path="/models").endswith(
            "allowed, keyless: through the broker without k"))
        self.assertTrue(self._report("api.x", "POST").endswith(
            "blocked, 403: blocked by rule"))

    def test_a_request_is_read_as_the_inspector_reads_it(self):
        """The method as sent, which the inspector refuses lowercase, and
        an encoded slash's two readings, each decided."""
        self.assertTrue(self._report("api.x", "post", "/v1/m").endswith(
            "post /v1/m: refused, 400: method 'post' is not uppercase"))
        said = self._report("api.x", "POST", "/v1/a%2fb")
        self.assertIn("POST /v1/a%2fb (matched as /v1/a%2Fb and as "
                      "/v1/a/b)\n              /v1/a%2Fb:", said)
        self.assertIn("\n              /v1/a/b:", said)
        self.assertTrue(said.endswith("allowed, keyed with k"))

    def test_readings_decided_differently(self):
        doc = policy_document("* a.example /a/* allow")
        said = self._report("a.example", "GET", "/a%2Fb", doc=doc)
        self.assertIn("/a%2Fb:\n                default  block 403  <- "
                      "decides", said)
        self.assertIn("/a/b:\n                * a.example /a/*  allow  "
                      "<- decides", said)
        self.assertTrue(said.endswith(
            "blocked, 403: readings decided differently"))

    def test_a_loose_reading_decided_differently(self):
        doc = policy_document(
            "* forge.local /ben/customs.git/* allow",
            "POST forge.local /ben/customs.git/git-receive-pack block")
        said = self._report("forge.local", "POST",
                            "/ben/customs.git/git-receive-pack/", doc=doc)
        self.assertIn("(matched as /ben/customs.git/git-receive-pack/ and "
                      "loosely as /ben/customs.git/git-receive-pack)", said)
        self.assertRegex(said, r"loosely /ben/customs\.git/git-receive-pack:"
                               r"\n +POST forge\.local /ben/customs\.git/"
                               r"git-receive-pack +block 403  <- decides")
        self.assertTrue(said.endswith(
            "blocked, 403: readings decided differently"))

    def test_a_head_is_read_as_a_get(self):
        doc = policy_document("* h * allow", "GET h /admin/* block")
        said = self._report("h", "HEAD", "/admin/u", doc=doc)
        self.assertIn("request     HEAD /admin/u\n"
                      "              HEAD /admin/u:\n"
                      "                * h *    allow  <- decides", said)
        self.assertIn("              GET /admin/u:\n"
                      "                GET h /admin/*  block 403  <- "
                      "decides", said)
        self.assertTrue(said.endswith(
            "blocked, 403: readings decided differently"))

    def test_a_head_rule_as_specific_as_the_get_rule_decides_alone(self):
        doc = policy_document("* h * allow", "GET h /admin/* block",
                              "HEAD h /admin/* allow")
        said = self._report("h", "HEAD", "/admin/u", doc=doc)
        self.assertIn("HEAD h /admin/*  allow  <- decides", said)
        self.assertIn("              GET /admin/u:\n"
                      "                GET not consulted: decided by its "
                      "own HEAD rule\n"
                      "              allowed", said)
        self.assertNotIn("GET h /admin/*  block 403  <- decides", said)

    def test_a_broader_head_rule_is_outranked(self):
        doc = policy_document("* h * allow", "GET h /admin/* block",
                              "HEAD h * allow")
        said = self._report("h", "HEAD", "/admin/u", doc=doc)
        self.assertIn("              GET /admin/u:\n"
                      "                HEAD rule outranked by GET rule\n"
                      "                GET h /admin/*  block 403  <- "
                      "decides", said)
        self.assertTrue(said.endswith(
            "blocked, 403: readings decided differently"))

    def test_an_override_is_a_reading(self):
        doc = policy_document("* h * allow", "DELETE h /repo/* block")
        said = "\n".join(report(self._policy(doc), "h", "POST", "/repo/x",
                                overrides=("delete",)))
        self.assertIn("request     POST /repo/x overriding as DELETE\n"
                      "              POST /repo/x:", said)
        self.assertIn("              DELETE /repo/x:\n"
                      "                DELETE h /repo/*  block 403  <- "
                      "decides", said)
        self.assertTrue(said.endswith(
            "blocked, 403: readings decided differently"))
        said = "\n".join(report(self._policy(doc), "h", "POST", "/repo/x",
                                overrides=("PUT",)))
        self.assertTrue(said.endswith("\n              allowed"))
        self.assertIn("refused, 400: method override 'DE LETE' is not a "
                      "token", "\n".join(report(
                          self._policy(doc), "h", overrides=("DE LETE",))))

    def test_a_loose_reading_no_rule_tells_apart_is_not_shown(self):
        doc = policy_document("* forge.local /ben/customs.git/* allow")
        said = self._report("forge.local", "GET",
                            "/ben/customs.git/Info/Refs/", doc=doc)
        self.assertNotIn("matched", said)
        self.assertNotIn("loosely", said)

    def test_a_host_no_rule_names(self):
        said = self._report("unknown.example", "GET", "/")
        self.assertIn("rules       none match it, so default decides:\n"
                      "                default  block 403", said)
        self.assertIn("listed      no: no rule names it", said)
        self.assertIn("tls         every request blocked, 403, by default",
                      said)
        self.assertTrue(said.endswith("blocked, 403: blocked by rule"))

    def test_a_host_no_request_to_could_be_allowed(self):
        said = self._report("http-intake.datadoghq.com", "POST",
                            "/api/v2/logs")
        self.assertIn("none could be allowed, so its origin is never "
                      "dialled", said)
        self.assertTrue(said.endswith("blocked, 202: blocked by rule"))

    def test_a_spliced_host_is_read_over_http_alone(self):
        """Splicing is the TLS plane's; the cleartext plane decides every
        request it reads."""
        said = self._report("git.internal", "GET", "/")
        self.assertIn("tls         spliced, by rule * git.internal *", said)
        self.assertIn("ClientHello carrying ECH", said)
        self.assertIn("internal    in internal_expected: in private "
                      "space, only at the addresses pinned at load", said)
        self.assertIn("\n              over https: not read, the connection "
                      "is spliced\n"
                      "              over http: allowed", said)
        doc = policy_document("* pypi.org * splice", tls="splice")
        said = self._report("pypi.org", "DELETE", "/x", doc=doc)
        self.assertIn("tls         spliced, by rule * pypi.org *", said)
        self.assertTrue(said.endswith("over http: allowed"))
        said = self._report("other.example", "GET", "/", doc=doc)
        self.assertIn("tls         closed after its ClientHello, by "
                      "default", said)
        self.assertIn("over https: not read, the connection is closed "
                      "after its ClientHello", said)
        self.assertTrue(said.endswith("over http: blocked, 403: blocked "
                                      "by rule"))

    def test_a_filtered_host_names_its_filter_and_the_verdict_too(self):
        policy = self._policy()._replace(
            request_filters=RequestFilters(
                (RequestFilter("api.*", "/usr/libexec/f"),), "d"))
        said = "\n".join(report(policy, "api.x", "POST", "/v1/m"))
        self.assertIn("filter      /usr/libexec/f, on each request with a "
                      "body a rule allows\n", said)
        self.assertIn("Content-Encoding", said)
        self.assertTrue(said.endswith(
            "allowed, keyed with k, then a body goes through "
            "/usr/libexec/f, which may refuse or rewrite it"))
        self.assertTrue("\n".join(report(policy, "api.x", "GET", "/v1/m"))
                        .endswith("blocked, 403: blocked by rule"))
        self.assertIn("filter      none", "\n".join(
            report(policy, "pypi.org")))

    def test_a_brokered_name_a_pattern_allows_is_said_keyless(self):
        """decide sends it through the broker without the key, so the
        hello's line says it is allowed, and the request's says how."""
        for doc in (policy_document("GET api.x /v1/* allow credential=k",
                                    default="allow"),
                    policy_document("GET api.x /v1/* allow credential=k",
                                    "* *.x * allow")):
            with self.subTest(doc=doc["rules"]):
                said = self._report("api.x", "GET", "/", doc=doc)
                self.assertTrue(said.endswith(
                    "allowed, keyless: through the broker without k"))
        said = self._report("api.x", doc=policy_document(
            "* api.x * allow credential=k"))
        self.assertIn("every request allowed by rule * api.x *, keyed "
                      "with k", said)

    def test_a_credential_that_cannot_be_read_is_said(self):
        said = "\n".join(report(self._policy(), "api.x",
                                credential_error="no credential k"))
        self.assertIn("credential  k, which the broker cannot attach: no "
                      "credential k", said)


class TestPublishedPaths(unittest.TestCase):

    def test_the_document_has_every_published_path_but_the_command_s(self):
        """A program reads these from `document` itself, and a key renamed
        would read as absent. `inspector_differs` is moathut explain's
        alone: the function never sees a running inspector."""
        policy = policy_from_document(policy_document(
            "* *.example.com * allow",
            "POST api.example.com /v1/* allow credential=k",
            internal_expected=["api.example.com"]))._replace(
                request_filters=RequestFilters(
                    (RequestFilter("api.example.com", "/usr/libexec/f"),),
                    "d"))
        doc = explain_document(policy, "api.example.com", "POST", "/v1/x",
                               overrides=("PUT",), credential_error="e")
        paths = status_paths(
            "inspect_explain.document and moathut explain --json")
        self.assertIn(("inspector_differs",), paths)
        self.assertNotIn("inspector_differs", doc)
        _assert_paths(self, doc, [p for p in paths
                                  if p != ("inspector_differs",)])


if __name__ == "__main__":
    unittest.main()
