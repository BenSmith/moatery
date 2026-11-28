"""The Forgejo publish job builds an RPM for every Fedora Copr builds for.

The RPM installs into the site-packages of the Python it is built
against and requires that python(abi), so a Fedora with a newer Python
cannot install another Fedora's build: a hypervisor image for Fedora 45
(Python 3.15) refused the Fedora 44 build when the registry held only
that one.

A dispatch on a branch other than main publishes to groups of that
branch's, with the branch and commit in the release, for a hypervisor
branch build to install; the prune workflow empties them.
"""
import gzip
import http.server
import os
import re
import subprocess
import threading
import unittest

from tests import REPO_ROOT

SCRIPTS = REPO_ROOT / ".forgejo/scripts"
# The characters rpm allows in a Release.
RELEASE = re.compile(r"[A-Za-z0-9._+~^]+")


def packit_versions():
    text = (REPO_ROOT / ".packit.yaml").read_text()
    return sorted(set(re.findall(r"- fedora-(\d+)-x86_64", text)))


def publish_job():
    text = (REPO_ROOT / ".forgejo/workflows/unit.yml").read_text()
    return text[text.index("\n  publish:\n"):]


def prune_workflow():
    return (REPO_ROOT / ".forgejo/workflows/prune-branch-rpms.yml"
            ).read_text()


def names(branch, sha="0123456789abcdef", fedora="45"):
    out = subprocess.run([SCRIPTS / "branch-names.sh", branch, sha, fedora],
                         capture_output=True, text=True, check=True).stdout
    return dict(line.split("=", 1) for line in out.splitlines())


class PublishMatrix(unittest.TestCase):
    def test_the_matrix_is_the_copr_targets(self):
        m = re.search(r"fedora_version: \[([^\]]*)\]", publish_job())
        self.assertIsNotNone(m)
        versions = sorted(v.strip() for v in m.group(1).split(","))
        self.assertEqual(versions, packit_versions())
        self.assertTrue(packit_versions())

    def test_each_build_is_made_on_its_fedora(self):
        self.assertIn('--build-arg FEDORA_VERSION="$FEDORA_VERSION"',
                      publish_job())
        self.assertIn("FEDORA_VERSION: ${{ matrix.fedora_version }}",
                      publish_job())

    def test_each_build_goes_to_its_group(self):
        job = publish_job()
        self.assertIn('.forgejo/scripts/branch-names.sh "$BRANCH" "$SHA" '
                      '"$FEDORA_VERSION"\n          >> "$GITHUB_ENV"', job)
        self.assertIn("BRANCH: ${{ github.ref_name }}", job)
        self.assertIn("SHA: ${{ github.sha }}", job)
        self.assertIn('--upload-file "$rpm" "$API/$GROUP/upload"', job)
        self.assertRegex(job, r"API: .*/api/packages/\$\{\{ "
                              r"github\.repository_owner \}\}/rpm\n")

    def test_the_release_reaches_the_rpm(self):
        """The workflow's build-arg, the Containerfile's ARG in the stage
        that runs `just rpm`, and the recipe's serial: drop any one and
        a branch's RPM is main's version from another group."""
        self.assertIn('--build-arg BRANCH_RELEASE="$BRANCH_RELEASE"',
                      publish_job())
        build = (REPO_ROOT / "rpm/Containerfile").read_text().split(
            "\nFROM ")[1]
        self.assertLess(build.index("\nARG BRANCH_RELEASE=\n"),
                        build.index("\nRUN just test && just rpm"))
        justfile = (REPO_ROOT / "justfile").read_text()
        recipe = justfile[justfile.index("\nrpm:\n"):]
        self.assertRegex(recipe.split("\n\n")[0],
                         r'serial="\$\(date \+%Y%m%d%H%M%S\)'
                         r'\$\{BRANCH_RELEASE:\+\.\$BRANCH_RELEASE\}"')

    def test_a_push_on_main_or_a_dispatch_off_it_publishes(self):
        cond = re.search(r"\n    if: >-\n((?:      .*\n)+)", publish_job())
        self.assertEqual(" ".join(cond.group(1).split()),
                         "(github.event_name == 'push' && "
                         "github.ref == 'refs/heads/main') || "
                         "(github.event_name == 'workflow_dispatch' && "
                         "github.ref != 'refs/heads/main')")

    def test_the_image_tag_is_unique_per_run_and_entry(self):
        self.assertIn("ci-${{ github.run_id }}-${{ matrix.fedora_version }}",
                      publish_job())


class BranchNames(unittest.TestCase):
    def test_main_publishes_as_it_always_has(self):
        self.assertEqual(names("main"),
                         {"GROUP": "fedora-45", "BRANCH_RELEASE": ""})

    def test_a_branch_gets_its_group_and_release(self):
        self.assertEqual(names("Fix/no-Hosts.2", fedora="44"),
                         {"GROUP": "branch-fix-no-hosts-2-fedora-44",
                          "BRANCH_RELEASE": "fix_no_hosts_2.0123456"})

    def test_the_release_is_one_rpm_accepts(self):
        for branch in ("filters-design", "a/b", "x_y", "UP.per"):
            with self.subTest(branch=branch):
                self.assertRegex(names(branch)["BRANCH_RELEASE"], RELEASE)
                self.assertRegex(names(branch)["GROUP"],
                                 r"\Abranch-[a-z0-9-]+-fedora-45\Z")


class Registry(http.server.BaseHTTPRequestHandler):
    """Groups of package hrefs, as Forgejo's RPM registry lists and
    deletes them."""
    groups = {}
    refuse = set()
    token = "t0ken"
    prefix = "/api/packages/o/rpm/"

    def log_message(self, *args):
        pass

    def _group_and_rest(self):
        if self.headers["Authorization"] != f"token {self.token}":
            self.send_error(401)
            return None, None
        if not self.path.startswith(self.prefix):
            self.send_error(400)
            return None, None
        group, _, rest = self.path[len(self.prefix):].partition("/")
        if group not in self.groups:
            self.send_error(404)
            return None, None
        return group, rest

    def do_GET(self):
        group, rest = self._group_and_rest()
        if group is None:
            return
        if rest != "repodata/primary.xml.gz":
            self.send_error(400)
            return
        locs = "".join(
            f'<package type="rpm"><location href="{h}"/></package>'
            for h in self.groups[group])
        body = gzip.compress(
            ('<metadata xmlns="http://linux.duke.edu/metadata/common">'
             f"{locs}</metadata>").encode())
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_DELETE(self):
        group, rest = self._group_and_rest()
        if group is None:
            return
        hit = [h for h in self.groups[group] if h.rsplit("/", 1)[0] == rest]
        if not hit or rest in self.refuse:
            self.send_error(404 if not hit else 500)
            return
        self.groups[group].remove(hit[0])
        self.send_response(204)
        self.end_headers()


def href(name, version, arch="noarch"):
    return (f"package/{name}/{version}/{arch}/"
            f"{name}-{version}.{arch}.rpm")


class Prune(unittest.TestCase):
    def setUp(self):
        Registry.groups = {}
        Registry.refuse = set()
        self.server = http.server.ThreadingHTTPServer(
            ("127.0.0.1", 0), Registry)
        threading.Thread(target=self.server.serve_forever,
                         daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)

    def prune(self, branch, *fedoras):
        env = dict(os.environ, PACKAGES="moatery",
                   PKG_PUBLISH_TOKEN=Registry.token,
                   API=f"http://127.0.0.1:{self.server.server_port}"
                       "/api/packages/o/rpm")
        return subprocess.run(
            [SCRIPTS / "prune-branch-rpms.sh", branch, *fedoras],
            capture_output=True, text=True, env=env, timeout=60)

    def test_it_empties_the_branchs_groups_of_its_packages_alone(self):
        """A workloadctl branch of the same name publishes to the same
        group; its RPMs are that repository's to prune."""
        ours = [href("moatery", "0.11.0-1.1.b_x.abc.fc45"),
                href("moatery", "0.11.0-1.2.b_x.def.fc45")]
        theirs = href("workloadctl", "0.3.0-1.1.b_x.123.fc45")
        main = [href("moatery", "0.11.0-1.3.fc45")]
        Registry.groups = {"branch-b-x-fedora-45": ours + [theirs],
                           "fedora-45": list(main)}
        run = self.prune("B/x", "43", "45")
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertEqual(Registry.groups["branch-b-x-fedora-45"], [theirs])
        self.assertEqual(Registry.groups["fedora-45"], main)
        self.assertIn("branch-b-x-fedora-43: not in the registry, skipped",
                      run.stdout)

    def test_a_refused_delete_fails_after_every_entry_is_tried(self):
        keep = href("moatery", "0.11.0-1.1.b.abc.fc44")
        gone = href("moatery", "0.11.0-1.2.b.def.fc44")
        Registry.groups = {"branch-b-fedora-44": [keep, gone]}
        Registry.refuse = {keep.rsplit("/", 1)[0]}
        run = self.prune("b", "44")
        self.assertEqual(run.returncode, 1)
        self.assertEqual(Registry.groups["branch-b-fedora-44"], [keep])
        self.assertIn("HTTP 500", run.stdout)
        self.assertIn("still lists", run.stdout)

    def test_main_is_refused(self):
        Registry.groups = {"fedora-45": [href("moatery", "1-1.fc45")]}
        for branch in ("main", ""):
            with self.subTest(branch=branch):
                run = self.prune(branch, "45")
                self.assertEqual(run.returncode, 1)
                self.assertEqual(len(Registry.groups["fedora-45"]), 1)

    def test_the_workflow_prunes_moatery_in_the_publish_fedoras(self):
        wf = prune_workflow()
        self.assertIn("PACKAGES: moatery\n", wf)
        m = re.search(r'prune-branch-rpms\.sh "\$BRANCH" ([\d ]+)\n', wf)
        self.assertEqual(sorted(m.group(1).split()), packit_versions())
        self.assertIn("BRANCH: ${{ inputs.branch }}", wf)
        self.assertRegex(wf, r"API: .*/api/packages/\$\{\{ "
                             r"github\.repository_owner \}\}/rpm\n")


if __name__ == "__main__":
    unittest.main()
