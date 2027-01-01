"""Tests for dist_tag.sh: the npm dist-tag that a release version gets.

The script runs with the pinned Node 24 and the semver module of its npm,
on package documents that the tests write, so the tests use no network,
host Node or jq."""

import json
import os
import subprocess
import tempfile
import unittest


def runfile(variable):
    root = os.environ.get("RUNFILES_DIR") or os.environ["TEST_SRCDIR"]
    return os.path.join(root, *os.environ[variable].split("/"))


SCRIPT = runfile("RUSTLEAKS_TEST_SCRIPT")
NODE = runfile("RUSTLEAKS_TEST_NODE")
MISSING = object()


class DistTagTest(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)

    def run_script(self, version, document, node=NODE):
        """Runs the script on a document, a JSON value or raw text, and
        returns the completed process."""
        path = os.path.join(self.folder.name, "document.json")
        with open(path, "w", encoding="utf-8") as f:
            f.write(document if isinstance(document, str) else json.dumps(document))
        environment = {"PATH": os.environ.get("PATH", "/bin:/usr/bin"), "NODE_OPTIONS": "--require=/nonexistent"}
        return subprocess.run(
            ["bash", SCRIPT, node, version, path],
            capture_output=True,
            text=True,
            env=environment,
            check=False,
        )

    def tag(self, version, latest=MISSING, next_tag=MISSING, extra=None):
        """Returns the dist-tag to publish with for a document with these
        dist-tags, and the dist-tag to move after it, if any, on a second
        line."""
        tags = dict(extra or {})
        if latest is not MISSING:
            tags["latest"] = latest
        if next_tag is not MISSING:
            tags["next"] = next_tag
        result = self.run_script(version, {"name": "rustleaks", "dist-tags": tags})
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stderr, "")
        self.assertTrue(result.stdout.endswith("\n"), repr(result.stdout))
        return result.stdout[:-1]

    def refusal(self, version, document):
        """Returns the one line that the script prints when it refuses."""
        result = self.run_script(version, document)
        self.assertEqual(result.returncode, 1, (result.stdout, result.stderr))
        self.assertEqual(result.stdout, "")
        lines = result.stderr.splitlines()
        self.assertEqual(len(lines), 1, result.stderr)
        self.assertTrue(lines[0].startswith("dist_tag.sh: "), lines[0])
        return lines[0]

    def test_stable_versions_never_move_latest_back(self):
        for version, latest, expected in [
            ("0.3.0", "0.0.0", "latest"),
            ("0.3.0", "0.2.9", "latest"),
            ("0.10.0", "0.9.3", "latest"),
            ("1.0.0", "0.10.0", "latest"),
            # A rerun after a partial publish.
            ("0.3.0", "0.3.0", "latest"),
            # A back-port.
            ("0.2.6", "0.3.0", "latest-0.2"),
            ("1.0.1", "1.1.0", "latest-1.0"),
            ("0.9.3", "0.10.0", "latest-0.9"),
        ]:
            with self.subTest(version=version, latest=latest):
                self.assertEqual(self.tag(version, latest=latest), expected)

    def test_a_stable_version_moves_an_older_next(self):
        # A newer or equal next stays, as on a rerun after next moved.
        self.assertEqual(self.tag("0.3.0", latest="0.2.0", next_tag="0.4.0-alpha.1"), "latest")
        self.assertEqual(self.tag("0.3.0", latest="0.2.0", next_tag="0.3.0"), "latest")
        self.assertEqual(self.tag("0.3.0", latest="0.2.0"), "latest")
        # An older next moves with latest.
        for next_tag in ["0.3.0-alpha.3", "0.3.0-rc.1", "0.2.0", "0.1.0-alpha.1"]:
            with self.subTest(next_tag=next_tag):
                self.assertEqual(
                    self.tag("0.3.0", latest="0.2.0", next_tag=next_tag), "latest\nnext"
                )
        self.assertEqual(self.tag("0.3.0", latest="0.3.0", next_tag="0.3.0-rc.1"), "latest\nnext")
        # A back-port moves neither.
        self.assertEqual(self.tag("0.2.6", latest="0.3.0", next_tag="0.2.6-rc.1"), "latest-0.2")
        line = self.refusal("0.3.0", {"name": "rustleaks", "dist-tags": {"latest": "0.2.0", "next": "v0.3.0-rc.1"}})
        self.assertIn("not a semantic version", line)

    def test_latest_must_name_a_stable_version(self):
        for latest in ["0.4.0-rc.1", "v0.4.0", "0.4", "", 4, None]:
            with self.subTest(latest=latest):
                line = self.refusal("0.3.0", {"dist-tags": {"latest": latest}})
                self.assertIn("not a stable version", line)
        line = self.refusal("0.3.0", {"name": "rustleaks", "dist-tags": {"next": "0.3.0-rc.1"}})
        self.assertEqual(line, "dist_tag.sh: \"rustleaks\" has no dist-tag latest")
        self.refusal("0.3.0", {"name": "rustleaks"})

    def test_pre_releases_never_move_next_back(self):
        for version, current, expected in [
            ("0.3.0-alpha.4", MISSING, "next"),
            ("0.3.0-alpha.4", "0.3.0-alpha.3", "next"),
            # Numeric identifiers compare as numbers, and alphanumeric ones
            # in ASCII order.
            ("0.3.0-alpha.10", "0.3.0-alpha.9", "next"),
            ("1.0.0-rc.1", "1.0.0-beta.11", "next"),
            ("0.3.0-alpha.1", "0.3.0-alpha", "next"),
            ("0.4.0-alpha.1", "0.3.0", "next"),
            # A rerun after a partial publish.
            ("0.3.0-alpha.4", "0.3.0-alpha.4", "next"),
            # An older pre-release, such as a back-port, gets its own tag.
            ("0.3.0-alpha.3", "0.3.0-alpha.4", "next-0.3"),
            ("0.3.0-alpha.9", "0.3.0-alpha.10", "next-0.3"),
            ("0.2.7-rc.1", "0.3.0-alpha.1", "next-0.2"),
            # A pre-release comes before the release of the same version.
            ("1.0.0-rc.1", "1.0.0", "next-1.0"),
        ]:
            with self.subTest(version=version, next=current):
                self.assertEqual(self.tag(version, latest="0.2.0", next_tag=current), expected)

    def test_a_pre_release_needs_no_latest(self):
        self.assertEqual(self.tag("0.3.0-alpha.1"), "next")
        self.assertEqual(self.tag("0.3.0-alpha.1", latest="0.4.0-rc.1"), "next")
        self.assertEqual(self.run_script("0.3.0-alpha.1", {}).stdout, "next\n")

    def test_next_must_name_a_semantic_version(self):
        for current in ["v0.4.0", "0.4", "", "latest", 4, None]:
            with self.subTest(next=current):
                line = self.refusal("0.3.0-alpha.1", {"dist-tags": {"next": current}})
                self.assertIn("not a semantic version", line)

    def test_version_must_be_a_release_version(self):
        for version in ["v0.3.0", "0.3", "0.3.0+build.1", "0.3.0-alpha.01", " 0.3.0", ""]:
            with self.subTest(version=version):
                line = self.refusal(version, {"dist-tags": {"latest": "0.2.0", "next": "0.3.0-alpha.1"}})
                self.assertIn("is not a release version", line)

    def test_documents_must_be_json_objects(self):
        self.assertIn("cannot read the package document", self.refusal("0.3.0", "not json"))
        for document in [[], "[]", "null", "5"]:
            with self.subTest(document=document):
                self.assertIn("not a JSON object", self.refusal("0.3.0", document))
        for tags in [[], "next", 5]:
            with self.subTest(tags=tags):
                self.assertIn("not a JSON object", self.refusal("0.3.0-alpha.1", {"dist-tags": tags}))

    def test_registry_text_stays_on_one_printable_line(self):
        line = self.refusal(
            "0.3.0",
            {"name": "rust\nleaks ", "dist-tags": {"latest": "0.4.0\n::error::forged\r"}},
        )
        self.assertNotIn("\r", line)
        self.assertTrue(all(" " <= character <= "~" for character in line), repr(line))
        self.assertTrue(line.startswith("dist_tag.sh: \"rust\\nleaks?\": "), line)

    def test_tags_never_read_as_version_ranges(self):
        # npm refuses a dist-tag that is a valid semver range.
        semver = os.path.join(os.path.dirname(NODE), "..", "lib", "node_modules", "npm", "node_modules", "semver")
        tags = ["latest", "next", "latest-0.2", "next-0.2", "latest-10.20", "next-10.20"]
        program = f"const s = require({json.dumps(semver)}); console.log(JSON.stringify({json.dumps(tags)}.map((t) => s.validRange(t))));"
        result = subprocess.run([NODE, "-e", program], capture_output=True, text=True, check=True)
        self.assertEqual(json.loads(result.stdout), [None] * len(tags))

    def test_arguments(self):
        result = subprocess.run(["bash", SCRIPT, NODE, "0.3.0"], capture_output=True, text=True, check=False)
        self.assertEqual(result.returncode, 2)
        self.assertIn("usage: dist_tag.sh NODE VERSION DOCUMENT", result.stderr)
        missing = self.run_script("0.3.0", {"dist-tags": {"latest": "0.2.0"}}, node=os.path.join(self.folder.name, "bin", "node"))
        self.assertNotEqual(missing.returncode, 0)
        self.assertEqual(missing.stdout, "")
        # A Node without the npm of its archive next to it.
        alone = os.path.join(self.folder.name, "alone", "bin", "node")
        os.makedirs(os.path.dirname(alone))
        os.symlink(NODE, alone)
        result = self.run_script("0.3.0", {"dist-tags": {"latest": "0.2.0"}}, node=alone)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stdout, "")
        self.assertEqual(result.stderr, "dist_tag.sh: cannot load the semver module of the npm next to NODE\n")


if __name__ == "__main__":
    unittest.main()
