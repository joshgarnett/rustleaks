"""Tests for verify_public.sh: the registry checks and the deadline.

The script runs with its own curl, date and sleep first on PATH. The fake
curl serves files from a route table, the fake date reads a clock file, and
the fake curl and the fake sleep move that clock, so the tests use no
network and do not wait."""

import base64
import hashlib
import io
import json
import os
import subprocess
import sys
import tarfile
import tempfile
import unittest

VERSION = "1.2.3-alpha.1"
TAG = "next"
REGISTRY = "https://registry.npmjs.org"
START = 1_000_000
DEADLINE = START + 30 * 60

# The fake curl. It reads its arguments as verify_public.sh passes them,
# logs each request, takes the time of the route from the clock, and on a
# route slower than --max-time stops at that limit as curl does.
FAKE_CURL = r'''
import json, os, sys

VALUE_FLAGS = {"--user-agent", "--connect-timeout", "--max-time", "--header", "--output", "--write-out"}
PLAIN_FLAGS = {"--globoff", "--silent", "--show-error", "--location"}
args = sys.argv[1:]
options = {}
urls = []
i = 0
while i < len(args):
    if args[i] in VALUE_FLAGS:
        options[args[i]] = args[i + 1]
        i += 2
    elif args[i] in PLAIN_FLAGS:
        i += 1
    elif args[i].startswith("-"):
        sys.exit(f"fake curl: unknown flag {args[i]}")
    else:
        urls.append(args[i])
        i += 1
if len(urls) != 1 or options.get("--write-out") != "%{http_code}" or "--output" not in options:
    sys.exit(f"fake curl: unexpected arguments {args}")
url = urls[0]
max_time = int(options["--max-time"])
with open(os.environ["FAKE_CLOCK"]) as f:
    now = int(f.read())
with open(os.environ["FAKE_LOG"], "a") as f:
    f.write(json.dumps({"at": now, "max_time": max_time, "url": url}) + "\n")
with open(os.environ["FAKE_ROUTES"]) as f:
    routes = json.load(f)
if url not in routes:
    sys.exit(f"fake curl: no route for {url}")
status, body, delay = [entry for entry in routes[url] if entry[0] <= now][-1][1:]
with open(os.environ["FAKE_CLOCK"], "w") as f:
    f.write(str(now + min(delay, max_time)))
if max_time < 1 or delay > max_time:
    sys.stdout.write("000")
    sys.exit(28)
with open(body, "rb") as source, open(options["--output"], "wb") as out:
    out.write(source.read())
sys.stdout.write(str(status))
'''

FAKE_DATE = """#!/bin/sh
test "$1" = +%s || exit 2
cat "$FAKE_CLOCK"
"""

FAKE_SLEEP = """#!/bin/sh
echo "$1" >> "$FAKE_SLEEPS"
echo $(($(cat "$FAKE_CLOCK") + $1)) > "$FAKE_CLOCK"
"""


def runfile(variable):
    root = os.environ.get("RUNFILES_DIR") or os.environ["TEST_SRCDIR"]
    return os.path.join(root, *os.environ[variable].split("/"))


class Registry:
    """The packages, their tarballs and the routes of the fake curl."""

    def __init__(self, folder):
        self.folder = folder
        self.routes = {}
        self.tarballs = []

    def file(self, name, data):
        path = os.path.join(self.folder, name)
        with open(path, "wb") as f:
            f.write(data)
        return path

    def route(self, url, *entries):
        """Entries of (from time, status, body file, seconds taken)."""
        self.routes[url] = [list(entry) for entry in entries]

    def package(self, short, listed_at=START, delay=1, served=None, change=None, tested_version=VERSION):
        """Adds a tested tarball and the registry files that match it.

        change, if given, receives the published manifest, the dist-tags and
        the provenance statement, and may change them before they are
        served."""
        name = f"@rustleaks/binding-{short}"
        manifest = {"name": name, "version": tested_version, "os": ["linux"], "cpu": ["x64"], "main": "index.js"}
        data = io.BytesIO()
        with tarfile.open(fileobj=data, mode="w:gz") as tar:
            content = json.dumps(manifest).encode()
            info = tarfile.TarInfo("package/package.json")
            info.size = len(content)
            tar.addfile(info, io.BytesIO(content))
        tarball = self.file(f"binding-{short}-{VERSION}.tgz", data.getvalue())
        self.tarballs.append(tarball)
        integrity = "sha512-" + base64.b64encode(hashlib.sha512(data.getvalue()).digest()).decode()
        tarball_url = f"{REGISTRY}/{name}/-/binding-{short}-{VERSION}.tgz"
        attestations_url = f"{REGISTRY}/-/npm/v1/attestations/{name}@{VERSION}"
        published = dict(manifest)
        published["dist"] = {
            "integrity": integrity,
            "tarball": tarball_url,
            "attestations": {"url": attestations_url, "provenance": {"predicateType": "https://slsa.dev/provenance/v1"}},
        }
        tags = {"latest": "1.2.2", TAG: VERSION}
        workflow = {
            "repository": "https://github.com/joshgarnett/rustleaks",
            "path": ".github/workflows/publish-node.yml",
            "ref": "refs/heads/main",
        }
        payload = {
            "subject": [
                {
                    "name": f"pkg:npm/%40rustleaks/binding-{short}@{VERSION}",
                    "digest": {"sha512": hashlib.sha512(data.getvalue()).hexdigest()},
                }
            ],
            "predicate": {"buildDefinition": {"externalParameters": {"workflow": workflow}}},
        }
        if change:
            change(published, tags, payload)
        listed = self.file(f"{short}-listed.json", json.dumps({"versions": {VERSION: published}, "dist-tags": tags}).encode())
        unlisted = self.file(f"{short}-unlisted.json", json.dumps({"versions": {}, "dist-tags": {"latest": "1.2.2"}}).encode())
        attestations = {
            "attestations": [
                {
                    "predicateType": "https://slsa.dev/provenance/v1",
                    "bundle": {"dsseEnvelope": {"payload": base64.b64encode(json.dumps(payload).encode()).decode()}},
                }
            ]
        }
        self.route(
            f"{REGISTRY}/@rustleaks%2fbinding-{short}",
            (START, 200, unlisted, delay),
            (listed_at, 200, listed, delay),
        )
        self.route(attestations_url, (START, 200, self.file(f"{short}-attestations.json", json.dumps(attestations).encode()), delay))
        self.route(tarball_url, (START, 200, served or tarball, delay))
        return tarball


class VerifyPublicTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.registry = Registry(self.temp.name)
        bin_dir = os.path.join(self.temp.name, "bin")
        os.mkdir(bin_dir)
        with open(os.path.join(self.temp.name, "curl.py"), "w") as f:
            f.write(FAKE_CURL)
        for name, text in [
            ("curl", '#!/bin/sh\nexec "$FAKE_PYTHON" "$FAKE_CURL" "$@"\n'),
            ("date", FAKE_DATE),
            ("sleep", FAKE_SLEEP),
        ]:
            path = os.path.join(bin_dir, name)
            with open(path, "w") as f:
                f.write(text)
            os.chmod(path, 0o755)
        self.clock = os.path.join(self.temp.name, "clock")
        with open(self.clock, "w") as f:
            f.write(str(START))
        self.log = os.path.join(self.temp.name, "requests.jsonl")
        self.sleeps = os.path.join(self.temp.name, "sleeps")
        self.env = {
            key: value for key, value in os.environ.items() if key not in ("GITHUB_ACTIONS", "RUNNER_TEMP")
        } | {
            "PATH": bin_dir + os.pathsep + os.environ.get("PATH", "/usr/bin:/bin"),
            "FAKE_CLOCK": self.clock,
            "FAKE_CURL": os.path.join(self.temp.name, "curl.py"),
            "FAKE_LOG": self.log,
            "FAKE_PYTHON": sys.executable,
            "FAKE_ROUTES": os.path.join(self.temp.name, "routes.json"),
            "FAKE_SLEEPS": self.sleeps,
        }

    def run_script(self):
        with open(self.env["FAKE_ROUTES"], "w") as f:
            json.dump(self.registry.routes, f)
        return subprocess.run(
            ["bash", runfile("RUSTLEAKS_TEST_SCRIPT"), VERSION, TAG, *self.registry.tarballs],
            env=self.env,
            capture_output=True,
            text=True,
            timeout=120,
        )

    def requests(self):
        if not os.path.exists(self.log):
            return []
        with open(self.log) as f:
            return [json.loads(line) for line in f]

    def slept(self):
        if not os.path.exists(self.sleeps):
            return []
        with open(self.sleeps) as f:
            return [int(line) for line in f]

    def now(self):
        with open(self.clock) as f:
            return int(f.read())

    def test_confirms_tarballs_that_the_registry_serves(self):
        self.registry.package("a")
        self.registry.package("b")
        result = self.run_script()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.count("the registry serves the tested tarball, tagged next"), 2, result.stdout)
        requests = self.requests()
        self.assertEqual(len(requests), 6)
        self.assertEqual({request["max_time"] for request in requests}, {120})
        self.assertEqual(self.slept(), [])

    def test_asks_again_for_a_version_that_is_listed_later(self):
        self.registry.package("a", listed_at=START + 50)
        result = self.run_script()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(f"@rustleaks/binding-a: {VERSION} is not listed yet", result.stdout)
        # Sweeps start at 0, 31 and 62 seconds; the third finds the version.
        self.assertEqual(self.slept(), [30, 30])
        self.assertEqual(self.now(), START + 65)

    def test_fails_at_once_when_the_tarball_url_serves_other_bytes(self):
        other = self.registry.file("other.tgz", b"other bytes")
        self.registry.package("a", served=other)
        result = self.run_script()
        self.assertEqual(result.returncode, 1)
        self.assertIn("serves other bytes than the tested tarball", result.stderr)
        self.assertEqual(self.slept(), [])

    def test_no_request_runs_past_the_deadline(self):
        # Every request takes 100 seconds and the version is never listed,
        # so a sweep of three packages and its pause take 330 seconds.
        # Sweeps start at 0, 330, 660, 990, 1320 and 1650 seconds. In the
        # last, a takes 100 seconds, b has 50 seconds left and stops at the
        # deadline, and c is not asked.
        for short in "abc":
            self.registry.package(short, listed_at=DEADLINE + 1, delay=100)
        result = self.run_script()
        self.assertEqual(result.returncode, 1)
        self.assertIn("Still not public after 30 minutes: " + " ".join(self.registry.tarballs), result.stderr)
        self.assertIn("@rustleaks/binding-b: HTTP 000 (curl exit 28)", result.stdout)
        requests = self.requests()
        self.assertEqual(len(requests), 17)
        for request in requests:
            self.assertGreaterEqual(request["max_time"], 1, request)
            self.assertLessEqual(request["max_time"], 120, request)
            self.assertLessEqual(request["at"] + request["max_time"], DEADLINE, request)
        self.assertEqual(requests[-1], {"at": DEADLINE - 50, "max_time": 50, "url": f"{REGISTRY}/@rustleaks%2fbinding-b"})
        self.assertEqual(self.slept(), [30] * 5)
        self.assertEqual(self.now(), DEADLINE)

    def test_does_not_start_a_sweep_that_would_begin_after_the_deadline(self):
        # One fast package: sweeps start every 31 seconds. After the sweep
        # at 1798 seconds, a pause would end after the deadline.
        self.registry.package("a", listed_at=DEADLINE + 1)
        result = self.run_script()
        self.assertEqual(result.returncode, 1)
        self.assertIn("Still not public after 30 minutes", result.stderr)
        self.assertEqual(len(self.requests()), 59)
        self.assertEqual(self.slept(), [30] * 58)
        self.assertEqual(self.now(), START + 58 * 31 + 1)


    def test_does_not_send_a_request_with_no_time_left(self):
        # One fast package, listed from the sweep at 1798 seconds, whose
        # document then takes the 2 seconds left. The attestations are not
        # asked: curl would read --max-time 0 as no limit.
        self.registry.package("a", listed_at=START + 1798)
        self.registry.routes[f"{REGISTRY}/@rustleaks%2fbinding-a"][1][3] = 2
        result = self.run_script()
        self.assertEqual(result.returncode, 1)
        self.assertIn("HTTP 000 (the deadline passed)", result.stdout)
        self.assertIn("Still not public after 30 minutes: " + self.registry.tarballs[0], result.stderr)
        requests = self.requests()
        # The documents of the sweeps at 0, 31, ..., 1798 seconds.
        self.assertEqual(len(requests), 59)
        for request in requests:
            self.assertGreaterEqual(request["max_time"], 1, request)
            self.assertLessEqual(request["at"] + request["max_time"], DEADLINE, request)
        self.assertEqual(requests[-1], {"at": START + 1798, "max_time": 2, "url": f"{REGISTRY}/@rustleaks%2fbinding-a"})
        self.assertEqual(self.slept(), [30] * 58)
        self.assertEqual(self.now(), DEADLINE)

    def assert_fails_at_once(self, message, **package):
        self.registry.package("a", **package)
        result = self.run_script()
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn(message, result.stderr)
        self.assertEqual(self.slept(), [])
        return result

    def test_fails_at_once_on_a_tarball_of_another_version(self):
        self.assert_fails_at_once(f"holds version 1.2.4, not {VERSION}", tested_version="1.2.4")
        self.assertEqual(self.requests(), [])

    def test_fails_at_once_on_another_integrity(self):
        def change(published, tags, payload):
            published["dist"]["integrity"] = "sha512-other\x1b[2J"

        result = self.assert_fails_at_once("the registry has integrity sha512-other?[2J", change=change)
        # A registry value in a message has its control characters replaced.
        self.assertNotIn("\x1b", result.stderr)

    def test_fails_at_once_on_other_install_fields(self):
        def change(published, tags, payload):
            published["cpu"] = ["arm64"]

        self.assert_fails_at_once("the registry manifest differs from the tarball package.json", change=change)

    def test_fails_at_once_when_latest_names_a_pre_release(self):
        def change(published, tags, payload):
            tags["latest"] = VERSION

        self.assert_fails_at_once(f"dist-tag latest names the pre-release {VERSION}", change=change)

    def test_fails_at_once_without_provenance(self):
        def change(published, tags, payload):
            del published["dist"]["attestations"]["provenance"]

        self.assert_fails_at_once("the registry lists no npm provenance", change=change)

    def test_fails_at_once_on_attestations_off_the_registry(self):
        def change(published, tags, payload):
            published["dist"]["attestations"]["url"] = "https://example.invalid/attestations"

        self.assert_fails_at_once("the attestation URL https://example.invalid/attestations is not on", change=change)

    def test_fails_at_once_on_provenance_from_another_workflow(self):
        for field, value in [
            ("ref", "refs/heads/other"),
            ("path", ".github/workflows/other.yml"),
            ("repository", "https://github.com/someone/rustleaks"),
        ]:
            with self.subTest(field=field):
                self.registry = Registry(self.temp.name)

                def change(published, tags, payload):
                    payload["predicate"]["buildDefinition"]["externalParameters"]["workflow"][field] = value

                self.assert_fails_at_once("the npm provenance names the workflows", change=change)

    def test_fails_at_once_on_provenance_of_other_bytes(self):
        def change(published, tags, payload):
            payload["subject"][0]["digest"]["sha512"] = hashlib.sha512(b"other bytes").hexdigest()

        self.assert_fails_at_once("the npm provenance names the subjects", change=change)

    def test_fails_at_once_on_provenance_of_two_subjects(self):
        def change(published, tags, payload):
            payload["subject"].append(dict(payload["subject"][0]))

        self.assert_fails_at_once("the npm provenance names the subjects", change=change)

    def test_registry_text_cannot_act_as_a_workflow_command(self):
        # The document fails once with a body that holds a workflow command,
        # then answers.
        self.registry.package("a")
        failure = self.registry.file("failure.txt", b"::error::from the registry\nsecond line\n")
        listed = os.path.join(self.temp.name, "a-listed.json")
        self.registry.route(f"{REGISTRY}/@rustleaks%2fbinding-a", (START, 503, failure, 1), (START + 1, 200, listed, 1))
        self.env["GITHUB_ACTIONS"] = "true"
        result = self.run_script()
        self.assertEqual(result.returncode, 0, result.stderr)
        lines = result.stdout.splitlines()
        self.assertRegex(lines[0], r"^::stop-commands::[0-9a-f]{32}$")
        resume = lines[0].removeprefix("::stop-commands::")
        self.assertEqual(lines[-1], f"::{resume}::")
        self.assertIn("@rustleaks/binding-a: HTTP 503", lines)
        self.assertIn("| ::error::from the registry", lines)
        self.assertIn("| second line", lines)
        self.assertEqual([line for line in lines[1:-1] if line.startswith("::")], [])


if __name__ == "__main__":
    unittest.main()
