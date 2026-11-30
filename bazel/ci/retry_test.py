"""Tests for the download retries of CI: retry.sh and the curl retry flags.

retry.sh runs with its own sleep first on PATH, which logs each wait and
returns at once. The curl test runs the host curl against a server on
127.0.0.1 that fails the first request, so it uses no other network."""

import http.server
import os
import subprocess
import tempfile
import threading
import unittest

# The retry form of every curl download that is safe to repeat in the
# workflows and the setup action. The workflow policy in
# crates/xtask/src/workflows.rs requires it.
CURL_RETRY = ["--retry", "5", "--retry-all-errors", "--retry-max-time", "300", "--connect-timeout", "30"]

FAKE_SLEEP = '#!/bin/sh\nprintf "%s\\n" "$1" >> "$FAKE_SLEEPS"\n'

# Fails the first FAIL_TIMES runs with status FAIL_STATUS, then succeeds.
FLAKY = """#!/bin/sh
count=$(cat "$FAKE_COUNT" 2>/dev/null || echo 0)
count=$((count + 1))
echo "$count" > "$FAKE_COUNT"
if [ "$count" -le "$FAIL_TIMES" ]; then
  exit "$FAIL_STATUS"
fi
echo done
"""


def runfile(variable):
    root = os.environ.get("RUNFILES_DIR") or os.environ["TEST_SRCDIR"]
    return os.path.join(root, *os.environ[variable].split("/"))


class RetryTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        bin_dir = os.path.join(self.temp.name, "bin")
        os.mkdir(bin_dir)
        for name, text in [("sleep", FAKE_SLEEP), ("flaky", FLAKY)]:
            path = os.path.join(bin_dir, name)
            with open(path, "w") as f:
                f.write(text)
            os.chmod(path, 0o755)
        self.sleeps = os.path.join(self.temp.name, "sleeps")
        self.count = os.path.join(self.temp.name, "count")
        self.env = os.environ | {
            "PATH": bin_dir + os.pathsep + os.environ.get("PATH", "/usr/bin:/bin"),
            "FAKE_COUNT": self.count,
            "FAKE_SLEEPS": self.sleeps,
        }

    def run_retry(self, *command, fail_times=0, fail_status=1):
        env = self.env | {"FAIL_TIMES": str(fail_times), "FAIL_STATUS": str(fail_status)}
        return subprocess.run(
            ["bash", runfile("RUSTLEAKS_RETRY_SCRIPT"), *command],
            env=env,
            capture_output=True,
            text=True,
            timeout=60,
        )

    def waits(self):
        if not os.path.exists(self.sleeps):
            return []
        with open(self.sleeps) as f:
            return f.read().split()

    def runs(self):
        with open(self.count) as f:
            return int(f.read())

    def test_success_runs_once_without_waiting(self):
        result = self.run_retry("flaky")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, "done\n")
        self.assertEqual(self.runs(), 1)
        self.assertEqual(self.waits(), [])

    def test_a_failed_first_attempt_is_retried(self):
        result = self.run_retry("flaky", fail_times=1)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.runs(), 2)
        self.assertEqual(self.waits(), ["15"])
        self.assertIn("attempt 1 failed with status 1; trying again in 15 seconds", result.stderr)

    def test_backoff_grows_and_the_last_status_is_kept(self):
        result = self.run_retry("flaky", fail_times=10, fail_status=3)
        self.assertEqual(result.returncode, 3)
        self.assertEqual(self.runs(), 4)
        self.assertEqual(self.waits(), ["15", "30", "60"])
        self.assertIn("attempt 4 of 4 failed with status 3; giving up", result.stderr)

    def test_a_command_is_required(self):
        result = self.run_retry()
        self.assertEqual(result.returncode, 2)
        self.assertIn("usage:", result.stderr)


class FlakyServer(http.server.BaseHTTPRequestHandler):
    """Answers 503 to the first request and the body to the next ones."""

    requests = 0
    body = b"pinned archive bytes\n"

    def do_GET(self):
        type(self).requests += 1
        if type(self).requests == 1:
            self.send_response(503)
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("Content-Length", str(len(self.body)))
        self.end_headers()
        self.wfile.write(self.body)

    def log_message(self, *arguments):
        pass


class CurlRetryTest(unittest.TestCase):
    def test_a_failed_first_request_is_retried(self):
        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), FlakyServer)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        with tempfile.TemporaryDirectory() as temp:
            output = os.path.join(temp, "download")
            result = subprocess.run(
                [
                    "curl",
                    "--fail",
                    "--silent",
                    "--show-error",
                    *CURL_RETRY,
                    "--output",
                    output,
                    f"http://127.0.0.1:{server.server_address[1]}/archive",
                ],
                capture_output=True,
                text=True,
                timeout=120,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            with open(output, "rb") as f:
                self.assertEqual(f.read(), FlakyServer.body)
        self.assertEqual(FlakyServer.requests, 2)


if __name__ == "__main__":
    unittest.main()
