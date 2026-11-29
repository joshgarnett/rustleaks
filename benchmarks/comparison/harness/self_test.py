"""Runs the offline self-test of each comparison command, as `bazelisk run`
starts it."""
import os
import subprocess
import unittest


def run_self_test(variable):
    root = os.environ.get('RUNFILES_DIR') or os.environ['TEST_SRCDIR']
    environment = dict(os.environ)
    if os.environ.get('TEST_TMPDIR'):
        environment['TMPDIR'] = os.environ['TEST_TMPDIR']
    return subprocess.run([os.path.join(root, os.environ[variable]), 'self-test'], env=environment,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)


class SelfTest(unittest.TestCase):
    def passes(self, variable):
        result = run_self_test(variable)
        stdout = result.stdout.decode('utf-8', 'replace')
        self.assertEqual(result.returncode, 0,
                         stdout[-4000:] + result.stderr.decode('utf-8', 'replace')[-4000:])
        return stdout

    def test_compare(self):
        self.assertEqual(self.passes('RUSTLEAKS_TEST_COMPARE'), 'comparison self-test passed\n')

    def test_compare_quality(self):
        self.assertEqual(self.passes('RUSTLEAKS_TEST_COMPARE_QUALITY'), 'comparison quality self-test passed\n')

    def test_compare_workloads(self):
        last = self.passes('RUSTLEAKS_TEST_COMPARE_WORKLOADS').splitlines()[-1]
        # The test log shows whether the Git checks ran.
        print(last)
        self.assertTrue(last.startswith('compare-workloads self-test passed: '), last)


if __name__ == '__main__':
    unittest.main()
