"""Checks the committed files under benchmarks/comparison/ that the
comparison tools read."""
import json
import re
import unittest

from comparison_quality.generator import COMMITTED_EXPECTED, generator_sha256
from comparison_support import repository_root
from comparison_workloads.main import GENERATOR_DIRECTORY


def read_json(relative):
    with open(repository_root() / relative, encoding='utf-8') as handle:
        return json.load(handle)


class CommittedFiles(unittest.TestCase):
    def test_quality_digests_match_the_generator_files(self):
        self.assertEqual(
            read_json(COMMITTED_EXPECTED)['generator_sha256'], generator_sha256(),
            'the quality generator changed; run `just compare-quality generate --out CACHE --write-committed` '
            'and `just compare-quality verify`')

    def test_synthetic_manifest_names_the_generator_files(self):
        generators = read_json('benchmarks/comparison/workloads/synthetic.json')['generators']
        self.assertTrue(generators)
        for path in generators.values():
            self.assertTrue(path.startswith(GENERATOR_DIRECTORY + '/'), path)
            self.assertTrue((repository_root() / path).is_file(), path)

    def test_example_tools_manifest_names_every_family(self):
        manifest = read_json('benchmarks/comparison/tools.example.json')
        self.assertEqual(manifest['schema'], 'rustleaks-comparison-tools-v1')
        tools = manifest['tools']
        for family in ('rustleaks', 'gitleaks', 'betterleaks', 'kingfisher'):
            self.assertTrue(any(tool['family'] == family for tool in tools), family)
        for tool in tools:
            for key in ('id', 'family', 'version', 'binary', 'sha256', 'build'):
                self.assertIsInstance(tool[key], str, '%s in %s' % (key, tool['id']))
            self.assertRegex(tool['sha256'], re.compile('^[0-9a-fA-F]{64}$'))


if __name__ == '__main__':
    unittest.main()
