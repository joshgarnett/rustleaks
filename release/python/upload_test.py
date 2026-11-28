"""Tests for upload.py: the PyPI upload form, its attestation, and the
metadata that BUILD.bazel gives the wheel."""

import ast
import base64
import hashlib
import json
import os
import sys
import tempfile
import tomllib
import unittest
import zipfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import upload  # noqa: E402

# The form field names that PyPI's upload endpoint reads (Warehouse
# forklift) and that twine sends for core metadata 2.4, plus the fields of
# the upload itself. A name outside this list is silently dropped by PyPI.
WAREHOUSE_FIELDS = {
    ":action",
    "protocol_version",
    "metadata_version",
    "name",
    "version",
    "summary",
    "description",
    "description_content_type",
    "keywords",
    "license_expression",
    "license_file",
    "classifiers",
    "project_urls",
    "requires_python",
    "requires_dist",
    "filetype",
    "pyversion",
    "sha256_digest",
}

METADATA = """Metadata-Version: 2.4
Name: rustleaks
Version: 1.2.3
Summary: Scan bytes and text for secrets
Description-Content-Type: text/markdown
Requires-Python: >=3.12
License-Expression: MIT
Keywords: a,b
Classifier: Programming Language :: Python :: 3
Project-URL: Homepage, https://example.com/
License-File: LICENSE
License-File: third-party/index.json

# Readme
"""


class FormTest(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.wheel = os.path.join(self.directory.name, "rustleaks-1.2.3-py3-none-any.whl")
        with zipfile.ZipFile(self.wheel, "w") as archive:
            archive.writestr("rustleaks/__init__.py", "")
            archive.writestr("rustleaks-1.2.3.dist-info/METADATA", METADATA)
            archive.writestr("rustleaks-1.2.3.dist-info/licenses/LICENSE", "MIT")
            archive.writestr("rustleaks-1.2.3.dist-info/licenses/third-party/index.json", "{}")

    def tearDown(self):
        self.directory.cleanup()

    def test_every_field_name_is_one_pypi_reads(self):
        names = {name for name, _ in upload.form_fields(self.wheel)}
        self.assertLessEqual(names, WAREHOUSE_FIELDS)
        self.assertEqual(
            names,
            WAREHOUSE_FIELDS - {"requires_dist"},
            "the wheel has no dependencies, so only requires_dist is absent",
        )

    def test_repeated_fields_carry_every_value(self):
        fields = upload.form_fields(self.wheel)
        values = lambda name: [value for field, value in fields if field == name]  # noqa: E731
        self.assertEqual(values("license_file"), ["LICENSE", "third-party/index.json"])
        self.assertEqual(values("classifiers"), ["Programming Language :: Python :: 3"])
        self.assertEqual(values("project_urls"), ["Homepage, https://example.com/"])
        self.assertEqual(values("license_expression"), ["MIT"])
        self.assertEqual(values("description"), ["# Readme\n"])


PYPROJECT = """[project]
name = "rustleaks"
version = "{version}"
description = "Scan bytes and text for secrets"
readme = "README.md"
requires-python = ">=3.12"
license = "MIT"
keywords = ["a", "b"]
classifiers = ["Programming Language :: Python :: 3"]

[project.urls]
Homepage = "https://example.com/"
"""


class CheckTest(unittest.TestCase):
    """`check` compares a pre-release wheel with pyproject.toml, which holds
    the PEP 440 version, such as 1.2.3a1 for the release 1.2.3-alpha.1."""

    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.pyproject = os.path.join(self.directory.name, "pyproject.toml")
        with open(self.pyproject, "w", encoding="utf-8") as file:
            file.write(PYPROJECT.format(version="1.2.3a1"))
        with open(os.path.join(self.directory.name, "README.md"), "w", encoding="utf-8") as file:
            file.write("# Readme\n")

    def tearDown(self):
        self.directory.cleanup()

    def wheel(self, file_version, metadata_version):
        path = os.path.join(self.directory.name, f"rustleaks-{file_version}-py3-none-any.whl")
        metadata = METADATA.replace("Version: 1.2.3\n", f"Version: {metadata_version}\n")
        metadata = metadata.replace("License-File: LICENSE\n", "License-File: LICENSE\nLicense-File: NOTICE\n")
        dist_info = f"rustleaks-{file_version}.dist-info"
        with zipfile.ZipFile(path, "w") as archive:
            archive.writestr("rustleaks/__init__.py", "")
            archive.writestr(f"{dist_info}/METADATA", metadata)
            for name in ("LICENSE", "NOTICE", "third-party/index.json"):
                archive.writestr(f"{dist_info}/licenses/{name}", "text")
        return path

    def test_accepts_the_pep_440_version(self):
        upload.check(self.wheel("1.2.3a1", "1.2.3a1"), self.pyproject)

    def test_rejects_the_semantic_version(self):
        for file_version, metadata_version in [
            ("1.2.3_alpha.1", "1.2.3a1"),
            ("1.2.3a1", "1.2.3-alpha.1"),
            ("1.2.3", "1.2.3"),
        ]:
            with self.subTest(file_version=file_version, metadata_version=metadata_version):
                with self.assertRaises(SystemExit):
                    upload.check(self.wheel(file_version, metadata_version), self.pyproject)


def runfile(variable):
    root = os.environ.get("RUNFILES_DIR") or os.environ["TEST_SRCDIR"]
    return os.path.join(root, *os.environ[variable].split("/"))


def py_wheel_arguments(build_file):
    """The literal arguments of the py_wheel call in a BUILD file. BUILD
    files are Starlark, which Python can parse."""
    with open(build_file, encoding="utf-8") as file:
        tree = ast.parse(file.read(), build_file)
    calls = [
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.Call) and getattr(node.func, "id", None) == "py_wheel"
    ]
    if len(calls) != 1:
        raise AssertionError(f"{build_file} has {len(calls)} py_wheel calls")
    arguments = {}
    for keyword in calls[0].keywords:
        try:
            arguments[keyword.arg] = ast.literal_eval(keyword.value)
        except ValueError:
            pass
    return arguments


class BuildMetadataTest(unittest.TestCase):
    """release/python/BUILD.bazel writes the wheel's metadata, apart from
    the license expression and keywords, which finish-wheel takes from
    pyproject.toml. Both files must give the same values, because PyPI
    keeps the metadata of a version for good."""

    def test_wheel_metadata_matches_pyproject(self):
        with open(runfile("RUSTLEAKS_TEST_PYPROJECT"), "rb") as file:
            project = tomllib.load(file)["project"]
        wheel = py_wheel_arguments(runfile("RUSTLEAKS_TEST_BUILD"))
        self.assertEqual(wheel["distribution"], project["name"])
        self.assertEqual(wheel["summary"], project["description"])
        self.assertEqual(wheel["python_requires"], project["requires-python"])
        self.assertEqual(wheel["license"], project["license"])
        self.assertEqual(wheel["description_content_type"], "text/markdown")
        self.assertEqual(wheel["description_file"], "//bindings/python:" + project["readme"])
        # The dry run requires the same order in the installed metadata.
        self.assertEqual(wheel["classifiers"], project["classifiers"])
        self.assertEqual(wheel["project_urls"], project["urls"])
        self.assertFalse(
            [value for value in project["classifiers"] if value.startswith("License ::")],
            "the license expression replaces License classifiers",
        )


IDENTITY = "https://github.com/example/project/.github/workflows/publish.yml@refs/heads/main"


def subject_alternative_name(identity):
    """The DER bytes of a URI GeneralName, as a certificate holds it."""
    value = identity.encode()
    return b"\x86" + bytes([len(value)]) + value


class AttestationTest(unittest.TestCase):
    """`attestation` turns the Sigstore bundle that actions/attest writes into
    the PEP 740 object that PyPI's upload form takes. The bundle here is a
    synthetic one with the same structure: its certificate is not DER and
    its signature is not real."""

    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.wheel = os.path.join(self.directory.name, "rustleaks-1.2.3-py3-none-any.whl")
        with zipfile.ZipFile(self.wheel, "w") as archive:
            archive.writestr("rustleaks/__init__.py", "")
            archive.writestr("rustleaks-1.2.3.dist-info/METADATA", METADATA)
        with open(self.wheel, "rb") as file:
            self.digest = hashlib.sha256(file.read()).hexdigest()
        self.certificate = b"\x30\x82synthetic certificate " + subject_alternative_name(IDENTITY) + b"\x30"
        self.entry = {
            "logIndex": "12345",
            "logId": {"keyId": base64.b64encode(b"synthetic log").decode()},
            "kindVersion": {"kind": "dsse", "version": "0.0.1"},
            "integratedTime": "1700000000",
            "inclusionPromise": {"signedEntryTimestamp": base64.b64encode(b"timestamp").decode()},
            "canonicalizedBody": base64.b64encode(b"{}").decode(),
        }

    def tearDown(self):
        self.directory.cleanup()

    def statement(self, **changes):
        statement = {
            "_type": "https://in-toto.io/Statement/v1",
            "subject": [{"name": "rustleaks-1.2.3-py3-none-any.whl", "digest": {"sha256": self.digest}}],
            "predicateType": "https://docs.pypi.org/attestations/publish/v1",
            "predicate": {},
        }
        statement.update(changes)
        return json.dumps(statement).encode()

    def bundle(self, statement=None, lines=1, **changes):
        bundle = {
            "mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
            "verificationMaterial": {
                "certificate": {"rawBytes": base64.b64encode(self.certificate).decode()},
                "tlogEntries": [self.entry],
                "timestampVerificationData": {},
            },
            "dsseEnvelope": {
                "payload": base64.b64encode(statement or self.statement()).decode(),
                "payloadType": "application/vnd.in-toto+json",
                "signatures": [{"sig": base64.b64encode(b"synthetic signature").decode()}],
            },
        }
        for path, value in changes.items():
            target = bundle
            *parents, last = path.split(".")
            for parent in parents:
                target = target[parent]
            target[last] = value
        path = os.path.join(self.directory.name, "bundle.jsonl")
        with open(path, "w", encoding="utf-8") as file:
            file.write((json.dumps(bundle) + "\n") * lines)
        return path

    def test_moves_the_bundle_fields_into_the_pep_740_object(self):
        statement = self.statement()
        attested = upload.attestation(self.wheel, self.bundle(statement), IDENTITY)
        self.assertEqual(
            attested,
            {
                "version": 1,
                "verification_material": {
                    "certificate": base64.b64encode(self.certificate).decode(),
                    "transparency_entries": [self.entry],
                },
                "envelope": {
                    "statement": base64.b64encode(statement).decode(),
                    "signature": base64.b64encode(b"synthetic signature").decode(),
                },
            },
        )

    def test_accepts_a_null_predicate_and_a_certificate_chain(self):
        chain = {"certificates": [{"rawBytes": base64.b64encode(self.certificate).decode()}]}
        path = self.bundle(self.statement(predicate=None))
        with open(path, encoding="utf-8") as file:
            bundle = json.load(file)
        del bundle["verificationMaterial"]["certificate"]
        bundle["verificationMaterial"]["x509CertificateChain"] = chain
        with open(path, "w", encoding="utf-8") as file:
            json.dump(bundle, file)
        attested = upload.attestation(self.wheel, path, IDENTITY)
        self.assertEqual(
            attested["verification_material"]["certificate"],
            base64.b64encode(self.certificate).decode(),
        )

    def test_rejects_a_bundle_that_does_not_attest_exactly_this_wheel(self):
        this = {"name": "rustleaks-1.2.3-py3-none-any.whl", "digest": {"sha256": self.digest}}
        other = {"name": "rustleaks-1.2.3-py3-none-other.whl", "digest": {"sha256": self.digest}}
        cases = {
            "two subjects": self.bundle(self.statement(subject=[this, other])),
            "another file name": self.bundle(self.statement(subject=[other])),
            "another digest": self.bundle(
                self.statement(subject=[{"name": "rustleaks-1.2.3-py3-none-any.whl", "digest": {"sha256": "0" * 64}}])
            ),
            "SLSA provenance": self.bundle(self.statement(predicateType="https://slsa.dev/provenance/v1")),
            "a predicate body": self.bundle(self.statement(predicate={"extra": True})),
            "an old statement type": self.bundle(self.statement(_type="https://in-toto.io/Statement/v0.1")),
        }
        for name, path in cases.items():
            with self.subTest(name):
                with self.assertRaises(SystemExit):
                    upload.attestation(self.wheel, path, IDENTITY)

    def test_rejects_another_signer_and_malformed_bundles(self):
        for identity in [
            IDENTITY.replace("publish.yml", "other.yml"),
            IDENTITY.removesuffix("main"),
            IDENTITY + "x",
        ]:
            with self.subTest(identity=identity):
                with self.assertRaises(SystemExit):
                    upload.attestation(self.wheel, self.bundle(), identity)
        signature = {"sig": base64.b64encode(b"synthetic signature").decode()}
        cases = {
            "two bundles": self.bundle(lines=2),
            "another media type": self.bundle(mediaType="application/json"),
            "two log entries": self.bundle(**{"verificationMaterial.tlogEntries": [self.entry, self.entry]}),
            "no log entry": self.bundle(**{"verificationMaterial.tlogEntries": []}),
            "two signatures": self.bundle(**{"dsseEnvelope.signatures": [signature, signature]}),
            "another payload type": self.bundle(**{"dsseEnvelope.payloadType": "text/plain"}),
            "a payload that is not base64": self.bundle(**{"dsseEnvelope.payload": "not base64!"}),
            "no certificate": self.bundle(**{"verificationMaterial.certificate": {}}),
        }
        for name, path in cases.items():
            with self.subTest(name):
                with self.assertRaises(SystemExit):
                    upload.attestation(self.wheel, path, IDENTITY)

    def test_upload_form_sends_the_attestation_for_the_publish_workflow(self):
        certificate = b"\x30" + subject_alternative_name(upload.PUBLISH_IDENTITY)
        self.certificate = certificate
        fields = upload.upload_fields(self.wheel, self.bundle())
        names = [name for name, _ in fields]
        self.assertEqual(names[-1], "attestations")
        self.assertEqual(names.count("attestations"), 1)
        self.assertLessEqual(set(names), WAREHOUSE_FIELDS | {"attestations"})
        sent = json.loads(fields[-1][1])
        self.assertEqual(len(sent), 1)
        self.assertEqual(sent[0]["version"], 1)
        self.assertEqual(
            base64.b64decode(sent[0]["verification_material"]["certificate"]),
            certificate,
        )
        # A bundle made by another workflow is never sent.
        self.certificate = b"\x30" + subject_alternative_name(IDENTITY)
        with self.assertRaises(SystemExit):
            upload.upload_fields(self.wheel, self.bundle())


if __name__ == "__main__":
    unittest.main()
