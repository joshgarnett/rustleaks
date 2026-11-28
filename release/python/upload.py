"""Builds and checks the PyPI upload form of a wheel, and uploads it.

Usage:
  python -I upload.py check <wheel> <pyproject.toml>
  python -I upload.py attestation <wheel> <Sigstore bundle> <signer identity>
  python -I upload.py upload <wheel> <pyproject.toml> <upload URL> <Sigstore bundle>

PyPI creates a release's metadata from the upload form, not from the
wheel's METADATA file, and that metadata cannot be changed later. So the
form carries every core metadata field of the wheel, and `check` requires
each one to be present and to match pyproject.toml. The release dry run
runs `check`; `Publish Python Package` runs `upload`, with the upload token
in the PYPI_TOKEN environment variable.

`attestation` prints the PEP 740 attestation object of a wheel, converted
from the Sigstore bundle that `actions/attest` wrote for it. It first checks
that the bundle's statement names only that wheel and its SHA-256, with the
PyPI publish predicate, and that the signing certificate names the signer
identity. `upload` sends that attestation, made for the identity of
`publish-python.yml`, with the wheel; it cannot upload a wheel without one.
These checks do not verify the signature: PyPI does that at upload, and
`pypi-attestations verify attestation` can do it before publishing.
Standard library only.
"""

import base64
import email.parser
import hashlib
import json
import os
import sys
import tomllib
import urllib.request
import uuid
import zipfile


def read_metadata(wheel):
    with zipfile.ZipFile(wheel) as archive:
        names = archive.namelist()
        dist_info = [name for name in names if name.endswith(".dist-info/METADATA")]
        if len(dist_info) != 1:
            sys.exit(f"{wheel} has {len(dist_info)} METADATA files")
        text = archive.read(dist_info[0]).decode("utf-8")
        licenses = dist_info[0].removesuffix("METADATA") + "licenses/"
        license_files = {name.removeprefix(licenses) for name in names if name.startswith(licenses)}
    return email.parser.Parser().parsestr(text), license_files


def form_fields(wheel):
    """Returns the upload form as (name, value) pairs, without the file."""
    metadata, _ = read_metadata(wheel)
    with open(wheel, "rb") as file:
        digest = hashlib.sha256(file.read()).hexdigest()
    fields = [
        (":action", "file_upload"),
        ("protocol_version", "1"),
        ("metadata_version", metadata["Metadata-Version"]),
        ("name", metadata["Name"]),
        ("version", metadata["Version"]),
        ("summary", metadata["Summary"]),
        ("description", metadata.get_payload()),
        ("description_content_type", metadata["Description-Content-Type"]),
        ("requires_python", metadata["Requires-Python"]),
        ("license_expression", metadata["License-Expression"]),
        ("keywords", metadata["Keywords"]),
        ("filetype", "bdist_wheel"),
        ("pyversion", "py3"),
        ("sha256_digest", digest),
    ]
    fields += [("license_file", value) for value in metadata.get_all("License-File") or []]
    fields += [("classifiers", value) for value in metadata.get_all("Classifier") or []]
    fields += [("project_urls", value) for value in metadata.get_all("Project-URL") or []]
    return fields


# The predicate type of a PyPI publish attestation. Its predicate must be
# empty or null: https://docs.pypi.org/attestations/publish/v1/
PUBLISH_PREDICATE = "https://docs.pypi.org/attestations/publish/v1"
STATEMENT_TYPE = "https://in-toto.io/Statement/v1"
DSSE_PAYLOAD_TYPE = "application/vnd.in-toto+json"
# The certificate identity of the publish job: the workflow on the protected
# branch, which `Publish Python Package` requires.
PUBLISH_IDENTITY = "https://github.com/joshgarnett/rustleaks/.github/workflows/publish-python.yml@refs/heads/main"


def _decode(value, name):
    """Decodes standard base64 and fails on anything else."""
    if not isinstance(value, str) or not value:
        sys.exit(f"Sigstore bundle field {name} is not a base64 string")
    try:
        return base64.b64decode(value, validate=True)
    except ValueError:
        sys.exit(f"Sigstore bundle field {name} is not valid base64")


def _encode(data):
    return base64.b64encode(data).decode("ascii")


def _names_identity(certificate, identity):
    """Reports whether the DER certificate holds `identity` as a URI subject
    alternative name: the GeneralName tag [6] with that exact length and
    value. This is a byte search, not an X.509 parse; PyPI verifies the
    certificate."""
    value = identity.encode("ascii")
    if len(value) >= 128:
        sys.exit("the signer identity is too long for this check")
    return b"\x86" + bytes([len(value)]) + value in certificate


def attestation(wheel, bundle_path, identity):
    """Returns the PEP 740 attestation object of `wheel`, made from the
    Sigstore bundle at `bundle_path`.

    The object holds the bundle's fields in the shape that PyPI's upload API
    takes, as `Attestation.from_bundle` in pypi-attestations builds it
    (https://github.com/pypi/pypi-attestations, src/pypi_attestations/_impl.py):
    the leaf certificate, the one transparency log entry as it is, and the
    DSSE payload and its one signature, each in base64.
    """
    with open(bundle_path, encoding="utf-8") as file:
        lines = [line for line in file.read().splitlines() if line.strip()]
    if len(lines) != 1:
        sys.exit(f"{bundle_path} holds {len(lines)} Sigstore bundles, expected 1")
    try:
        bundle = json.loads(lines[0])
    except ValueError as error:
        sys.exit(f"{bundle_path} is not JSON: {error}")
    if not isinstance(bundle, dict) or not str(bundle.get("mediaType", "")).startswith(
        "application/vnd.dev.sigstore.bundle."
    ):
        sys.exit(f"{bundle_path} is not a Sigstore bundle")
    material = bundle.get("verificationMaterial") or {}
    if "certificate" in material:
        raw_certificate = (material["certificate"] or {}).get("rawBytes")
    else:
        # Bundles before v0.3 hold a chain, leaf first.
        chain = (material.get("x509CertificateChain") or {}).get("certificates") or [{}]
        raw_certificate = chain[0].get("rawBytes")
    certificate = _decode(raw_certificate, "certificate")
    entries = material.get("tlogEntries")
    if not isinstance(entries, list) or len(entries) != 1 or not isinstance(entries[0], dict):
        sys.exit(f"{bundle_path} must hold exactly one transparency log entry")
    envelope = bundle.get("dsseEnvelope") or {}
    if envelope.get("payloadType") != DSSE_PAYLOAD_TYPE:
        sys.exit(f"{bundle_path} has no in-toto DSSE envelope")
    signatures = envelope.get("signatures")
    if not isinstance(signatures, list) or len(signatures) != 1 or not isinstance(signatures[0], dict):
        sys.exit(f"{bundle_path} must hold exactly one DSSE signature")
    payload = _decode(envelope.get("payload"), "dsseEnvelope.payload")
    signature = _decode(signatures[0].get("sig"), "dsseEnvelope.signatures[0].sig")

    try:
        statement = json.loads(payload)
    except ValueError as error:
        sys.exit(f"{bundle_path} statement is not JSON: {error}")
    if not isinstance(statement, dict) or statement.get("_type") != STATEMENT_TYPE:
        sys.exit(f"{bundle_path} statement is not an in-toto v1 statement")
    if statement.get("predicateType") != PUBLISH_PREDICATE:
        sys.exit(
            f"{bundle_path} predicate type is {statement.get('predicateType')!r}, "
            f"not {PUBLISH_PREDICATE}"
        )
    if statement.get("predicate") not in ({}, None):
        sys.exit(f"{bundle_path} publish predicate is not empty")
    with open(wheel, "rb") as file:
        digest = hashlib.sha256(file.read()).hexdigest()
    # PyPI requires exactly one subject: the file name and its SHA-256.
    expected = [{"name": os.path.basename(wheel), "digest": {"sha256": digest}}]
    if statement.get("subject") != expected:
        sys.exit(f"{bundle_path} subject is {statement.get('subject')}, expected {expected}")
    if not _names_identity(certificate, identity):
        sys.exit(f"{bundle_path} certificate does not name the signer {identity}")
    return {
        "version": 1,
        "verification_material": {
            "certificate": _encode(certificate),
            "transparency_entries": [entries[0]],
        },
        "envelope": {
            "statement": _encode(payload),
            "signature": _encode(signature),
        },
    }


def check(wheel, pyproject_path):
    with open(pyproject_path, "rb") as file:
        project = tomllib.load(file)["project"]
    readme_path = os.path.join(os.path.dirname(pyproject_path), project["readme"])
    with open(readme_path, encoding="utf-8") as file:
        readme = file.read()
    # The file name is the name PyPI keeps for good. Its version, like the
    # METADATA version, is the PEP 440 form in pyproject.toml.
    prefix = f"{project['name']}-{project['version']}-py3-none-"
    if not os.path.basename(wheel).startswith(prefix):
        sys.exit(f"wheel file name {os.path.basename(wheel)} does not start with {prefix}")
    fields = form_fields(wheel)
    single = {}
    for name, value in fields:
        if value is None or value == "":
            sys.exit(f"upload form field {name} is empty")
        single.setdefault(name, value)
    _, license_files = read_metadata(wheel)
    expected = {
        "metadata_version": "2.4",
        "name": project["name"],
        "version": project["version"],
        "summary": project["description"],
        "description": readme,
        "description_content_type": "text/markdown",
        "requires_python": project["requires-python"],
        "license_expression": project["license"],
        "keywords": ",".join(project["keywords"]),
    }
    for name, value in expected.items():
        actual = single.get(name)
        if name == "description":
            # The metadata writer ends the body with one extra line break.
            actual, value = actual.rstrip("\n"), value.rstrip("\n")
        if actual != value:
            sys.exit(f"upload form field {name} is {actual!r:.80}, expected {value!r:.80}")
    lists = {
        "classifiers": project["classifiers"],
        "project_urls": [f"{label}, {url}" for label, url in project["urls"].items()],
    }
    for name, values in lists.items():
        actual = [value for field, value in fields if field == name]
        if sorted(actual) != sorted(values):
            sys.exit(f"upload form field {name} is {actual}, expected {values}")
    listed = {value for field, value in fields if field == "license_file"}
    if not listed or listed != license_files:
        sys.exit(f"License-File entries {sorted(listed)} differ from the wheel's licenses folder")
    for required in ("LICENSE", "NOTICE", "third-party/index.json"):
        if required not in listed:
            sys.exit(f"the wheel has no .dist-info/licenses/{required}")
    print(f"upload form of {os.path.basename(wheel)}: {len(fields)} fields match pyproject.toml")


def upload_fields(wheel, bundle_path):
    """Returns the upload form of `wheel` with its attestation. The
    `attestations` field holds a JSON array of attestation objects
    (https://docs.pypi.org/api/upload/)."""
    attested = attestation(wheel, bundle_path, PUBLISH_IDENTITY)
    return form_fields(wheel) + [("attestations", json.dumps([attested], separators=(",", ":")))]


def upload(wheel, pyproject_path, url, bundle_path):
    check(wheel, pyproject_path)
    fields = upload_fields(wheel, bundle_path)
    token = os.environ["PYPI_TOKEN"]
    boundary = uuid.uuid4().hex
    parts = []
    for name, value in fields:
        parts.append(
            f'--{boundary}\r\nContent-Disposition: form-data; name="{name}"\r\n\r\n{value}\r\n'.encode()
        )
    with open(wheel, "rb") as file:
        content = file.read()
    filename = os.path.basename(wheel)
    parts.append(
        f'--{boundary}\r\nContent-Disposition: form-data; name="content"; filename="{filename}"\r\n'
        "Content-Type: application/octet-stream\r\n\r\n".encode()
        + content
        + b"\r\n"
    )
    parts.append(f"--{boundary}--\r\n".encode())
    credentials = base64.b64encode(f"__token__:{token}".encode()).decode()
    request = urllib.request.Request(
        url,
        data=b"".join(parts),
        method="POST",
        headers={
            "Authorization": f"Basic {credentials}",
            "Content-Type": f"multipart/form-data; boundary={boundary}",
            "User-Agent": "rustleaks-release/0.1",
        },
    )
    with urllib.request.urlopen(request, timeout=300) as response:
        if response.status != 200:
            sys.exit(f"upload of {filename} returned HTTP {response.status}")
    print(f"uploaded {filename}")


def main():
    if len(sys.argv) == 4 and sys.argv[1] == "check":
        check(sys.argv[2], sys.argv[3])
    elif len(sys.argv) == 5 and sys.argv[1] == "attestation":
        print(json.dumps(attestation(sys.argv[2], sys.argv[3], sys.argv[4])))
    elif len(sys.argv) == 6 and sys.argv[1] == "upload":
        upload(sys.argv[2], sys.argv[3], sys.argv[4], sys.argv[5])
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main()
