#!/usr/bin/env bash
# Checks that the public npm registry serves each tested tarball.
#
# Usage: verify_public.sh VERSION TAG TARBALL...
#
# Publish npm Packages runs this without a credential, only after the
# maintainer approved the staged versions. For each tarball it reads the
# package document of the package, which exists before any release because
# each package was first published by hand, and never the URL of a version
# that may not be published yet, so no cache keeps a "not found" for it.
# Once the document lists the version, it requires:
#
# - the integrity that npm records to be the tested tarball's;
# - the fields that npm installs by, such as os, cpu, libc and the optional
#   dependencies, to equal the tarball's own package.json;
# - the dist-tag TAG to name the version, and `latest` never to name a
#   pre-release;
# - npm provenance whose workflow is publish-node.yml of
#   joshgarnett/rustleaks on refs/heads/main; and
# - the public tarball URL to serve the tested bytes.
#
# A version that is not listed yet, or a tarball URL that does not answer
# yet, is asked again every 30 seconds under one 30 minute deadline. A value
# that differs fails at once. Every failed request is logged with its status
# and the start of its body, each line prefixed so that it cannot act as a
# workflow command. A registry value in a message has its control characters
# replaced, and in GitHub Actions workflow commands are off while the script
# runs. The script only reads, so a rerun is safe.

set -euo pipefail

version="$1"
tag="$2"
shift 2
if [[ "$#" -eq 0 ]]; then
  echo "usage: verify_public.sh VERSION TAG TARBALL..." >&2
  exit 2
fi

work=''
trap 'if [[ -n "${work}" ]]; then rm -rf "${work}"; fi' EXIT
work="$(mktemp -d)"
# Text from the registry cannot start a workflow command: commands stay off
# until the script ends.
if [[ "${GITHUB_ACTIONS:-}" = true ]]; then
  resume="$(openssl rand -hex 16)"
  echo "::stop-commands::${resume}"
  trap 'rm -rf "${work}"; echo "::${resume}::"' EXIT
else
  trap 'rm -rf "${work}"' EXIT
fi
registry=https://registry.npmjs.org
curl_flags=(--globoff --silent --show-error --user-agent rustleaks-release-verifier/0.1
  --connect-timeout 20 --max-time 120)

# Prints the status and the start of the body of a failed request.
log_failure() {
  local what="$1" status="$2" body="$3"
  printf '%s: HTTP %s\n' "${what}" "${status}"
  if [[ -f "${body}" ]]; then
    head -c 2000 "${body}" | sed 's/^/| /'
    echo
  fi
}

# A registry value for a message, on one line, with every byte that is not
# printable ASCII replaced by '?'.
shown() {
  printf '%s' "$1" | LC_ALL=C tr -c '[:print:]' '?'
}

# The workflow that the provenance of every version must name.
expected_workflow='[{"repository":"https://github.com/joshgarnett/rustleaks","path":".github/workflows/publish-node.yml","ref":"refs/heads/main"}]'

# The fields that npm reads to install a package, from a manifest.
install_fields() {
  jq -S '{name, version, main, os, cpu, libc, engines, license, dependencies,
    optionalDependencies, peerDependencies, peerDependenciesMeta, bin}'
}

deadline=$((SECONDS + 30 * 60))
pending=("$@")
while true; do
  missing=()
  for tarball in "${pending[@]}"; do
    manifest="$(tar -xOzf "${tarball}" package/package.json)"
    name="$(jq -r '.name' <<<"${manifest}")"
    test "$(jq -r '.version' <<<"${manifest}")" = "${version}"
    expected="sha512-$(openssl dgst -sha512 -binary "${tarball}" | base64 | tr -d '\n')"
    document="${work}/document.json"
    rm -f "${document}"
    status="$(curl "${curl_flags[@]}" --header 'Accept: application/json' \
      --output "${document}" --write-out '%{http_code}' \
      "${registry}/${name/\//%2f}")" || status="${status:-000} (curl exit $?)"
    if [[ "${status}" != 200 ]]; then
      log_failure "${name}" "${status}" "${document}"
      missing+=("${tarball}")
      continue
    fi
    listed="$(jq --arg version "${version}" '.versions[$version] != null' "${document}")"
    if [[ "${listed}" != true ]]; then
      printf '%s: %s is not listed yet\n' "${name}" "${version}"
      missing+=("${tarball}")
      continue
    fi
    published="$(jq --arg version "${version}" '.versions[$version]' "${document}")"
    integrity="$(jq -r '.dist.integrity' <<<"${published}")"
    if [[ "${integrity}" != "${expected}" ]]; then
      printf '%s@%s: the registry has integrity %s, the tested tarball %s\n' \
        "${name}" "${version}" "$(shown "${integrity}")" "${expected}" >&2
      exit 1
    fi
    if [[ "$(install_fields <<<"${published}")" != "$(install_fields <<<"${manifest}")" ]]; then
      printf '%s@%s: the registry manifest differs from the tarball package.json\n' "${name}" "${version}" >&2
      diff <(install_fields <<<"${published}") <(install_fields <<<"${manifest}") | sed 's/^/| /' >&2 || true
      exit 1
    fi
    tagged="$(jq -r --arg tag "${tag}" '.["dist-tags"][$tag] // ""' "${document}")"
    if [[ "${tagged}" != "${version}" ]]; then
      printf '%s: dist-tag %s names %s, not %s yet\n' "${name}" "${tag}" "$(shown "${tagged}")" "${version}"
      missing+=("${tarball}")
      continue
    fi
    latest="$(jq -r '.["dist-tags"].latest // ""' "${document}")"
    if [[ "${latest}" == *-* ]]; then
      printf '%s: dist-tag latest names the pre-release %s\n' "${name}" "$(shown "${latest}")" >&2
      exit 1
    fi
    provenance="$(jq -r '.dist.attestations.provenance.predicateType // ""' <<<"${published}")"
    if [[ "${provenance}" != https://slsa.dev/provenance/v1 ]]; then
      printf '%s@%s: the registry lists no npm provenance\n' "${name}" "${version}" >&2
      exit 1
    fi
    attestations_url="$(jq -r '.dist.attestations.url // ""' <<<"${published}")"
    if [[ "${attestations_url}" != "${registry}/-/npm/v1/attestations/"* ]]; then
      printf '%s@%s: the attestation URL %s is not on %s\n' \
        "${name}" "${version}" "$(shown "${attestations_url}")" "${registry}" >&2
      exit 1
    fi
    attestations="${work}/attestations.json"
    rm -f "${attestations}"
    status="$(curl "${curl_flags[@]}" --header 'Accept: application/json' \
      --output "${attestations}" --write-out '%{http_code}' \
      "${attestations_url}")" || status="${status:-000} (curl exit $?)"
    if [[ "${status}" != 200 ]]; then
      log_failure "$(shown "${attestations_url}")" "${status}" "${attestations}"
      missing+=("${tarball}")
      continue
    fi
    # The SLSA provenance names the workflow that published the version.
    workflow="$(jq -c '[.attestations[]
      | select(.predicateType == "https://slsa.dev/provenance/v1")
      | .bundle.dsseEnvelope.payload | @base64d | fromjson
      | .predicate.buildDefinition.externalParameters.workflow
      | {repository, path, ref}]' "${attestations}")" || workflow=unreadable
    if [[ "${workflow}" != "${expected_workflow}" ]]; then
      printf '%s@%s: the npm provenance names the workflows %s, not %s\n' \
        "${name}" "${version}" "$(shown "${workflow}")" "${expected_workflow}" >&2
      exit 1
    fi
    url="$(jq -r '.dist.tarball' <<<"${published}")"
    if [[ "${url}" != "${registry}/"* ]]; then
      printf '%s@%s: the tarball URL %s is not on %s\n' "${name}" "${version}" "$(shown "${url}")" "${registry}" >&2
      exit 1
    fi
    download="${work}/download.tgz"
    rm -f "${download}"
    status="$(curl "${curl_flags[@]}" --location --output "${download}" --write-out '%{http_code}' \
      "${url}")" || status="${status:-000} (curl exit $?)"
    if [[ "${status}" != 200 ]]; then
      log_failure "$(shown "${url}")" "${status}" "${download}"
      missing+=("${tarball}")
      continue
    fi
    if ! cmp -s "${download}" "${tarball}"; then
      printf '%s serves other bytes than the tested tarball\n' "$(shown "${url}")" >&2
      exit 1
    fi
    printf '%s@%s: the registry serves the tested tarball, tagged %s, with provenance from publish-node.yml\n' \
      "${name}" "${version}" "${tag}"
  done
  if [[ "${#missing[@]}" -eq 0 ]]; then
    break
  fi
  if ((SECONDS + 30 > deadline)); then
    printf 'Still not public after 30 minutes: %s\n' "${missing[*]}" >&2
    exit 1
  fi
  pending=("${missing[@]}")
  sleep 30
done
