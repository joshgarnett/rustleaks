#!/usr/bin/env bash
# Runs a command, and runs it again after 15, 30 and 60 seconds when it
# fails, so that a short network failure of a download does not fail a CI
# job. It exits with the status of the last attempt.
#
#   bash bazel/ci/retry.sh COMMAND [ARGUMENT...]
#
# The fetch action in .github/actions/fetch runs `bazelisk build --nobuild`
# with it before the build and test steps of a lane. retry_test.py runs it
# with its own sleep and commands. See "Download retries" in
# docs/dev/dependencies.md.
set -euo pipefail

if (($# == 0)); then
  echo "usage: retry.sh COMMAND [ARGUMENT...]" >&2
  exit 2
fi

waits=(15 30 60)
attempt=1
while true; do
  status=0
  "$@" || status=$?
  if ((status == 0)); then
    exit 0
  fi
  if ((attempt > ${#waits[@]})); then
    printf 'retry.sh: attempt %d of %d failed with status %d; giving up\n' \
      "${attempt}" "$((${#waits[@]} + 1))" "${status}" >&2
    exit "${status}"
  fi
  wait="${waits[attempt - 1]}"
  printf 'retry.sh: attempt %d failed with status %d; trying again in %d seconds\n' \
    "${attempt}" "${status}" "${wait}" >&2
  sleep "${wait}"
  attempt=$((attempt + 1))
done
