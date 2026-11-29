//! GitHub workflow policy validation.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

const CODEQL_ACTION_PIN: &str = "1bd86f2fdb4b86187fa4059f16f31a3202acc9ea";
/// The only secret any workflow reads: the packaging App key, in the
/// protected publish jobs of `packages.yml` and `publish-go.yml`.
const PACKAGING_SECRET: &str = "private-key: ${{ secrets.PACKAGING_APP_PRIVATE_KEY }}";
/// The workflows whose protected publish job may name [`PACKAGING_SECRET`]
/// once: the package manager channels and the rustleaks-go repository.
const PACKAGING_WORKFLOWS: &[&str] = &["packages.yml", "publish-go.yml"];
const SECRET_SCANNING_CONFIG: &str = r#"paths-ignore:
  - "testdata/allowlist-corpus/**"
  - "testdata/cli-corpus/**"
  - "testdata/composite-corpus/**"
  - "testdata/config-corpus/**"
  - "testdata/decoder-corpus/**"
  - "testdata/detect-corpus/**"
  - "testdata/generator-corpus/**"
  - "testdata/git-corpus/**"
  - "testdata/regex-corpus/**"
  - "testdata/report-corpus/**"
  - "testdata/session-corpus/**"
  - "testdata/source-corpus/**"
  - "testdata/fixtures/**"
  - "crates/rustleaks-core/default/gitleaks.toml"
"#;

/// The GitHub workflow files of the repository at `root`, sorted: every
/// `.yml` and `.yaml` file in `.github/workflows`.
pub(crate) fn workflow_files(root: &Path) -> Result<Vec<PathBuf>, String> {
    let directory = root.join(".github/workflows");
    let mut files = fs::read_dir(&directory)
        .map_err(|error| format!("cannot read {}: {error}", directory.display()))?
        .map(|entry| entry.map(|entry| entry.path()))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| format!("cannot inspect {}: {error}", directory.display()))?;
    files.retain(|path| {
        path.extension()
            .and_then(|extension| extension.to_str())
            .is_some_and(|extension| matches!(extension, "yml" | "yaml"))
    });
    files.sort();
    Ok(files)
}

pub(crate) fn check(root: &Path) -> Result<(), String> {
    let directory = root.join(".github/workflows");
    let files = workflow_files(root)?;
    if files.is_empty() {
        return Err("repository contains no GitHub workflows".into());
    }

    let mut names = BTreeSet::new();
    for path in &files {
        let source = fs::read_to_string(path)
            .map_err(|error| format!("cannot read {}: {error}", path.display()))?;
        validate_workflow(path, &source, &mut names)?;
    }
    let ci = fs::read_to_string(directory.join("ci.yml"))
        .map_err(|error| format!("cannot read CI workflow: {error}"))?;
    let weekly = fs::read_to_string(directory.join("weekly.yml"))
        .map_err(|error| format!("cannot read weekly workflow: {error}"))?;
    let dry_run = fs::read_to_string(directory.join("release-dry-run.yml"))
        .map_err(|error| format!("cannot read release dry-run workflow: {error}"))?;
    let release = fs::read_to_string(directory.join("release.yml"))
        .map_err(|error| format!("cannot read GitHub release workflow: {error}"))?;
    let publish = fs::read_to_string(directory.join("publish.yml"))
        .map_err(|error| format!("cannot read publication workflow: {error}"))?;
    let packages = fs::read_to_string(directory.join("packages.yml"))
        .map_err(|error| format!("cannot read package manager workflow: {error}"))?;
    let publish_go = fs::read_to_string(directory.join("publish-go.yml"))
        .map_err(|error| format!("cannot read Go publication workflow: {error}"))?;
    let publish_python = fs::read_to_string(directory.join("publish-python.yml"))
        .map_err(|error| format!("cannot read Python publication workflow: {error}"))?;
    let publish_node = fs::read_to_string(directory.join("publish-node.yml"))
        .map_err(|error| format!("cannot read npm publication workflow: {error}"))?;
    let module = fs::read_to_string(root.join("MODULE.bazel"))
        .map_err(|error| format!("cannot read MODULE.bazel: {error}"))?;
    let bindings = fs::read_to_string(directory.join("bindings.yml"))
        .map_err(|error| format!("cannot read binding packages workflow: {error}"))?;
    let scorecard = fs::read_to_string(directory.join("scorecard.yml"))
        .map_err(|error| format!("cannot read Scorecard workflow: {error}"))?;
    let codeql = fs::read_to_string(directory.join("codeql.yml"))
        .map_err(|error| format!("cannot read CodeQL workflow: {error}"))?;
    let secret_scanning = fs::read_to_string(root.join(".github/secret_scanning.yml"))
        .map_err(|error| format!("cannot read secret-scanning configuration: {error}"))?;
    validate_ci_matrix(&ci)?;
    validate_notice_catalog_gate(&ci, "bazel-acceptance")?;
    validate_release_workflow(&dry_run)?;
    validate_github_release_workflow(&release)?;
    validate_publish_workflow(&publish)?;
    validate_packages_workflow(&packages)?;
    validate_binding_publish_workflow(&publish_go, BindingPublish::Go)?;
    validate_binding_publish_workflow(&publish_python, BindingPublish::Python)?;
    validate_node_publish_workflow(&publish_node, &module)?;
    validate_bindings_workflow(&bindings)?;
    validate_scorecard_workflow(&scorecard)?;
    validate_codeql_workflow(&codeql)?;
    validate_secret_scanning_config(&secret_scanning)?;
    validate_workflow_efficiency(&ci, &weekly)?;
    validate_pinned_inputs_job(&weekly)?;
    validate_dependabot(root)?;
    let setup = fs::read_to_string(root.join(".github/actions/setup/action.yml"))
        .map_err(|error| format!("cannot read setup action: {error}"))?;
    let rust_toolchain = fs::read_to_string(root.join("rust-toolchain.toml"))
        .map_err(|error| format!("cannot read rust-toolchain.toml: {error}"))?;
    validate_tool_setup(&setup)?;
    validate_setup_toolchains(&setup, &rust_toolchain)?;
    println!(
        "checked {} least-privilege workflows with immutable action pins and exact runners",
        files.len()
    );
    Ok(())
}

fn validate_codeql_workflow(source: &str) -> Result<(), String> {
    for action in ["init", "analyze"] {
        let required = format!("github/codeql-action/{action}@{CODEQL_ACTION_PIN} # v4.39.4");
        if !source.contains(&required) {
            return Err(format!(
                "CodeQL workflow omits reviewed action pin {required:?}"
            ));
        }
    }
    Ok(())
}

fn validate_secret_scanning_config(source: &str) -> Result<(), String> {
    if source != SECRET_SCANNING_CONFIG {
        return Err(
            "secret-scanning exclusions must match the reviewed generated-data paths exactly"
                .into(),
        );
    }
    Ok(())
}

fn validate_publish_workflow(source: &str) -> Result<(), String> {
    for forbidden in [
        "pull_request:",
        "pull_request_target:",
        "push:",
        "schedule:",
        "workflow_run:",
        "cargo publish --token",
        "CRATES_IO_TOKEN: ${{",
        "${{ secrets.",
        "actions/setup-go@",
        "run: just ",
    ] {
        if source.contains(forbidden) {
            return Err(format!(
                "publication workflow contains forbidden trigger or credential {forbidden:?}"
            ));
        }
    }
    validate_minimal_setup(source, "publication workflow")?;
    for required in [
        "candidate:",
        "dry_run_id:",
        "version:",
        "environment: release",
        "actions: read",
        "id-token: write",
        "test \"${TRIGGER_COMMIT}\" = \"${CANDIDATE}\"",
        "test \"${TRIGGER_REF}\" = refs/heads/main",
        "test \"$(git rev-parse origin/main)\" = \"${CANDIDATE}\"",
        ".github/workflows/release-dry-run.yml",
        "rustleaks-core-${EXPECTED_VERSION}-package",
        "cmp \"${approved_crate}\" \"${current_crate}\"",
        "rust-lang/crates-io-auth-action@3268eb413133e2960fa4ae0e963ca76380c54cd9 # v1.0.6",
        "CARGO_REGISTRY_TOKEN: ${{ steps.auth.outputs.token }}",
        "run: cargo publish --locked -p rustleaks-core",
        "https://crates.io/api/v1/crates/rustleaks-core/${EXPECTED_VERSION}",
    ] {
        if !source.contains(required) {
            return Err(format!(
                "publication workflow omits required boundary {required:?}"
            ));
        }
    }
    for (required, expected) in [
        ("rust-lang/crates-io-auth-action@", 1),
        ("cargo publish", 1),
        ("CARGO_REGISTRY_TOKEN: ${{ steps.auth.outputs.token }}", 1),
        ("id-token: write", 1),
    ] {
        let actual = source.matches(required).count();
        if actual != expected {
            return Err(format!(
                "publication workflow contains {actual} instances of {required:?}; expected {expected}"
            ));
        }
    }
    Ok(())
}

/// Checks that the package manager workflow writes and installs the formula
/// and manifest without a credential, and that only its protected publish
/// job, after every install check, gets the App token for the two repositories.
fn validate_packages_workflow(source: &str) -> Result<(), String> {
    for forbidden in [
        "pull_request:",
        "push:",
        "schedule:",
        "cargo publish",
        "gh release create",
        "gh release upload",
        "gh release delete",
        "id-token:",
        "attestations:",
        "persist-credentials: true",
        "curl ",
        "| iex",
        "Invoke-Expression",
    ] {
        if source.contains(forbidden) {
            return Err(format!(
                "package manager workflow contains forbidden text {forbidden:?}"
            ));
        }
    }
    let writes = source
        .lines()
        .map(str::trim)
        .filter(|line| line.ends_with(": write"))
        .collect::<Vec<_>>();
    if writes != ["permission-contents: write"] {
        return Err(format!(
            "package manager workflow may only ask the App token for contents write, found {writes:?}"
        ));
    }
    let generate = workflow_job(source, "generate")?;
    for required in [
        "test \"${TRIGGER_REF}\" = refs/heads/main",
        "releases/tags/v${EXPECTED_VERSION}",
        "test \"$(jq -r '.draft' <<<\"${release_json}\")\" = false",
        "ref_json=\"$(gh api \"repos/${GITHUB_REPOSITORY}/git/ref/tags/v${EXPECTED_VERSION}\")\"",
        "test \"$(jq -r '.object.type' <<<\"${ref_json}\")\" = commit",
        "test \"$(jq -r '.object.sha' <<<\"${ref_json}\")\" = \"${candidate}\"",
        "git merge-base --is-ancestor \"${candidate}\" HEAD",
        "gh attestation verify \"${assets}/${stem}.tar.gz\"",
        "--signer-workflow \"${GITHUB_REPOSITORY}/.github/workflows/release-dry-run.yml\"",
        "--source-digest \"${CANDIDATE}\"",
        "--source-ref refs/heads/main",
        "--deny-self-hosted-runners",
        "cargo xtask release-artifact package-managers",
    ] {
        if !generate.contains(required) {
            return Err(format!(
                "package manager generation omits required boundary {required:?}"
            ));
        }
    }
    for job_name in [
        "generate",
        "check-channels",
        "verify-homebrew",
        "verify-scoop",
    ] {
        let job = workflow_job(source, job_name)?;
        if job.contains("secrets.") || job.contains("environment:") || job.contains("vars.") {
            return Err(format!(
                "package manager job {job_name} must not use the release environment or a credential"
            ));
        }
    }
    for (job_name, required) in [
        (
            "verify-homebrew",
            "test \"$(shasum -a 256 \"${installed}\" | cut -d ' ' -f 1)\" = \"${expected}\"",
        ),
        (
            "verify-homebrew",
            "brew test rustleaks-verify/local/rustleaks",
        ),
        (
            "verify-scoop",
            "if ($binaryHash -cne $manifest.artifact.binarySha256)",
        ),
        (
            "verify-scoop",
            "if ($installerHash -cne '94f983b190438311e006b957db7c8422709e0ba62a6c2ac04e278164108f2512')",
        ),
    ] {
        if !workflow_job(source, job_name)?.contains(required) {
            return Err(format!(
                "package manager job {job_name} omits install check {required:?}"
            ));
        }
    }
    let channels = workflow_job(source, "check-channels")?;
    for required in [
        "    needs: generate\n",
        "    if: inputs.publish\n",
        "    permissions:\n      contents: read\n    outputs:\n",
        "git clone --depth 1 --branch main \"https://github.com/joshgarnett/${repository}.git\" \"${checkout}\"",
        "cargo xtask release-artifact check-upgrade \"${current}\" \"${EXPECTED_VERSION}\"",
        "echo \"${repository}=$(git -C \"${checkout}\" rev-parse HEAD)\" >> \"${GITHUB_OUTPUT}\"",
    ] {
        if !channels.contains(required) {
            return Err(format!(
                "package manager channel check omits required boundary {required:?}"
            ));
        }
    }
    validate_packages_publish_job(workflow_job(source, "publish")?)?;
    for (required, expected) in [
        ("environment: release", 1),
        ("secrets.", 1),
        ("actions/create-github-app-token@", 1),
        ("permission-contents: write", 1),
    ] {
        let actual = source.matches(required).count();
        if actual != expected {
            return Err(format!(
                "package manager workflow contains {actual} instances of {required:?}; expected {expected}"
            ));
        }
    }
    validate_minimal_setup(source, "package manager workflow")
}

/// Checks that the job that sees the App key and token runs only Git and the
/// GitHub CLI, and pushes only on top of the commits that `check-channels`
/// checked.
fn validate_packages_publish_job(publish: &str) -> Result<(), String> {
    for required in [
        "    needs:\n      - generate\n      - check-channels\n      - verify-homebrew\n      - verify-scoop\n",
        "    if: inputs.publish\n",
        "    environment: release\n",
        PACKAGING_SECRET,
        "          owner: joshgarnett\n          repositories: |\n            homebrew-tap\n            scoop-bucket\n          permission-contents: write\n",
        "HOMEBREW_TAP_HEAD: ${{ needs.check-channels.outputs.homebrew-tap }}",
        "SCOOP_BUCKET_HEAD: ${{ needs.check-channels.outputs.scoop-bucket }}",
        "[[ \"${expected}\" =~ ^[0-9a-f]{40}$ ]]",
        "test \"$(git -C \"${checkout}\" rev-parse HEAD)\" = \"${expected}\"",
        "git -C \"${checkout}\" push origin HEAD:main",
    ] {
        if !publish.contains(required) {
            return Err(format!(
                "package manager publish job omits required boundary {required:?}"
            ));
        }
    }
    for forbidden in [
        "actions/checkout@",
        "uses: ./",
        "cargo",
        "xtask",
        "--force",
        "push origin +",
    ] {
        if publish.contains(forbidden) {
            return Err(format!(
                "package manager publish job must run only Git and the GitHub CLI, found {forbidden:?}"
            ));
        }
    }
    let actions = publish
        .lines()
        .filter_map(|line| line.trim().trim_start_matches("- ").strip_prefix("uses: "))
        .collect::<Vec<_>>();
    if actions
        != ["actions/create-github-app-token@f418cff399f7aef4c2f0ad47e25ca7a6abbdd6fc # v3.4.0"]
    {
        return Err(format!(
            "package manager publish job may use only the App token action, found {actions:?}"
        ));
    }
    // The clones and the HEAD check run before the token exists.
    let token = publish
        .find("actions/create-github-app-token@")
        .ok_or("package manager publish job omits its token step")?;
    let (before, after) = publish.split_at(token);
    for required in ["git clone", "rev-parse HEAD"] {
        if !before.contains(required) {
            return Err(format!(
                "package manager publish job must run {required:?} before it creates the token"
            ));
        }
    }
    if after.contains("git clone") {
        return Err("package manager publish job clones while the token exists".into());
    }
    Ok(())
}

fn validate_github_release_workflow(source: &str) -> Result<(), String> {
    for forbidden in [
        "pull_request:",
        "pull_request_target:",
        "push:",
        "schedule:",
        "workflow_run:",
        "cargo publish",
        "CRATES_IO_TOKEN",
        "CARGO_REGISTRY_TOKEN",
        "${{ secrets.",
    ] {
        if source.contains(forbidden) {
            return Err(format!(
                "GitHub release workflow contains forbidden trigger or credential {forbidden:?}"
            ));
        }
    }
    for required in [
        "candidate:",
        "dry_run_id:",
        "version:",
        "environment: release",
        "actions: read",
        "contents: write",
        "test \"${TRIGGER_COMMIT}\" = \"${CANDIDATE}\"",
        "test \"${TRIGGER_REF}\" = refs/heads/main",
        "test \"$(git rev-parse origin/main)\" = \"${CANDIDATE}\"",
        ".github/workflows/release-dry-run.yml",
        "rustleaks-core-${EXPECTED_VERSION}-package",
        "cargo xtask release-artifact verify",
        "gh attestation verify",
        "--signer-workflow",
        "--source-digest",
        "--source-ref refs/heads/main",
        "--deny-self-hosted-runners",
        "gh release create \"${tag}\"",
        "--target \"${CANDIDATE}\"",
        "--prerelease",
        // Only "not found" counts as an absent tag or release.
        "tag_status=\"$(gh api --include \"repos/${GITHUB_REPOSITORY}/git/ref/tags/${tag}\" 2>/dev/null | head -n 1 | awk '{print $2}' || true)\"",
        "if [[ \"${tag_status}\" != 404 ]]; then",
        "if release_view=\"$(gh release view \"${tag}\" --repo \"${GITHUB_REPOSITORY}\" --json tagName 2>&1)\"; then",
        "elif [[ \"${release_view}\" != \"release not found\" ]]; then",
        "test \"$(find \"${assets}\" -maxdepth 1 -type f | wc -l | tr -d ' ')\" = 69",
        "test \"$(jq '.assets | length' <<<\"${release_json}\")\" = 69",
        "            \"rustleaks-bindings-${EXPECTED_VERSION}-packages\"\n          )\n          for target in \"${targets[@]}\"; do\n            required+=(\"rustleaks-${EXPECTED_VERSION}-${target}\")\n          done\n",
        "      RELEASE_TARGETS: >-\n        x86_64-unknown-linux-gnu\n        aarch64-unknown-linux-gnu\n        x86_64-unknown-linux-musl\n        aarch64-unknown-linux-musl\n        x86_64-apple-darwin\n        aarch64-apple-darwin\n        x86_64-pc-windows-msvc\n        aarch64-pc-windows-msvc\n    steps:\n",
        "          read -ra targets <<<\"${RELEASE_TARGETS}\"\n          test \"${#targets[@]}\" = 8\n",
        "--name \"rustleaks-bindings-${EXPECTED_VERSION}-packages\"",
        "(cd \"${packages}\" && sha256sum --check --strict SHA256SUMS)",
        PACKAGES_ATTESTATION,
        FILE_SET_CHECK,
        "--signer-workflow \"${GITHUB_REPOSITORY}/.github/workflows/bindings.yml\"",
        "--bundle \"${packages}/files/rustleaks-bindings-${EXPECTED_VERSION}.attestation.jsonl\"",
        "done < \"${files}\"",
        "test \"$(wc -l < \"${files}\")\" = 25",
        "            elif [[ \"${name}\" = *.tgz ]]; then\n              file=\"${packages}/npm/${name}\"\n",
        "install -m 0644 \"${bindings}/rustleaks-bindings-${EXPECTED_VERSION}.SHA256SUMS\" \"${assets}/\"",
        "install -m 0644 \"${bindings}/rustleaks-bindings-${EXPECTED_VERSION}.attestation.jsonl\" \"${assets}/\"",
        "test \"$(jq -r '.prerelease' <<<\"${release_json}\")\" = \"${prerelease}\"",
        "install -m 0644 \"${bundle}/${stem}.deb\" \"${assets}/\"",
        "install -m 0644 \"${bundle}/${stem}.rpm\" \"${assets}/\"",
        "subjects+=(\"${bundle}/${stem}.deb\" \"${bundle}/${stem}.rpm\")",
        "source_name=\"rustleaks-${EXPECTED_VERSION}-corresponding-source.tar.gz\"",
        "cmp \"${bundle}/${source_name}\" \"${assets}/${source_name}\"",
        "install -m 0644 \"${bundle}/source-relink.json\" \"${assets}/${stem}.source-relink.json\"",
        "test \"$(jq -r '.object.sha' <<<\"${ref_json}\")\" = \"${CANDIDATE}\"",
    ] {
        if !source.contains(required) {
            return Err(format!(
                "GitHub release workflow omits required boundary {required:?}"
            ));
        }
    }
    for target in [
        "x86_64-unknown-linux-gnu",
        "aarch64-unknown-linux-gnu",
        "x86_64-unknown-linux-musl",
        "aarch64-unknown-linux-musl",
        "x86_64-apple-darwin",
        "aarch64-apple-darwin",
        "x86_64-pc-windows-msvc",
        "aarch64-pc-windows-msvc",
    ] {
        if !source.contains(target) {
            return Err(format!(
                "GitHub release workflow omits artifact target {target}"
            ));
        }
    }
    validate_minimal_setup(source, "GitHub release workflow")?;
    for (required, expected) in [
        ("environment: release", 1),
        ("contents: write", 1),
        ("gh release create", 1),
    ] {
        let actual = source.matches(required).count();
        if actual != expected {
            return Err(format!(
                "GitHub release workflow contains {actual} instances of {required:?}; expected {expected}"
            ));
        }
    }
    validate_published_native_verification(source)
}

fn validate_published_native_verification(source: &str) -> Result<(), String> {
    let job = workflow_job(source, "verify-native")?;
    for forbidden in [
        ": write",
        "id-token:",
        "environment:",
        "continue-on-error:",
        "if: always()",
        "gh run download",
        "gh release create",
        "gh release upload",
        "gh release delete",
        "release-artifact prepare",
    ] {
        if job.contains(forbidden) {
            return Err(format!(
                "published native verifier contains forbidden boundary {forbidden:?}"
            ));
        }
    }
    for required in [
        "    needs: release\n",
        "      fail-fast: false\n",
        "    permissions:\n      contents: read\n",
        "          ref: ${{ inputs.candidate }}\n",
        "          persist-credentials: false\n",
        "      CANDIDATE: ${{ inputs.candidate }}\n",
        "      EXPECTED_VERSION: ${{ inputs.version }}\n",
        "      RELEASE_TARGET: ${{ matrix.target }}\n",
        "      EXPECTED_ARCHITECTURE: ${{ matrix.architecture }}\n",
        "cargo fetch --locked",
    ] {
        if !job.contains(required) {
            return Err(format!(
                "published native verifier omits required boundary {required:?}"
            ));
        }
    }
    validate_minimal_setup(job, "published native verifier")?;
    validate_published_native_matrix(job)?;
    validate_published_native_steps(job)
}

/// Requires `source` to set up Rust only through the setup action, with Just
/// and Bazelisk turned off, and to run no Bazel command.
fn validate_minimal_setup(source: &str, context: &str) -> Result<(), String> {
    let uses = source.matches("uses: ./.github/actions/setup\n").count();
    if uses == 0 {
        return Err(format!("{context} omits the setup action"));
    }
    for option in ["install-just: \"false\"", "install-bazelisk: \"false\""] {
        if source.matches(option).count() != uses {
            return Err(format!(
                "{context} must set {option} on every setup action use"
            ));
        }
    }
    let runs_bazelisk = source.lines().any(|line| {
        line.trim_start()
            .trim_start_matches("- ")
            .trim_start_matches("run: ")
            .starts_with("bazelisk ")
    });
    if runs_bazelisk || source.contains("rustup default") {
        return Err(format!(
            "{context} must not run Bazelisk or set up Rust outside the setup action"
        ));
    }
    Ok(())
}

fn workflow_job<'a>(source: &'a str, name: &str) -> Result<&'a str, String> {
    let marker = format!("\n  {name}:\n");
    if source.matches(&marker).count() != 1 {
        return Err(format!("workflow must contain exactly one {name} job"));
    }
    let (_, tail) = source
        .split_once(&marker)
        .ok_or_else(|| format!("workflow omits {name} job"))?;
    // A next job has exactly two leading spaces; nested YAML keys have more.
    let end = tail
        .match_indices("\n  ")
        .find(|(index, _)| {
            tail.as_bytes()
                .get(index + 3)
                .is_some_and(|byte| !byte.is_ascii_whitespace())
        })
        .map_or(tail.len(), |(index, _)| index);
    Ok(&tail[..end])
}

fn validate_published_native_matrix(job: &str) -> Result<(), String> {
    let matrix = job
        .split_once("        include:\n")
        .and_then(|(_, tail)| tail.split_once("    runs-on: ${{ matrix.runner }}\n"))
        .map(|(matrix, _)| matrix)
        .ok_or("published native verifier omits its explicit runner matrix")?;
    let targets = [
        ("ubuntu-24.04", "x86_64", "x86_64-unknown-linux-gnu"),
        ("ubuntu-24.04-arm", "aarch64", "aarch64-unknown-linux-gnu"),
        ("ubuntu-24.04", "x86_64", "x86_64-unknown-linux-musl"),
        ("ubuntu-24.04-arm", "aarch64", "aarch64-unknown-linux-musl"),
        ("macos-15-intel", "x86_64", "x86_64-apple-darwin"),
        ("macos-15", "arm64", "aarch64-apple-darwin"),
        ("windows-2025", "X64", "x86_64-pc-windows-msvc"),
        ("windows-11-arm", "Arm64", "aarch64-pc-windows-msvc"),
    ];
    if matrix.matches("          - runner:").count() != targets.len() {
        return Err("published native verifier must contain exactly eight targets".into());
    }
    for (runner, architecture, target) in targets {
        let entry = format!(
            "          - runner: {runner}\n            architecture: {architecture}\n            target: {target}\n"
        );
        if matrix.matches(&entry).count() != 1 {
            return Err(format!(
                "published native verifier omits exact native mapping for {target}"
            ));
        }
    }
    Ok(())
}

fn workflow_step<'a>(job: &'a str, name: &str) -> Result<&'a str, String> {
    let marker = format!("      - name: {name}\n");
    if job.matches(&marker).count() != 1 {
        return Err(format!(
            "published native verifier must contain one {name} step"
        ));
    }
    let (_, tail) = job
        .split_once(&marker)
        .ok_or_else(|| format!("published native verifier omits {name} step"))?;
    Ok(tail.split("\n      - name:").next().unwrap_or(tail))
}

fn validate_published_native_steps(job: &str) -> Result<(), String> {
    for platform in ["Linux and macOS", "Windows"] {
        let verify_name = format!("Verify public bundle on {platform}");
        let smoke_name = format!("Smoke public executable on {platform}");
        let verify = workflow_step(job, &verify_name)?;
        let smoke = workflow_step(job, &smoke_name)?;
        if job.find(&verify_name) >= job.find(&smoke_name) {
            return Err(format!("{platform} public smoke precedes verification"));
        }
        let primary_download = if platform == "Windows" {
            "          gh release download \"v$env:EXPECTED_VERSION\" --repo $env:GITHUB_REPOSITORY --dir $bundle --pattern \"$stem.tar.gz\""
        } else {
            "          gh release download \"v${EXPECTED_VERSION}\" --repo \"${GITHUB_REPOSITORY}\" --dir \"${bundle}\" \\"
        };
        if !verify
            .lines()
            .any(|line| line.starts_with(primary_download))
        {
            return Err(format!(
                "{platform} public verifier omits its bound primary native bundle download"
            ));
        }
        for required in [
            ".tar.gz",
            ".cdx.json",
            ".provenance.json",
            ".attestation.jsonl",
            ".SHA256SUMS",
            ".reproducibility.json",
            ".manifest.json",
            "cargo xtask release-artifact verify",
            "gh attestation verify",
            "--signer-workflow",
            "/.github/workflows/release-dry-run.yml",
            "--source-digest",
            "--source-ref refs/heads/main",
            "--deny-self-hosted-runners",
        ] {
            if !verify.contains(required) {
                return Err(format!("{platform} public verifier omits {required:?}"));
            }
        }
        let condition = if platform == "Windows" {
            "if: runner.os == 'Windows'"
        } else {
            "if: runner.os != 'Windows'"
        };
        if !verify.contains(condition) || !smoke.contains(condition) {
            return Err(format!(
                "{platform} public verifier has an incorrect platform guard"
            ));
        }
        for required in published_native_bindings(platform) {
            if !verify.contains(required) {
                return Err(format!(
                    "{platform} public verifier omits binding {required:?}"
                ));
            }
        }
        if platform == "Linux and macOS" {
            for required in [
                "if [[ \"${RELEASE_TARGET}\" = *-linux-gnu ]]; then",
                "\n            gh release download \"v${EXPECTED_VERSION}\" --repo \"${GITHUB_REPOSITORY}\" --dir \"${bundle}\" \\\n",
                "--pattern \"rustleaks-${EXPECTED_VERSION}-corresponding-source.tar.gz\"",
                "--pattern \"${stem}.source-relink.json\"",
                "--pattern \"${stem}.deb\"",
                "--pattern \"${stem}.rpm\"",
                "subjects+=(\"${bundle}/${stem}.deb\" \"${bundle}/${stem}.rpm\")",
                "mv \"${bundle}/${stem}.source-relink.json\" \"${bundle}/source-relink.json\"",
            ] {
                if !verify.contains(required) {
                    return Err(format!(
                        "public GNU verifier omits corresponding-source boundary {required:?}"
                    ));
                }
            }
        }
        if verify.contains("tar -xzf") || verify.contains("--help") || smoke.contains("GH_TOKEN") {
            return Err(format!(
                "{platform} public verification and execution boundaries overlap"
            ));
        }
        for required in [
            "tar -xzf",
            "--help",
            "stdin --redact",
            "published-smoke.json",
            "REDACTED",
        ] {
            if !smoke.contains(required) {
                return Err(format!("{platform} public smoke omits {required:?}"));
            }
        }
    }
    Ok(())
}

fn published_native_bindings(platform: &str) -> &'static [&'static str] {
    if platform == "Windows" {
        &[
            "if ($actual -ne $env:EXPECTED_ARCHITECTURE)",
            "if ($manifest.release.version -cne $env:EXPECTED_VERSION)",
            "if ($manifest.release.sourceCommit -cne $env:CANDIDATE)",
            "if ($manifest.build.target -cne $env:RELEASE_TARGET)",
            "--source-digest $env:CANDIDATE",
        ]
    } else {
        &[
            "test \"$(uname -m)\" = \"${EXPECTED_ARCHITECTURE}\"",
            "test \"$(jq -r '.release.version' \"${bundle}/manifest.json\")\" = \"${EXPECTED_VERSION}\"",
            "test \"$(jq -r '.release.sourceCommit' \"${bundle}/manifest.json\")\" = \"${CANDIDATE}\"",
            "test \"$(jq -r '.build.target' \"${bundle}/manifest.json\")\" = \"${RELEASE_TARGET}\"",
            "--source-digest \"${CANDIDATE}\"",
        ]
    }
}

/// The check that the binding packages artifact holds only the files that
/// its `SHA256SUMS` lists.
const FILE_SET_CHECK: &str = "diff <(cd \"${packages}\" && find . -type f ! -name 'SHA256SUMS*' | sed 's|^\\./||' | LC_ALL=C sort) \\\n            <(awk '{print $2}' \"${packages}/SHA256SUMS\" | LC_ALL=C sort)";

/// The check of the attestation of the binding packages' `SHA256SUMS`: made
/// by `bindings.yml` for the candidate on `main` on a hosted runner, as
/// `release.yml` checks it.
const PACKAGES_ATTESTATION: &str = "gh attestation verify \"${packages}/SHA256SUMS\" \\\n            --repo \"${GITHUB_REPOSITORY}\" \\\n            --bundle \"${packages}/SHA256SUMS.attestation.jsonl\" \\\n            --signer-workflow \"${GITHUB_REPOSITORY}/.github/workflows/bindings.yml\" \\\n            --source-digest \"${CANDIDATE}\" \\\n            --source-ref refs/heads/main \\\n            --deny-self-hosted-runners\n";

/// The pinned action that signs the PyPI publish attestation of a wheel.
const ATTEST_ACTION: &str = "actions/attest@1e69f48acb82d1966a394da916b4c1698aa569d6 # v4.2.2";

/// The platform tags of the eight wheels.
const WHEEL_TAGS: &[&str] = &[
    "manylinux_2_28_x86_64",
    "manylinux_2_28_aarch64",
    "musllinux_1_2_x86_64",
    "musllinux_1_2_aarch64",
    "macosx_14_0_x86_64",
    "macosx_14_0_arm64",
    "win_amd64",
    "win_arm64",
];

/// How a binding publication workflow decides whether the GitHub release
/// must be a pre-release: exactly as `release.yml` creates it.
const BINDING_PRERELEASE: &str = "          if [[ \"${EXPECTED_VERSION}\" = *-* ]]; then
            prerelease=true
          else
            prerelease=false
          fi
          test \"$(jq -r '.prerelease' <<<\"${release_json}\")\" = \"${prerelease}\"
";

/// How the Go check job reads the head of `rustleaks-go`: empty for an
/// empty repository, else a 40-hex `main`. A repository with refs but no
/// `main` fails.
const GO_REMOTE_HEAD: &[&str] = &[
    "          if [[ -z \"${refs}\" ]]; then\n",
    "            head=\"\"\n          else\n            head=\"$(awk '$2 == \"refs/heads/main\" {print $1}' <<<\"${refs}\")\"\n            if ! [[ \"${head}\" =~ ^[0-9a-f]{40}$ ]]; then\n",
    "              exit 1\n            fi\n          fi\n          printf 'head=%s\\n' \"${head}\" >> \"${GITHUB_OUTPUT}\"\n",
];

/// How the Go publish job starts its commit: a new `main` for an empty
/// repository, which must still have no refs just before the push, or a
/// clone of `main` at the checked head.
const GO_PUBLISH_CHECKOUT: &[&str] = &[
    "          if [[ -z \"${EXPECTED_HEAD}\" ]]; then\n",
    "            git init --quiet --initial-branch=main \"${checkout}\"\n            git -C \"${checkout}\" remote add origin https://github.com/joshgarnett/rustleaks-go.git\n          else\n            git clone --branch main https://github.com/joshgarnett/rustleaks-go.git \"${checkout}\"\n",
    "            test \"$(git -C \"${checkout}\" rev-parse HEAD)\" = \"${EXPECTED_HEAD}\"\n            git -C \"${checkout}\" rm -r --quiet --ignore-unmatch -- .\n          fi\n",
    "            remote_refs=\"$(git -C \"${checkout}\" ls-remote origin)\"\n            test -z \"${remote_refs}\"\n          fi\n",
    "          refs=(HEAD:refs/heads/main)\n",
];

/// The release checks that each protected job repeats after its approval
/// and on a rerun: the release of the version is not a draft, and its tag
/// names the candidate.
const RELEASE_RECHECK: &[&str] = &[
    "          release_json=\"$(gh api \"repos/${GITHUB_REPOSITORY}/releases/tags/v${EXPECTED_VERSION}\")\"\n          test \"$(jq -r '.draft' <<<\"${release_json}\")\" = false\n",
    "          ref_json=\"$(gh api \"repos/${GITHUB_REPOSITORY}/git/ref/tags/v${EXPECTED_VERSION}\")\"\n          test \"$(jq -r '.object.type' <<<\"${ref_json}\")\" = commit\n          test \"$(jq -r '.object.sha' <<<\"${ref_json}\")\" = \"${CANDIDATE}\"\n",
];

/// The binding publication workflows.
#[derive(Clone, Copy)]
enum BindingPublish {
    Go,
    Python,
    Node,
}

/// Checks a binding publication workflow: dispatch only, the candidate and
/// dry run checks, the checksum and attestation checks of the dry run's
/// packages artifact, one protected job, and the one credential that job
/// may use.
fn validate_binding_publish_workflow(source: &str, kind: BindingPublish) -> Result<(), String> {
    let context = match kind {
        BindingPublish::Go => "Go publication workflow",
        BindingPublish::Python => "Python publication workflow",
        BindingPublish::Node => "npm publication workflow",
    };
    let on = source
        .split_once("\non:\n")
        .and_then(|(_, rest)| rest.split_once("\npermissions:\n"))
        .map(|(on, _)| on)
        .ok_or_else(|| format!("{context} has no on: block before its permissions"))?;
    if on
        .lines()
        .filter(|line| !line.starts_with(' ') && !line.is_empty())
        .count()
        != 0
        || !on.starts_with("  workflow_dispatch:\n")
        || on.lines().any(|line| {
            line.starts_with("  ") && !line.starts_with("   ") && line != "  workflow_dispatch:"
        })
    {
        return Err(format!("{context} must run only by workflow_dispatch"));
    }
    for forbidden in [
        "pull_request",
        "push:",
        "schedule:",
        "workflow_call:",
        "--force",
        "push -f",
        "+refs/",
        "cargo ",
        "bazelisk",
        "uses: ./.github/actions/setup",
    ] {
        if source.contains(forbidden) {
            return Err(format!("{context} contains forbidden text {forbidden:?}"));
        }
    }
    for required in [
        "      candidate:\n",
        "      dry_run_id:\n",
        "      version:\n",
        "        required: true\n",
        "permissions:\n  contents: read\n",
    ] {
        if !source.contains(required) {
            return Err(format!("{context} omits required boundary {required:?}"));
        }
    }
    // The job that checks the candidate, the release and the dry run before
    // any job uses a credential.
    let gate_job = match kind {
        BindingPublish::Python => "publish",
        BindingPublish::Go | BindingPublish::Node => "check",
    };
    let gate = workflow_job(source, gate_job)?;
    for required in [
        "test \"${TRIGGER_COMMIT}\" = \"${CANDIDATE}\"",
        "test \"${TRIGGER_REF}\" = refs/heads/main",
        "test \"$(git rev-parse origin/main)\" = \"${CANDIDATE}\"",
        "test \"$(jq -r '.path' <<<\"${run_json}\")\" = \".github/workflows/release-dry-run.yml\"",
        "test \"$(jq -r '.head_sha' <<<\"${run_json}\")\" = \"${CANDIDATE}\"",
        "test \"$(jq -r '.conclusion' <<<\"${run_json}\")\" = \"success\"",
        "--name \"rustleaks-bindings-${EXPECTED_VERSION}-packages\"",
        "sha256sum --check --strict SHA256SUMS",
        "--signer-workflow \"${GITHUB_REPOSITORY}/.github/workflows/bindings.yml\"",
        "--source-digest \"${CANDIDATE}\"",
        "[[ \"${CANDIDATE}\" =~ ^[0-9a-f]{40}$ ]]",
        "[[ \"${DRY_RUN_ID}\" =~ ^[0-9]+$ ]]",
        "test \"$(jq -r '.event' <<<\"${run_json}\")\" = \"workflow_dispatch\"",
        "test \"$(jq -r '.status' <<<\"${run_json}\")\" = \"completed\"",
        "release_json=\"$(gh api \"repos/${GITHUB_REPOSITORY}/releases/tags/v${EXPECTED_VERSION}\")\"",
        "test \"$(jq -r '.draft' <<<\"${release_json}\")\" = false",
        BINDING_PRERELEASE,
        "test \"$(jq -r '.prerelease' <<<\"${release_json}\")\" = \"${prerelease}\"",
        "source_archive=\"rustleaks-${EXPECTED_VERSION}-corresponding-source.tar.gz\"",
        "select(.name == $name and .state == \"uploaded\")] | length' <<<\"${release_json}\")\" = 1",
        "ref_json=\"$(gh api \"repos/${GITHUB_REPOSITORY}/git/ref/tags/v${EXPECTED_VERSION}\")\"",
        "test \"$(jq -r '.object.type' <<<\"${ref_json}\")\" = commit",
        "test \"$(jq -r '.object.sha' <<<\"${ref_json}\")\" = \"${CANDIDATE}\"",
    ] {
        if !gate.contains(required) {
            return Err(format!(
                "{context} {gate_job} job omits required boundary {required:?}"
            ));
        }
    }
    let verifications = source.matches("gh attestation verify").count();
    if verifications == 0 || source.matches(PACKAGES_ATTESTATION).count() != verifications {
        return Err(format!(
            "{context} must check every attestation as {PACKAGES_ATTESTATION:?}"
        ));
    }
    let checkouts = source.matches("uses: actions/checkout@").count();
    if checkouts == 0 || source.matches("persist-credentials: false").count() != checkouts {
        return Err(format!(
            "{context} must set persist-credentials: false on every checkout"
        ));
    }
    if source.matches("        required: true\n").count() != 3 {
        return Err(format!("{context} must require exactly its 3 inputs"));
    }
    let (required, counts): (&[&str], &[(&str, usize)]) = match kind {
        BindingPublish::Go => (
            &[
                "actions/create-github-app-token@f418cff399f7aef4c2f0ad47e25ca7a6abbdd6fc # v3.4.0",
                PACKAGING_SECRET,
                "repositories: |\n            rustleaks-go\n",
                "permission-contents: write",
                "git -C \"${checkout}\" push --atomic origin \"${refs[@]}\"",
                "test \"$(git -C \"${checkout}\" rev-parse HEAD)\" = \"${EXPECTED_HEAD}\"",
                "already has a tag for v${EXPECTED_VERSION}",
                "https://sum.golang.org/lookup/",
                // The mirror can keep a failed first fetch for about 30
                // minutes, so the lookups share one longer deadline, retry
                // only the missing modules, and log each failure's status
                // and body.
                "deadline=$((SECONDS + 45 * 60))",
                "pending=(\"${modules[@]}\")",
                "--output \"${lookup}\" --write-out '%{http_code}'",
                "printf '%s: HTTP %s\\n' \"${module}\" \"${status}\"\n                log_body\n",
                "head -c 2000 \"${lookup}\" | sed 's/^/| /'",
                "request \"https://sum.golang.org/lookup/${module}@v${EXPECTED_VERSION}\"\n",
                "request \"https://proxy.golang.org/${module}/@latest\"\n",
                // Each request is limited by the time left, and none starts
                // after the deadline.
                "            local left=$((deadline - SECONDS))\n            rm -f \"${lookup}\"\n            if ((left <= 0)); then\n              status='000 (the deadline passed)'\n              return 0\n            fi\n",
                "--connect-timeout 20 --max-time \"$((left < 120 ? left : 120))\"",
                "|| status=\"${status:-000} (curl exit $?)\"",
                "missing+=(\"${module}\")",
                "pending=(\"${missing[@]}\")",
                "if ((SECONDS + 30 >= deadline)); then",
                "grep -qxF \"${expected}\" \"${lookup}\"",
                // A Go module version is a semantic version; a capital
                // letter would need escaping in the module proxy.
                "[[ \"${EXPECTED_VERSION}\" =~ ^[0-9]+\\.[0-9]+\\.[0-9]+(-[0-9a-z.-]+)?$ ]]",
                "grep -qx \"const packageVersion = \\\"${EXPECTED_VERSION}\\\"\" bindings/go/library.go",
            ],
            &[
                ("environment: release", 1),
                ("sha256sum --check --strict SHA256SUMS", 3),
                (FILE_SET_CHECK, 3),
                ("gh attestation verify", 3),
                ("actions/create-github-app-token@", 1),
                (" push ", 1),
                ("id-token:", 0),
                ("attestations:", 0),
                ("if [[ -z \"${EXPECTED_HEAD}\" ]]; then", 2),
                ("EXPECTED_HEAD: ${{ needs.check.outputs.head }}", 2),
                ("sleep 30", 1),
                ("head -c 2000 \"${lookup}\" | sed 's/^/| /'", 1),
                ("head -c 2000", 1),
                // Every request goes through `request`.
                ("status=\"$(curl ", 1),
                ("--max-time", 1),
                ("curl --fail", 0),
                ("timeout-minutes: 60", 1),
            ],
        ),
        BindingPublish::Python => (
            &[
                "id-token: write",
                "audience=pypi",
                "https://pypi.org/_/oidc/mint-token",
                "python3 -I release/python/upload.py upload",
                "https://upload.pypi.org/legacy/",
                "'.info.requires_python'",
                "'.info.license_expression'",
                // Only the pre-releases that have a PEP 440 form.
                "[[ \"${EXPECTED_VERSION}\" =~ ^[0-9]+\\.[0-9]+\\.[0-9]+(-(alpha|beta|rc)\\.[0-9]+)?$ ]]",
                "test \"${cargo_version}\" = \"${EXPECTED_VERSION}\"",
                "[[ \"${python_version}\" =~ ^[0-9]+\\.[0-9]+\\.[0-9]+((a|b|rc)[0-9]+)?$ ]]",
                // pyproject.toml holds the PEP 440 form of the input.
                "          expected_python=\"${EXPECTED_VERSION/-alpha./a}\"\n          expected_python=\"${expected_python/-beta./b}\"\n          expected_python=\"${expected_python/-rc./rc}\"\n          test \"${python_version}\" = \"${expected_python}\"\n",
                "printf 'python=%s\\n' \"${python_version}\" >> \"${GITHUB_OUTPUT}\"",
                // PEP 740: each wheel is uploaded with its publish
                // attestation, which PyPI verifies, and every published
                // wheel must have provenance from this workflow.
                "      attestations: write\n      contents: read\n      id-token: write\n",
                "predicate: \"{}\"",
                "\"https://github.com/joshgarnett/rustleaks/.github/workflows/publish-python.yml@refs/heads/main\" >/dev/null\n          done\n          identity=",
                "https://upload.pypi.org/legacy/ \"${!bundle}\"",
                "--header 'Accept: application/vnd.pypi.simple.v1+json'",
                "(.provenance | type) == \"string\")] | length' \"${index}\")\" = 8",
                "'[{\"kind\":\"GitHub\",\"repository\":\"joshgarnett/rustleaks\",\"workflow\":\"publish-python.yml\"}]'",
                "test \"$(jq '[.attestation_bundles[].attestations[]] | length' \"${provenance}\")\" = 1",
                "test -f \"${packages}/wheels/rustleaks-${PYTHON_VERSION}-py3-none-${tag}.whl\"",
                "\"https://pypi.org/pypi/rustleaks/${PYTHON_VERSION}/json\"",
                "test \"$(jq -r '.info.version' \"${metadata}\")\" = \"${PYTHON_VERSION}\"",
                // PyPI keeps the first upload's license files, so the check
                // reads the wheel that the upload step sends first.
                "tags=(manylinux_2_28_x86_64 ",
                "first_wheel=\"${RUNNER_TEMP}/packages/wheels/rustleaks-${PYTHON_VERSION}-py3-none-manylinux_2_28_x86_64.whl\"",
                "print(\"\\n\".join(sorted(metadata.get_all(\"License-File\") or [])))' \"${first_wheel}\")\"",
            ],
            &[
                ("environment: release", 1),
                ("sha256sum --check --strict SHA256SUMS", 1),
                (FILE_SET_CHECK, 1),
                ("gh attestation verify", 1),
                ("id-token: write", 1),
                ("attestations: write", 1),
                ("upload.py upload", 1),
                ("upload.py attestation", 1),
                ("PYTHON_VERSION: ${{ steps.version.outputs.python }}", 3),
                (ATTEST_ACTION, 8),
                (
                    "predicate-type: https://docs.pypi.org/attestations/publish/v1",
                    8,
                ),
            ],
        ),
        BindingPublish::Node => (
            &[
                "[[ \"${EXPECTED_VERSION}\" =~ ^[0-9]+\\.[0-9]+\\.[0-9]+(-[0-9a-z.-]+)?$ ]]",
                "test \"${cargo_version}\" = \"${EXPECTED_VERSION}\"",
                "test \"$(find \"${packages}/npm\" -type f | wc -l)\" = 9",
                "printf '%s  %s\\n' \"${NODE_SHA256}\" \"${archive}\" | sha256sum --check --strict",
                "\"https://nodejs.org/dist/v${NODE_VERSION}/node-v${NODE_VERSION}-linux-x64.tar.xz\"",
            ],
            &[
                ("environment: release", 2),
                ("sha256sum --check --strict SHA256SUMS", 5),
                (FILE_SET_CHECK, 5),
                ("gh attestation verify", 5),
                ("id-token: write", 2),
                ("id-token:", 2),
                ("attestations:", 0),
                (NPM_PUBLISH, 2),
                ("\"${npm_cli}\" ", 2),
                ("stage", 0),
                // Each run publishes real versions, not a dry run.
                ("--dry-run", 0),
                ("bash release/node/verify_public.sh", 2),
                // The names of the packages that each job publishes.
                ("names=", 2),
                ("names+=", 1),
                ("curl --fail", 5),
                ("needs:", 4),
                ("    if: ", 2),
            ],
        ),
    };
    if let BindingPublish::Python = kind {
        for tag in WHEEL_TAGS {
            for needle in [
                format!(
                    "        id: pypi-{tag}\n        uses: {ATTEST_ACTION}\n        with:\n          subject-path: ${{{{ runner.temp }}}}/packages/wheels/rustleaks-${{{{ steps.version.outputs.python }}}}-py3-none-{tag}.whl\n          predicate-type: https://docs.pypi.org/attestations/publish/v1\n"
                ),
                format!("BUNDLE_{tag}: ${{{{ steps.pypi-{tag}.outputs.bundle-path }}}}"),
            ] {
                if !source.contains(&needle) {
                    return Err(format!(
                        "{context} omits the PEP 740 attestation of the {tag} wheel: {needle:?}"
                    ));
                }
            }
        }
    }
    for needle in required {
        if !source.contains(needle) {
            return Err(format!("{context} omits required boundary {needle:?}"));
        }
    }
    for (needle, expected) in counts {
        let actual = source.matches(needle).count();
        if actual != *expected {
            return Err(format!(
                "{context} contains {actual} instances of {needle:?}; expected {expected}"
            ));
        }
    }
    // Only the protected jobs hold the credential: the App key, or the
    // identity token that PyPI or npm exchanges.
    let protected_jobs: &[&str] = match kind {
        BindingPublish::Go | BindingPublish::Python => &["publish"],
        BindingPublish::Node => &NPM_PUBLISH_JOBS,
    };
    let protected = workflow_job(source, protected_jobs[0])?;
    if let BindingPublish::Go = kind {
        let check = workflow_job(source, "check")?;
        for needle in GO_REMOTE_HEAD {
            if !check.contains(needle) {
                return Err(format!(
                    "{context} check job omits the rustleaks-go head rule {needle:?}"
                ));
            }
        }
        for needle in GO_PUBLISH_CHECKOUT {
            if !protected.contains(needle) {
                return Err(format!(
                    "{context} publish job omits the rustleaks-go checkout rule {needle:?}"
                ));
            }
        }
        // The job outlasts the 45 minute lookup deadline.
        if !workflow_job(source, "verify")?.contains("\n    timeout-minutes: 60\n") {
            return Err(format!(
                "{context} verify job must have a 60 minute timeout"
            ));
        }
    }
    let (credential, first_use) = match kind {
        BindingPublish::Go => (PACKAGING_SECRET, PACKAGING_SECRET),
        BindingPublish::Python => ("id-token: write", "audience=pypi"),
        BindingPublish::Node => ("id-token: write", NPM_PUBLISH),
    };
    for name in protected_jobs {
        let protected = workflow_job(source, name)?;
        if !protected.contains("\n    environment: release\n") {
            return Err(format!(
                "{context} must run its {name} job in the release environment"
            ));
        }
        if !protected.contains(credential) {
            return Err(format!(
                "{context} must keep {credential:?} in its {name} job"
            ));
        }
        // The release can change between the check job and the approval of
        // this job, or before a rerun of it.
        let used = protected
            .find(first_use)
            .ok_or_else(|| format!("{context} {name} job omits {first_use:?}"))?;
        for needle in RELEASE_RECHECK {
            if !protected[..used].contains(needle) {
                return Err(format!(
                    "{context} {name} job must check the release again before it uses its credential: {needle:?}"
                ));
            }
        }
    }
    Ok(())
}

/// The npm command of both publish jobs of `publish-node.yml`.
const NPM_PUBLISH: &str = "\"${node}\" \"${npm_cli}\" publish --tag \"${tag}\" --access public --provenance \\\n              --registry https://registry.npmjs.org/ \"${tarball}\"";

/// How `publish-node.yml` reads the document of the package `name`, without
/// indentation: never the URL of a version, which a cache could keep as
/// "not found".
const NPM_DOCUMENT_FETCH: &str = r#"rm -f "${document}"
curl --fail --silent --show-error --globoff --connect-timeout 20 --max-time 120 \
  --header 'Accept: application/json' --output "${document}" \
  "https://registry.npmjs.org/${name/\//%2f}"
"#;

/// How `publish-node.yml` derives the dist-tag of a version from a package
/// document, without indentation. The check job derives it from the root
/// package, and each publish job again from each package.
const NPM_TAG_RULE: &str = r#"# The dist-tag: next for a pre-release. A stable version gets latest
# only when it is not older than the version that latest names, so a
# back-port never moves latest back: it gets latest-MAJOR.MINOR.
if [[ "${EXPECTED_VERSION}" = *-* ]]; then
  tag=next
else
  latest="$(jq -r '.["dist-tags"].latest // ""' "${document}")"
  if ! [[ "${latest}" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
    printf '%s: dist-tag latest names %s, not a stable version\n' "${name}" \
      "$(printf '%s' "${latest}" | LC_ALL=C tr -c '[:print:]' '?')" >&2
    exit 1
  fi
  newest="$(printf '%s\n' "${latest}" "${EXPECTED_VERSION}" | sort -V | tail -n 1)"
  if [[ "${newest}" = "${EXPECTED_VERSION}" ]]; then
    tag=latest
  else
    tag="latest-${EXPECTED_VERSION%.*}"
  fi
fi
"#;

/// Indents each line of `text` that is not empty by `spaces` spaces.
fn indented(text: &str, spaces: usize) -> String {
    text.split_inclusive('\n')
        .map(|line| {
            if line.trim().is_empty() {
                line.to_owned()
            } else {
                format!("{}{line}", " ".repeat(spaces))
            }
        })
        .collect()
}

/// The two jobs of `publish-node.yml` that hold an identity token.
const NPM_PUBLISH_JOBS: [&str; 2] = ["publish-platforms", "publish-root"];

/// The jobs of `publish-node.yml` in order, each with its `needs` and its
/// `if`. A publish job runs only after the jobs before it passed and never
/// in a cancelled run; a registry check job keeps the default, which runs
/// it only after the jobs that it needs passed.
const NPM_JOBS: [(&str, &str, Option<&str>); 5] = [
    ("check", "", None),
    (
        "publish-platforms",
        "    needs:\n      - check\n",
        Some("needs.check.result == 'success' && !cancelled()"),
    ),
    (
        "check-platforms",
        "    needs:\n      - check\n      - publish-platforms\n",
        None,
    ),
    (
        "publish-root",
        "    needs:\n      - check\n      - check-platforms\n",
        Some(
            "needs.check.result == 'success' && needs.check-platforms.result == 'success' && !cancelled()",
        ),
    ),
    (
        "verify",
        "    needs:\n      - check\n      - publish-root\n",
        None,
    ),
];

/// Each publish job of `publish-node.yml`, exactly, after its `name:` key.
/// It checks the release again, checks the dry run tarballs, installs the
/// pinned Node, and for each tarball checks its name and version, reads the
/// package document, derives the dist-tag again, skips a version published
/// with the tested integrity, stops on one published with another, and
/// writes each integrity to the job summary. The `@...@` markers are filled
/// by [`npm_publish_job`].
const NPM_PUBLISH_JOB: &str = r#"    name: @TITLE@
    needs:
      - check
@CONDITION@    runs-on: ubuntu-24.04
    timeout-minutes: 20
    environment: release
    permissions:
      actions: read
      contents: read
      id-token: write
    # Only the GitHub CLI, curl, jq and the npm of the pinned Node run in
    # this job. It checks out no Rustleaks code and runs no setup action, so
    # no build code shares the runner with the identity token.
    steps:
      # The release checks of the check job again, after the approval and on
      # a rerun.
      - name: Require the GitHub release of this commit again
        env:
          CANDIDATE: ${{ inputs.candidate }}
          EXPECTED_VERSION: ${{ inputs.version }}
          GH_TOKEN: ${{ github.token }}
        run: |
          set -euo pipefail
          release_json="$(gh api "repos/${GITHUB_REPOSITORY}/releases/tags/v${EXPECTED_VERSION}")"
          test "$(jq -r '.draft' <<<"${release_json}")" = false
          ref_json="$(gh api "repos/${GITHUB_REPOSITORY}/git/ref/tags/v${EXPECTED_VERSION}")"
          test "$(jq -r '.object.type' <<<"${ref_json}")" = commit
          test "$(jq -r '.object.sha' <<<"${ref_json}")" = "${CANDIDATE}"
      - name: Download and check the dry run tarballs
        env:
          CANDIDATE: ${{ inputs.candidate }}
          DRY_RUN_ID: ${{ inputs.dry_run_id }}
          EXPECTED_VERSION: ${{ inputs.version }}
          GH_TOKEN: ${{ github.token }}
        run: |
          set -euo pipefail
          packages="${RUNNER_TEMP}/packages"
          gh run download "${DRY_RUN_ID}" --repo "${GITHUB_REPOSITORY}" \
            --name "rustleaks-bindings-${EXPECTED_VERSION}-packages" --dir "${packages}"
          (cd "${packages}" && sha256sum --check --strict SHA256SUMS)
          @FILE_SET_CHECK@
          @PACKAGES_ATTESTATION@      - name: Install the pinned Node
        run: |
          set -euo pipefail
          archive="${RUNNER_TEMP}/node.tar.xz"
          curl --fail --silent --show-error --location --output "${archive}" \
            "https://nodejs.org/dist/v${NODE_VERSION}/node-v${NODE_VERSION}-linux-x64.tar.xz"
          printf '%s  %s\n' "${NODE_SHA256}" "${archive}" | sha256sum --check --strict
          mkdir -p "${RUNNER_TEMP}/node"
          tar -xJf "${archive}" -C "${RUNNER_TEMP}/node" --strip-components=1
          "${RUNNER_TEMP}/node/bin/node" --version
      # npm trusted publishing: npm exchanges this job's GitHub identity
      # token for a short-lived publish token, and --provenance makes npm
      # stop before the upload if it cannot sign provenance for this
      # workflow. No credential is stored in the repository.
      - name: @STEP@
        env:
          EXPECTED_VERSION: ${{ inputs.version }}
          TAG: ${{ needs.check.outputs.tag }}
        run: |
          set -euo pipefail
@NAMES@          node="${RUNNER_TEMP}/node/bin/node"
          npm_cli="${RUNNER_TEMP}/node/lib/node_modules/npm/bin/npm-cli.js"
          for name in "${names[@]}"; do
            file="${name#@}"
            tarball="${RUNNER_TEMP}/packages/npm/${file/\//-}-${EXPECTED_VERSION}.tgz"
            test "$(tar -xOzf "${tarball}" package/package.json | jq -r '.name + "@" + .version')" = "${name}@${EXPECTED_VERSION}"
            integrity="sha512-$(openssl dgst -sha512 -binary "${tarball}" | base64 -w 0)"
            # The package document, as verify_public.sh reads it. Each
            # package exists before any release, so it must answer. A
            # version that a run before this one published with the tested
            # bytes is skipped; one with other bytes stops the run.
            document="${RUNNER_TEMP}/document.json"
@TAG_RULE@            if [[ "${tag}" != "${TAG}" ]]; then
              printf '%s: the registry gives the dist-tag %s, the check job gave %s\n' "${name}" "${tag}" "${TAG}" >&2
              exit 1
            fi
            published="$(jq -r --arg version "${EXPECTED_VERSION}" '.versions[$version].dist.integrity // ""' "${document}")"
            if [[ "${published}" = "${integrity}" ]]; then
              printf '%s@%s was published already, with the tested integrity %s\n' \
                "${name}" "${EXPECTED_VERSION}" "${integrity}" >> "${GITHUB_STEP_SUMMARY}"
              continue
            fi
            if [[ -n "${published}" ]]; then
              printf '%s@%s is published with integrity %s, not the tested %s\n' "${name}" "${EXPECTED_VERSION}" \
                "$(printf '%s' "${published}" | LC_ALL=C tr -c '[:print:]' '?')" "${integrity}" >&2
              exit 1
            fi
            @NPM_PUBLISH@
            printf 'npm publish %s@%s with the dist-tag %s: integrity %s\n' \
              "${name}" "${EXPECTED_VERSION}" "${tag}" "${integrity}" >> "${GITHUB_STEP_SUMMARY}"
          done
"#;

/// The text of the publish job `name` of `publish-node.yml`, after the line
/// `  name:` that opens it.
fn npm_publish_job(name: &str) -> Result<String, String> {
    let (title, condition, step, names) = match name {
        "publish-platforms" => (
            "Publish the eight platform packages",
            "    # A cancelled run publishes nothing.\n    if: needs.check.result == 'success' && !cancelled()\n",
            "Publish the platform tarballs",
            "          names=()\n          for suffix in darwin-arm64 darwin-x64 linux-arm64-gnu linux-arm64-musl linux-x64-gnu linux-x64-musl \\\n            win32-arm64-msvc win32-x64-msvc; do\n            names+=(\"@rustleaks/binding-${suffix}\")\n          done\n",
        ),
        "publish-root" => (
            "Publish the root package",
            "      - check-platforms\n    # The root package goes out only after the registry serves the eight\n    # platform packages that it depends on with the tested bytes.\n    if: needs.check.result == 'success' && needs.check-platforms.result == 'success' && !cancelled()\n",
            "Publish the root tarball",
            "          names=(rustleaks)\n",
        ),
        _ => return Err(format!("publish-node.yml has no publish job {name}")),
    };
    Ok(NPM_PUBLISH_JOB
        .replace("@TITLE@", title)
        .replace("@CONDITION@", condition)
        .replace("@STEP@", step)
        .replace("@NAMES@", names)
        .replace("@FILE_SET_CHECK@", FILE_SET_CHECK)
        .replace("@PACKAGES_ATTESTATION@", PACKAGES_ATTESTATION)
        .replace(
            "@TAG_RULE@",
            &format!(
                "{}{}",
                indented(NPM_DOCUMENT_FETCH, 12),
                indented(NPM_TAG_RULE, 12)
            ),
        )
        .replace("@NPM_PUBLISH@", NPM_PUBLISH))
}

/// Checks `publish-node.yml` beyond the gates of every binding publication:
/// the five jobs run in order, each publish job is exactly
/// [`NPM_PUBLISH_JOB`], the check job derives the dist-tag with
/// [`NPM_TAG_RULE`], the registry check jobs hold no credential, and npm is
/// the one of the Node 24 build that `MODULE.bazel` pins for Linux x86_64.
fn validate_node_publish_workflow(source: &str, module: &str) -> Result<(), String> {
    let context = "npm publication workflow";
    validate_binding_publish_workflow(source, BindingPublish::Node)?;
    let mut previous = 0;
    for (name, needs, condition) in NPM_JOBS {
        let marker = format!("\n  {name}:\n");
        let position = source
            .find(&marker)
            .ok_or_else(|| format!("{context} omits the {name} job"))?;
        if position < previous {
            return Err(format!(
                "{context} must list the {name} job after the jobs it needs"
            ));
        }
        previous = position;
        let job = workflow_job(source, name)?;
        if !job.contains(needs)
            || job.matches("    needs:").count() != usize::from(!needs.is_empty())
        {
            return Err(format!("{context} {name} job must have exactly {needs:?}"));
        }
        let expected = condition.map(|condition| format!("\n    if: {condition}\n"));
        let conditions = job.matches("\n    if: ").count();
        if conditions != usize::from(expected.is_some())
            || expected.is_some_and(|expected| !job.contains(&expected))
        {
            return Err(format!(
                "{context} {name} job must have the if {condition:?}"
            ));
        }
    }
    let jobs = source
        .split_once("\njobs:\n")
        .map(|(_, jobs)| jobs)
        .ok_or_else(|| format!("{context} has no jobs"))?;
    let names = jobs
        .lines()
        .filter_map(|line| line.strip_prefix("  ")?.strip_suffix(':'))
        .filter(|name| !name.starts_with(' ') && !name.starts_with('#'))
        .collect::<Vec<_>>();
    if names != NPM_JOBS.map(|(name, _, _)| name) {
        return Err(format!(
            "{context} must have exactly the jobs {:?}, not {names:?}",
            NPM_JOBS.map(|(name, _, _)| name)
        ));
    }
    let check = workflow_job(source, "check")?;
    if !check.contains(&format!(
        "{}{}",
        indented(NPM_DOCUMENT_FETCH, 10),
        indented(NPM_TAG_RULE, 10)
    )) || !check.contains("      tag: ${{ steps.tag.outputs.tag }}\n")
    {
        return Err(format!(
            "{context} check job must derive the dist-tag with the reviewed rule"
        ));
    }
    // The jobs that hold an identity token are exactly the reviewed text, so
    // no step, flag, permission or fallback can be added to them.
    for name in NPM_PUBLISH_JOBS {
        if workflow_job(source, name)? != npm_publish_job(name)? {
            return Err(format!(
                "{context} {name} job must be exactly the reviewed publish job; see NPM_PUBLISH_JOB in crates/xtask/src/workflows.rs"
            ));
        }
    }
    // Nothing in the workflow can hide a failure or pass another dist-tag.
    for (needle, expected) in [("--tag", 2), ("|| true", 0), ("continue-on-error", 0)] {
        let actual = source.matches(needle).count();
        if actual != expected {
            return Err(format!(
                "{context} contains {actual} instances of {needle:?}; expected {expected}"
            ));
        }
    }
    for (name, tarballs) in [
        (
            "check-platforms",
            "          test \"${#tarballs[@]}\" = 8\n          bash release/node/verify_public.sh",
        ),
        (
            "verify",
            "          test \"${#tarballs[@]}\" = 8\n          tarballs+=(\"${packages}/npm/rustleaks-${EXPECTED_VERSION}.tgz\")\n          bash release/node/verify_public.sh",
        ),
    ] {
        let public = workflow_job(source, name)?;
        for forbidden in ["id-token:", "environment:", "secrets."] {
            if public.contains(forbidden) {
                return Err(format!(
                    "{context} {name} job must hold no credential, but has {forbidden:?}"
                ));
            }
        }
        for needle in [
            "tarballs=(\"${packages}\"/npm/rustleaks-binding-*-\"${EXPECTED_VERSION}\".tgz)\n",
            tarballs,
            "bash release/node/verify_public.sh \"${EXPECTED_VERSION}\" \"${TAG}\" \"${tarballs[@]}\"",
        ] {
            if !public.contains(needle) {
                return Err(format!("{context} {name} job omits {needle:?}"));
            }
        }
    }
    let pinned = |key: &str| {
        source
            .lines()
            .find_map(|line| line.strip_prefix(&format!("  {key}: ")))
            .ok_or_else(|| format!("{context} has no {key}"))
    };
    let version = pinned("NODE_VERSION")?;
    let sha256 = pinned("NODE_SHA256")?;
    let pin = format!("(\"24\", \"{version}\", \"linux-x64\", \"{sha256}\")");
    if !module.contains(&pin) {
        return Err(format!(
            "{context} must publish with the Node 24 Linux x86_64 build that MODULE.bazel pins, not {version} {sha256}"
        ));
    }
    Ok(())
}

/// The permissions of the one job of `bindings.yml` that can sign.
const BINDINGS_SIGNING_PERMISSIONS: &str = "    permissions:\n      actions: read\n      attestations: write\n      contents: read\n      id-token: write\n    steps:\n";

/// Checks the attestations of `bindings.yml`: when the release dry run sets
/// `attest`, every wheel gets a PyPI publish attestation, every wheel and
/// native library is a subject of a build provenance attestation, and the
/// artifact's `SHA256SUMS`, written after those bundles so that it lists
/// them, is attested last. Only the `checksums` job can sign, and it runs
/// no build.
fn validate_bindings_workflow(source: &str) -> Result<(), String> {
    let context = "binding packages workflow";
    let layout = workflow_job(source, "layout")?;
    for needle in [
        "files=\"${work}/out/files/rustleaks-bindings-${EXPECTED_VERSION}.SHA256SUMS\"",
        "(cd \"${work}/out/wheels\" && sha256sum -- *.whl) > \"${files}\"",
        "(cd \"${work}/out/rustleaks-go\" && sha256sum -- \"${libraries[@]}\") >> \"${files}\"",
        "(cd \"${work}/out/npm\" && sha256sum -- *.tgz) >> \"${files}\"",
        "test \"$(wc -l < \"${files}\")\" = 25",
        "cargo xtask bindings npm-packages \"${EXPECTED_VERSION}\" \"${work}/libraries\"",
        "test \"$(find \"${work}/out/npm\" -name '*.tgz' | wc -l)\" = 9",
        "      python: ${{ steps.layout.outputs.python }}\n",
        "name: rustleaks-bindings-${{ inputs.version }}-files\n",
    ] {
        if !layout.contains(needle) {
            return Err(format!("{context} layout job omits {needle:?}"));
        }
    }
    let checksums = workflow_job(source, "checksums")?;
    // A job that can sign runs no build code beside its identity token.
    for (name, job) in [("layout", layout), ("checksums", checksums)] {
        let signs = job.contains("id-token:") || job.contains("attestations:");
        if signs != (name == "checksums") {
            return Err(format!(
                "{context} must give the attestation permissions to its checksums job only"
            ));
        }
    }
    if source.matches("id-token: write").count() != 1
        || source.matches("attestations: write").count() != 1
        || !checksums.contains(BINDINGS_SIGNING_PERMISSIONS)
    {
        return Err(format!(
            "{context} checksums job must have exactly {BINDINGS_SIGNING_PERMISSIONS:?}"
        ));
    }
    for forbidden in ["cargo ", "bazelisk", "uses: ./", "actions/cache@"] {
        if checksums.contains(forbidden) {
            return Err(format!(
                "{context} checksums job must run no build, but has {forbidden:?}"
            ));
        }
    }
    for needle in [
        "    needs: layout\n",
        "--name \"rustleaks-bindings-${EXPECTED_VERSION}-files\" --dir \"${RUNNER_TEMP}/bindings/out\"",
        "            elif [[ \"${name}\" = *.tgz ]]; then\n              file=\"${out}/npm/${name}\"\n",
        "subject-checksums: ${{ runner.temp }}/bindings/out/files/rustleaks-bindings-${{ inputs.version }}.SHA256SUMS",
        "install -m 0644 \"${FILES_BUNDLE}\" \"${bundle}\"",
        "done < \"${out}/files/rustleaks-bindings-${EXPECTED_VERSION}.SHA256SUMS\"",
        "--signer-workflow \"${GITHUB_REPOSITORY}/.github/workflows/bindings.yml\"",
        "kept=\"${out}/pypi-attestations/$(basename \"${wheel}\").sigstore.json\"",
        "python3 -I release/python/upload.py attestation \"${wheel}\" \"${kept}\"",
        "\"https://github.com/${GITHUB_REPOSITORY}/.github/workflows/bindings.yml@refs/heads/main\"",
        "subject-path: ${{ runner.temp }}/bindings/out/SHA256SUMS",
        "find . -type f ! -name 'SHA256SUMS*'",
        "name: rustleaks-bindings-${{ inputs.version }}-packages\n",
    ] {
        if !checksums.contains(needle) {
            return Err(format!("{context} checksums job omits {needle:?}"));
        }
    }
    for tag in WHEEL_TAGS {
        for needle in [
            format!(
                "        if: inputs.attest\n        id: pypi-{tag}\n        uses: {ATTEST_ACTION}\n        with:\n          subject-path: ${{{{ runner.temp }}}}/bindings/out/wheels/rustleaks-${{{{ needs.layout.outputs.python }}}}-py3-none-{tag}.whl\n          predicate-type: https://docs.pypi.org/attestations/publish/v1\n"
            ),
            format!("BUNDLE_{tag}: ${{{{ steps.pypi-{tag}.outputs.bundle-path }}}}"),
        ] {
            if !checksums.contains(&needle) {
                return Err(format!(
                    "{context} omits the PEP 740 attestation of the {tag} wheel: {needle:?}"
                ));
            }
        }
    }
    for (needle, expected) in [
        (ATTEST_ACTION, 8),
        (
            "predicate-type: https://docs.pypi.org/attestations/publish/v1",
            8,
        ),
        (
            "actions/attest-build-provenance@4d101475d8b20a2381f78447822ac1eab6504dd8 # v4.2.2",
            2,
        ),
        ("if: inputs.attest\n", 12),
        ("gh attestation verify", 2),
        // Each native lane checks its Node addon, and each dry run lane
        // installs the npm tarballs, which Bazel does not track.
        ("cargo xtask bindings node-addon-check", 2),
        ("//release/node:consumer_test", 2),
        ("--nocache_test_results", 2),
        // The dry run lanes test the signed packages.
        ("    needs: checksums\n", 2),
    ] {
        let actual = source.matches(needle).count();
        if actual != expected {
            return Err(format!(
                "{context} contains {actual} instances of {needle:?}; expected {expected}"
            ));
        }
    }
    let position = |step: &str| {
        checksums
            .find(&format!("      - name: {step}\n"))
            .ok_or_else(|| format!("{context} checksums job omits the step {step:?}"))
    };
    let files = position("Verify and retain the file attestations")?;
    let sums = position("Write the checksums")?;
    let attest = position("Attest the checksums")?;
    if !(files < sums && sums < attest) {
        return Err(format!(
            "{context} must write SHA256SUMS after the file attestations and attest it after that"
        ));
    }
    if checksums[sums..attest].contains("if: inputs.attest") {
        return Err(format!("{context} must write SHA256SUMS in every run"));
    }
    Ok(())
}

fn validate_scorecard_workflow(source: &str) -> Result<(), String> {
    if source.contains("${{ secrets.") {
        return Err("Scorecard workflow must not use repository secrets".into());
    }
    for required in [
        "push:",
        "schedule:",
        "runs-on: ubuntu-24.04",
        "actions: read",
        "contents: read",
        "id-token: write",
        "security-events: write",
        "ossf/scorecard-action@23f22cd43608bae7a1f1fa2603d7314dee9538a5 # v2.6.0",
        "publish_results: true",
        "github/codeql-action/upload-sarif@1bd86f2fdb4b86187fa4059f16f31a3202acc9ea # v4.39.4",
    ] {
        if !source.contains(required) {
            return Err(format!(
                "Scorecard workflow omits required boundary {required:?}"
            ));
        }
    }
    Ok(())
}

fn validate_release_workflow(source: &str) -> Result<(), String> {
    validate_notice_catalog_gate(source, "acceptance")?;
    for required in [
        "candidate:",
        "version:",
        "test \"${TRIGGER_COMMIT}\" = \"${CANDIDATE}\"",
        "test \"${TRIGGER_REF}\" = refs/heads/main",
        "test \"$(git rev-parse origin/main)\" = \"${CANDIDATE}\"",
        "run: just release-dry-run",
        "cmp \"${first}\" \"${second}\"",
        "cargo install cargo-public-api --locked --version 0.52.0",
        "install-miri: \"true\"",
        "cargo xtask qualify",
        "run: just security",
        "run: just fuzz-smoke",
        "release-artifact compare",
        "release-artifact compare-bundles",
        "release-artifact prepare",
        "rustleaks-${EXPECTED_VERSION}-${RELEASE_TARGET}/rustleaks",
        "rustleaks-$env:EXPECTED_VERSION-$env:RELEASE_TARGET/rustleaks.exe",
        "actions/attest-build-provenance@4d101475d8b20a2381f78447822ac1eab6504dd8 # v4.2.2",
        "id-token: write",
        "attestations: write",
        "gh attestation verify",
        "--signer-workflow",
        "--source-digest",
        "--source-ref refs/heads/main",
        "--deny-self-hosted-runners",
        "name: Release candidate required",
        "  acceptance:",
        "  qualification:",
        "  security:",
        "  fuzz:",
        "  self-scan:",
        "cargo xtask release-artifact package-input \"${bundle}\" \"${package_input}\"",
        "//release/linux-packages:deb //release/linux-packages:rpm",
        "cargo xtask release-artifact add-packages \"${bundle}\"",
        "subject-path: ${{ steps.build.outputs.subjects }}",
        "done <<<\"${SUBJECTS}\"",
        "debian:10@sha256:58ce6f1271ae1c8a2006ff7d3e54e9874d839f573d8009c20154ad0f2fb0a225",
        "almalinux:8@sha256:768bedc30fe0a536adb0a65d2eddb7caad364e514fbddd0ae9e026975f590342",
        "      - acceptance",
        "      - qualification",
        "      - security",
        "      - fuzz",
        "      - self-scan",
    ] {
        if !source.contains(required) {
            return Err(format!(
                "release workflow omits required boundary {required:?}"
            ));
        }
    }
    for (required, expected) in [
        (
            "actions/attest-build-provenance@4d101475d8b20a2381f78447822ac1eab6504dd8 # v4.2.2",
            4,
        ),
        ("id-token: write", 5),
        ("attestations: write", 5),
        ("gh attestation verify", 4),
        ("steps.attest.outputs.bundle-path", 4),
        ("release-artifact compare-bundles", 3),
        ("cargo xtask release-artifact verify", 3),
        ("packaged-smoke.json", 3),
    ] {
        let actual = source.matches(required).count();
        if actual != expected {
            return Err(format!(
                "release workflow contains {actual} instances of {required:?}; expected {expected}"
            ));
        }
    }
    validate_release_evidence_boundaries(source)?;
    Ok(())
}

fn validate_notice_catalog_gate(source: &str, job_name: &str) -> Result<(), String> {
    let job = workflow_job(source, job_name)?;
    let step = workflow_step(job, "Check native notice source completeness")?;
    for required in [
        "working-directory: rustleaks",
        "cargo xtask release-artifact notices --check",
    ] {
        if !step.contains(required) {
            return Err(format!(
                "{job_name} notice completeness gate omits {required:?}"
            ));
        }
    }
    if step.contains("continue-on-error") || step.contains("        if:") || step.contains("||") {
        return Err(format!(
            "{job_name} notice completeness gate must run unconditionally and fail closed"
        ));
    }
    let hydrate = job.find("cargo fetch --locked").ok_or_else(|| {
        format!("{job_name} notice completeness gate omits locked archive hydration")
    })?;
    let check = job
        .find("cargo xtask release-artifact notices --check")
        .ok_or("notice completeness command disappeared")?;
    if hydrate >= check {
        return Err(format!(
            "{job_name} must hydrate locked archives before checking notice completeness"
        ));
    }
    Ok(())
}

fn validate_release_evidence_boundaries(source: &str) -> Result<(), String> {
    validate_release_qualification_setup(source)?;
    validate_corresponding_source_workflow(source)?;
    validate_windows_runtime_evidence(source)?;
    let native_attestation_steps = source
        .split("- name: Verify and retain the release archive attestation")
        .skip(1)
        .filter_map(|tail| tail.split("\n      - name:").next())
        .collect::<Vec<_>>();
    if native_attestation_steps.len() != 3
        || native_attestation_steps
            .iter()
            .any(|step| !step.contains("working-directory: rustleaks"))
    {
        return Err("each native release attestation verifier must run from the checkout".into());
    }
    for target in [
        "x86_64-unknown-linux-gnu",
        "aarch64-unknown-linux-gnu",
        "x86_64-unknown-linux-musl",
        "aarch64-unknown-linux-musl",
        "x86_64-apple-darwin",
        "aarch64-apple-darwin",
        "x86_64-pc-windows-msvc",
        "aarch64-pc-windows-msvc",
    ] {
        if !source.contains(target) {
            return Err(format!("release workflow omits artifact target {target}"));
        }
    }
    for forbidden in [
        "environment: release",
        "cargo publish --execute",
        "cargo publish --token",
        "gh release create",
        "--report-path=- | grep -q REDACTED",
    ] {
        if source.contains(forbidden) {
            return Err(format!(
                "release dry run contains live publication command {forbidden:?}"
            ));
        }
    }
    Ok(())
}

fn validate_windows_runtime_evidence(source: &str) -> Result<(), String> {
    let windows = workflow_job(source, "native-windows")?;
    for required in [
        "if ((Test-Path $firstRoot) -or (Test-Path $secondRoot))",
        "if ((Test-Path $firstMap) -or (Test-Path $secondMap))",
        "crates/rustleaks-cli/src/main.rs@-Wlinker-messages",
        "crates/rustleaks-cli/src/main.rs@-Clink-arg=/VERBOSE:LIB",
        "crates/rustleaks-cli/src/main.rs@-Clink-arg=/MAP:rustleaks-runtime.map",
        "Copy-Item $firstMap (Join-Path $firstEvidence link.map)",
        "Copy-Item $secondMap (Join-Path $secondEvidence link.map)",
        "Tee-Object -FilePath $firstTrace",
        "Tee-Object -FilePath $secondTrace",
        "cargo xtask release-artifact prepare-windows $first $firstRoot $env:RELEASE_TARGET $env:CANDIDATE (Join-Path $work reproducibility.json) (Join-Path $work bundle) $firstMap $firstTrace",
        "cargo xtask release-artifact prepare-windows $second $secondRoot $env:RELEASE_TARGET $env:CANDIDATE (Join-Path $work reproducibility.json) (Join-Path $work bundle-repeat) $secondMap $secondTrace",
    ] {
        if !windows.contains(required) {
            return Err(format!("Windows runtime identity gate omits {required:?}"));
        }
    }
    if windows
        .lines()
        .filter(|line| line.contains(" build ") && line.contains("@runtimeFlags"))
        .count()
        != 2
        || windows.find("if ((Test-Path $firstMap)")
            >= windows.find("--windows_enable_symlinks build")
    {
        return Err("both fresh Windows builds must capture native runtime evidence".into());
    }
    for output in ["execution_root", "bazel-bin"] {
        let suffix = format!("@runtimeFlags {output}");
        if windows
            .lines()
            .filter(|line| line.contains(" info ") && line.trim_end().ends_with(&suffix))
            .count()
            != 2
        {
            return Err(format!(
                "both Windows {output} queries must use the native runtime build flags"
            ));
        }
    }
    let retained = workflow_step(windows, "Retain Windows runtime provider evidence")?;
    for required in [
        "if: always()",
        "name: runtime-provider-evidence-${{ matrix.target }}-${{ inputs.candidate }}",
        "path: ${{ runner.temp }}/release-work/runtime-evidence",
    ] {
        if !retained.contains(required) {
            return Err(format!(
                "separate Windows diagnostic artifact omits {required:?}"
            ));
        }
    }
    Ok(())
}

fn validate_corresponding_source_workflow(source: &str) -> Result<(), String> {
    let linux = workflow_job(source, "native-linux")?;
    for required in [
        "if [[ \"${RELEASE_LIBC}\" = gnu ]]; then",
        "cargo xtask release-artifact fetch-source \"${first_cache}\"",
        "cargo xtask release-artifact fetch-source \"${second_cache}\"",
        "cargo xtask release-artifact prepare-source \"${first_cache}\" \"${CANDIDATE}\" \"${work}/source\"",
        "cargo xtask release-artifact relink-source \"${source_archive}\" \"${CANDIDATE}\" \"${RELEASE_TARGET}\" \"${work}/source-relink-work\" \"${work}/source-relink.json\"",
        "source_args=(\"${work}/source-relink.json\")",
    ] {
        if !linux.contains(required) {
            return Err(format!(
                "GNU corresponding-source workflow omits {required:?}"
            ));
        }
    }
    if linux.matches("\"${glibc}\" \"${source_args[@]}\"").count() != 2 {
        return Err("both GNU bundle preparations must bind the native source relink proof".into());
    }
    if linux.find("cargo xtask release-artifact relink-source")
        >= linux.find("cargo xtask release-artifact prepare \"")
    {
        return Err(
            "GNU corresponding-source relink proof must precede native bundle preparation".into(),
        );
    }
    Ok(())
}

fn validate_release_qualification_setup(source: &str) -> Result<(), String> {
    let qualification = source
        .split("\n  qualification:\n")
        .nth(1)
        .and_then(|tail| tail.split("\n  security:\n").next())
        .ok_or("release workflow omits the qualification job")?;
    for required in [
        "uses: ./rustleaks/.github/actions/setup",
        "install-nightly: \"true\"",
        "cargo install cargo-public-api --locked --version 0.52.0",
        "cargo xtask qualify",
    ] {
        if !qualification.contains(required) {
            return Err(format!(
                "release qualification job omits required setup {required:?}"
            ));
        }
    }
    Ok(())
}

fn validate_workflow(
    path: &Path,
    source: &str,
    names: &mut BTreeSet<String>,
) -> Result<(), String> {
    let name = source
        .lines()
        .find_map(|line| line.strip_prefix("name: "))
        .ok_or_else(|| format!("{} omits a workflow name", path.display()))?;
    if !names.insert(name.to_owned()) {
        return Err(format!("duplicate workflow name {name:?}"));
    }
    let allowed_secret = path
        .file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| PACKAGING_WORKFLOWS.contains(&name))
        && source.matches(PACKAGING_SECRET).count() == 1;
    let checked = if allowed_secret {
        source.replacen(PACKAGING_SECRET, "", 1)
    } else {
        source.to_owned()
    };
    for forbidden in [
        "pull_request_target:",
        "workflow_run:",
        "permissions: write-all",
        "persist-credentials: true",
        "${{ secrets.",
        "-latest",
    ] {
        if checked.contains(forbidden) {
            return Err(format!(
                "{} contains forbidden workflow text {forbidden:?}",
                path.display()
            ));
        }
    }
    // `set -e` does not see a command that fails inside the arguments of
    // `test`, so `test -z "$(command)"` passes when the command fails and
    // prints nothing, and `test -n "$(command)"` hides the failure in the
    // result. Assign the output to a variable first.
    for unchecked in [
        "test -z \"$(",
        "[[ -z \"$(",
        "[ -z \"$(",
        "test -n \"$(",
        "[[ -n \"$(",
        "[ -n \"$(",
    ] {
        if let Some(index) = source.lines().position(|line| line.contains(unchecked)) {
            return Err(format!(
                "{}:{} tests the output of a command inside {unchecked:?}, so a failure of the command is not seen; assign it to a variable first",
                path.display(),
                index + 1
            ));
        }
    }
    // An existence check such as `if gh api ... >/dev/null 2>&1; then` reads
    // every failure of the command as "absent". Check the status instead.
    for hidden in [">/dev/null 2>&1; then", "&>/dev/null; then"] {
        if let Some(index) = source.lines().position(|line| line.contains(hidden)) {
            return Err(format!(
                "{}:{} hides every failure of a condition with {hidden:?}; check for the expected status instead",
                path.display(),
                index + 1
            ));
        }
    }
    // Other checks find write grants line by line, so a flow mapping such as
    // `permissions: { contents: write }` would hide one.
    if let Some(index) = source.lines().position(|line| {
        line.trim_start()
            .trim_start_matches("- ")
            .strip_prefix("permissions:")
            .is_some_and(|value| value.trim_start().starts_with('{'))
    }) {
        return Err(format!(
            "{}:{} uses a flow-style permissions mapping",
            path.display(),
            index + 1
        ));
    }
    if let Some(line) = checkout_without_persist_credentials_false(source) {
        return Err(format!(
            "{}:{line} checks out without persist-credentials: false",
            path.display()
        ));
    }
    let permissions = source
        .find("permissions:\n  contents: read")
        .ok_or_else(|| format!("{} omits top-level read-only permissions", path.display()))?;
    let jobs = source
        .find("\njobs:\n")
        .ok_or_else(|| format!("{} omits jobs", path.display()))?;
    if permissions > jobs {
        return Err(format!(
            "{} declares read-only permissions only after jobs",
            path.display()
        ));
    }
    for (index, line) in source.lines().enumerate() {
        let Some(value) = line.trim().strip_prefix("uses: ") else {
            continue;
        };
        if value.starts_with("./") {
            continue;
        }
        let (reference, comment) = value.split_once(" # ").ok_or_else(|| {
            format!(
                "{}:{} external action omits a same-line release comment",
                path.display(),
                index + 1
            )
        })?;
        let revision = reference
            .rsplit_once('@')
            .map(|(_, revision)| revision)
            .ok_or_else(|| format!("{}:{} action omits a revision", path.display(), index + 1))?;
        if revision.len() != 40
            || !revision
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        {
            return Err(format!(
                "{}:{} action is not pinned to a full lowercase commit SHA",
                path.display(),
                index + 1
            ));
        }
        if !comment.starts_with('v') {
            return Err(format!(
                "{}:{} action comment does not name its release tag",
                path.display(),
                index + 1
            ));
        }
    }
    Ok(())
}

/// Returns the line of the first `actions/checkout` step that does not set
/// `persist-credentials: false`. The action keeps the token in the Git
/// configuration when the key is left out.
fn checkout_without_persist_credentials_false(source: &str) -> Option<usize> {
    let lines = source.lines().collect::<Vec<_>>();
    let indent = |line: &str| line.len() - line.trim_start().len();
    for (index, line) in lines.iter().enumerate() {
        let item = line.trim_start().trim_start_matches("- ");
        if !item.starts_with("uses: actions/checkout@") {
            continue;
        }
        // The step starts at the list item that holds this `uses:` key.
        let start = if line.trim_start().starts_with("- ") {
            Some(index)
        } else {
            lines[..index]
                .iter()
                .rposition(|candidate| {
                    !candidate.trim().is_empty() && indent(candidate) < indent(line)
                })
                .filter(|start| lines[*start].trim_start().starts_with("- "))
        };
        let Some(start) = start else {
            return Some(index + 1);
        };
        let dash = indent(lines[start]);
        let end = lines[start + 1..]
            .iter()
            .position(|candidate| !candidate.trim().is_empty() && indent(candidate) <= dash)
            .map_or(lines.len(), |offset| start + 1 + offset);
        if !lines[start..end]
            .iter()
            .any(|candidate| candidate.trim() == "persist-credentials: false")
        {
            return Some(index + 1);
        }
    }
    None
}

fn validate_tool_setup(source: &str) -> Result<(), String> {
    for (runner, asset, sha256) in [
        (
            "Linux:X64",
            "bazelisk-linux-amd64",
            "5a408715e932c0250d28bd84555f12edbf70117de42f9181691c736eacc4a992",
        ),
        (
            "Linux:ARM64",
            "bazelisk-linux-arm64",
            "e20e8b0f4f240091b7a55bf17b9398bd4f40ee70ae0208dff95dd4c445fb4010",
        ),
        (
            "macOS:X64",
            "bazelisk-darwin-amd64",
            "16c3d7aa15323a9fb69f56c7ec5733ed18bedb786680d0ba13bb12a3c8083007",
        ),
        (
            "macOS:ARM64",
            "bazelisk-darwin-arm64",
            "cee851f726789227d5561004e9904a52be45c3efb56f8b38b6993d6adbaa0409",
        ),
        (
            "Windows:X64",
            "bazelisk-windows-amd64.exe",
            "092a8738d5b41aae7a85c42cc961b1034e3389aba43ffc20c0fabda7b43e095b",
        ),
        (
            "Windows:ARM64",
            "bazelisk-windows-arm64.exe",
            "8bc42bd5d7857f18a21440b906469bb6c7cf91a7c72364d4b1e5ec56a76fe94f",
        ),
    ] {
        let binding = format!("{runner})\n            asset={asset}\n            sha256={sha256}");
        if !source.contains(&binding) {
            return Err(format!(
                "setup action omits the verified Bazelisk asset for {runner}"
            ));
        }
    }
    let mut remaining = source;
    for required in [
        "https://github.com/bazelbuild/bazelisk/releases/download/v1.29.0/${asset}",
        "test \"${actual_sha256}\" = \"${sha256}\"",
        "chmod +x \"${destination}\"",
        "bazeliskVersion",
        "Bazelisk version: v1.29.0",
    ] {
        remaining = remaining
            .split_once(required)
            .map(|(_, remaining)| remaining)
            .ok_or_else(|| format!("setup action omits ordered verification {required:?}"))?;
    }
    for required in [
        "if: inputs.install-nightly == 'true'",
        "rustup toolchain install \"${NIGHTLY}\" --profile minimal\n",
        "if: inputs.install-fuzz == 'true'",
        "rustup toolchain install \"${NIGHTLY}\" --profile minimal --component llvm-tools-preview",
        "cargo +\"${NIGHTLY}\" install cargo-fuzz --locked --version 0.13.2",
        "cargo +\"${NIGHTLY}\" fetch --locked --manifest-path \"crates/${package}/fuzz/Cargo.toml\"",
        "if: inputs.install-miri == 'true'",
        "rustup toolchain install \"${NIGHTLY}\" --profile minimal --component miri",
        "cargo +\"${NIGHTLY}\" miri setup",
        "if: inputs.install-security-tools == 'true'",
    ] {
        if !source.contains(required) {
            return Err(format!(
                "setup action omits nightly tool setup {required:?}"
            ));
        }
    }
    // The fuzz commands build every fuzz workspace offline, so the setup
    // action must fetch the locked dependencies of each one.
    let mut fetched = source
        .lines()
        .find_map(|line| {
            line.trim()
                .strip_prefix("for package in ")?
                .strip_suffix("; do")
        })
        .ok_or("setup action omits the fuzz dependency fetch")?
        .split_whitespace()
        .collect::<Vec<_>>();
    fetched.sort_unstable();
    let mut workspaces = crate::fuzzing::workspaces();
    workspaces.sort_unstable();
    if fetched != workspaces {
        return Err(format!(
            "setup action fetches the fuzz dependencies of {fetched:?}, not of every fuzz workspace {workspaces:?}"
        ));
    }
    Ok(())
}

/// Requires the setup action to install the stable toolchain of
/// `rust-toolchain.toml` and the nightly toolchain of the xtask fuzz and
/// Miri commands.
fn validate_setup_toolchains(setup: &str, rust_toolchain: &str) -> Result<(), String> {
    let channel = toml::from_str::<toml::Value>(rust_toolchain)
        .map_err(|error| format!("cannot parse rust-toolchain.toml: {error}"))?
        .get("toolchain")
        .and_then(|toolchain| toolchain.get("channel"))
        .and_then(toml::Value::as_str)
        .ok_or("rust-toolchain.toml omits toolchain.channel")?
        .to_owned();
    let stable = format!("        RUST_TOOLCHAIN: \"{channel}\"\n");
    if setup.matches(&stable).count() != 1 {
        return Err(format!(
            "setup action must install the toolchain of rust-toolchain.toml with {stable:?}"
        ));
    }
    let nightly = format!("    default: {}\n", crate::fuzzing::FUZZ_TOOLCHAIN);
    if crate::fuzzing::FUZZ_TOOLCHAIN != crate::security::MIRI_TOOLCHAIN
        || setup.matches(&nightly).count() != 1
    {
        return Err(format!(
            "setup action and xtask must name one nightly toolchain, {}",
            crate::fuzzing::FUZZ_TOOLCHAIN
        ));
    }
    Ok(())
}

fn validate_ci_matrix(source: &str) -> Result<(), String> {
    for job in ["native-unix", "native-windows"] {
        let header = format!("\n  {job}:\n");
        let lane = source
            .split_once(&header)
            .map(|(_, tail)| {
                tail.split("\n  native-")
                    .next()
                    .unwrap_or(tail)
                    .split("\n  required:")
                    .next()
                    .unwrap_or(tail)
            })
            .ok_or_else(|| format!("CI omits native lane {job}"))?;
        if !lane
            .lines()
            .any(|line| line.contains(" test ") && line.trim_end().ends_with("//:test"))
        {
            return Err(format!("native lane {job} omits //:test"));
        }
    }
    for (runner, target) in [
        ("ubuntu-24.04", "x86_64-unknown-linux-gnu"),
        ("ubuntu-24.04-arm", "aarch64-unknown-linux-gnu"),
        ("ubuntu-24.04", "x86_64-unknown-linux-musl"),
        ("ubuntu-24.04-arm", "aarch64-unknown-linux-musl"),
        ("macos-15-intel", "x86_64-apple-darwin"),
        ("macos-15", "aarch64-apple-darwin"),
        ("windows-2025", "x86_64-pc-windows-msvc"),
        ("windows-11-arm", "aarch64-pc-windows-msvc"),
    ] {
        if !source.contains(runner) || !source.contains(target) {
            return Err(format!("CI omits native target {target} on {runner}"));
        }
    }
    for (target, execution_platform) in [
        ("x86_64-unknown-linux-musl", "//platforms:linux_x86_64_gnu"),
        (
            "aarch64-unknown-linux-musl",
            "//platforms:linux_aarch64_gnu",
        ),
    ] {
        validate_target_execution_platform(source, target, execution_platform)?;
    }
    for required in [
        "run: just ci",
        "run: just security",
        "run: just fuzz-smoke",
        "run: just release-dry-run",
        "name: Required",
    ] {
        if !source.contains(required) {
            return Err(format!("CI omits required boundary {required:?}"));
        }
    }
    Ok(())
}

fn validate_target_execution_platform(
    source: &str,
    target: &str,
    execution_platform: &str,
) -> Result<(), String> {
    let entry = source
        .split("          - runner: ")
        .find(|entry| entry.contains(&format!("target: {target}\n")))
        .ok_or_else(|| format!("CI omits native target {target}"))?;
    let expected = format!("platform: {execution_platform}");
    if !entry.lines().any(|line| line.trim() == expected) {
        return Err(format!(
            "CI native target {target} does not use required execution platform {execution_platform}"
        ));
    }
    Ok(())
}

fn validate_workflow_efficiency(ci: &str, weekly: &str) -> Result<(), String> {
    if weekly.contains("run: just security") {
        return Err("weekly workflow duplicates the scheduled CI security boundary".into());
    }
    if ci.contains("//:build //:docs") {
        return Err("native CI duplicates the acceptance gate's API documentation build".into());
    }
    Ok(())
}

/// The weekly pinned input check reads public indexes and writes only the
/// job summary, so it keeps read-only permissions and opens no issues.
fn validate_pinned_inputs_job(weekly: &str) -> Result<(), String> {
    let job = workflow_job(weekly, "pinned-inputs")?;
    for required in [
        "name: Pinned inputs",
        "    permissions:\n      contents: read\n    steps:",
        "set -euo pipefail\n          cargo xtask pins check | tee -a \"${GITHUB_STEP_SUMMARY}\"",
    ] {
        if !job.contains(required) {
            return Err(format!("weekly pinned inputs job omits {required:?}"));
        }
    }
    if job.contains(": write")
        || job.contains("gh issue")
        || job.contains("secrets.")
        || job.contains("continue-on-error")
    {
        return Err(
            "weekly pinned inputs job must stay read-only, open no issues and fail closed".into(),
        );
    }
    Ok(())
}

fn validate_dependabot(root: &Path) -> Result<(), String> {
    let source = fs::read_to_string(root.join(".github/dependabot.yml"))
        .map_err(|error| format!("cannot read Dependabot configuration: {error}"))?;
    for ecosystem in ["cargo", "rust-toolchain", "bazel", "github-actions"] {
        if !source.contains(&format!("package-ecosystem: {ecosystem}")) {
            return Err(format!("Dependabot omits {ecosystem}"));
        }
    }
    for group in ["rust-dependencies", "rust-security-fixes", "github-actions"] {
        if !source.contains(&format!("{group}:")) {
            return Err(format!("Dependabot omits grouped updates for {group}"));
        }
    }
    if source.contains("automerge") {
        return Err("Dependabot configuration must not enable automatic merges".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::path::Path;

    use super::{
        CODEQL_ACTION_PIN, SECRET_SCANNING_CONFIG, validate_codeql_workflow,
        validate_github_release_workflow, validate_pinned_inputs_job, validate_publish_workflow,
        validate_release_qualification_setup, validate_scorecard_workflow,
        validate_secret_scanning_config, validate_target_execution_platform, validate_workflow,
        validate_workflow_efficiency,
    };

    const PIN: &str = "d23441a48e516b6c34aea4fa41551a30e30af803";

    /// The policy of every workflow, the setup action and the Dependabot
    /// configuration, on the files of this repository.
    #[test]
    fn repository_workflows_follow_the_policy() {
        super::check(&crate::workspace_root().unwrap()).unwrap();
    }

    #[test]
    fn accepts_local_actions_and_immutable_external_actions() {
        let source = format!(
            "name: Test\non:\n  push:\npermissions:\n  contents: read\njobs:\n  test:\n    steps:\n      - uses: ./local\n      - uses: actions/checkout@{PIN} # v6\n        with:\n          persist-credentials: false\n"
        );
        validate_workflow(Path::new("test.yml"), &source, &mut BTreeSet::new()).unwrap();
    }

    fn checkout_workflow(job: &str) -> String {
        format!(
            "name: Test\non:\n  push:\npermissions:\n  contents: read\njobs:\n  test:\n    runs-on: ubuntu-24.04\n{job}"
        )
    }

    #[test]
    fn checkouts_must_turn_off_persisted_credentials() {
        let check = |job: &str| {
            validate_workflow(
                Path::new("test.yml"),
                &checkout_workflow(job),
                &mut BTreeSet::new(),
            )
        };
        check(&format!(
            "    steps:\n      - name: Check out\n        uses: actions/checkout@{PIN} # v6\n        with:\n          fetch-depth: 0\n          persist-credentials: false\n      - run: true\n"
        ))
        .unwrap();
        for job in [
            // The key is left out, so the action keeps the token.
            format!("    steps:\n      - uses: actions/checkout@{PIN} # v6\n      - run: true\n"),
            format!(
                "    steps:\n      - name: Check out\n        uses: actions/checkout@{PIN} # v6\n        with:\n          fetch-depth: 0\n      - run: true\n"
            ),
            // The setting belongs to another step.
            format!(
                "    steps:\n      - uses: actions/checkout@{PIN} # v6\n      - uses: actions/checkout@{PIN} # v6\n        with:\n          persist-credentials: false\n"
            ),
            format!(
                "    steps:\n      - uses: actions/checkout@{PIN} # v6\n        with:\n          persist-credentials: true\n"
            ),
        ] {
            let error = check(&job).unwrap_err();
            assert!(error.contains("persist-credentials"), "{error}");
        }
    }

    #[test]
    fn rejects_flow_style_permissions() {
        for job in [
            "    permissions: { contents: write }\n    steps:\n      - run: true\n",
            "    permissions: {contents: read, id-token: write}\n    steps:\n      - run: true\n",
        ] {
            let error = validate_workflow(
                Path::new("test.yml"),
                &checkout_workflow(job),
                &mut BTreeSet::new(),
            )
            .unwrap_err();
            assert!(error.contains("flow-style permissions"), "{error}");
        }
        validate_workflow(
            Path::new("test.yml"),
            &checkout_workflow(
                "    permissions:\n      contents: read\n    steps:\n      - run: true\n",
            ),
            &mut BTreeSet::new(),
        )
        .unwrap();
    }

    #[test]
    fn rejects_tests_of_unchecked_command_output() {
        for run in [
            "test -z \"$(git status --short)\"",
            "test -n \"$(git ls-remote origin)\"",
            "[[ -z \"$(git status --short)\" ]]",
            "if [[ -n \"$(git status --short)\" ]]; then exit 1; fi",
            "[ -z \"$(git status --short)\" ]",
            "[ -n \"$(git status --short)\" ]",
        ] {
            let job =
                format!("    permissions:\n      contents: read\n    steps:\n      - run: {run}\n");
            let error = validate_workflow(
                Path::new("test.yml"),
                &checkout_workflow(&job),
                &mut BTreeSet::new(),
            )
            .unwrap_err();
            assert!(error.contains("assign it to a variable first"), "{error}");
        }
        validate_workflow(
            Path::new("test.yml"),
            &checkout_workflow(
                "    permissions:\n      contents: read\n    steps:\n      - run: |\n          status=\"$(git status --short)\"\n          test -z \"${status}\"\n",
            ),
            &mut BTreeSet::new(),
        )
        .unwrap();
    }

    #[test]
    fn rejects_existence_checks_that_hide_failures() {
        for run in [
            "if gh api repos/o/r/git/ref/tags/v1 >/dev/null 2>&1; then exit 1; fi",
            "if gh release view v1 &>/dev/null; then exit 1; fi",
        ] {
            let job =
                format!("    permissions:\n      contents: read\n    steps:\n      - run: {run}\n");
            let error = validate_workflow(
                Path::new("test.yml"),
                &checkout_workflow(&job),
                &mut BTreeSet::new(),
            )
            .unwrap_err();
            assert!(error.contains("check for the expected status"), "{error}");
        }
        let release = github_release_fixture();
        for (before, after) in [
            ("if [[ \"${tag_status}\" != 404 ]]; then", "if false; then"),
            (
                "elif [[ \"${release_view}\" != \"release not found\" ]]; then",
                "elif false; then",
            ),
        ] {
            assert!(release.contains(before), "release.yml omits {before:?}");
            let changed = release.replacen(before, after, 1);
            assert!(validate_github_release_workflow(&changed).is_err());
        }
    }

    #[test]
    fn rejects_moving_action_tags_and_latest_runners() {
        let source = "name: Test\non:\n  push:\npermissions:\n  contents: read\njobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v6\n";
        let error =
            validate_workflow(Path::new("test.yml"), source, &mut BTreeSet::new()).unwrap_err();
        assert!(error.contains("-latest"));
    }

    #[test]
    fn rejects_privileged_untrusted_triggers() {
        let source = format!(
            "name: Test\non:\n  pull_request_target:\npermissions:\n  contents: read\njobs:\n  test:\n    steps:\n      - uses: actions/checkout@{PIN} # v6\n"
        );
        let error =
            validate_workflow(Path::new("test.yml"), &source, &mut BTreeSet::new()).unwrap_err();
        assert!(error.contains("pull_request_target"));
    }

    #[test]
    fn rejects_changed_bazelisk_hash_or_unverified_execution() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let source = std::fs::read_to_string(root.join(".github/actions/setup/action.yml"))
            .expect("read setup action");
        super::validate_tool_setup(&source).unwrap();
        let changed = source.replace(
            "5a408715e932c0250d28bd84555f12edbf70117de42f9181691c736eacc4a992",
            "0000000000000000000000000000000000000000000000000000000000000000",
        );
        assert!(super::validate_tool_setup(&changed).is_err());
        let unchecked = source.replace("test \"${actual_sha256}\" = \"${sha256}\"", "true");
        assert!(super::validate_tool_setup(&unchecked).is_err());
        // The setup action installs the toolchains that rust-toolchain.toml
        // and xtask name.
        let rust_toolchain = "[toolchain]\nchannel = \"1.95.0\"\n";
        super::validate_setup_toolchains(&source, rust_toolchain).unwrap();
        let newer = rust_toolchain.replace("1.95.0", "1.96.0");
        assert!(super::validate_setup_toolchains(&source, &newer).is_err());
        let nightly = source.replace(
            &format!("default: {}", crate::fuzzing::FUZZ_TOOLCHAIN),
            "default: nightly-2026-01-01",
        );
        assert!(super::validate_setup_toolchains(&nightly, rust_toolchain).is_err());
        // Every fuzz workspace builds offline from the fetched dependencies.
        let fetch = "rustleaks-report rustleaks-ffi; do";
        assert!(source.contains(fetch), "setup action omits {fetch:?}");
        let partial = source.replace(fetch, "rustleaks-report; do");
        let error = super::validate_tool_setup(&partial).unwrap_err();
        assert!(error.contains("every fuzz workspace"), "{error}");
    }

    #[test]
    fn native_lanes_must_run_every_test() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let source = std::fs::read_to_string(root.join(".github/workflows/ci.yml"))
            .expect("read CI workflow");
        super::validate_ci_matrix(&source).unwrap();
        let without = source.replace("--jobs=1 //:test\n", "--jobs=1 //:build\n");
        assert!(super::validate_ci_matrix(&without).is_err());
    }

    #[test]
    fn rejects_duplicate_scheduled_security_work() {
        let error = validate_workflow_efficiency("run: just security\n", "run: just security\n")
            .unwrap_err();
        assert!(error.contains("duplicates the scheduled CI security boundary"));
    }

    #[test]
    fn weekly_pinned_inputs_job_stays_read_only() {
        let weekly = "jobs:\n  pinned-inputs:\n    name: Pinned inputs\n    runs-on: ubuntu-24.04\n    permissions:\n      contents: read\n    steps:\n      - name: Check\n        run: |\n          set -euo pipefail\n          cargo xtask pins check | tee -a \"${GITHUB_STEP_SUMMARY}\"\n\n  next:\n    permissions:\n      issues: write\n";
        validate_pinned_inputs_job(weekly).unwrap();
        let writes = weekly.replacen(
            "      contents: read\n",
            "      contents: read\n      issues: write\n",
            1,
        );
        assert!(validate_pinned_inputs_job(&writes).is_err());
        let issue = weekly.replacen(
            "    steps:\n",
            "    steps:\n      - run: gh issue create\n",
            1,
        );
        assert!(
            validate_pinned_inputs_job(&issue)
                .unwrap_err()
                .contains("read-only")
        );
        let unchecked = weekly.replacen("set -euo pipefail\n", "", 1);
        assert!(validate_pinned_inputs_job(&unchecked).is_err());
        let missing = weekly.replacen("  pinned-inputs:\n", "  other-inputs:\n", 1);
        assert!(validate_pinned_inputs_job(&missing).is_err());
    }

    #[test]
    fn rejects_duplicate_native_documentation_builds() {
        let error =
            validate_workflow_efficiency("run: bazelisk build //:build //:docs\n", "").unwrap_err();
        assert!(error.contains("duplicates the acceptance gate's API documentation build"));
    }

    #[test]
    fn requires_qualification_tools_in_the_release_qualification_job() {
        let setup = "      - uses: ./rustleaks/.github/actions/setup\n        with:\n          install-nightly: \"true\"\n      - run: cargo install cargo-public-api --locked --version 0.52.0\n";
        let source = format!(
            "\n  qualification:\n    steps:\n      - run: cargo xtask qualify\n  security:\n    steps:\n{setup}"
        );
        let error = validate_release_qualification_setup(&source).unwrap_err();
        assert!(error.contains("release qualification job"));

        let source = source.replace(
            "      - run: cargo xtask qualify",
            &format!("{setup}      - run: cargo xtask qualify"),
        );
        validate_release_qualification_setup(&source).unwrap();
        for (required, input) in [
            ("install-nightly: \"true\"", "install-nightly"),
            (
                "cargo install cargo-public-api --locked --version 0.52.0",
                "cargo-public-api",
            ),
        ] {
            let error =
                validate_release_qualification_setup(&source.replacen(required, "missing", 1))
                    .unwrap_err();
            assert!(error.contains(input));
        }
    }

    #[test]
    fn rejects_musl_execution_platform_for_host_tools() {
        let source = "          - runner: ubuntu-24.04-arm\n            target: aarch64-unknown-linux-musl\n            platform: //platforms:linux_aarch64_musl\n";
        let error = validate_target_execution_platform(
            source,
            "aarch64-unknown-linux-musl",
            "//platforms:linux_aarch64_gnu",
        )
        .unwrap_err();
        assert!(error.contains("aarch64-unknown-linux-musl"));
        assert!(error.contains("linux_aarch64_gnu"));
    }

    #[test]
    fn rejects_token_fallback_in_publication_workflow() {
        let error = validate_publish_workflow("cargo publish --token").unwrap_err();
        assert!(error.contains("forbidden trigger or credential"));
    }

    #[test]
    fn rejects_full_build_setup_in_publication_workflow() {
        let error = validate_publish_workflow("uses: ./.github/actions/setup\n").unwrap_err();
        assert!(error.contains("install-just"));
        let minimal = "uses: ./.github/actions/setup\n        with:\n          install-just: \"false\"\n          install-bazelisk: \"false\"\n";
        let error =
            validate_publish_workflow(&format!("{minimal}        run: bazelisk build //:build\n"))
                .unwrap_err();
        assert!(error.contains("Bazelisk"));
    }

    #[test]
    fn rejects_crate_publication_in_github_release_workflow() {
        let error = validate_github_release_workflow("cargo publish").unwrap_err();
        assert!(error.contains("forbidden trigger or credential"));
    }

    #[test]
    fn gnu_source_delivery_requires_native_relink_before_both_bundle_preparations() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let source =
            std::fs::read_to_string(root.join(".github/workflows/release-dry-run.yml")).unwrap();
        super::validate_corresponding_source_workflow(&source).unwrap();
        for removed in [
            "cargo xtask release-artifact fetch-source \"${first_cache}\"",
            "cargo xtask release-artifact prepare-source",
            "cargo xtask release-artifact relink-source",
            "source_args=(\"${work}/source-relink.json\")",
            "\"${source_args[@]}\"",
        ] {
            let changed = source.replacen(removed, "missing", 1);
            assert!(
                super::validate_corresponding_source_workflow(&changed).is_err(),
                "accepted omission of {removed}"
            );
        }
    }

    #[test]
    fn windows_runtime_gate_requires_actual_fresh_maps_traces_and_separate_retention() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let source =
            std::fs::read_to_string(root.join(".github/workflows/release-dry-run.yml")).unwrap();
        super::validate_windows_runtime_evidence(&source).unwrap();
        for removed in [
            "if ((Test-Path $firstRoot) -or (Test-Path $secondRoot))",
            "if ((Test-Path $firstMap) -or (Test-Path $secondMap))",
            "crates/rustleaks-cli/src/main.rs@-Wlinker-messages",
            "crates/rustleaks-cli/src/main.rs@-Clink-arg=/MAP:rustleaks-runtime.map",
            "@runtimeFlags //crates/rustleaks-cli:rustleaks",
            "@runtimeFlags execution_root",
            "@runtimeFlags bazel-bin",
            "cargo xtask release-artifact prepare-windows $first",
            "$firstMap $firstTrace",
            "path: ${{ runner.temp }}/release-work/runtime-evidence",
        ] {
            assert!(
                super::validate_windows_runtime_evidence(&source.replacen(removed, "missing", 1))
                    .is_err(),
                "accepted missing Windows runtime boundary {removed}"
            );
        }
    }

    #[test]
    fn ci_and_release_require_source_recomputed_notice_catalog_checks() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        for (file, job) in [
            ("ci.yml", "bazel-acceptance"),
            ("release-dry-run.yml", "acceptance"),
        ] {
            let source =
                std::fs::read_to_string(root.join(".github/workflows").join(file)).unwrap();
            super::validate_notice_catalog_gate(&source, job).unwrap();
            for (before, after) in [
                (
                    "cargo xtask release-artifact notices --check",
                    "cargo xtask release-artifact notices",
                ),
                (
                    "Check native notice source completeness\n",
                    "Check native notice source completeness\n        continue-on-error: true\n",
                ),
                (
                    "Check native notice source completeness\n",
                    "Check native notice source completeness\n        if: false\n",
                ),
                ("cargo fetch --locked", "echo omitted archive hydration"),
            ] {
                assert!(
                    super::validate_notice_catalog_gate(&source.replace(before, after), job)
                        .is_err(),
                    "accepted weakened {job} gate: {after}"
                );
            }
        }
    }

    #[test]
    fn published_source_assets_require_deduplication_and_native_downloads() {
        let source = github_release_fixture();
        validate_github_release_workflow(&source).unwrap();
        for removed in [
            "cmp \"${bundle}/${source_name}\" \"${assets}/${source_name}\"",
            "install -m 0644 \"${bundle}/source-relink.json\"",
            "\n            gh release download",
            "--pattern \"rustleaks-${EXPECTED_VERSION}-corresponding-source.tar.gz\"",
            "--pattern \"${stem}.source-relink.json\"",
        ] {
            let changed = source.replacen(removed, "missing", 1);
            assert!(
                validate_github_release_workflow(&changed).is_err(),
                "accepted omission of {removed}"
            );
        }
    }

    fn github_release_fixture() -> String {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        std::fs::read_to_string(root.join(".github/workflows/release.yml"))
            .expect("read GitHub release workflow")
    }

    fn mutate_native_verifier(source: &str, before: &str, after: &str) -> String {
        let marker = "\n  verify-native:\n";
        let (publication, verification) = source.split_once(marker).unwrap();
        assert!(
            verification.contains(before),
            "missing mutation input {before:?}"
        );
        format!(
            "{publication}{marker}{}",
            verification.replacen(before, after, 1)
        )
    }

    #[test]
    fn published_smoke_requires_every_native_mapping_inside_its_job() {
        let source = github_release_fixture();
        validate_github_release_workflow(&source).unwrap();
        for before in [
            "          - runner: windows-11-arm\n            architecture: Arm64\n            target: aarch64-pc-windows-msvc\n",
            "            target: aarch64-unknown-linux-musl\n",
            "            architecture: arm64\n",
        ] {
            let changed = mutate_native_verifier(&source, before, "");
            assert!(validate_github_release_workflow(&changed).is_err());
        }
        let changed =
            mutate_native_verifier(&source, "runner: windows-11-arm", "runner: windows-2025");
        assert!(validate_github_release_workflow(&changed).is_err());
    }

    #[test]
    fn published_smoke_requires_read_only_post_publication_execution() {
        let source = github_release_fixture();
        for (before, after) in [
            ("    needs: release\n", ""),
            ("contents: read", "contents: write"),
            ("contents: read", "contents: read\n      id-token: write"),
            (
                "    needs: release\n",
                "    needs: release\n    environment: release\n",
            ),
            (
                "    needs: release\n",
                "    needs: release\n    continue-on-error: true\n",
            ),
            ("gh release download", "gh run download"),
        ] {
            let changed = mutate_native_verifier(&source, before, after);
            assert!(
                validate_github_release_workflow(&changed).is_err(),
                "{before}"
            );
        }
        let changed = mutate_native_verifier(&source, "    needs: release\n", "");
        let unrelated = format!("{changed}\n  unrelated:\n    needs: release\n");
        assert!(validate_github_release_workflow(&unrelated).is_err());
    }

    #[test]
    fn published_smoke_requires_each_platform_identity_and_attestation() {
        let source = github_release_fixture();
        for platform in ["Linux and macOS", "Windows"] {
            for binding in super::published_native_bindings(platform) {
                let changed = mutate_native_verifier(&source, binding, "missing-binding");
                assert!(
                    validate_github_release_workflow(&changed).is_err(),
                    "{binding}"
                );
            }
            let name = format!("Verify public bundle on {platform}");
            let job = super::workflow_job(&source, "verify-native").unwrap();
            let step = super::workflow_step(job, &name).unwrap();
            for boundary in [
                "gh release download",
                "cargo xtask release-artifact verify",
                "gh attestation verify",
                "--signer-workflow",
                "--source-ref refs/heads/main",
                "--deny-self-hosted-runners",
            ] {
                let changed = source.replace(step, &step.replacen(boundary, "missing-boundary", 1));
                assert!(
                    validate_github_release_workflow(&changed).is_err(),
                    "{name}: {boundary}"
                );
            }
        }
    }

    #[test]
    fn published_smoke_cannot_run_before_verification_or_with_its_token() {
        let source = github_release_fixture();
        for platform in ["Linux and macOS", "Windows"] {
            let verify_name = format!("      - name: Verify public bundle on {platform}\n");
            let smoke_name = format!("      - name: Smoke public executable on {platform}\n");
            let verify_start = source.find(&verify_name).unwrap();
            let smoke_start = source.find(&smoke_name).unwrap();
            let smoke_end = source[smoke_start + smoke_name.len()..]
                .find("\n      - name:")
                .map_or(source.len(), |offset| {
                    smoke_start + smoke_name.len() + offset + 1
                });
            let changed = format!(
                "{}{}{}{}",
                &source[..verify_start],
                &source[smoke_start..smoke_end],
                &source[verify_start..smoke_start],
                &source[smoke_end..],
            );
            assert!(validate_github_release_workflow(&changed).is_err());
            let changed = source.replace(
                &smoke_name,
                &format!("{smoke_name}        env:\n          GH_TOKEN: ${{{{ github.token }}}}\n"),
            );
            assert!(validate_github_release_workflow(&changed).is_err());
        }
        let changed = mutate_native_verifier(
            &source,
            "          cargo xtask release-artifact verify \"${bundle}\"",
            "          tar -xzf unverified.tar.gz\n          cargo xtask release-artifact verify \"${bundle}\"",
        );
        assert!(validate_github_release_workflow(&changed).is_err());
    }

    #[test]
    fn rejects_secret_backed_scorecard_workflow() {
        let error = validate_scorecard_workflow("${{ secrets.SCORECARD_TOKEN }}").unwrap_err();
        assert!(error.contains("must not use repository secrets"));
    }

    #[test]
    fn rejects_broadened_secret_scanning_exclusions() {
        validate_secret_scanning_config(SECRET_SCANNING_CONFIG).unwrap();
        let broadened = format!("{SECRET_SCANNING_CONFIG}  - \"docs/**\"\n");
        let error = validate_secret_scanning_config(&broadened).unwrap_err();
        assert!(error.contains("match the reviewed generated-data paths exactly"));
    }

    #[test]
    fn requires_reviewed_codeql_commit_pins() {
        let source = format!(
            "github/codeql-action/init@{CODEQL_ACTION_PIN} # v4.39.4\n\
             github/codeql-action/analyze@{CODEQL_ACTION_PIN} # v4.39.4\n"
        );
        validate_codeql_workflow(&source).unwrap();
        assert!(validate_codeql_workflow(&source.replace(CODEQL_ACTION_PIN, PIN)).is_err());
    }

    #[test]
    fn binding_publish_workflows_keep_their_boundaries() {
        use super::{BindingPublish, validate_binding_publish_workflow};
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        for (file, kind) in [
            ("publish-go.yml", BindingPublish::Go),
            ("publish-python.yml", BindingPublish::Python),
            ("publish-node.yml", BindingPublish::Node),
        ] {
            let source = std::fs::read_to_string(root.join(".github/workflows").join(file))
                .expect("read binding publication workflow");
            validate_binding_publish_workflow(&source, kind).unwrap();
            for (before, after) in [
                ("    environment: release\n", ""),
                (
                    "on:\n  workflow_dispatch:\n",
                    "on:\n  push:\n  workflow_dispatch:\n",
                ),
                (
                    "test \"${TRIGGER_REF}\" = refs/heads/main",
                    "test -n \"${TRIGGER_REF}\"",
                ),
                ("sha256sum --check --strict SHA256SUMS", "true"),
                (" \\\n            --source-ref refs/heads/main", ""),
                (" \\\n            --deny-self-hosted-runners", ""),
                ("--source-ref refs/heads/main", "--source-ref refs/tags/v1"),
                ("[[ \"${DRY_RUN_ID}\" =~ ^[0-9]+$ ]]", "true"),
                ("persist-credentials: false", "persist-credentials: true"),
                ("find . -type f ! -name 'SHA256SUMS*'", "find . -type f"),
                ("        required: true\n", "        required: false\n"),
                (
                    "test \"$(jq -r '.object.sha' <<<\"${ref_json}\")\" = \"${CANDIDATE}\"",
                    "true",
                ),
                ("-corresponding-source.tar.gz\"", "-source.tar.gz\""),
                (
                    "test \"$(jq -r '.prerelease' <<<\"${release_json}\")\" = \"${prerelease}\"",
                    "true",
                ),
                (
                    "test \"$(jq -r '.prerelease' <<<\"${release_json}\")\" = \"${prerelease}\"",
                    "test \"$(jq -r '.prerelease' <<<\"${release_json}\")\" = false",
                ),
                (
                    "if [[ \"${EXPECTED_VERSION}\" = *-* ]]; then",
                    "if false; then",
                ),
                (
                    "            prerelease=true\n",
                    "            prerelease=false\n",
                ),
                (
                    "            prerelease=false\n",
                    "            prerelease=true\n",
                ),
                (
                    "[[ \"${EXPECTED_VERSION}\" =~ ^[0-9]+\\.[0-9]+\\.[0-9]+",
                    "[[ \"${EXPECTED_VERSION}\" =~ ^[0-9]+\\.[0-9]+\\.?[0-9]*",
                ),
            ] {
                assert!(source.contains(before), "{file} omits {before:?}");
                let changed = source.replacen(before, after, 1);
                assert!(
                    validate_binding_publish_workflow(&changed, kind).is_err(),
                    "{file} accepted {after:?} in place of {before:?}"
                );
            }
        }
        // Each protected job checks the release again before it uses its
        // credential: a removed check, or one after the credential, fails.
        for (file, kind, job) in [
            ("publish-go.yml", BindingPublish::Go, "publish"),
            ("publish-python.yml", BindingPublish::Python, "publish"),
            (
                "publish-node.yml",
                BindingPublish::Node,
                "publish-platforms",
            ),
            ("publish-node.yml", BindingPublish::Node, "publish-root"),
        ] {
            let source = std::fs::read_to_string(root.join(".github/workflows").join(file))
                .expect("read binding publication workflow");
            let protected = super::workflow_job(&source, job).unwrap();
            for (before, after) in [
                (
                    "          test \"$(jq -r '.draft' <<<\"${release_json}\")\" = false\n",
                    "",
                ),
                (
                    "          test \"$(jq -r '.object.sha' <<<\"${ref_json}\")\" = \"${CANDIDATE}\"\n",
                    "          test -n \"${CANDIDATE}\"\n",
                ),
            ] {
                assert!(protected.contains(before), "{file} {job} omits {before:?}");
                let changed = source.replacen(protected, &protected.replacen(before, after, 1), 1);
                assert!(
                    validate_binding_publish_workflow(&changed, kind).is_err(),
                    "{file} {job} accepted {after:?} in place of {before:?}"
                );
            }
        }
        let go = std::fs::read_to_string(root.join(".github/workflows/publish-go.yml")).unwrap();
        let forced = go.replacen("push --atomic", "push --force --atomic", 1);
        assert!(validate_binding_publish_workflow(&forced, BindingPublish::Go).is_err());
        // An empty rustleaks-go gets a new main; anything else needs a
        // 40-hex main that has not moved.
        for (before, after) in [
            ("! [[ \"${head}\" =~ ^[0-9a-f]{40}$ ]]", "false"),
            (
                "[0-9a-f]{40}$ ]]; then\n              echo \"rustleaks-go has refs",
                "[0-9a-f]*$ ]]; then\n              echo \"rustleaks-go has refs",
            ),
            (
                "if [[ -z \"${refs}\" ]]; then",
                "if [[ -z \"${head:-}\" ]]; then",
            ),
            ("--initial-branch=main", "--initial-branch=master"),
            ("test -z \"${remote_refs}\"", "true"),
            (
                "remote_refs=\"$(git -C \"${checkout}\" ls-remote origin)\"",
                "remote_refs=\"$(git -C \"${checkout}\" ls-remote origin || true)\"",
            ),
            (
                "test \"$(git -C \"${checkout}\" rev-parse HEAD)\" = \"${EXPECTED_HEAD}\"",
                "true",
            ),
            (
                "          EXPECTED_HEAD: ${{ needs.check.outputs.head }}\n          EXPECTED_VERSION",
                "          EXPECTED_VERSION",
            ),
            ("refs=(HEAD:refs/heads/main)", "refs=()"),
            (
                "            git init --quiet",
                "            git clone --branch main https://github.com/joshgarnett/rustleaks-go.git \"${checkout}\" || git init --quiet",
            ),
        ] {
            assert!(go.contains(before), "publish-go.yml omits {before:?}");
            let changed = go.replacen(before, after, 1);
            assert!(
                validate_binding_publish_workflow(&changed, BindingPublish::Go).is_err(),
                "publish-go.yml accepted {after:?} in place of {before:?}"
            );
        }
        // The checksum database wait outlasts the mirror's 30 minute cache
        // of a failed fetch, retries only missing modules and logs why.
        for (before, after) in [
            (
                "deadline=$((SECONDS + 45 * 60))",
                "deadline=$((SECONDS + 5 * 60))",
            ),
            ("    timeout-minutes: 60\n", "    timeout-minutes: 30\n"),
            ("            sleep 30\n", "            sleep 10\n"),
            (
                "            pending=(\"${missing[@]}\")\n",
                "            pending=(\"${modules[@]}\")\n",
            ),
            (
                "            status=\"$(curl --silent",
                "            status=\"$(curl --fail --silent",
            ),
            (
                "              head -c 2000 \"${lookup}\" | sed 's/^/| /'\n",
                "",
            ),
            (
                "                log_body\n                missing",
                "                missing",
            ),
            (
                "head -c 2000 \"${lookup}\" | sed 's/^/| /'",
                "head -c 2000 \"${lookup}\"",
            ),
            (
                "--max-time \"$((left < 120 ? left : 120))\"",
                "--max-time 120",
            ),
            ("if ((left <= 0)); then", "if false; then"),
            ("if ((left <= 0)); then", "if ((left < 0)); then"),
            ("              return 0\n", ""),
            (
                "if ((SECONDS + 30 >= deadline)); then",
                "if ((SECONDS > deadline)); then",
            ),
            ("                missing+=(\"${module}\")\n", ""),
            (
                "if ! grep -qxF \"${expected}\" \"${lookup}\"; then",
                "if false; then",
            ),
        ] {
            assert!(go.contains(before), "publish-go.yml omits {before:?}");
            let changed = go.replacen(before, after, 1);
            assert!(
                validate_binding_publish_workflow(&changed, BindingPublish::Go).is_err(),
                "publish-go.yml accepted {after:?} in place of {before:?}"
            );
        }
        let capitals = go.replacen("(-[0-9a-z.-]+)?$", "(-[0-9A-Za-z.-]+)?$", 1);
        assert_ne!(capitals, go);
        assert!(validate_binding_publish_workflow(&capitals, BindingPublish::Go).is_err());

        // The Python package names its PEP 440 version on PyPI and in its
        // wheel file names, not the release version.
        let python =
            std::fs::read_to_string(root.join(".github/workflows/publish-python.yml")).unwrap();
        for (before, after) in [
            (
                "wheels/rustleaks-${PYTHON_VERSION}-py3-none-",
                "wheels/rustleaks-${EXPECTED_VERSION}-py3-none-",
            ),
            (
                "pypi.org/pypi/rustleaks/${PYTHON_VERSION}/json",
                "pypi.org/pypi/rustleaks/${EXPECTED_VERSION}/json",
            ),
            ("= \"${PYTHON_VERSION}\"", "= \"${EXPECTED_VERSION}\""),
            (
                "test \"${cargo_version}\" = \"${EXPECTED_VERSION}\"",
                "true",
            ),
            ("(-(alpha|beta|rc)\\.[0-9]+)?$", "(-[0-9A-Za-z.-]+)?$"),
            (
                "          PYTHON_VERSION: ${{ steps.version.outputs.python }}\n",
                "          PYTHON_VERSION: ${{ inputs.version }}\n",
            ),
            (
                "test \"${python_version}\" = \"${expected_python}\"",
                "true",
            ),
            (
                "expected_python=\"${expected_python/-rc./rc}\"",
                "expected_python=\"${expected_python}\"",
            ),
            // Each wheel goes up with its PEP 740 attestation.
            ("      attestations: write\n", ""),
            (
                "https://upload.pypi.org/legacy/ \"${!bundle}\"",
                "https://upload.pypi.org/legacy/",
            ),
            (
                "-py3-none-win_arm64.whl\n          predicate-type: https://docs.pypi.org/attestations/publish/v1",
                "-py3-none-win_arm64.whl\n          predicate-type: https://slsa.dev/provenance/v1",
            ),
            (
                "rustleaks-${{ steps.version.outputs.python }}-py3-none-macosx_14_0_arm64.whl\n",
                "rustleaks-${{ steps.version.outputs.python }}-py3-none-*.whl\n",
            ),
            (
                "BUNDLE_musllinux_1_2_x86_64: ${{ steps.pypi-musllinux_1_2_x86_64.outputs.bundle-path }}",
                "BUNDLE_musllinux_1_2_x86_64: ${{ steps.pypi-musllinux_1_2_aarch64.outputs.bundle-path }}",
            ),
            (
                "\"https://github.com/joshgarnett/rustleaks/.github/workflows/publish-python.yml@refs/heads/main\" >/dev/null\n",
                "\"https://github.com/joshgarnett/rustleaks/.github/workflows/publish-python.yml@refs/heads/main\" >/dev/null || true\n",
            ),
            (
                "test \"$(jq '[.attestation_bundles[].attestations[]] | length' \"${provenance}\")\" = 1",
                "true",
            ),
            (
                "\"workflow\":\"publish-python.yml\"}]'",
                "\"workflow\":\"other.yml\"}]'",
            ),
        ] {
            assert!(
                python.contains(before),
                "publish-python.yml omits {before:?}"
            );
            let changed = python.replacen(before, after, 1);
            assert!(
                validate_binding_publish_workflow(&changed, BindingPublish::Python).is_err(),
                "publish-python.yml accepted {after:?} in place of {before:?}"
            );
        }
    }

    #[test]
    fn npm_publication_publishes_only_after_the_checks() {
        use super::validate_node_publish_workflow;
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let source = std::fs::read_to_string(root.join(".github/workflows/publish-node.yml"))
            .expect("read npm publication workflow");
        let module = std::fs::read_to_string(root.join("MODULE.bazel")).expect("read MODULE.bazel");
        validate_node_publish_workflow(&source, &module).unwrap();
        let root_job = source
            .find("\n  publish-root:\n")
            .expect("publish-root job");
        for (before, after) in [
            ("            tag=next\n", "            tag=latest\n"),
            (
                "\"${npm_cli}\" publish --tag",
                "\"${npm_cli}\" stage publish --tag",
            ),
            (
                "publish --tag \"${tag}\"",
                "publish --dry-run --tag \"${tag}\"",
            ),
            ("publish --tag \"${tag}\"", "publish --tag \"${TAG}\""),
            // A back-port never moves latest back, and each publish job
            // derives the tag again and compares it with the check job's.
            ("            tag=latest\n", "            tag=next\n"),
            ("tag=\"latest-${EXPECTED_VERSION%.*}\"", "tag=latest"),
            ("sort -V | tail -n 1", "sort -V | head -n 1"),
            (
                "            if [[ \"${tag}\" != \"${TAG}\" ]]; then\n",
                "            if false; then\n",
            ),
            ("            rm -f \"${document}\"\n", ""),
            (
                "      tag: ${{ steps.tag.outputs.tag }}\n",
                "      tag: next\n",
            ),
            ("--access public --provenance \\\n", "--access public \\\n"),
            (
                "--access public --provenance \\\n",
                "--access public --provenance --dry-run \\\n",
            ),
            // A rerun skips only a version with the tested integrity and
            // stops on one with other bytes.
            (
                "if [[ \"${published}\" = \"${integrity}\" ]]; then",
                "if [[ -n \"${published}\" ]]; then",
            ),
            (
                "            if [[ -n \"${published}\" ]]; then\n",
                "            if false; then\n",
            ),
            (
                "              exit 1\n            fi\n            \"${node}\"",
                "            fi\n            \"${node}\"",
            ),
            (
                "'.versions[$version].dist.integrity // \"\"'",
                "'.versions[$version].dist.shasum // \"\"'",
            ),
            (
                "\"https://registry.npmjs.org/${name/\\//%2f}\"\n",
                "\"https://registry.npmjs.org/${name/\\//%2f}/${EXPECTED_VERSION}\"\n",
            ),
            (
                "\"${name}\" \"${EXPECTED_VERSION}\" \"${tag}\" \"${integrity}\" >> \"${GITHUB_STEP_SUMMARY}\"",
                "\"${name}\" \"${EXPECTED_VERSION}\" \"${tag}\" \"${integrity}\"",
            ),
            (
                "            names+=(\"@rustleaks/binding-${suffix}\")\n",
                "            names+=(\"@rustleaks/binding-${suffix}\")\n            names+=(rustleaks)\n",
            ),
            (
                "          names=(rustleaks)\n",
                "          names=(rustleaks @rustleaks/binding-linux-x64-gnu)\n",
            ),
            // The root package waits for the public platform packages.
            (
                "needs.check.result == 'success' && needs.check-platforms.result == 'success' && !cancelled()",
                "needs.check.result == 'success' && !cancelled()",
            ),
            (
                "    needs:\n      - check\n      - check-platforms\n",
                "    needs:\n      - check\n      - publish-platforms\n",
            ),
            (
                "    needs:\n      - check\n      - publish-platforms\n",
                "    needs:\n      - check\n",
            ),
            (
                "    needs:\n      - check\n      - publish-root\n",
                "    needs:\n      - check\n      - check-platforms\n",
            ),
            (
                "    # No credential. It only reads from the registry, so \"Re-run failed\n    # jobs\" is safe when it times out.\n",
                "    if: always()\n",
            ),
            // A cancelled run publishes nothing.
            ("&& !cancelled()\n", "&& always()\n"),
            ("&& !cancelled()\n", "\n"),
            (
                "          test \"${#tarballs[@]}\" = 8\n          bash release/node/verify_public.sh",
                "          tarballs+=(\"${packages}/npm/rustleaks-${EXPECTED_VERSION}.tgz\")\n          bash release/node/verify_public.sh",
            ),
            (
                "          tarballs+=(\"${packages}/npm/rustleaks-${EXPECTED_VERSION}.tgz\")\n",
                "",
            ),
            (
                "    permissions:\n      actions: read\n      contents: read\n    steps:\n      - name: Check out the candidate\n",
                "    permissions:\n      actions: read\n      contents: read\n      id-token: write\n    steps:\n      - name: Check out the candidate\n",
            ),
            (
                "      id-token: write\n",
                "      id-token: write\n      attestations: write\n",
            ),
            ("  NODE_SHA256: 4f2b", "  NODE_SHA256: 0f2b"),
            (
                "    steps:\n      # The release checks of the check job again",
                "    steps:\n      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1\n        with:\n          persist-credentials: false\n      # The release checks of the check job again",
            ),
        ] {
            assert!(source.contains(before), "publish-node.yml omits {before:?}");
            let changed = source.replacen(before, after, 1);
            assert!(
                validate_node_publish_workflow(&changed, &module).is_err(),
                "publish-node.yml accepted {after:?} in place of {before:?}"
            );
            // The same change in the root job only.
            if let Some(offset) = source[root_job..].find(before) {
                let at = root_job + offset;
                let changed = format!("{}{after}{}", &source[..at], &source[at + before.len()..]);
                assert!(
                    validate_node_publish_workflow(&changed, &module).is_err(),
                    "publish-node.yml accepted {after:?} in place of {before:?} from publish-root on"
                );
            }
        }
        // Each publish job is exactly the reviewed text: a flag after the
        // publish command, a hidden failure, a weaker attestation or Node
        // check, or another step, action, permission or runner fails, in
        // either job.
        let publish = "--registry https://registry.npmjs.org/ \"${tarball}\"\n";
        let node = "      - name: Install the pinned Node\n";
        for (before, after) in [
            (
                publish,
                "--registry https://registry.npmjs.org/ \"${tarball}\" --tag latest\n",
            ),
            (
                publish,
                "--registry https://registry.npmjs.org/ \"${tarball}\" --no-provenance\n",
            ),
            (
                publish,
                "--registry https://registry.npmjs.org/ \"${tarball}\" || true\n",
            ),
            (
                "    timeout-minutes: 20\n",
                "    timeout-minutes: 20\n    continue-on-error: true\n",
            ),
            (
                "          test \"$(jq -r '.draft' <<<\"${release_json}\")\" = false\n",
                "          test \"$(jq -r '.draft' <<<\"${release_json}\")\" = false || true\n",
            ),
            (
                "with the dist-tag %s: integrity %s\\n' \\\n              \"${name}\" \"${EXPECTED_VERSION}\" \"${tag}\"",
                "with the dist-tag %s: integrity %s\\n' \\\n              \"${name}\" \"${EXPECTED_VERSION}\" \"${TAG}\"",
            ),
            (" \\\n            --source-ref refs/heads/main", ""),
            (" \\\n            --deny-self-hosted-runners", ""),
            (
                "| sha256sum --check --strict\n",
                "| sha256sum --check --strict || true\n",
            ),
            (
                "printf '%s  %s\\n' \"${NODE_SHA256}\" \"${archive}\"",
                "printf '%s  %s\\n' \"$(sha256sum \"${archive}\" | cut -d ' ' -f 1)\" \"${archive}\"",
            ),
            (
                node,
                "      - uses: actions/setup-node@3d3c42e5aac5ba805825da76410c181273ba90b1 # v6.0.0\n      - name: Install the pinned Node\n",
            ),
            (
                node,
                "      - run: env\n      - name: Install the pinned Node\n",
            ),
            (
                "      id-token: write\n",
                "      id-token: write\n      packages: write\n",
            ),
            ("    runs-on: ubuntu-24.04\n", "    runs-on: self-hosted\n"),
            (
                "            if [[ \"${tag}\" != \"${TAG}\" ]]; then\n",
                "            tag=\"${TAG}\"\n            if [[ \"${tag}\" != \"${TAG}\" ]]; then\n",
            ),
        ] {
            for job in super::NPM_PUBLISH_JOBS {
                let protected = super::workflow_job(&source, job).unwrap();
                assert!(protected.contains(before), "{job} omits {before:?}");
                let changed = source.replacen(protected, &protected.replacen(before, after, 1), 1);
                assert!(
                    validate_node_publish_workflow(&changed, &module).is_err(),
                    "{job} accepted {after:?} in place of {before:?}"
                );
            }
        }
        // A hidden failure or another dist-tag anywhere else fails too.
        for (job, before, after) in [
            (
                "check-platforms",
                "    timeout-minutes: 45\n",
                "    timeout-minutes: 45\n    continue-on-error: true\n",
            ),
            (
                "verify",
                "          bash release/node/verify_public.sh \"${EXPECTED_VERSION}\" \"${TAG}\" \"${tarballs[@]}\"\n",
                "          bash release/node/verify_public.sh \"${EXPECTED_VERSION}\" \"${TAG}\" \"${tarballs[@]}\" || true\n",
            ),
            (
                "check",
                "          printf 'tag=%s\\n' \"${tag}\" >> \"${GITHUB_OUTPUT}\"\n",
                "          printf 'tag=%s\\n' \"${tag}\" >> \"${GITHUB_OUTPUT}\"\n          npm dist-tag add rustleaks@0.0.0 latest --tag latest\n",
            ),
        ] {
            let slice = super::workflow_job(&source, job).unwrap();
            assert!(slice.contains(before), "{job} omits {before:?}");
            let changed = source.replacen(slice, &slice.replacen(before, after, 1), 1);
            assert!(
                validate_node_publish_workflow(&changed, &module).is_err(),
                "{job} accepted {after:?} in place of {before:?}"
            );
        }
        // The jobs run in order.
        let platforms = source.find("\n  publish-platforms:\n").unwrap();
        let checks = source.find("\n  check-platforms:\n").unwrap();
        let swapped = format!(
            "{}{}{}{}",
            &source[..platforms],
            &source[checks..root_job],
            &source[platforms..checks],
            &source[root_job..]
        );
        assert!(validate_node_publish_workflow(&swapped, &module).is_err());
    }

    /// Runs the dist-tag rule of `publish-node.yml` with bash and jq, for
    /// `version` and a package document whose `latest` is `latest`.
    #[cfg(unix)]
    fn npm_dist_tag(version: &str, latest: Option<&str>) -> Result<String, String> {
        let directory = crate::tooling::ScopedTempDir::new("npm-dist-tag").unwrap();
        let document = directory.path.join("document.json");
        let tags = latest.map_or_else(String::new, |latest| format!("\"latest\": {latest:?}"));
        std::fs::write(&document, format!("{{\"dist-tags\": {{{tags}}}}}")).unwrap();
        let output = std::process::Command::new("bash")
            .arg("-c")
            .arg(format!(
                "set -euo pipefail\n{}printf '%s' \"${{tag}}\"\n",
                super::NPM_TAG_RULE
            ))
            .env("EXPECTED_VERSION", version)
            .env("name", "rustleaks")
            .env("document", &document)
            .output()
            .expect("run bash");
        if output.status.success() {
            Ok(String::from_utf8(output.stdout).unwrap())
        } else {
            Err(String::from_utf8_lossy(&output.stderr).into_owned())
        }
    }

    #[cfg(unix)]
    #[test]
    fn npm_latest_never_moves_back() {
        for (version, latest, tag) in [
            ("0.3.0-alpha.4", "0.0.0", "next"),
            ("1.0.0-rc.1", "0.9.0", "next"),
            ("0.3.0", "0.0.0", "latest"),
            ("0.3.0", "0.2.9", "latest"),
            ("0.10.0", "0.9.3", "latest"),
            // A rerun after a partial publish.
            ("0.3.0", "0.3.0", "latest"),
            // A back-port.
            ("0.2.6", "0.3.0", "latest-0.2"),
            ("1.0.1", "1.1.0", "latest-1.0"),
            ("0.9.3", "0.10.0", "latest-0.9"),
        ] {
            assert_eq!(
                npm_dist_tag(version, Some(latest)).as_deref(),
                Ok(tag),
                "{version} over {latest}"
            );
        }
        for latest in [Some("0.4.0-rc.1"), Some("v0.4.0"), Some(""), None] {
            let error = npm_dist_tag("0.3.0", latest).unwrap_err();
            assert!(
                error.contains("not a stable version"),
                "{latest:?}: {error}"
            );
        }
    }

    #[test]
    fn binding_packages_attest_each_user_file_and_wheel() {
        use super::validate_bindings_workflow;
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let source = std::fs::read_to_string(root.join(".github/workflows/bindings.yml"))
            .expect("read binding packages workflow");
        validate_bindings_workflow(&source).unwrap();
        let reordered = {
            let start = source.find("      - name: Write the checksums\n").unwrap();
            let end = source.find("      - name: Attest the checksums\n").unwrap();
            let step = &source[start..end];
            let without = source.replacen(step, "", 1);
            let files = without
                .find("      - name: Attest each wheel, native library and npm tarball\n")
                .unwrap();
            format!("{}{step}{}", &without[..files], &without[files..])
        };
        assert!(validate_bindings_workflow(&reordered).is_err());
        for (before, after) in [
            (
                "subject-checksums: ${{ runner.temp }}/bindings/out/files/",
                "subject-path: ${{ runner.temp }}/bindings/out/files/",
            ),
            ("test \"$(wc -l < \"${files}\")\" = 25", "true"),
            ("cargo xtask bindings node-addon-check", "true"),
            ("--nocache_test_results", "--test_output=errors"),
            (
                "-py3-none-win_amd64.whl\n          predicate-type: https://docs.pypi.org/attestations/publish/v1",
                "-py3-none-win_amd64.whl\n          predicate-type: https://slsa.dev/provenance/v1",
            ),
            (
                "        if: inputs.attest\n        id: pypi-manylinux_2_28_aarch64\n",
                "        id: pypi-manylinux_2_28_aarch64\n",
            ),
            (
                "      - name: Write the checksums\n        run:",
                "      - name: Write the checksums\n        if: inputs.attest\n        run:",
            ),
            (
                "python3 -I release/python/upload.py attestation \"${wheel}\" \"${kept}\"",
                "true \"${wheel}\" \"${kept}\"",
            ),
            (
                "          done < \"${out}/files/rustleaks-bindings-${EXPECTED_VERSION}.SHA256SUMS\"\n",
                "          done < /dev/null\n",
            ),
            // Only the checksums job can sign, and it runs no build.
            (
                "    permissions:\n      actions: read\n      contents: read\n    outputs:\n",
                "    permissions:\n      actions: read\n      contents: read\n      id-token: write\n    outputs:\n",
            ),
            (
                "      attestations: write\n      contents: read\n      id-token: write\n",
                "      attestations: write\n      contents: write\n      id-token: write\n",
            ),
            (
                "      - name: Download the layout, the proxy, the wheels and the npm tarballs\n",
                "      - name: Set up tools\n        uses: ./rustleaks/.github/actions/setup\n      - name: Download the layout, the proxy, the wheels and the npm tarballs\n",
            ),
            (
                "          set -euo pipefail\n          gh run download \"${GITHUB_RUN_ID}\" --repo \"${GITHUB_REPOSITORY}\" \\\n            --name \"rustleaks-bindings-${EXPECTED_VERSION}-files\"",
                "          set -euo pipefail\n          cargo xtask bindings go-proxy a b\n          gh run download \"${GITHUB_RUN_ID}\" --repo \"${GITHUB_REPOSITORY}\" \\\n            --name \"rustleaks-bindings-${EXPECTED_VERSION}-files\"",
            ),
            ("    needs: checksums\n", "    needs: layout\n"),
        ] {
            assert!(source.contains(before), "bindings.yml omits {before:?}");
            let changed = source.replacen(before, after, 1);
            assert!(
                validate_bindings_workflow(&changed).is_err(),
                "bindings.yml accepted {after:?} in place of {before:?}"
            );
        }
    }

    #[test]
    fn package_publish_job_runs_only_git_and_the_github_cli() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let source = std::fs::read_to_string(root.join(".github/workflows/packages.yml"))
            .expect("read package manager workflow");
        super::validate_packages_workflow(&source).unwrap();
        let (head, publish) = source.split_once("\n  publish:\n").unwrap();
        let with_publish = |before: &str, after: &str| {
            assert!(publish.contains(before), "fixture omits {before:?}");
            let changed = format!("{head}\n  publish:\n{}", publish.replacen(before, after, 1));
            super::validate_packages_workflow(&changed).unwrap_err()
        };
        let setup = "    steps:\n      - name: Check out the trigger commit\n        uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1\n        with:\n          persist-credentials: false\n";
        for (before, after) in [
            ("    steps:\n", setup),
            (
                "          set -euo pipefail\n          work=",
                "          set -euo pipefail\n          cargo build --locked -p xtask\n          work=",
            ),
            ("push origin HEAD:main", "push --force origin HEAD:main"),
            ("      - check-channels\n", ""),
            ("    if: inputs.publish\n", ""),
            (
                "            test \"$(git -C \"${checkout}\" rev-parse HEAD)\" = \"${expected}\"\n",
                "",
            ),
        ] {
            with_publish(before, after);
        }
        // The tag must point at the release commit.
        let untagged = source.replace(
            "          test \"$(jq -r '.object.sha' <<<\"${ref_json}\")\" = \"${candidate}\"\n",
            "",
        );
        assert!(super::validate_packages_workflow(&untagged).is_err());
        let unchecked = source.replace("cargo xtask release-artifact check-upgrade", "true");
        assert!(super::validate_packages_workflow(&unchecked).is_err());
        let flow = source.replacen(
            "    permissions:\n      actions: read\n      contents: read\n    # Only Git",
            "    permissions: { actions: read, contents: write }\n    # Only Git",
            1,
        );
        assert_ne!(flow, source);
        assert!(validate_workflow(Path::new("packages.yml"), &flow, &mut BTreeSet::new()).is_err());
    }
}
