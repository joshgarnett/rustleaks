//! GitHub workflow policy. [`check`] applies general rules to every
//! workflow and local action: actions pinned to a commit, container images
//! pinned to a digest, read-only defaults, no persisted checkout token, no
//! expression inside a script, and no hidden failure. Short tables name the
//! release boundaries: the events of each workflow, the jobs that may
//! write, run in the release environment, read the packaging App key or
//! publish, and the job that checks the candidate before the others run.
//! It reads the files as text. The unit test
//! `repository_workflows_follow_the_policy` runs it on the repository.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use crate::REQUIRED_TARGETS;
use crate::tooling::{WORKFLOWS, workflow_files};

/// Each GitHub-hosted runner: its label, the architecture that the
/// workflows compare with the host, and the native Bazel platform of the
/// host, which the setup action selects.
const RUNNERS: [(&str, &str, &str); 6] = [
    ("ubuntu-24.04", "x86_64", "//platforms:linux_x86_64_gnu"),
    (
        "ubuntu-24.04-arm",
        "aarch64",
        "//platforms:linux_aarch64_gnu",
    ),
    ("macos-15-intel", "x86_64", "//platforms:macos_x86_64"),
    ("macos-15", "arm64", "//platforms:macos_aarch64"),
    ("windows-2025", "X64", "//platforms:windows_x86_64_msvc"),
    (
        "windows-11-arm",
        "Arm64",
        "//platforms:windows_aarch64_msvc",
    ),
];

/// The runner of each required target, in the order of [`REQUIRED_TARGETS`].
const TARGET_RUNNERS: [(&str, &str); 8] = [
    ("x86_64-unknown-linux-gnu", "ubuntu-24.04"),
    ("aarch64-unknown-linux-gnu", "ubuntu-24.04-arm"),
    ("x86_64-unknown-linux-musl", "ubuntu-24.04"),
    ("aarch64-unknown-linux-musl", "ubuntu-24.04-arm"),
    ("x86_64-apple-darwin", "macos-15-intel"),
    ("aarch64-apple-darwin", "macos-15"),
    ("x86_64-pc-windows-msvc", "windows-2025"),
    ("aarch64-pc-windows-msvc", "windows-11-arm"),
];

/// What one workflow may do.
struct Policy {
    file: &'static str,
    /// The events that start it.
    triggers: &'static [&'static str],
    /// Each job that may hold a write permission, with those permissions in
    /// sorted order. The workflow and every other job only read.
    writes: &'static [(&'static str, &'static [&'static str])],
    /// The jobs that run in the protected `release` environment.
    release_jobs: &'static [&'static str],
    /// The job that checks the candidate before any other job runs. Every
    /// other job needs it, directly or through another job.
    gate: Option<&'static str>,
}

const DISPATCH: &[&str] = &["workflow_dispatch"];
const SIGNS: &[&str] = &["attestations", "id-token"];

/// Every workflow. A new workflow needs an entry here.
const POLICIES: [Policy; 13] = [
    Policy {
        file: "bindings.yml",
        triggers: &["pull_request", "workflow_call", "workflow_dispatch"],
        writes: &[("checksums", SIGNS)],
        release_jobs: &[],
        gate: None,
    },
    Policy {
        file: "ci.yml",
        triggers: &["pull_request", "push", "schedule", "workflow_dispatch"],
        writes: &[],
        release_jobs: &[],
        gate: None,
    },
    Policy {
        file: "codeql.yml",
        triggers: &["pull_request", "push", "schedule", "workflow_dispatch"],
        writes: &[("analyze", &["security-events"])],
        release_jobs: &[],
        gate: None,
    },
    Policy {
        file: "nightly.yml",
        triggers: &["schedule", "workflow_dispatch"],
        writes: &[],
        release_jobs: &[],
        gate: None,
    },
    Policy {
        file: "packages.yml",
        triggers: DISPATCH,
        writes: &[],
        release_jobs: &["publish"],
        gate: Some("generate"),
    },
    Policy {
        file: "publish-go.yml",
        triggers: DISPATCH,
        writes: &[],
        release_jobs: &["publish"],
        gate: Some("check"),
    },
    Policy {
        file: "publish-node.yml",
        triggers: DISPATCH,
        writes: &[
            ("publish-platforms", &["id-token"]),
            ("publish-root", &["id-token"]),
        ],
        release_jobs: &["publish-platforms", "publish-root"],
        gate: Some("check"),
    },
    Policy {
        file: "publish-python.yml",
        triggers: DISPATCH,
        writes: &[("publish", SIGNS)],
        release_jobs: &["publish"],
        gate: Some("publish"),
    },
    Policy {
        file: "publish.yml",
        triggers: DISPATCH,
        writes: &[("publish", &["id-token"])],
        release_jobs: &["publish"],
        gate: Some("publish"),
    },
    Policy {
        file: "release-dry-run.yml",
        triggers: DISPATCH,
        writes: &[
            ("bindings", SIGNS),
            ("native-linux", SIGNS),
            ("native-macos", SIGNS),
            ("native-windows", SIGNS),
            ("package", SIGNS),
        ],
        release_jobs: &[],
        gate: Some("candidate"),
    },
    Policy {
        file: "release.yml",
        triggers: DISPATCH,
        writes: &[("release", &["contents"])],
        release_jobs: &["release"],
        gate: Some("release"),
    },
    Policy {
        file: "scorecard.yml",
        triggers: &["push", "schedule", "workflow_dispatch"],
        writes: &[("analyze", &["id-token", "security-events"])],
        release_jobs: &[],
        gate: None,
    },
    Policy {
        file: "weekly.yml",
        triggers: &["schedule", "workflow_dispatch"],
        writes: &[("bindings", SIGNS), ("stale-pins", &["issues"])],
        release_jobs: &[],
        gate: None,
    },
];

/// The jobs that read the packaging App key, the only secret, and its App
/// ID, each once, as inputs of the token action.
const APP_KEY_JOBS: [(&str, &str); 2] =
    [("packages.yml", "publish"), ("publish-go.yml", "publish")];
const APP_KEY: &str = "private-key: ${{ secrets.PACKAGING_APP_PRIVATE_KEY }}";
const APP_ID: &str = "app-id: ${{ vars.PACKAGING_APP_ID }}";

/// The repository code that a publish job may have on its runner.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Code {
    /// None: it runs only Git, the GitHub CLI, curl, jq and pinned tools.
    Nothing,
    /// One script of the candidate, from a sparse checkout.
    Script(&'static str),
    /// The checkout of the candidate.
    Candidate,
}

/// A job that holds a publish credential.
struct PublishJob {
    file: &'static str,
    job: &'static str,
    code: Code,
    /// The actions of its `uses:` steps, without their pins, sorted, each
    /// with the number of steps that use it.
    actions: &'static [(&'static str, usize)],
    /// Where the job first uses its credential.
    first_use: &'static str,
    /// The command that publishes, with single spaces and its continued
    /// lines joined. It runs once, as a whole command.
    command: &'static str,
}

/// The npm command of both publish jobs of `publish-node.yml`.
const NPM_PUBLISH: &str = "\"${node}\" \"${npm_cli}\" publish --tag \"${TAG}\" --access public --provenance --registry https://registry.npmjs.org/ \"${tarball}\"";

const PUBLISH_JOBS: [PublishJob; 6] = [
    PublishJob {
        file: "packages.yml",
        job: "publish",
        code: Code::Nothing,
        actions: &[("actions/create-github-app-token", 1)],
        first_use: "actions/create-github-app-token@",
        command: "git -C \"${checkout}\" push origin HEAD:main",
    },
    PublishJob {
        file: "publish-go.yml",
        job: "publish",
        code: Code::Nothing,
        actions: &[("actions/create-github-app-token", 1)],
        first_use: "actions/create-github-app-token@",
        command: "git -C \"${checkout}\" push --atomic origin \"${refs[@]}\"",
    },
    PublishJob {
        file: "publish-node.yml",
        job: "publish-platforms",
        code: Code::Script(DIST_TAG_SCRIPT),
        actions: &[("actions/checkout", 1)],
        first_use: "\"${npm_cli}\" publish",
        command: NPM_PUBLISH,
    },
    PublishJob {
        file: "publish-node.yml",
        job: "publish-root",
        code: Code::Script(DIST_TAG_SCRIPT),
        actions: &[("actions/checkout", 1)],
        first_use: "\"${npm_cli}\" publish",
        command: NPM_PUBLISH,
    },
    PublishJob {
        file: "publish-python.yml",
        job: "publish",
        code: Code::Candidate,
        actions: &[
            ("./.github/actions/check-release", 1),
            ("actions/attest", 8),
            ("actions/checkout", 1),
        ],
        first_use: "audience=pypi",
        command: "PYPI_TOKEN=\"${token}\" python3 -I release/python/upload.py upload \"${wheel}\" bindings/python/pyproject.toml https://upload.pypi.org/legacy/ \"${!bundle}\"",
    },
    PublishJob {
        file: "publish.yml",
        job: "publish",
        code: Code::Candidate,
        actions: &[
            ("./.github/actions/check-release", 1),
            ("./.github/actions/setup", 1),
            ("actions/checkout", 1),
            ("rust-lang/crates-io-auth-action", 1),
        ],
        first_use: "rust-lang/crates-io-auth-action@",
        command: "cargo publish --locked -p rustleaks-core",
    },
];

/// Commands that publish or change a release, and the only jobs that may
/// run each one.
const PUBLISH_COMMANDS: [(&str, &[(&str, &str)]); 10] = [
    ("cargo publish", &[("publish.yml", "publish")]),
    ("gh release create", &[("release.yml", "release")]),
    ("gh release delete", &[]),
    ("gh release edit", &[]),
    ("gh release upload", &[]),
    ("gh issue ", &[("weekly.yml", "stale-pins")]),
    (
        " publish --tag ",
        &[
            ("publish-node.yml", "publish-platforms"),
            ("publish-node.yml", "publish-root"),
        ],
    ),
    (
        " dist-tag add ",
        &[
            ("publish-node.yml", "publish-platforms"),
            ("publish-node.yml", "publish-root"),
        ],
    ),
    (
        " push ",
        &[("packages.yml", "publish"), ("publish-go.yml", "publish")],
    ),
    ("upload.py upload", &[("publish-python.yml", "publish")]),
];

/// The release checks that each publish job after a separate gate job
/// repeats after its approval and on a rerun, before it uses its
/// credential: the release of the version is not a draft, and its tag
/// names the candidate.
const RELEASE_RECHECK: [&str; 2] = [
    "          release_json=\"$(gh api \"repos/${GITHUB_REPOSITORY}/releases/tags/v${EXPECTED_VERSION}\")\"\n          test \"$(jq -r '.draft' <<<\"${release_json}\")\" = false\n",
    "          ref_json=\"$(gh api \"repos/${GITHUB_REPOSITORY}/git/ref/tags/v${EXPECTED_VERSION}\")\"\n          test \"$(jq -r '.object.type' <<<\"${ref_json}\")\" = commit\n          test \"$(jq -r '.object.sha' <<<\"${ref_json}\")\" = \"${CANDIDATE}\"\n",
];

/// The local action that checks a release candidate.
const CHECK_RELEASE: &str = "uses: ./.github/actions/check-release\n";

/// The checks of the release candidate action, one per line: the candidate
/// is the commit that started the run, from `main`, still the tip of `main`
/// and clean, and names the version; the dry run is a successful
/// dispatched release dry run of the candidate; and the release of the
/// version is published, and its tag names the candidate.
const CHECK_RELEASE_LINES: [&str; 12] = [
    "test \"${TRIGGER_COMMIT}\" = \"${CANDIDATE}\"",
    "test \"${TRIGGER_REF}\" = refs/heads/main",
    "test \"$(git rev-parse origin/main)\" = \"${CANDIDATE}\"",
    "test -z \"${status}\"",
    "test \"${cargo_version}\" = \"${EXPECTED_VERSION}\"",
    "test \"$(jq -r '.path' <<<\"${run_json}\")\" = .github/workflows/release-dry-run.yml",
    "test \"$(jq -r '.event' <<<\"${run_json}\")\" = workflow_dispatch",
    "test \"$(jq -r '.head_sha' <<<\"${run_json}\")\" = \"${CANDIDATE}\"",
    "test \"$(jq -r '.conclusion' <<<\"${run_json}\")\" = success",
    "test \"$(jq -r '.draft' <<<\"${release_json}\")\" = false",
    "test \"$(jq -r '.prerelease' <<<\"${release_json}\")\" = \"${prerelease}\"",
    "test \"$(jq -r '.object.sha' <<<\"${ref_json}\")\" = \"${CANDIDATE}\"",
];

/// The one form of a release version that the release workflows accept:
/// what PyPI, the Go module proxy and npm all take.
const VERSION_PATTERN: &str = r"^[0-9]+\.[0-9]+\.[0-9]+(-(alpha|beta|rc)\.[0-9]+)?$";

/// The first step of every job of a release workflow with a candidate
/// input, before any checkout or local action: the candidate is the commit
/// of this run, on `main`, so the code that the job checks out and runs is
/// the code of the workflow itself.
const INLINE_CANDIDATE_CHECK: [&str; 5] = [
    "CANDIDATE: ${{ inputs.candidate }}",
    "TRIGGER_COMMIT: ${{ github.sha }}",
    "TRIGGER_REF: ${{ github.ref }}",
    "test \"${TRIGGER_REF}\" = refs/heads/main",
    "test \"${CANDIDATE}\" = \"${TRIGGER_COMMIT}\"",
];

/// The binding publish workflows, whose gate also requires the published
/// GitHub release of the candidate.
const RELEASED: [&str; 3] = ["publish-go.yml", "publish-node.yml", "publish-python.yml"];

/// The checks of the package manager workflow, which has no candidate
/// input: it runs from `main`, and the tag of the published release names
/// the commit that it uses.
const PACKAGES_CHECKS: [&str; 3] = [
    "test \"${TRIGGER_REF}\" = refs/heads/main",
    "test \"$(jq -r '.draft' <<<\"${release_json}\")\" = false",
    "test \"$(jq -r '.object.sha' <<<\"${ref_json}\")\" = \"${candidate}\"",
];

/// The jobs whose matrices hold one native lane for each required target.
const TARGET_JOBS: [(&str, &[&str]); 3] = [
    ("ci.yml", &["native-unix", "native-windows"]),
    (
        "release-dry-run.yml",
        &["native-linux", "native-macos", "native-windows"],
    ),
    ("release.yml", &["verify-native"]),
];

/// Commands or actions that a workflow must run: the gates of pull requests
/// and of the release dry run.
const REQUIRED_RUNS: [(&str, &[&str]); 3] = [
    (
        "ci.yml",
        &[
            "actions/dependency-review-action@",
            "cargo xtask release-artifact notices --check",
            "run: just ci",
            "run: just fuzz-smoke",
            "run: just release-dry-run",
            "run: just security",
        ],
    ),
    (
        "release-dry-run.yml",
        &[
            "cargo xtask release-artifact compare-bundles",
            "cargo xtask release-artifact notices --check",
            "run: cargo xtask qualify",
            "run: just ci",
            "run: just fuzz-smoke",
            "run: just release-dry-run",
            "run: just security",
        ],
    ),
    (
        "weekly.yml",
        &[
            "cargo xtask pins check --stale-report",
            "just security-deep --profile smoke",
        ],
    ),
];

/// Jobs that must wait for another job, beyond the gate.
const REQUIRED_NEEDS: [(&str, &str, &str); 8] = [
    ("bindings.yml", "dry-run-unix", "checksums"),
    ("bindings.yml", "dry-run-windows", "checksums"),
    ("packages.yml", "publish", "check-channels"),
    ("packages.yml", "publish", "verify-homebrew"),
    ("packages.yml", "publish", "verify-scoop"),
    // The root package goes out only after the registry serves the
    // platform packages that it depends on.
    ("publish-node.yml", "check-platforms", "publish-platforms"),
    ("publish-node.yml", "publish-root", "check-platforms"),
    ("publish-node.yml", "verify", "publish-root"),
];

/// Checks that release and publish jobs keep, each with the job that runs
/// it: the crate to publish is the dry run's, byte for byte; Go refuses a
/// version that rustleaks-go has a tag for; npm refuses a version that the
/// registry has with other bytes; and the dry run's two crate packages and
/// two Windows executables are identical.
const BOUNDARY_CHECKS: [(&str, &str, &str); 6] = [
    (
        "publish.yml",
        "publish",
        "cmp \"${approved_crate}\" \"${current_crate}\"",
    ),
    (
        "publish-go.yml",
        "check",
        r#"if grep -E "refs/tags/(lib/[a-z0-9-]+/)?v${EXPECTED_VERSION//./\\.}(\^\{\})?$" <<<"${refs}"; then"#,
    ),
    (
        "publish-node.yml",
        "publish-platforms",
        "printf '%s@%s is published with integrity %s, not the tested %s\\n'",
    ),
    (
        "publish-node.yml",
        "publish-root",
        "printf '%s@%s is published with integrity %s, not the tested %s\\n'",
    ),
    (
        "release-dry-run.yml",
        "package",
        "cmp \"${first}\" \"${second}\"",
    ),
    (
        "release-dry-run.yml",
        "native-windows",
        "cargo xtask release-artifact compare $first $second",
    ),
];

/// The workflows that run no Bazel. Their setup action uses install
/// neither Just nor Bazelisk.
const NO_BAZEL: [&str; 6] = [
    "packages.yml",
    "publish-go.yml",
    "publish-node.yml",
    "publish-python.yml",
    "publish.yml",
    "release.yml",
];

/// The retry form of a curl download that is safe to repeat: five retries
/// of any error with exponential backoff, within five minutes. Without
/// `--retry-delay`, curl waits 1 second and doubles the wait each time.
/// `//bazel/ci:retry_test` runs it against a server that fails once.
const CURL_RETRY: &str = "--retry 5 --retry-all-errors --retry-max-time 300 --connect-timeout 30";

/// The download retries of Cargo and rustup in every workflow that sets up
/// Rust.
const RETRY_ENV: [&str; 2] = ["  CARGO_NET_RETRY: \"5\"", "  RUSTUP_MAX_RETRIES: \"5\""];

/// The script that picks the npm dist-tag. `//release/node:dist_tag_test`
/// tests it.
const DIST_TAG_SCRIPT: &str = "release/node/dist_tag.sh";

/// How the npm check job and each npm publish job run it, with the pinned
/// Node.
const DIST_TAG: &str = "tags=\"$(bash release/node/dist_tag.sh \"${RUNNER_TEMP}/node/bin/node\" \"${EXPECTED_VERSION}\" \"${document}\")\"";

/// The platform tags of the eight wheels.
const WHEEL_TAGS: [&str; 8] = [
    "manylinux_2_28_x86_64",
    "manylinux_2_28_aarch64",
    "musllinux_1_2_x86_64",
    "musllinux_1_2_aarch64",
    "macosx_14_0_x86_64",
    "macosx_14_0_arm64",
    "win_amd64",
    "win_arm64",
];

pub(crate) fn check(root: &Path) -> Result<(), String> {
    let mut workflows = BTreeMap::new();
    for path in workflow_files(root)? {
        let file = path
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or_else(|| format!("{} has no UTF-8 file name", path.display()))?
            .to_owned();
        workflows.insert(file, read(&path)?);
    }
    validate_workflows(&workflows)?;
    let directory = root.join(".github/actions");
    let mut actions = fs::read_dir(&directory)
        .map_err(|error| format!("cannot read {}: {error}", directory.display()))?
        .map(|entry| entry.map(|entry| entry.path().join("action.yml")))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| format!("cannot inspect {}: {error}", directory.display()))?;
    actions.sort();
    for path in &actions {
        let context = path.strip_prefix(root).map_or_else(
            |_| path.display().to_string(),
            |path| path.display().to_string(),
        );
        validate_text(&read(path)?).map_err(|error| format!("{context}: {error}"))?;
    }
    validate_setup_action(&read(&root.join(".github/actions/setup/action.yml"))?)
        .map_err(|error| format!(".github/actions/setup/action.yml: {error}"))?;
    validate_check_release(&read(
        &root.join(".github/actions/check-release/action.yml"),
    )?)
    .map_err(|error| format!(".github/actions/check-release/action.yml: {error}"))?;
    validate_secret_scanning(&read(&root.join(".github/secret_scanning.yml"))?)
        .map_err(|error| format!(".github/secret_scanning.yml: {error}"))?;
    validate_dependabot(&read(&root.join(".github/dependabot.yml"))?)
        .map_err(|error| format!(".github/dependabot.yml: {error}"))?;
    validate_fuzz_repin(&read(&root.join("justfile"))?)
        .map_err(|error| format!("justfile: {error}"))?;
    println!(
        "checked {} workflows and {} local actions",
        workflows.len(),
        actions.len()
    );
    Ok(())
}

fn read(path: &Path) -> Result<String, String> {
    fs::read_to_string(path).map_err(|error| format!("cannot read {}: {error}", path.display()))
}

/// Applies every rule to the workflows, by file name.
fn validate_workflows(workflows: &BTreeMap<String, String>) -> Result<(), String> {
    let files = workflows
        .keys()
        .map(String::as_str)
        .collect::<BTreeSet<_>>();
    let named = POLICIES
        .iter()
        .map(|policy| policy.file)
        .collect::<BTreeSet<_>>();
    if files != named {
        return Err(format!(
            "{WORKFLOWS} holds {files:?}, but the workflow policy names {named:?}; give each workflow a policy"
        ));
    }
    let mut workflow_names = BTreeSet::new();
    for policy in &POLICIES {
        let source = &workflows[policy.file];
        validate_workflow(policy, source, &mut workflow_names)
            .map_err(|error| format!("{WORKFLOWS}/{}: {error}", policy.file))?;
    }
    validate_targets(workflows)?;
    for rules in &PUBLISH_JOBS {
        let policy = POLICIES
            .iter()
            .find(|policy| policy.file == rules.file)
            .ok_or_else(|| format!("{} has no policy", rules.file))?;
        validate_publish_job(policy, &workflows[rules.file], rules)
            .map_err(|error| format!("{WORKFLOWS}/{}: {error}", rules.file))?;
    }
    for (file, source) in workflows {
        validate_publish_commands(file, source)
            .map_err(|error| format!("{WORKFLOWS}/{file}: {error}"))?;
    }
    validate_bindings(&workflows["bindings.yml"])
        .map_err(|error| format!("{WORKFLOWS}/bindings.yml: {error}"))?;
    validate_npm(&workflows["publish-node.yml"])
        .map_err(|error| format!("{WORKFLOWS}/publish-node.yml: {error}"))?;
    validate_pypi(&workflows["publish-python.yml"])
        .map_err(|error| format!("{WORKFLOWS}/publish-python.yml: {error}"))?;
    validate_published_smoke(&workflows["release.yml"])
        .map_err(|error| format!("{WORKFLOWS}/release.yml: {error}"))
}

/// The rules of one workflow.
#[expect(
    clippy::too_many_lines,
    reason = "one list of the rules for a workflow"
)]
fn validate_workflow(
    policy: &Policy,
    source: &str,
    names: &mut BTreeSet<String>,
) -> Result<(), String> {
    let name = source
        .lines()
        .find_map(|line| line.strip_prefix("name: "))
        .ok_or("the workflow has no name")?;
    if !names.insert(name.to_owned()) {
        return Err(format!("another workflow is also named {name:?}"));
    }
    validate_text(source)?;
    let triggers = keys(&top_level_block(source, "on")?, 2);
    let expected = policy.triggers.iter().copied().collect::<BTreeSet<_>>();
    if triggers.iter().copied().collect::<BTreeSet<_>>() != expected {
        return Err(format!(
            "the workflow starts on {triggers:?}, not exactly on {expected:?}"
        ));
    }
    if top_level_block(source, "permissions")? != ["  contents: read"] {
        return Err("the top-level permissions must be exactly contents: read".into());
    }
    if source.find("\npermissions:\n") > source.find("\njobs:\n") {
        return Err("the top-level permissions must come before the jobs".into());
    }
    let jobs = jobs(source)?;
    let job_names = jobs.iter().map(|job| job.name).collect::<BTreeSet<_>>();
    for name in policy
        .writes
        .iter()
        .map(|(name, _)| *name)
        .chain(policy.release_jobs.iter().copied())
        .chain(policy.gate)
    {
        if !job_names.contains(name) {
            return Err(format!("the policy names a job {name}, which is missing"));
        }
    }
    for job in &jobs {
        validate_job(policy, job).map_err(|error| format!("job {}: {error}", job.name))?;
    }
    if let Some(gate) = policy.gate {
        validate_gate(policy, source, &jobs, gate)?;
    }
    if let Some(required) = jobs.iter().find(|job| job.name == "required") {
        let needs = required.needs().into_iter().collect::<BTreeSet<_>>();
        let others = job_names
            .iter()
            .copied()
            .filter(|name| *name != "required")
            .collect::<BTreeSet<_>>();
        if needs != others {
            return Err(format!(
                "the required job needs {needs:?}, not every other job {others:?}"
            ));
        }
        for name in others {
            if !required.text.contains(&format!("needs.{name}.result")) {
                return Err(format!(
                    "the required job does not check the result of {name}"
                ));
            }
        }
    }
    for (file, job, needed) in REQUIRED_NEEDS {
        if file == policy.file {
            let job = jobs
                .iter()
                .find(|candidate| candidate.name == job)
                .ok_or_else(|| format!("the workflow has no {job} job"))?;
            if !job.needs().contains(&needed) {
                return Err(format!("job {} must need {needed}", job.name));
            }
        }
    }
    for (file, job, needle) in BOUNDARY_CHECKS {
        if file == policy.file {
            let job = jobs
                .iter()
                .find(|candidate| candidate.name == job)
                .ok_or_else(|| format!("the workflow has no {job} job"))?;
            if !run_lines(job.text).any(|line| line.contains(needle)) {
                return Err(format!("job {} must run the check {needle:?}", job.name));
            }
        }
    }
    for (file, required) in REQUIRED_RUNS {
        if file == policy.file {
            for needle in required {
                if !source.contains(needle) {
                    return Err(format!("the workflow must run {needle:?}"));
                }
            }
        }
    }
    if source.contains("/.github/actions/setup\n") {
        let env = top_level_block(source, "env")?;
        for needle in RETRY_ENV {
            if !env.contains(&needle) {
                return Err(format!(
                    "the workflow sets up Rust, so its env must set {}",
                    needle.trim()
                ));
            }
        }
    }
    if NO_BAZEL.contains(&policy.file) {
        let uses = source.matches("uses: ./.github/actions/setup\n").count();
        for option in ["install-just: \"false\"", "install-bazelisk: \"false\""] {
            if source.matches(option).count() != uses {
                return Err(format!("every setup action use must set {option}"));
            }
        }
        if run_lines(source).any(|line| line.contains("bazelisk")) {
            return Err("the workflow must not run Bazel".into());
        }
    }
    Ok(())
}

/// The rules that apply to the text of every workflow and local action.
#[expect(
    clippy::too_many_lines,
    reason = "one list of the rules for workflow text"
)]
fn validate_text(source: &str) -> Result<(), String> {
    for forbidden in [
        "pull_request_target:",
        "workflow_run:",
        "write-all",
        "persist-credentials: true",
        "continue-on-error",
        "-latest",
    ] {
        if let Some(line) = line_of(source, |line| line.contains(forbidden)) {
            return Err(format!("line {line} contains {forbidden:?}"));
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
        if let Some(line) = line_of(source, |line| line.contains(unchecked)) {
            return Err(format!(
                "line {line} tests the output of a command inside {unchecked:?}, so a failure of the command is not seen; assign it to a variable first"
            ));
        }
    }
    // An existence check such as `if gh api ... >/dev/null 2>&1; then` reads
    // every failure of the command as "absent". Check the status instead.
    for hidden in [">/dev/null 2>&1; then", "&>/dev/null; then"] {
        if let Some(line) = line_of(source, |line| line.contains(hidden)) {
            return Err(format!(
                "line {line} hides every failure of a condition with {hidden:?}; check for the expected status instead"
            ));
        }
    }
    // The other rules find write grants line by line, so a flow mapping
    // such as `permissions: { contents: write }` would hide one.
    if let Some(line) = line_of(source, |line| {
        line.trim_start()
            .trim_start_matches("- ")
            .strip_prefix("permissions:")
            .is_some_and(|value| value.trim_start().starts_with('{'))
    }) {
        return Err(format!("line {line} uses a flow-style permissions mapping"));
    }
    if let Some(line) = checkout_without_persist_credentials_false(source) {
        return Err(format!(
            "line {line} checks out without persist-credentials: false"
        ));
    }
    if let Some(line) = line_of(source, |line| {
        line.contains("\"${EXPECTED_VERSION}\" =~") && !line.contains(VERSION_PATTERN)
    }) {
        return Err(format!(
            "line {line} must match the release version with {VERSION_PATTERN:?}"
        ));
    }
    for (line, _, value) in run_keys(source) {
        let quoted = value.starts_with('"') || value.starts_with('\'');
        let indicator = value.starts_with(['|', '>']) && !BLOCK_INDICATORS.contains(&value);
        if quoted || indicator {
            return Err(format!(
                "the script at line {line} must be a plain value or a block scalar with one of {BLOCK_INDICATORS:?}"
            ));
        }
    }
    // An expression in a script is expanded before the shell reads it, so
    // a value such as a branch name could run as code. Pass it in `env:`.
    for (line, text) in run_blocks(source) {
        if text.contains("${{") {
            return Err(format!(
                "the script at line {line} contains an expression; pass the value through env:"
            ));
        }
    }
    for command in commands(source) {
        for forbidden in ["--force", "push -f", "push origin +", "+refs/"] {
            if command.contains(forbidden) {
                return Err(format!(
                    "a command contains {forbidden:?}, which can rewrite history: {command}"
                ));
            }
        }
        let checks_sums = command.contains("sha256sum --check")
            || command.contains("sha256sum -c")
            || command.contains("shasum -a 256 --check")
            || command.contains("shasum -a 256 -c");
        if checks_sums && !command.contains("--strict") {
            return Err(format!(
                "a checksum check must use --strict, which fails on a malformed line: {command}"
            ));
        }
        if command.contains("docker run") && !has_image_digest(&command) {
            return Err(format!(
                "docker run must name its image by @sha256: digest: {command}"
            ));
        }
        validate_download(&command)?;
    }
    for (index, line) in source.lines().enumerate() {
        let item = line.trim_start().trim_start_matches("- ");
        if let Some(image) = item
            .strip_prefix("image: ")
            .or_else(|| item.strip_prefix("container: "))
            && !has_image_digest(image)
        {
            return Err(format!(
                "line {} names a container image without an @sha256: digest",
                index + 1
            ));
        }
        let Some(value) = item.strip_prefix("uses: ") else {
            continue;
        };
        if value.starts_with("./") {
            continue;
        }
        let line = index + 1;
        let (reference, comment) = value.split_once(" # ").ok_or_else(|| {
            format!("line {line} names an action without its release tag in a comment")
        })?;
        let revision = reference
            .rsplit_once('@')
            .map(|(_, revision)| revision)
            .ok_or_else(|| format!("line {line} names an action without a revision"))?;
        if revision.len() != 40
            || !revision
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        {
            return Err(format!(
                "line {line} names an action that is not pinned to a full lowercase commit SHA"
            ));
        }
        if !comment.starts_with('v') {
            return Err(format!(
                "line {line} names an action whose comment does not name its release tag"
            ));
        }
    }
    Ok(())
}

/// Checks that a download retries a short failure. curl needs a connect
/// timeout and the retry form [`CURL_RETRY`], unless the script handles its
/// failure: the command is the condition of a loop that retries it, writes
/// out the status for a loop to check, or is a POST, which must not repeat.
/// `Invoke-WebRequest` needs `-MaximumRetryCount`.
fn validate_download(command: &str) -> Result<(), String> {
    if command.contains("curl --") {
        let handled = command.starts_with("if curl ")
            || command.contains("--write-out")
            || command.contains("--request POST");
        if !command.contains("--connect-timeout") || !(handled || command.contains(CURL_RETRY)) {
            return Err(format!(
                "a curl download must use {CURL_RETRY:?}, or a loop that retries it: {command}"
            ));
        }
    }
    // curl writes the bytes of a failed attempt before it retries, so a
    // retried download into a pipe can repeat data.
    if command.contains(CURL_RETRY) && !command.contains("--output ") {
        return Err(format!(
            "a retried curl download must write to a file with --output, not to a pipe: {command}"
        ));
    }
    if command.contains("Invoke-WebRequest") && !command.contains("-MaximumRetryCount") {
        return Err(format!(
            "Invoke-WebRequest must retry with -MaximumRetryCount: {command}"
        ));
    }
    Ok(())
}

/// The rules of one job.
#[expect(clippy::too_many_lines, reason = "one list of the rules for a job")]
fn validate_job(policy: &Policy, job: &Job<'_>) -> Result<(), String> {
    if let Some(runner) = job.value("runs-on")
        && runner != "${{ matrix.runner }}"
        && !RUNNERS.iter().any(|(label, _, _)| *label == runner)
    {
        return Err(format!(
            "runs on {runner}, which is not a known hosted runner"
        ));
    }
    for entry in matrix_entries(job.text) {
        validate_matrix_entry(&entry)?;
    }
    let writes = job
        .permissions()
        .into_iter()
        .filter(|(_, access)| *access == "write")
        .map(|(permission, _)| permission)
        .collect::<Vec<_>>();
    let allowed = policy
        .writes
        .iter()
        .find(|(name, _)| *name == job.name)
        .map_or(&[][..], |(_, writes)| *writes);
    if writes != allowed {
        return Err(format!(
            "has the write permissions {writes:?}, but the policy allows {allowed:?}"
        ));
    }
    // A job that can write issues runs only the GitHub CLI.
    if writes.contains(&"issues") {
        for forbidden in ["actions/checkout@", "uses: ./", "cargo", "bazelisk"] {
            if job.text.contains(forbidden) {
                return Err(format!(
                    "can write issues, so it must run only the GitHub CLI, not {forbidden:?}"
                ));
            }
        }
    }
    let release = policy.release_jobs.contains(&job.name);
    match job.environment() {
        Some("release") if release => {}
        None if !release => {}
        Some(environment) => {
            return Err(format!(
                "runs in the environment {environment}, which the policy does not allow"
            ));
        }
        None => return Err("must run in the release environment".into()),
    }
    if (release || !allowed.is_empty())
        && let Some(condition) = job.condition()
    {
        if condition.contains("always()") || condition.contains("failure()") {
            return Err("holds a credential, so it must not run after a failed job".into());
        }
        // `!cancelled()` alone also runs the job after a failed need.
        if condition.contains("cancelled()") {
            for need in job.needs() {
                let success = format!("needs.{need}.result == 'success'");
                if !condition.contains(&success) {
                    return Err(format!(
                        "holds a credential and its if uses cancelled(), so it must require {success}"
                    ));
                }
            }
        }
    }
    let app_key = APP_KEY_JOBS.contains(&(policy.file, job.name));
    for (needle, count) in [
        ("secrets.", usize::from(app_key)),
        ("vars.", usize::from(app_key)),
        (APP_KEY, usize::from(app_key)),
        (APP_ID, usize::from(app_key)),
    ] {
        if job.text.matches(needle).count() != count {
            return Err(format!(
                "must name {needle:?} {count} times; only the App token step of a packaging publish job reads the App key"
            ));
        }
    }
    for line in job.text.lines() {
        let item = line.trim();
        if item.ends_with(": write") && item.starts_with("permission-") && !app_key {
            return Err(format!("asks for an App token with {item}"));
        }
    }
    for command in commands(job.text) {
        if command.contains("gh attestation verify") {
            validate_attestation_check(policy.file, &command)?;
        }
    }
    let downloads_packages = run_lines(job.text)
        .any(|line| line.contains("--name \"rustleaks-bindings-${EXPECTED_VERSION}-packages\""))
        && job.text.contains("gh run download \"${DRY_RUN_ID}\"");
    if downloads_packages {
        for needle in [
            "sha256sum --check --strict SHA256SUMS",
            "find . -type f ! -name 'SHA256SUMS*'",
            "gh attestation verify \"${packages}/SHA256SUMS\"",
        ] {
            if !job.text.contains(needle) {
                return Err(format!(
                    "downloads the dry run's binding packages, so it must check them with {needle:?}"
                ));
            }
        }
    }
    if let Some(check) = job
        .text
        .find("cargo xtask release-artifact notices --check")
    {
        // The notice check reads the locked crate archives.
        if job
            .text
            .find("cargo fetch --locked")
            .is_none_or(|fetch| fetch > check)
        {
            return Err(
                "must run cargo fetch --locked before cargo xtask release-artifact notices --check"
                    .into(),
            );
        }
    }
    Ok(())
}

/// Checks a `gh attestation verify` command: it names the signer workflow,
/// which is the release dry run or Binding Packages, and the source
/// commit. Outside Binding Packages, whose own checks also run on other
/// branches, it requires the `main` branch and a hosted runner.
fn validate_attestation_check(file: &str, command: &str) -> Result<(), String> {
    let mut required = vec!["--bundle", "--signer-workflow", "--source-digest"];
    if file != "bindings.yml" {
        required.extend(["--source-ref refs/heads/main", "--deny-self-hosted-runners"]);
    }
    for flag in required {
        if !command.contains(flag) {
            return Err(format!("an attestation check omits {flag}: {command}"));
        }
    }
    if ![
        "/.github/workflows/release-dry-run.yml",
        "/.github/workflows/bindings.yml",
    ]
    .iter()
    .any(|signer| command.contains(signer))
    {
        return Err(format!(
            "an attestation check must name release-dry-run.yml or bindings.yml as the signer: {command}"
        ));
    }
    Ok(())
}

/// Checks a matrix entry against the runner table: its architecture, the
/// runner of its target, and the native platform of a `//platforms:` host
/// platform.
fn validate_matrix_entry(entry: &BTreeMap<&str, &str>) -> Result<(), String> {
    let runner = entry["runner"];
    let (_, architecture, platform) = RUNNERS
        .iter()
        .find(|(label, _, _)| *label == runner)
        .ok_or_else(|| {
            format!("a matrix entry runs on {runner}, which is not a known hosted runner")
        })?;
    if let Some(actual) = entry.get("architecture")
        && actual != architecture
    {
        return Err(format!(
            "a matrix entry gives {runner} the architecture {actual}, not {architecture}"
        ));
    }
    if let Some(target) = entry.get("target") {
        let expected = TARGET_RUNNERS
            .iter()
            .find(|(candidate, _)| candidate == target)
            .map(|(_, runner)| *runner)
            .ok_or_else(|| format!("a matrix entry names the unknown target {target}"))?;
        if expected != runner {
            return Err(format!(
                "a matrix entry runs {target} on {runner}, not on {expected}"
            ));
        }
    }
    if let Some(actual) = entry.get("platform")
        && actual.starts_with("//platforms:")
        && actual != platform
    {
        return Err(format!(
            "a matrix entry gives {runner} the host platform {actual}, not its native {platform}"
        ));
    }
    Ok(())
}

/// Requires each job set of [`TARGET_JOBS`] to hold one lane for each
/// required target, and the CI lanes to run every test.
fn validate_targets(workflows: &BTreeMap<String, String>) -> Result<(), String> {
    for (file, names) in TARGET_JOBS {
        let jobs = jobs(&workflows[file])?;
        let mut targets = Vec::new();
        for name in names {
            let job = jobs
                .iter()
                .find(|job| job.name == *name)
                .ok_or_else(|| format!("{WORKFLOWS}/{file} has no {name} job"))?;
            for entry in matrix_entries(job.text) {
                if let Some(target) = entry.get("target") {
                    targets.push((*target).to_owned());
                }
            }
            if file == "ci.yml"
                && !run_lines(job.text)
                    .any(|line| line.contains(" test ") && line.trim_end().ends_with("//:test"))
            {
                return Err(format!(
                    "{WORKFLOWS}/{file}: the native lane {name} must test //:test"
                ));
            }
        }
        targets.sort();
        let mut expected = REQUIRED_TARGETS
            .iter()
            .map(|target| (*target).to_owned())
            .collect::<Vec<_>>();
        expected.sort();
        if targets != expected {
            return Err(format!(
                "{WORKFLOWS}/{file}: the native lanes of {names:?} cover {targets:?}, not each required target once"
            ));
        }
    }
    Ok(())
}

/// Checks the gate job of a release workflow: it checks the candidate, the
/// dry run and the release of the workflow's inputs with the release
/// candidate action, and every other job needs it.
fn validate_gate(
    policy: &Policy,
    source: &str,
    jobs: &[Job<'_>],
    gate: &str,
) -> Result<(), String> {
    let job = jobs
        .iter()
        .find(|job| job.name == gate)
        .ok_or_else(|| format!("the workflow has no gate job {gate}"))?;
    let inputs = top_level_block(source, "on")?.join("\n");
    if inputs.contains("\n      candidate:") {
        for job in jobs {
            validate_inline_candidate_check(job)?;
        }
        let step = job
            .steps()
            .into_iter()
            .find(|step| step.text.contains(CHECK_RELEASE))
            .ok_or_else(|| {
                format!("the gate job {gate} must check the candidate with {CHECK_RELEASE:?}")
            })?;
        let mut required = vec![
            "candidate: ${{ inputs.candidate }}",
            "version: ${{ inputs.version }}",
        ];
        if inputs.contains("\n      dry_run_id:") {
            required.push("dry-run-id: ${{ inputs.dry_run_id }}");
        }
        if RELEASED.contains(&policy.file) {
            required.push("released: \"true\"");
        }
        for needle in required {
            if !step.text.contains(needle) {
                return Err(format!(
                    "the release candidate check of the gate job {gate} omits {needle:?}"
                ));
            }
        }
    } else if policy.file == "packages.yml" {
        for needle in PACKAGES_CHECKS {
            if !job.text.contains(needle) {
                return Err(format!("the gate job {gate} omits the check {needle:?}"));
            }
        }
    } else {
        return Err(format!("the gate job {gate} checks no input"));
    }
    let needs = jobs
        .iter()
        .map(|job| (job.name, job.needs()))
        .collect::<BTreeMap<_, _>>();
    for job in jobs.iter().filter(|job| job.name != gate) {
        let mut pending = needs[job.name].clone();
        let mut seen = BTreeSet::new();
        while let Some(name) = pending.pop() {
            if seen.insert(name) {
                pending.extend(needs.get(name).into_iter().flatten().copied());
            }
        }
        if !seen.contains(gate) {
            return Err(format!(
                "job {} does not need the gate job {gate}, directly or through another job",
                job.name
            ));
        }
    }
    Ok(())
}

/// Requires the first step of `job` to be [`INLINE_CANDIDATE_CHECK`], a
/// script with no action. A job that calls a workflow has no steps.
fn validate_inline_candidate_check(job: &Job<'_>) -> Result<(), String> {
    // The first list item of `steps:`, named or not.
    let Some(steps) = job.text.find("\n    steps:\n") else {
        return Ok(());
    };
    let Some(first) = job.text[steps + 1..]
        .find("\n      - ")
        .map(|offset| steps + 1 + offset)
    else {
        return Ok(());
    };
    let step = job.steps().into_iter().next();
    let checks = step.as_ref().is_some_and(|step| {
        job.text[first + 1..].starts_with(step.text)
            && !step.text.contains("uses:")
            && INLINE_CANDIDATE_CHECK
                .iter()
                .all(|needle| step.text.contains(needle))
    });
    if checks {
        Ok(())
    } else {
        Err(format!(
            "the first step of job {} must check, with no action, that the candidate is this run's commit on main: {INLINE_CANDIDATE_CHECK:?}",
            job.name
        ))
    }
}

/// Checks the release candidate action: every check of
/// [`CHECK_RELEASE_LINES`] is one of its script lines.
fn validate_check_release(source: &str) -> Result<(), String> {
    let lines = run_lines(source)
        .map(|line| line.trim().to_owned())
        .collect::<BTreeSet<_>>();
    for needle in CHECK_RELEASE_LINES {
        if !lines.contains(needle) {
            return Err(format!("the action omits the check {needle:?}"));
        }
    }
    Ok(())
}

/// Checks a job that holds a publish credential: it runs on the hosted
/// `ubuntu-24.04` runner with exactly its permissions and actions, hides no
/// failure, checks the release again before it uses the credential when an
/// earlier job ran the gate, runs only Git, the GitHub CLI, curl, jq and its
/// pinned tools when it checks out nothing, and runs its publish command
/// once with nothing after it.
#[expect(
    clippy::too_many_lines,
    reason = "one list of the rules for a publish job"
)]
fn validate_publish_job(policy: &Policy, source: &str, rules: &PublishJob) -> Result<(), String> {
    let jobs = jobs(source)?;
    let job = jobs
        .iter()
        .find(|job| job.name == rules.job)
        .ok_or_else(|| format!("the workflow has no publish job {}", rules.job))?;
    let context = format!("publish job {}", rules.job);
    if job.value("runs-on") != Some("ubuntu-24.04") {
        return Err(format!("{context} must run on ubuntu-24.04"));
    }
    let writes = policy
        .writes
        .iter()
        .find(|(name, _)| *name == rules.job)
        .map_or(&[][..], |(_, writes)| *writes);
    let mut expected = BTreeMap::from([("actions", "read"), ("contents", "read")]);
    expected.extend(writes.iter().map(|permission| (*permission, "write")));
    if job.permissions() != expected {
        return Err(format!(
            "{context} must have exactly the permissions {expected:?}"
        ));
    }
    let mut actions = BTreeMap::<&str, usize>::new();
    for line in job.text.lines() {
        if let Some(action) = line
            .trim_start()
            .trim_start_matches("- ")
            .strip_prefix("uses: ")
        {
            *actions
                .entry(action.split('@').next().unwrap_or(action))
                .or_default() += 1;
        }
    }
    if !actions
        .iter()
        .map(|(name, count)| (*name, *count))
        .eq(rules.actions.iter().copied())
    {
        return Err(format!(
            "{context} must use exactly the actions {:?}",
            rules.actions
        ));
    }
    if job.text.contains("|| true") {
        return Err(format!("{context} must not hide a failure with || true"));
    }
    if rules.code != Code::Candidate {
        for forbidden in ["cargo", "bazelisk", "xtask", "uses: ./"] {
            if job.text.contains(forbidden) {
                return Err(format!(
                    "{context} checks out no build code, so it must not run {forbidden:?}"
                ));
            }
        }
    }
    if let Code::Script(script) = rules.code {
        let checkout = job
            .steps()
            .into_iter()
            .find(|step| step.text.contains("uses: actions/checkout@"))
            .ok_or_else(|| format!("{context} omits the checkout of {script}"))?;
        for needle in [
            format!("sparse-checkout: {script}\n"),
            "sparse-checkout-cone-mode: false\n".to_owned(),
        ] {
            if !checkout.text.contains(&needle) {
                return Err(format!(
                    "{context} must check out only {script}, with {needle:?}"
                ));
            }
        }
    }
    let first_use = job
        .text
        .find(rules.first_use)
        .ok_or_else(|| format!("{context} omits {:?}", rules.first_use))?;
    if policy.gate == Some(rules.job) {
        if job
            .text
            .find(CHECK_RELEASE)
            .is_none_or(|check| check > first_use)
        {
            return Err(format!(
                "{context} must check the candidate before it uses its credential"
            ));
        }
    } else {
        // Before the credential, and before any checked out code runs.
        let checkout = job
            .text
            .find("uses: actions/checkout@")
            .unwrap_or(first_use);
        for needle in RELEASE_RECHECK {
            if !job.text[..first_use.min(checkout)].contains(needle) {
                return Err(format!(
                    "{context} must check the release again before it checks out code or uses its credential: {needle:?}"
                ));
            }
        }
    }
    let commands = commands(job.text);
    let runs = commands
        .iter()
        .filter(|command| command.contains(rules.command))
        .collect::<Vec<_>>();
    if runs.len() != 1 || !runs[0].ends_with(rules.command) {
        return Err(format!(
            "{context} must run {:?} once, with nothing after it",
            rules.command
        ));
    }
    Ok(())
}

/// Requires each command of [`PUBLISH_COMMANDS`] to run only in its jobs.
fn validate_publish_commands(file: &str, source: &str) -> Result<(), String> {
    for job in jobs(source)? {
        for (command, allowed) in PUBLISH_COMMANDS {
            if run_lines(job.text).any(|line| line.contains(command))
                && !allowed.contains(&(file, job.name))
            {
                return Err(format!(
                    "job {} runs {command:?}, which only {allowed:?} may run",
                    job.name
                ));
            }
        }
    }
    Ok(())
}

/// Checks Binding Packages: a pull request starts it only for the paths
/// that it names; the checksums job, the only one that can sign, runs no
/// build and signs only when the release dry run sets `attest`, which no
/// pull request can; and it writes `SHA256SUMS` in every run after the file
/// attestations, so that it lists them, before it attests it.
fn validate_bindings(source: &str) -> Result<(), String> {
    if !top_level_block(source, "on")?.contains(&"    paths:") {
        return Err("a pull request must start it only for the paths that it names".into());
    }
    let jobs = jobs(source)?;
    let checksums = jobs
        .iter()
        .find(|job| job.name == "checksums")
        .ok_or("the workflow has no checksums job")?;
    for forbidden in ["cargo ", "bazelisk", "uses: ./", "actions/cache@"] {
        if checksums.text.contains(forbidden) {
            return Err(format!(
                "the checksums job can sign, so it must run no build, but it has {forbidden:?}"
            ));
        }
    }
    let steps = checksums.steps();
    for step in &steps {
        if step.text.contains("uses: actions/attest")
            && !step.text.contains("\n        if: inputs.attest\n")
        {
            return Err(format!(
                "the checksums job step {:?} must sign only when inputs.attest is set",
                step.name
            ));
        }
    }
    let position = |name: &str| {
        steps
            .iter()
            .position(|step| step.name == name)
            .ok_or_else(|| format!("the checksums job has no step {name:?}"))
    };
    let files = position("Verify and retain the file attestations")?;
    let sums = position("Write the checksums")?;
    let attest = position("Attest the checksums")?;
    if !(files < sums && sums < attest) || steps[sums].text.contains("\n        if:") {
        return Err(
            "the checksums job must write SHA256SUMS in every run, after the file attestations and before it attests it"
                .into(),
        );
    }
    Ok(())
}

/// Checks the npm publication: the check job and each publish job derive
/// the dist-tag with [`DIST_TAG`], and each publish job compares its tag
/// with the check job's.
fn validate_npm(source: &str) -> Result<(), String> {
    let jobs = jobs(source)?;
    for name in ["check", "publish-platforms", "publish-root"] {
        let job = jobs
            .iter()
            .find(|job| job.name == name)
            .ok_or_else(|| format!("the workflow has no {name} job"))?;
        if !run_lines(job.text).any(|line| line.trim() == DIST_TAG) {
            return Err(format!(
                "job {name} must derive the dist-tag with {DIST_TAG:?}"
            ));
        }
        if name != "check" && !job.text.contains("if [[ \"${tag}\" != \"${TAG}\" ]]; then") {
            return Err(format!(
                "job {name} must stop when its dist-tag differs from the check job's"
            ));
        }
    }
    Ok(())
}

/// Checks the PyPI publication: PyPI takes one subject per attestation, so
/// each wheel has its own publish attestation step.
fn validate_pypi(source: &str) -> Result<(), String> {
    for tag in WHEEL_TAGS {
        let needle = format!(
            "-py3-none-{tag}.whl\n          predicate-type: https://docs.pypi.org/attestations/publish/v1\n"
        );
        if source.matches(&needle).count() != 1 {
            return Err(format!(
                "the {tag} wheel must have one PyPI publish attestation step"
            ));
        }
    }
    Ok(())
}

/// Checks the published release check: each platform runs the downloaded
/// executable only after it verified the bundle, and without a token.
fn validate_published_smoke(source: &str) -> Result<(), String> {
    let jobs = jobs(source)?;
    let job = jobs
        .iter()
        .find(|job| job.name == "verify-native")
        .ok_or("the workflow has no verify-native job")?;
    let steps = job.steps();
    for platform in ["Linux and macOS", "Windows"] {
        let position = |name: String| {
            steps
                .iter()
                .position(|step| step.name == name)
                .ok_or_else(|| format!("job verify-native has no step {name:?}"))
        };
        let verify = position(format!("Verify public bundle on {platform}"))?;
        let smoke = position(format!("Smoke public executable on {platform}"))?;
        if verify > smoke || steps[smoke].text.contains("GH_TOKEN") {
            return Err(format!(
                "job verify-native must run the {platform} executable after the verification and without a token"
            ));
        }
    }
    Ok(())
}

/// Checks the setup action: each downloaded tool has a SHA-256, which the
/// download is checked against before it is made executable, and the fuzz
/// setup fetches the locked dependencies of every fuzz workspace.
fn validate_setup_action(source: &str) -> Result<(), String> {
    let lines = source.lines().map(str::trim).collect::<Vec<_>>();
    for (index, line) in lines.iter().enumerate() {
        if line.starts_with("asset=") {
            let hash = lines
                .get(index + 1)
                .and_then(|next| next.strip_prefix("sha256="))
                .unwrap_or_default();
            if hash.len() != 64 || !hash.bytes().all(|byte| byte.is_ascii_hexdigit()) {
                return Err(format!("{line} must be followed by its sha256= line"));
            }
        }
    }
    let mut remaining = source;
    for step in [
        "curl ",
        "test \"${actual_sha256}\" = \"${sha256}\"",
        "chmod +x",
    ] {
        remaining = remaining
            .split_once(step)
            .map(|(_, rest)| rest)
            .ok_or_else(|| {
                format!("the Bazelisk download must be checked against its SHA-256 before chmod; {step:?} is missing or out of order")
            })?;
    }
    // The fuzz commands build every fuzz workspace offline.
    let mut fetched = source
        .lines()
        .find_map(|line| {
            line.trim()
                .strip_prefix("for package in ")?
                .strip_suffix("; do")
        })
        .ok_or("the fuzz setup fetches no fuzz dependencies")?
        .split_whitespace()
        .collect::<Vec<_>>();
    fetched.sort_unstable();
    let mut workspaces = crate::fuzzing::workspaces();
    workspaces.sort_unstable();
    if fetched != workspaces {
        return Err(format!(
            "the fuzz setup fetches the dependencies of {fetched:?}, not of every fuzz workspace {workspaces:?}"
        ));
    }
    Ok(())
}

/// Checks that secret scanning skips only generated test data and the
/// copied Gitleaks rules, which hold example secrets by design.
fn validate_secret_scanning(source: &str) -> Result<(), String> {
    let mut lines = source.lines();
    if lines.next() != Some("paths-ignore:") {
        return Err("the file must hold only paths-ignore".into());
    }
    for line in lines {
        let path = line
            .strip_prefix("  - \"")
            .and_then(|rest| rest.strip_suffix('"'))
            .ok_or_else(|| format!("unexpected line {line:?}"))?;
        let generated = path
            .strip_prefix("testdata/")
            .and_then(|rest| rest.strip_suffix("/**"))
            .is_some_and(|name| {
                name == "fixtures"
                    || name.strip_suffix("-corpus").is_some_and(|stem| {
                        !stem.is_empty() && stem.bytes().all(|byte| byte.is_ascii_lowercase())
                    })
            });
        if !generated && path != "crates/rustleaks-core/default/gitleaks.toml" {
            return Err(format!(
                "secret scanning may skip only generated test data and the Gitleaks rules, not {path:?}"
            ));
        }
    }
    Ok(())
}

/// Checks that Dependabot updates the crates of the workspace and of every
/// fuzz workspace, the Rust toolchain and the actions, each in groups.
fn validate_dependabot(source: &str) -> Result<(), String> {
    for ecosystem in ["cargo", "rust-toolchain", "github-actions"] {
        if !source.contains(&format!("package-ecosystem: {ecosystem}")) {
            return Err(format!("Dependabot omits {ecosystem}"));
        }
    }
    for group in ["rust-dependencies", "rust-security-fixes", "github-actions"] {
        if !source.contains(&format!("      {group}:\n")) {
            return Err(format!("Dependabot omits grouped updates for {group}"));
        }
    }
    Ok(())
}

/// Dependabot cannot update the fuzz workspaces, because their crates
/// inherit settings from the root manifest, which it does not copy. Both
/// `deps-repin` recipes update their lockfiles instead.
fn validate_fuzz_repin(justfile: &str) -> Result<(), String> {
    for workspace in crate::fuzzing::workspaces() {
        let line = format!(
            "    cargo update --workspace --manifest-path crates/{workspace}/fuzz/Cargo.toml\n"
        );
        if justfile.matches(&line).count() != 2 {
            return Err(format!(
                "both deps-repin recipes must update the lockfile of the fuzz workspace of {workspace}"
            ));
        }
    }
    Ok(())
}

// --- Reading workflow text -------------------------------------------------

/// One job: its name and the lines below its header.
struct Job<'a> {
    name: &'a str,
    text: &'a str,
}

/// One step: its name and its lines, from the `- name:` line on.
struct Step<'a> {
    name: &'a str,
    text: &'a str,
}

impl<'a> Job<'a> {
    /// The value of a key of the job itself, such as `runs-on`.
    fn value(&self, key: &str) -> Option<&'a str> {
        self.text.lines().find_map(|line| {
            line.strip_prefix("    ")?
                .strip_prefix(key)?
                .strip_prefix(": ")
        })
    }

    /// The environment of the job: `environment: NAME`, or the `name:` of
    /// an `environment:` mapping, which is empty when it has no name.
    fn environment(&self) -> Option<&'a str> {
        self.value("environment").or_else(|| {
            let block = self.block("environment");
            (!block.is_empty()).then(|| {
                block
                    .iter()
                    .find_map(|line| line.trim().strip_prefix("name: "))
                    .unwrap_or_default()
            })
        })
    }

    /// The `if:` of the job, on one line or as a block scalar.
    fn condition(&self) -> Option<String> {
        match self.value("if") {
            Some(value) if !BLOCK_INDICATORS.contains(&value) => Some(value.to_owned()),
            _ => {
                let header = self
                    .text
                    .lines()
                    .position(|line| line.starts_with("    if:"))?;
                Some(
                    self.text
                        .lines()
                        .skip(header + 1)
                        .take_while(|line| line.starts_with("     "))
                        .map(str::trim)
                        .collect::<Vec<_>>()
                        .join(" "),
                )
            }
        }
    }

    /// The lines of a block key of the job, such as `permissions:`.
    fn block(&self, key: &str) -> Vec<&'a str> {
        let header = format!("    {key}:");
        let mut lines = self.text.lines();
        if !lines.any(|line| line == header) {
            return Vec::new();
        }
        lines
            .take_while(|line| line.trim().is_empty() || line.starts_with("     "))
            .filter(|line| !line.trim().is_empty())
            .collect()
    }

    fn permissions(&self) -> BTreeMap<&'a str, &'a str> {
        self.block("permissions")
            .into_iter()
            .filter_map(|line| line.trim().split_once(": "))
            .collect()
    }

    /// The jobs that this job needs.
    fn needs(&self) -> Vec<&'a str> {
        if let Some(name) = self.value("needs") {
            return vec![name];
        }
        self.block("needs")
            .into_iter()
            .filter_map(|line| line.trim().strip_prefix("- "))
            .collect()
    }

    fn steps(&self) -> Vec<Step<'a>> {
        let marker = "      - name: ";
        let mut starts = Vec::new();
        let mut offset = 0;
        for line in self.text.split_inclusive('\n') {
            if let Some(name) = line.strip_prefix(marker) {
                starts.push((offset, name.trim_end()));
            }
            offset += line.len();
        }
        starts
            .iter()
            .enumerate()
            .map(|(index, (start, name))| {
                let end = starts
                    .get(index + 1)
                    .map_or(self.text.len(), |(end, _)| *end);
                Step {
                    name,
                    text: &self.text[*start..end],
                }
            })
            .collect()
    }
}

/// The jobs of a workflow, in order.
fn jobs(source: &str) -> Result<Vec<Job<'_>>, String> {
    let start = source.find("\njobs:\n").ok_or("the workflow has no jobs")? + "\njobs:\n".len();
    let mut headers = Vec::new();
    let mut offset = start;
    let mut end = source.len();
    for line in source[start..].split_inclusive('\n') {
        if !line.starts_with(' ') && !line.trim().is_empty() {
            end = offset;
            break;
        }
        if let Some(name) = line
            .strip_prefix("  ")
            .and_then(|rest| rest.trim_end().strip_suffix(':'))
            && !name.is_empty()
            && name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
        {
            headers.push((offset, offset + line.len(), name));
        }
        offset += line.len();
    }
    let mut jobs = Vec::new();
    for (index, (_, body, name)) in headers.iter().enumerate() {
        let next = headers.get(index + 1).map_or(end, |(next, _, _)| *next);
        jobs.push(Job {
            name,
            text: &source[*body..next],
        });
    }
    let mut names = BTreeSet::new();
    for job in &jobs {
        if !names.insert(job.name) {
            return Err(format!("the workflow has two {} jobs", job.name));
        }
    }
    Ok(jobs)
}

/// The lines below a top-level key, such as `on:`.
fn top_level_block<'a>(source: &'a str, key: &str) -> Result<Vec<&'a str>, String> {
    let header = format!("{key}:");
    let mut lines = source.lines();
    if !lines.any(|line| line == header) {
        return Err(format!("the file has no top-level {key}: block"));
    }
    Ok(lines
        .take_while(|line| line.is_empty() || line.starts_with(' '))
        .filter(|line| !line.trim().is_empty() && !line.trim_start().starts_with('#'))
        .collect())
}

/// The keys of a block at one indentation.
fn keys<'a>(block: &[&'a str], indent: usize) -> Vec<&'a str> {
    block
        .iter()
        .filter_map(|line| {
            let rest = line.get(indent..)?;
            if line[..indent].trim().is_empty() && !rest.starts_with(' ') {
                rest.strip_suffix(':')
                    .or_else(|| rest.split_once(": ").map(|(key, _)| key))
            } else {
                None
            }
        })
        .collect()
}

/// The entries of a job's matrix `include:` list, each a map of its keys.
fn matrix_entries(job: &str) -> Vec<BTreeMap<&str, &str>> {
    let lines = job.lines().collect::<Vec<_>>();
    let mut entries = Vec::new();
    for (index, line) in lines.iter().enumerate() {
        let item = line.trim_start();
        let Some(runner) = item.strip_prefix("- runner: ") else {
            continue;
        };
        let indent = line.len() - item.len();
        let mut entry = BTreeMap::from([("runner", runner)]);
        for next in &lines[index + 1..] {
            let key = next.trim_start();
            if key.is_empty() {
                continue;
            }
            if next.len() - key.len() <= indent {
                break;
            }
            if let Some((key, value)) = key.split_once(": ") {
                entry.insert(key, value);
            }
        }
        entries.push(entry);
    }
    entries
}

/// The block scalar indicators that a `run:` may use: literal or folded,
/// with any chomping indicator. [`validate_text`] rejects an indentation
/// indicator and a quoted value, which this reader would not follow.
const BLOCK_INDICATORS: [&str; 6] = ["|", "|-", "|+", ">", ">-", ">+"];

/// The `run:` keys of `source`: the line number, the indentation of the key
/// and its value.
fn run_keys(source: &str) -> Vec<(usize, usize, &str)> {
    source
        .lines()
        .enumerate()
        .filter_map(|(index, line)| {
            let item = line.trim_start();
            let key = line.len() - item.len() + if item.starts_with("- ") { 2 } else { 0 };
            let value = item.trim_start_matches("- ").strip_prefix("run:")?;
            Some((index + 1, key, value.trim()))
        })
        .collect()
}

/// Each `run:` script, with the line number of its key: the lines below a
/// block scalar indicator, or a plain value with the lines that continue
/// it, which are indented more than the key.
fn run_blocks(source: &str) -> Vec<(usize, String)> {
    let lines = source.lines().collect::<Vec<_>>();
    run_keys(source)
        .into_iter()
        .map(|(line, key, value)| {
            let continued = lines[line..]
                .iter()
                .take_while(|next| {
                    next.trim().is_empty() || next.len() - next.trim_start().len() > key
                })
                .copied();
            let text = if BLOCK_INDICATORS.contains(&value) {
                continued.collect::<Vec<_>>().join("\n")
            } else {
                std::iter::once(value)
                    .chain(continued)
                    .collect::<Vec<_>>()
                    .join("\n")
            };
            (line, text)
        })
        .collect()
}

/// The script lines of `source` that are not comments.
fn run_lines(source: &str) -> impl Iterator<Item = String> {
    run_blocks(source).into_iter().flat_map(|(_, text)| {
        text.lines()
            .filter(|line| !line.trim_start().starts_with('#'))
            .map(str::to_owned)
            .collect::<Vec<_>>()
    })
}

/// The commands of the scripts of `source`: each line that is not a
/// comment, joined with the lines that a trailing backslash continues, with
/// single spaces.
fn commands(source: &str) -> Vec<String> {
    let mut commands = Vec::new();
    let mut current = String::new();
    for line in run_lines(source) {
        let line = line.trim();
        if let Some(head) = line.strip_suffix('\\') {
            current.push_str(head);
            current.push(' ');
        } else {
            current.push_str(line);
            commands.push(normalized(&std::mem::take(&mut current)));
        }
    }
    if !current.is_empty() {
        commands.push(normalized(&current));
    }
    commands
}

/// `text` with each run of white space replaced by one space.
fn normalized(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Whether `text` names an image as `name:tag@sha256:<64 hex digits>`.
fn has_image_digest(text: &str) -> bool {
    text.split(|character: char| character.is_whitespace() || character == '"')
        .filter_map(|word| word.split_once("@sha256:"))
        .any(|(image, digest)| {
            image.contains(':')
                && digest.len() == 64
                && digest.bytes().all(|byte| byte.is_ascii_hexdigit())
        })
}

/// The 1-based number of the first line that matches.
fn line_of(source: &str, matches: impl Fn(&str) -> bool) -> Option<usize> {
    source.lines().position(matches).map(|index| index + 1)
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

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::{POLICIES, TARGET_RUNNERS, validate_workflows};

    /// The workflows of this repository, by file name.
    fn repository() -> BTreeMap<String, String> {
        let root = crate::workspace_root().unwrap();
        crate::tooling::workflow_files(&root)
            .unwrap()
            .into_iter()
            .map(|path| {
                let file = path.file_name().unwrap().to_str().unwrap().to_owned();
                (file, std::fs::read_to_string(path).unwrap())
            })
            .collect()
    }

    /// Checks the workflows with the first `from` of `file` replaced.
    fn check_with(file: &str, from: &str, to: &str) -> Result<(), String> {
        let mut workflows = repository();
        let source = workflows.get_mut(file).unwrap();
        assert!(source.contains(from), "{file} has no {from:?}");
        *source = source.replacen(from, to, 1);
        validate_workflows(&workflows)
    }

    /// Requires the change to fail with an error that contains `expected`.
    fn rejects(file: &str, from: &str, to: &str, expected: &str) {
        let error = check_with(file, from, to).expect_err("the change must fail the policy");
        assert!(error.contains(expected), "{error}");
    }

    /// The policy of every workflow, the local actions and the Dependabot
    /// configuration, on the files of this repository.
    #[test]
    fn repository_workflows_follow_the_policy() {
        super::check(&crate::workspace_root().unwrap()).unwrap();
    }

    #[test]
    fn target_runners_follow_the_required_targets() {
        let targets = TARGET_RUNNERS.map(|(target, _)| target);
        assert_eq!(targets.as_slice(), crate::REQUIRED_TARGETS);
    }

    #[test]
    fn every_workflow_needs_a_policy() {
        let mut workflows = repository();
        workflows.insert(
            "new.yml".into(),
            workflows["ci.yml"].replace("name: CI", "name: New"),
        );
        let error = validate_workflows(&workflows).unwrap_err();
        assert!(error.contains("give each workflow a policy"), "{error}");
        assert_eq!(POLICIES.len(), repository().len());
    }

    #[test]
    fn actions_must_be_pinned_to_a_commit_with_their_tag() {
        let pin = "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1";
        rejects(
            "ci.yml",
            pin,
            "actions/checkout@v7 # v7.0.1",
            "full lowercase commit SHA",
        );
        rejects(
            "ci.yml",
            pin,
            "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1",
            "release tag in a comment",
        );
    }

    #[test]
    fn checkouts_must_turn_off_persisted_credentials() {
        rejects(
            "ci.yml",
            "          path: rustleaks\n          persist-credentials: false\n",
            "          path: rustleaks\n",
            "without persist-credentials: false",
        );
    }

    #[test]
    fn scripts_must_not_hide_failures_or_expand_expressions() {
        let step = "        run: just security\n";
        for (script, expected) in [
            (
                "        run: test -z \"$(git status --short)\"\n",
                "assign it to a variable first",
            ),
            (
                "        run: |\n          if gh api x >/dev/null 2>&1; then exit 1; fi\n",
                "check for the expected status",
            ),
            (
                "        run: echo \"${{ github.head_ref }}\"\n",
                "pass the value through env:",
            ),
            (
                "        run: git push --force origin main\n",
                "can rewrite history",
            ),
            (
                "        run: sha256sum --check SHA256SUMS\n",
                "must use --strict",
            ),
            (
                "        continue-on-error: true\n        run: just security\n",
                "continue-on-error",
            ),
        ] {
            rejects("ci.yml", step, script, expected);
        }
        rejects(
            "ci.yml",
            "permissions:\n  contents: read\n",
            "permissions: { contents: read }\n",
            "flow-style permissions",
        );
    }

    #[test]
    fn downloads_must_retry() {
        rejects(
            "publish-node.yml",
            "curl --fail --silent --show-error --location --retry 5 --retry-all-errors --retry-max-time 300 --connect-timeout 30 --output",
            "curl --fail --silent --show-error --location --connect-timeout 30 --output",
            "a curl download must use",
        );
        rejects(
            "packages.yml",
            " -MaximumRetryCount 5 -RetryIntervalSec 10\n",
            "\n",
            "-MaximumRetryCount",
        );
        rejects(
            "ci.yml",
            "  RUSTUP_MAX_RETRIES: \"5\"\n",
            "",
            "RUSTUP_MAX_RETRIES",
        );
    }

    #[test]
    fn container_images_must_be_pinned_by_digest() {
        rejects(
            "release-dry-run.yml",
            "debian:10@sha256:58ce6f1271ae1c8a2006ff7d3e54e9874d839f573d8009c20154ad0f2fb0a225",
            "debian:10",
            "@sha256: digest",
        );
    }

    #[test]
    fn workflows_start_only_on_their_events() {
        rejects(
            "ci.yml",
            "\non:\n",
            "\non:\n  pull_request_target:\n",
            "pull_request_target",
        );
        rejects(
            "publish.yml",
            "\non:\n",
            "\non:\n  push:\n",
            "not exactly on",
        );
    }

    #[test]
    fn only_named_jobs_may_write_or_use_the_release_environment() {
        rejects(
            "publish-go.yml",
            "      contents: read\n    outputs:\n      head:",
            "      contents: write\n    outputs:\n      head:",
            "the policy allows []",
        );
        rejects(
            "ci.yml",
            "permissions:\n  contents: read\n",
            "permissions:\n  contents: write\n",
            "exactly contents: read",
        );
        rejects(
            "publish-node.yml",
            "    timeout-minutes: 15\n    permissions:\n      actions: read",
            "    timeout-minutes: 15\n    environment: release\n    permissions:\n      actions: read",
            "does not allow",
        );
        rejects(
            "publish-go.yml",
            "    environment: release\n",
            "",
            "must run in the release environment",
        );
    }

    #[test]
    fn only_the_packaging_publish_jobs_read_the_app_key() {
        rejects(
            "ci.yml",
            "        run: just security\n",
            "        env:\n          KEY: ${{ secrets.OTHER }}\n        run: just security\n",
            "only the App token step",
        );
        rejects(
            "publish-go.yml",
            "    steps:\n      # Before any checkout",
            "    env:\n      KEY: ${{ secrets.PACKAGING_APP_PRIVATE_KEY }}\n    steps:\n      # Before any checkout",
            "only the App token step",
        );
    }

    #[test]
    fn attestation_checks_must_name_the_signer_branch_and_runner() {
        rejects(
            "publish-go.yml",
            "--source-ref refs/heads/main \\\n            --deny-self-hosted-runners\n",
            "--source-ref refs/heads/main\n",
            "omits --deny-self-hosted-runners",
        );
        rejects(
            "publish-go.yml",
            "--source-digest \"${CANDIDATE}\" \\\n            --source-ref refs/heads/main \\\n",
            "--source-digest \"${CANDIDATE}\" \\\n",
            "omits --source-ref refs/heads/main",
        );
        rejects(
            "publish-go.yml",
            "/.github/workflows/bindings.yml\"",
            "/.github/workflows/other.yml\"",
            "as the signer",
        );
    }

    #[test]
    fn matrix_entries_must_match_their_runner() {
        rejects(
            "ci.yml",
            "          - runner: macos-15\n            architecture: arm64\n            target: aarch64-apple-darwin",
            "          - runner: macos-15-intel\n            architecture: x86_64\n            target: aarch64-apple-darwin",
            "not on macos-15",
        );
        // Host tools of the musl lanes run on the GNU platform of the runner.
        rejects(
            "ci.yml",
            "            config: linux-x86_64-musl\n            platform: //platforms:linux_x86_64_gnu",
            "            config: linux-x86_64-musl\n            platform: //platforms:linux_x86_64_musl",
            "not its native",
        );
        rejects(
            "ci.yml",
            "runs-on: ubuntu-24.04\n    timeout-minutes: 60",
            "runs-on: ubuntu-22.04\n    timeout-minutes: 60",
            "not a known hosted runner",
        );
    }

    #[test]
    fn native_lanes_must_cover_every_target_and_test() {
        rejects(
            "release.yml",
            "          - runner: windows-11-arm\n            architecture: Arm64\n            target: aarch64-pc-windows-msvc\n",
            "",
            "not each required target once",
        );
        rejects(
            "ci.yml",
            " --jobs=1 //:test\n",
            " --jobs=1 //:build\n",
            "must test //:test",
        );
    }

    #[test]
    fn release_jobs_must_wait_for_the_gate() {
        rejects(
            "publish-go.yml",
            "          released: \"true\"\n",
            "",
            "omits \"released",
        );
        rejects(
            "release.yml",
            "        uses: ./.github/actions/check-release\n",
            "        uses: ./.github/actions/other\n",
            "must check the candidate",
        );
        rejects(
            "publish-go.yml",
            "    needs: publish\n",
            "",
            "does not need the gate job",
        );
        rejects(
            "publish-node.yml",
            "    needs:\n      - check\n      - check-platforms\n",
            "    needs:\n      - check\n",
            "must need check-platforms",
        );
    }

    #[test]
    fn the_release_candidate_action_keeps_its_checks() {
        let root = crate::workspace_root().unwrap();
        let action =
            std::fs::read_to_string(root.join(".github/actions/check-release/action.yml")).unwrap();
        super::validate_check_release(&action).unwrap();
        let weakened =
            action.replacen("        test \"${TRIGGER_REF}\" = refs/heads/main\n", "", 1);
        assert!(super::validate_check_release(&weakened).is_err());
    }

    #[test]
    fn release_jobs_check_the_candidate_before_any_code() {
        let check = "      - name: Require the candidate to be this run's commit on main\n";
        rejects(
            "publish-python.yml",
            check,
            "      - name: Check nothing\n        run: true\n      - name: Still a check\n",
            "must check, with no action, that the candidate is this run's commit",
        );
        rejects(
            "release-dry-run.yml",
            "          test \"${CANDIDATE}\" = \"${TRIGGER_COMMIT}\"\n",
            "\n",
            "must check, with no action",
        );
        // A step without a name before the check.
        rejects(
            "publish-go.yml",
            "    steps:\n      # Before any checkout",
            "    steps:\n      - uses: ./.github/actions/check-release\n      # Before any checkout",
            "must check, with no action",
        );
    }

    #[test]
    fn npm_publish_jobs_check_the_release_before_their_checkout() {
        let mut workflows = repository();
        let source = workflows.get_mut("publish-node.yml").unwrap();
        let recheck_start = source
            .find("      # The release checks of the check job again")
            .unwrap();
        let recheck_end = source[recheck_start..]
            .find("      - name: Download and check the dry run tarballs")
            .unwrap()
            + recheck_start;
        let recheck = source[recheck_start..recheck_end].to_owned();
        source.replace_range(recheck_start..recheck_end, "");
        let checkout = source
            .find("      # Only the dist-tag script of the candidate")
            .unwrap();
        let publish = source[checkout..]
            .find("      # npm trusted publishing")
            .unwrap()
            + checkout;
        source.insert_str(publish, &recheck);
        let error = validate_workflows(&workflows).unwrap_err();
        assert!(error.contains("before it checks out code"), "{error}");
    }

    #[test]
    fn credential_jobs_run_only_after_their_needs_passed() {
        rejects(
            "publish-node.yml",
            "needs.check.result == 'success' && needs.check-platforms.result == 'success' && !cancelled()",
            "needs.check.result == 'success' && !cancelled()",
            "must require needs.check-platforms.result == 'success'",
        );
        rejects(
            "publish-node.yml",
            "    if: needs.check.result == 'success' && !cancelled()\n",
            "    if: always()\n",
            "must not run after a failed job",
        );
        rejects(
            "publish-node.yml",
            "    if: needs.check.result == 'success' && !cancelled()\n",
            "    if: >-\n      !cancelled()\n",
            "must require needs.check.result == 'success'",
        );
    }

    #[test]
    fn release_versions_have_one_form() {
        rejects(
            "packages.yml",
            "(-(alpha|beta|rc)\\.[0-9]+)?$ ]]",
            "(-[0-9A-Za-z.-]+)?$ ]]",
            "must match the release version",
        );
    }

    #[test]
    fn the_stale_pins_issue_waits_for_a_passing_check() {
        rejects(
            "weekly.yml",
            "    needs: pinned-inputs\n",
            "    needs: pinned-inputs\n    if: ${{ !cancelled() }}\n",
            "must require needs.pinned-inputs.result == 'success'",
        );
    }

    #[test]
    fn boundary_checks_stay_in_their_jobs() {
        for (file, needle) in [
            (
                "publish.yml",
                "cmp \"${approved_crate}\" \"${current_crate}\"",
            ),
            ("publish-go.yml", "if grep -E \"refs/tags/(lib/"),
            (
                "publish-node.yml",
                "printf '%s@%s is published with integrity",
            ),
            ("release-dry-run.yml", "cmp \"${first}\" \"${second}\""),
            (
                "release-dry-run.yml",
                "cargo xtask release-artifact compare $first $second",
            ),
        ] {
            rejects(file, needle, "true", "must run the check");
        }
    }

    #[test]
    fn scripts_and_environments_must_use_forms_that_the_policy_reads() {
        let step = "        run: just security\n";
        for (script, expected) in [
            (
                "        run: >\n          echo ${{ github.head_ref }}\n",
                "pass the value through env:",
            ),
            (
                "        run: |+\n          echo ${{ github.head_ref }}\n",
                "pass the value through env:",
            ),
            (
                "        run: echo a\n          ${{ github.head_ref }}\n",
                "pass the value through env:",
            ),
            (
                "        run: \"just security\"\n",
                "plain value or a block scalar",
            ),
            (
                "        run: |2\n          just security\n",
                "plain value or a block scalar",
            ),
        ] {
            rejects("ci.yml", step, script, expected);
        }
        rejects(
            "publish-node.yml",
            "    timeout-minutes: 15\n    permissions:\n      actions: read",
            "    timeout-minutes: 15\n    environment:\n      name: release\n    permissions:\n      actions: read",
            "does not allow",
        );
        check_with(
            "publish-go.yml",
            "    environment: release\n",
            "    environment:\n      name: release\n",
        )
        .unwrap();
    }

    #[test]
    fn retried_downloads_write_to_a_file() {
        rejects(
            "publish-node.yml",
            "--connect-timeout 30 --output \"${archive}\" \\\n            \"https://nodejs.org/dist/v${NODE_VERSION}/node-v${NODE_VERSION}-linux-x64.tar.xz\"\n",
            "--connect-timeout 30 \\\n            \"https://nodejs.org/dist/v${NODE_VERSION}/node-v${NODE_VERSION}-linux-x64.tar.xz\" > \"${archive}\"\n",
            "must write to a file with --output",
        );
    }

    #[test]
    fn publish_jobs_keep_their_boundaries() {
        // The release check after the approval comes before the token.
        rejects(
            "publish-go.yml",
            "          release_json=\"$(gh api \"repos/${GITHUB_REPOSITORY}/releases/tags/v${EXPECTED_VERSION}\")\"\n          test \"$(jq -r '.draft' <<<\"${release_json}\")\" = false\n          ref_json",
            "          ref_json",
            "check the release again",
        );
        rejects(
            "publish-go.yml",
            "git -C \"${checkout}\" push --atomic origin \"${refs[@]}\"\n",
            "git -C \"${checkout}\" push --atomic origin \"${refs[@]}\" && echo pushed\n",
            "with nothing after it",
        );
        rejects(
            "packages.yml",
            "          gh auth setup-git\n",
            "          gh auth setup-git\n          cargo --version\n",
            "checks out no build code",
        );
        rejects(
            "publish-node.yml",
            "          sparse-checkout: release/node/dist_tag.sh\n          sparse-checkout-cone-mode: false\n",
            "",
            "must check out only release/node/dist_tag.sh",
        );
        rejects(
            "publish-node.yml",
            "            tags=\"$(bash release/node/dist_tag.sh",
            "            tags=\"$(bash other.sh",
            "must derive the dist-tag",
        );
        rejects(
            "publish-node.yml",
            "    runs-on: ubuntu-24.04\n    timeout-minutes: 20\n    environment: release",
            "    runs-on: ubuntu-24.04-arm\n    timeout-minutes: 20\n    environment: release",
            "must run on ubuntu-24.04",
        );
        rejects(
            "ci.yml",
            "        run: rustup toolchain install stable --profile minimal\n",
            "        run: gh release upload v1 file\n",
            "which only [] may run",
        );
    }

    #[test]
    fn downloaded_binding_packages_must_be_checked() {
        rejects(
            "publish-python.yml",
            "          (cd \"${packages}\" && sha256sum --check --strict SHA256SUMS)\n",
            "",
            "must check them",
        );
    }

    #[test]
    fn required_jobs_need_every_other_job() {
        rejects(
            "ci.yml",
            "      - native-windows\n    runs-on",
            "    runs-on",
            "not every other job",
        );
    }

    #[test]
    fn notice_checks_follow_the_locked_fetch() {
        rejects(
            "ci.yml",
            "          cargo fetch --locked\n          cargo xtask release-artifact notices --check\n",
            "          cargo xtask release-artifact notices --check\n",
            "cargo fetch --locked before",
        );
    }

    #[test]
    fn secret_scanning_skips_only_generated_data() {
        let config = "paths-ignore:\n  - \"testdata/detect-corpus/**\"\n  - \"crates/rustleaks-core/default/gitleaks.toml\"\n";
        super::validate_secret_scanning(config).unwrap();
        for path in ["testdata/**", "**", "crates/rustleaks-core/**"] {
            let config = format!("{config}  - \"{path}\"\n");
            assert!(super::validate_secret_scanning(&config).is_err(), "{path}");
        }
    }

    #[test]
    fn pull_requests_run_binding_packages_without_signing() {
        rejects(
            "bindings.yml",
            "    paths:\n",
            "    branches:\n",
            "only for the paths",
        );
        rejects(
            "bindings.yml",
            "        if: inputs.attest\n        id: attest\n",
            "        id: attest\n",
            "must sign only when inputs.attest is set",
        );
    }

    #[test]
    fn only_the_stale_pins_job_writes_issues() {
        rejects(
            "weekly.yml",
            "      issues: write\n",
            "      issues: write\n      pull-requests: write\n",
            "the policy allows [\"issues\"]",
        );
        rejects(
            "weekly.yml",
            "          TITLE: Stale pinned inputs\n        run: |\n",
            "          TITLE: Stale pinned inputs\n        run: |\n          cargo --version\n",
            "must run only the GitHub CLI",
        );
        rejects(
            "ci.yml",
            "        run: rustup toolchain install stable --profile minimal\n",
            "        run: gh issue create --title x\n",
            "which only",
        );
    }

    #[test]
    fn dependabot_and_repin_cover_every_lockfile() {
        let root = crate::workspace_root().unwrap();
        let config = std::fs::read_to_string(root.join(".github/dependabot.yml")).unwrap();
        super::validate_dependabot(&config).unwrap();
        let ungrouped = config.replacen("      rust-security-fixes:\n", "", 1);
        let error = super::validate_dependabot(&ungrouped).unwrap_err();
        assert!(error.contains("rust-security-fixes"), "{error}");
        let justfile = std::fs::read_to_string(root.join("justfile")).unwrap();
        super::validate_fuzz_repin(&justfile).unwrap();
        let fewer = justfile.replacen(
            "    cargo update --workspace --manifest-path crates/rustleaks-ffi/fuzz/Cargo.toml\n",
            "",
            1,
        );
        let error = super::validate_fuzz_repin(&fewer).unwrap_err();
        assert!(error.contains("rustleaks-ffi"), "{error}");
    }

    #[test]
    fn setup_downloads_are_checked_before_they_run() {
        let root = crate::workspace_root().unwrap();
        let setup = std::fs::read_to_string(root.join(".github/actions/setup/action.yml")).unwrap();
        super::validate_setup_action(&setup).unwrap();
        let moved = setup
            .replacen("        chmod +x \"${destination}\"\n", "", 1)
            .replacen(
                "        curl ",
                "        chmod +x \"${destination}\"\n        curl ",
                1,
            );
        assert!(super::validate_setup_action(&moved).is_err());
        let hash = setup
            .lines()
            .find(|line| line.trim_start().starts_with("sha256="))
            .unwrap();
        let unhashed = setup.replacen(&format!("{hash}\n"), "", 1);
        assert!(super::validate_setup_action(&unhashed).is_err());
    }
}
