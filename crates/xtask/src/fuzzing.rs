//! Private, bounded local fuzz evidence and reviewed corpus reuse.

mod corpus;
pub(crate) mod process;
pub(crate) mod profiles;

#[path = "../../rustleaks-core/tests/support/fuzz_profile.rs"]
#[allow(
    dead_code,
    reason = "shared harness policy also contains target-only helpers"
)]
mod fuzz_profile;
#[path = "../../rustleaks-sources/fuzz/support/source_frame.rs"]
#[allow(
    dead_code,
    reason = "frame decoders also serve the fuzz targets and ordinary proofs"
)]
mod source_frame;
#[cfg(test)]
mod tests;

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use serde_json::{Value, json};

use crate::tooling::private::{self, Bundle, Outcome};
use crate::tooling::{command_output, is_inside, sha256_bytes, sha256_file};
use profiles::{Deadline, Profile};

/// The one pinned nightly toolchain. It builds and runs the fuzz targets,
/// and Miri and the public API check use it too.
pub(crate) const FUZZ_TOOLCHAIN: &str = "nightly-2026-08-21";
/// The exact `cargo fuzz --version` output that the fuzz commands require.
pub(crate) const CARGO_FUZZ_VERSION: &str = "cargo-fuzz 0.13.2";

#[derive(Clone, Copy)]
pub(crate) struct Target {
    pub(crate) workspace: &'static str,
    pub(crate) name: &'static str,
    max_len: u64,
    features: &'static [&'static str],
}

/// Every fuzz target, in campaign order, with the crate whose `fuzz/`
/// workspace builds it.
pub(crate) const TARGETS: &[Target] = &[
    Target {
        workspace: "rustleaks-core",
        name: "go_regex",
        max_len: 4096,
        features: &["default"],
    },
    Target {
        workspace: "rustleaks-core",
        name: "config",
        max_len: 8192,
        features: &["default"],
    },
    Target {
        workspace: "rustleaks-core",
        name: "fragment_scan",
        max_len: 8192,
        features: &["default"],
    },
    Target {
        workspace: "rustleaks-core",
        name: "session",
        max_len: 16_384,
        features: &["default"],
    },
    Target {
        workspace: "rustleaks-sources",
        name: "archive",
        max_len: 8192,
        features: &["default", "archives", "fuzzing"],
    },
    Target {
        workspace: "rustleaks-sources",
        name: "reader_schedule",
        max_len: 4096,
        features: &["default", "archives", "fuzzing"],
    },
    Target {
        workspace: "rustleaks-sources",
        name: "git_patch",
        max_len: 16_384,
        features: &["default", "archives", "fuzzing"],
    },
    Target {
        workspace: "rustleaks-report",
        name: "template",
        max_len: 8192,
        features: &["default"],
    },
    Target {
        workspace: "rustleaks-ffi",
        name: "exports",
        max_len: 8192,
        features: &["default"],
    },
    Target {
        workspace: "rustleaks-ffi",
        name: "node_options",
        max_len: 4096,
        features: &["default"],
    },
    Target {
        workspace: "rustleaks-ffi",
        name: "node_pack",
        max_len: 8192,
        features: &["default"],
    },
];

/// The crates that own a standalone fuzz workspace, in [`TARGETS`] order.
pub(crate) fn workspaces() -> Vec<&'static str> {
    let mut workspaces = Vec::new();
    for target in TARGETS {
        if !workspaces.contains(&target.workspace) {
            workspaces.push(target.workspace);
        }
    }
    workspaces
}

impl Target {
    fn directory(self, root: &Path) -> PathBuf {
        root.join("crates").join(self.workspace).join("fuzz")
    }
}

#[derive(Clone, Copy)]
struct Limits {
    runs: u64,
    seconds: u64,
    seed: u64,
}

impl Limits {
    fn environment() -> Result<Self, String> {
        Ok(Self {
            runs: fuzz_campaign_bound("RUSTLEAKS_FUZZ_RUNS", 16, 1_000_000)?,
            seconds: fuzz_campaign_bound("RUSTLEAKS_FUZZ_MAX_TOTAL_TIME", 20, 600)?,
            seed: fuzz_campaign_bound("RUSTLEAKS_FUZZ_SEED", 1, u64::from(u32::MAX))?,
        })
    }

    fn from_record(record: &Value) -> Result<Self, String> {
        fn bounded(record: &Value, field: &str, maximum: u64) -> Result<u64, String> {
            record["limits"][field]
                .as_u64()
                .filter(|value| *value > 0 && *value <= maximum)
                .ok_or_else(|| format!("invalid saved {field} bound"))
        }
        if record["limits"]["timeout_seconds"] != 5
            || record["limits"]["rss_limit_mb"] != 2048
            || record["limits"]["log_bytes"] != process::LOG_LIMIT
        {
            return Err("saved fuzz resource policy is incompatible".into());
        }
        Ok(Self {
            runs: bounded(record, "runs", 1_000_000)?,
            seconds: bounded(record, "seconds", 600)?,
            seed: bounded(record, "seed", u64::from(u32::MAX))?,
        })
    }
}

/// Checks that every fuzz target compiles with its locked standalone
/// manifest, offline.
pub(crate) fn build_targets(root: &Path) -> Result<(), String> {
    let toolchain = format!("+{FUZZ_TOOLCHAIN}");
    crate::require_exact_tool_version(
        Command::new("cargo").args(["fuzz", "--version"]),
        CARGO_FUZZ_VERSION,
        "cargo-fuzz",
    )?;
    for workspace in workspaces() {
        let manifest = format!("crates/{workspace}/fuzz/Cargo.toml");
        command_output(Command::new("cargo").current_dir(root).args([
            toolchain.as_str(),
            "check",
            "--locked",
            "--offline",
            "--all-targets",
            "--manifest-path",
            manifest.as_str(),
        ]))?;
    }
    println!(
        "all {} fuzz targets compile with their locked standalone manifests",
        TARGETS.len()
    );
    Ok(())
}

/// The ordinary gate keeps its existing budgets and every target.
pub(crate) fn smoke(root: &Path) -> Result<(), String> {
    run(root, &["run".into()])
}

pub(crate) fn run(root: &Path, arguments: &[String]) -> Result<(), String> {
    run_bounded(root, arguments, Deadline::new(None))
}

pub(crate) fn run_bounded(
    root: &Path,
    arguments: &[String],
    outer: Deadline,
) -> Result<(), String> {
    private::supported()?;
    let request = Request::parse(arguments)?;
    let destination = request.output.clone().unwrap_or_else(std::env::temp_dir);
    if is_inside(&destination, root)? {
        return Err("fuzz: private output must be outside the source checkout".into());
    }
    let bundle = Bundle::new(request.output.as_deref()).map_err(|error| {
        format!(
            "fuzz: cannot create private output; destination must be new with an existing parent: {error}"
        )
    })?;
    let deadline = outer.intersect(Deadline::new(
        request.deadline.or(request.profile.map(|_| 7200)),
    ));
    let invocation = request.normalized(outer, deadline);
    let result = execute(root, &bundle, &request, deadline, &invocation);
    bundle.finish_named(result, "fuzz")
}

/// An operation of `fuzz`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Operation {
    /// Run campaigns.
    Run,
    /// Run a saved campaign again with its original corpus and options.
    Replay,
    /// Merge the corpus of a successful campaign into a new, smaller one.
    Minimize,
    /// Write a reviewed corpus that later runs can import with `--corpus`.
    Promote,
    /// Run one kept artifact once.
    Reproduce,
    /// Minimize one kept crashing artifact.
    Tmin,
}

impl Operation {
    /// Every operation, in usage order. The documentation command check
    /// reads this list.
    pub(crate) const ALL: [Self; 6] = [
        Self::Run,
        Self::Replay,
        Self::Minimize,
        Self::Promote,
        Self::Reproduce,
        Self::Tmin,
    ];

    /// The name on the command line and in the private records.
    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::Run => "run",
            Self::Replay => "replay",
            Self::Minimize => "minimize",
            Self::Promote => "promote",
            Self::Reproduce => "reproduce",
            Self::Tmin => "tmin",
        }
    }

    fn parse(name: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|operation| operation.name() == name)
    }
}

const FUZZ_USAGE: &str = concat!(
    "usage: fuzz run [--output NEW_PATH] [--corpus REVIEWED_PATH] ",
    "[--profile smoke|extended|deep] [--targets NAME,...] [--seconds N] [--runs N] ",
    "[--seed N] [--deadline-seconds N]",
    " | fuzz <replay|minimize> BUNDLE TARGET --output NEW_PATH",
    " | fuzz <reproduce|tmin> BUNDLE TARGET ARTIFACT_SHA256 --output NEW_PATH",
    " | fuzz promote BUNDLE TARGET --output NEW_PATH --reviewed-sha256 HASH",
);

struct Request {
    operation: Operation,
    source: Option<PathBuf>,
    target: Option<String>,
    artifact: Option<String>,
    output: Option<PathBuf>,
    reviewed: Option<PathBuf>,
    reviewed_hash: Option<String>,
    profile: Option<Profile>,
    selected: Option<Vec<String>>,
    seconds: Option<u64>,
    runs: Option<u64>,
    seed: Option<u64>,
    deadline: Option<u64>,
}

impl Request {
    fn parse(arguments: &[String]) -> Result<Self, String> {
        let usage = FUZZ_USAGE;
        let (operation, rest) = arguments.split_first().ok_or(usage)?;
        let operation = Operation::parse(operation).ok_or(usage)?;
        let mut request = Self {
            operation,
            source: None,
            target: None,
            artifact: None,
            output: None,
            reviewed: None,
            reviewed_hash: None,
            profile: None,
            selected: None,
            seconds: None,
            runs: None,
            seed: None,
            deadline: None,
        };
        let rest = match operation {
            Operation::Run => rest,
            Operation::Replay
            | Operation::Minimize
            | Operation::Promote
            | Operation::Reproduce
            | Operation::Tmin => {
                let [source, target, rest @ ..] = rest else {
                    return Err(usage.into());
                };
                request.source = Some(PathBuf::from(source));
                request.target = Some(target.clone());
                if matches!(operation, Operation::Reproduce | Operation::Tmin) {
                    let [artifact, rest @ ..] = rest else {
                        return Err(usage.into());
                    };
                    if !valid_hash(artifact) {
                        return Err(usage.into());
                    }
                    request.artifact = Some(artifact.clone());
                    rest
                } else {
                    rest
                }
            }
        };
        if rest.len() % 2 != 0 {
            return Err(usage.into());
        }
        for option in rest.chunks_exact(2) {
            match option[0].as_str() {
                "--profile" if operation == Operation::Run && request.profile.is_none() => {
                    request.profile = Some(Profile::parse(&option[1])?);
                }
                "--targets" if operation == Operation::Run && request.selected.is_none() => {
                    request.selected = Some(profiles::targets(&option[1])?);
                }
                "--seconds" if operation == Operation::Run && request.seconds.is_none() => {
                    request.seconds = Some(profiles::bounded(&option[1], 600, "seconds")?);
                }
                "--runs" if operation == Operation::Run && request.runs.is_none() => {
                    request.runs = Some(profiles::bounded(&option[1], 1_000_000, "runs")?);
                }
                "--seed" if operation == Operation::Run && request.seed.is_none() => {
                    request.seed =
                        Some(profiles::bounded(&option[1], u64::from(u32::MAX), "seed")?);
                }
                "--deadline-seconds" if request.deadline.is_none() => {
                    request.deadline =
                        Some(profiles::bounded(&option[1], 7200, "deadline-seconds")?);
                }
                "--output" if request.output.is_none() => {
                    request.output = Some(PathBuf::from(&option[1]));
                }
                "--corpus" if operation == Operation::Run && request.reviewed.is_none() => {
                    request.reviewed = Some(PathBuf::from(&option[1]));
                }
                "--reviewed-sha256"
                    if operation == Operation::Promote
                        && request.reviewed_hash.is_none()
                        && valid_hash(&option[1]) =>
                {
                    request.reviewed_hash = Some(option[1].clone());
                }
                _ => return Err(usage.into()),
            }
        }
        if operation != Operation::Run && request.output.is_none()
            || operation == Operation::Promote && request.reviewed_hash.is_none()
        {
            return Err(usage.into());
        }
        Ok(request)
    }
    fn normalized(&self, outer: Deadline, deadline: Deadline) -> Value {
        let run = self.operation == Operation::Run;
        let targets = if run {
            TARGETS
                .iter()
                .filter(|target| {
                    self.selected
                        .as_ref()
                        .is_none_or(|names| names.iter().any(|name| name == target.name))
                })
                .map(|target| target.name.to_owned())
                .collect::<Vec<_>>()
        } else {
            self.target.iter().cloned().collect()
        };
        let local_seconds = self.deadline.or(self.profile.map(|_| 7200));
        let profile = if run {
            self.profile.unwrap_or(Profile::Smoke).record()
        } else {
            Value::Null
        };
        let (profile_source, limit_source) = if !run {
            ("saved-target-manifest", "saved-target-manifest")
        } else if self.profile.is_some() {
            (
                "explicit-profile",
                "profile-defaults-and-explicit-overrides",
            )
        } else {
            (
                "legacy-smoke-default",
                "legacy-environment-and-explicit-overrides",
            )
        };
        let local_source = if self.deadline.is_some() {
            "explicit-option"
        } else if self.profile.is_some() {
            "profile-default"
        } else {
            "unbounded-legacy-default"
        };
        json!({
            "operation": self.operation.name(),
            "targets": targets,
            "profile": profile,
            "profile_source": profile_source,
            "limit_overrides": {"runs": self.runs, "seconds": self.seconds, "seed": self.seed},
            "limit_source": limit_source,
            "wrapper_deadline": {
                "requested_seconds": self.deadline,
                "local_seconds": local_seconds,
                "local_source": local_source,
                "inherited_at_start": outer.snapshot(),
                "effective_at_start": deadline.snapshot(),
                "replay_policy": "fresh invocation deadline; saved elapsed wall-clock budget is not reused",
            },
        })
    }

    fn limits(&self) -> Result<Limits, String> {
        let mut limits = if let Some(profile) = self.profile {
            Limits {
                runs: profile.runs(),
                seconds: profile.seconds(),
                seed: 1,
            }
        } else {
            Limits::environment()?
        };
        if let Some(runs) = self.runs {
            limits.runs = runs;
        }
        if let Some(seconds) = self.seconds {
            limits.seconds = seconds;
        }
        if let Some(seed) = self.seed {
            limits.seed = seed;
        }
        Ok(limits)
    }
}

fn valid_hash(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
}

fn execute(
    root: &Path,
    bundle: &Bundle,
    request: &Request,
    deadline: Deadline,
    invocation: &Value,
) -> Result<(), String> {
    private::json(
        &bundle.path.join("bundle.json"),
        &json!({
            "schema_version": 1, "id": bundle.id, "state": "preparing", "operation": request.operation.name(), "request": invocation,
        }),
    )?;
    let root = fs::canonicalize(root)
        .map_err(|error| format!("cannot resolve the source checkout: {error}"))?;
    let preparation = bundle.path.join("preparation");
    private::directory(&preparation)?;
    let identity = observe_identity(&root, &preparation, deadline)?;
    private::json(
        &bundle.path.join("bundle.json"),
        &json!({
            "schema_version": 1, "id": bundle.id, "state": "running",
            "operation": request.operation.name(), "identity": identity, "request": invocation,
        }),
    )?;
    if request.operation == Operation::Run {
        build(&root, &preparation, deadline)?;
        run_targets(&root, bundle, request, deadline, invocation, &identity)?;
    } else {
        from_saved(&root, bundle, request, deadline, &preparation, &identity)?;
    }
    let verification = bundle.path.join("verification");
    private::directory(&verification)?;
    if observe_identity(&root, &verification, deadline)? != identity {
        return Err("fuzz source or tool identity changed during the operation".into());
    }
    private::json(
        &bundle.path.join("bundle.json"),
        &json!({
            "schema_version": 1, "id": bundle.id, "state": "success", "operation": request.operation.name(), "identity": identity, "request": invocation,
        }),
    )
}

/// Runs an operation that starts from the saved campaign of one target:
/// replay, minimize, promote, reproduce or tmin.
fn from_saved(
    root: &Path,
    bundle: &Bundle,
    request: &Request,
    deadline: Deadline,
    preparation: &Path,
    identity: &Value,
) -> Result<(), String> {
    let original = *TARGETS
        .iter()
        .find(|target| Some(target.name) == request.target.as_deref())
        .ok_or("unknown fuzz target")?;
    let source = request.source.as_ref().ok_or("missing source bundle")?;
    let record = private::read_json(&source.join(original.name).join("manifest.json"))?;
    let profile = Profile::from_record(&record["profile"])?;
    let target = Target {
        max_len: profile.maximum_input(original.name)?,
        ..original
    };
    if record["schema_version"] != 1
        || record["target"] != target.name
        || record["identity"]["environment"] != *identity
        || record["limits"]["max_len"] != target.max_len
    {
        return Err("saved fuzz environment is stale or incompatible".into());
    }
    let limits = Limits::from_record(&record)?;
    if request.operation == Operation::Replay
        && !matches!(record["operation"].as_str(), Some("run" | "replay"))
    {
        return Err("campaign replay requires a run or replay bundle; use the recorded artifact for reproduce/tmin".into());
    }
    if request.operation == Operation::Promote {
        return corpus::promote(
            &source.join(target.name).join("final-corpus"),
            &bundle.path,
            &record,
            request
                .reviewed_hash
                .as_deref()
                .ok_or("missing review hash")?,
            target.max_len,
        );
    }
    build(root, preparation, deadline)?;
    Campaign {
        root,
        bundle,
        target,
        environment: identity,
        limits,
        reviewed: None,
        saved: Some((&source.join(target.name), &record)),
        request,
        profile,
        deadline,
    }
    .run()
}

fn run_targets(
    root: &Path,
    bundle: &Bundle,
    request: &Request,
    deadline: Deadline,
    invocation: &Value,
    identity: &Value,
) -> Result<(), String> {
    let limits = request.limits()?;
    let profile = request.profile.unwrap_or(Profile::Smoke);
    let reviewed_target = request
        .reviewed
        .as_ref()
        .map(|path| private::read_json(&path.join("review.json")))
        .transpose()?;
    if let Some(reviewed) = &reviewed_target
        && !TARGETS
            .iter()
            .any(|target| reviewed["target"] == target.name)
    {
        return Err("unknown reviewed corpus target".into());
    }
    let mut outcomes = Vec::new();
    let mut failed = false;
    for original in TARGETS {
        let selected = request
            .selected
            .as_ref()
            .is_none_or(|names| names.iter().any(|name| name == original.name));
        let skipped = if !selected {
            Some("not-selected")
        } else if deadline.expired() {
            Some("whole-run-deadline")
        } else if failed && request.profile.is_none() {
            Some("prior-target-failed")
        } else {
            None
        };
        if let Some(reason) = skipped {
            outcomes.push(json!({"target": original.name, "status": "skipped", "reason": reason, "requested": selected}));
            if selected {
                failed = true;
            }
        } else {
            let target = Target {
                max_len: profile.maximum_input(original.name)?,
                ..*original
            };
            let imported = request.reviewed.as_deref().filter(|_| {
                reviewed_target
                    .as_ref()
                    .is_some_and(|value| value["target"] == target.name)
            });
            let result = Campaign {
                root,
                bundle,
                target,
                environment: identity,
                limits,
                reviewed: imported,
                saved: None,
                request,
                profile,
                deadline,
            }
            .run();
            if let Err(error) = &result {
                failed = true;
                let path = bundle.path.join(format!("{}-failure.txt", target.name));
                let _ = private::write(&path, error.as_bytes());
            }
            outcomes.push(json!({"target": target.name, "status": if result.is_ok() { "pass" } else { "fail" }, "requested": true, "manifest": format!("{}/manifest.json", target.name)}));
        }
        private::json(
            &bundle.path.join("outcomes.json"),
            &json!({"schema_version": 1, "profile": profile.record(), "targets": outcomes, "request": invocation}),
        )?;
    }
    if failed {
        return Err("one or more requested fuzz targets failed or were skipped".into());
    }
    Ok(())
}

fn captured(
    root: &Path,
    directory: &Path,
    label: &str,
    program: &str,
    arguments: &[String],
    timeout: Duration,
    deadline: Deadline,
) -> Result<String, String> {
    let directory = directory.join(label);
    private::directory(&directory)?;
    let mut command = process::command(root, program, arguments);
    let (timeout, supervisor) = deadline.supervisor(timeout);
    private::json(
        &directory.join("command.json"),
        &json!({"program": program, "arguments": arguments, "supervisor":supervisor,
            "outcome": if timeout.is_zero() {"not-started-deadline"} else {"preparing"}}),
    )?;
    if timeout.is_zero() {
        return Err("whole-run deadline exhausted".into());
    }
    let outcome = process::run(&mut command, &directory, timeout, process::LOG_LIMIT)?;
    private::json(
        &directory.join("command.json"),
        &json!({"program": program, "arguments": arguments, "supervisor":supervisor, "outcome": outcome.name()}),
    )?;
    if outcome != Outcome::Success {
        return Err(format!("{label}: {}", outcome.name()));
    }
    fs::read_to_string(directory.join("stdout.log"))
        .map_err(|error| format!("cannot read the output of {label}: {error}"))
}

pub(crate) fn observe_identity(
    root: &Path,
    directory: &Path,
    deadline: Deadline,
) -> Result<Value, String> {
    let timeout = Duration::from_secs(30);
    let revision = captured(
        root,
        directory,
        "revision",
        "git",
        &["rev-parse".into(), "HEAD".into()],
        timeout,
        deadline,
    )?;
    let paths = captured(
        root,
        directory,
        "sources",
        "git",
        &[
            "ls-files".into(),
            "--cached".into(),
            "--others".into(),
            "--exclude-standard".into(),
            "-z".into(),
        ],
        timeout,
        deadline,
    )?;
    let sources = source_inventory(root, &paths)?;
    let rustc = captured(
        root,
        directory,
        "rustc",
        "rustc",
        &[format!("+{FUZZ_TOOLCHAIN}"), "-vV".into()],
        timeout,
        deadline,
    )?;
    let compiler_path = captured(
        root,
        directory,
        "compiler-path",
        "rustup",
        &[
            "which".into(),
            "--toolchain".into(),
            FUZZ_TOOLCHAIN.into(),
            "rustc".into(),
        ],
        timeout,
        deadline,
    )?;
    let cargo = captured(
        root,
        directory,
        "cargo",
        "cargo",
        &[format!("+{FUZZ_TOOLCHAIN}"), "-vV".into()],
        timeout,
        deadline,
    )?;
    let fuzz = captured(
        root,
        directory,
        "cargo-fuzz",
        "cargo",
        &["fuzz".into(), "--version".into()],
        timeout,
        deadline,
    )?;
    if fuzz.trim() != CARGO_FUZZ_VERSION {
        return Err("cargo-fuzz version drift".into());
    }
    let host = rustc
        .lines()
        .find_map(|line| line.strip_prefix("host: "))
        .ok_or("compiler host identity missing")?;
    let mut locks = BTreeMap::new();
    for path in [
        "Cargo.lock",
        "cargo-bazel-lock.json",
        "MODULE.bazel.lock",
        "crates/rustleaks-core/fuzz/Cargo.lock",
        "crates/rustleaks-sources/fuzz/Cargo.lock",
        "crates/rustleaks-report/fuzz/Cargo.lock",
        "crates/rustleaks-ffi/fuzz/Cargo.lock",
    ] {
        locks.insert(path, sha256_file(&root.join(path))?);
    }
    Ok(json!({
        "revision": revision.trim(), "source_tree_sha256": sha256_bytes(&serde_json::to_vec(&sources).map_err(|error| format!("cannot encode the source inventory: {error}"))?),
        "locks": locks, "rules_sha256": sha256_file(&root.join("crates/rustleaks-core/default/gitleaks.toml"))?,
        "rustc": rustc, "rustc_binary_sha256": sha256_file(Path::new(compiler_path.trim()))?,
        "cargo": cargo, "cargo_fuzz": fuzz.trim(), "toolchain": FUZZ_TOOLCHAIN,
        "host": host, "sanitizer": "address", "trace_compares": false,
        "environment_policy": "clear except PATH HOME CARGO_HOME RUSTUP_HOME TMPDIR; offline Cargo; LC_ALL=C; umask=077",
    }))
}

fn source_inventory<'a>(root: &Path, paths: &'a str) -> Result<BTreeMap<&'a str, Value>, String> {
    let mut sources = BTreeMap::new();
    for path in paths.split('\0').filter(|path| !path.is_empty()) {
        let path_object = Path::new(path);
        if path_object.is_absolute()
            || path_object
                .components()
                .any(|part| matches!(part, std::path::Component::ParentDir))
        {
            return Err("invalid source inventory path".into());
        }
        let absolute = root.join(path_object);
        let metadata = fs::symlink_metadata(&absolute)
            .map_err(|error| format!("cannot inspect a source file: {error}"))?;
        let hash = if metadata.file_type().is_symlink() {
            sha256_bytes(
                fs::read_link(&absolute)
                    .map_err(|error| format!("cannot read a source link: {error}"))?
                    .as_os_str()
                    .as_encoded_bytes(),
            )
        } else if metadata.is_file() {
            sha256_file(&absolute)?
        } else {
            return Err("non-file in fuzz source inventory".into());
        };
        #[cfg(unix)]
        let mode = {
            use std::os::unix::fs::PermissionsExt as _;
            metadata.permissions().mode() & 0o777
        };
        #[cfg(not(unix))]
        let mode = 0;
        sources.insert(
            path,
            json!({"sha256": hash, "mode": mode, "symlink": metadata.file_type().is_symlink()}),
        );
    }
    Ok(sources)
}

fn build(root: &Path, directory: &Path, deadline: Deadline) -> Result<(), String> {
    for workspace in workspaces() {
        captured(
            root,
            directory,
            &format!("check-{workspace}"),
            "cargo",
            &[
                format!("+{FUZZ_TOOLCHAIN}"),
                "check".into(),
                "--locked".into(),
                "--offline".into(),
                "--all-targets".into(),
                "--manifest-path".into(),
                format!("crates/{workspace}/fuzz/Cargo.toml"),
            ],
            Duration::from_mins(10),
            deadline,
        )?;
    }
    Ok(())
}

fn seed(
    root: &Path,
    directory: &Path,
    target: Target,
    profile: Profile,
    deadline: Deadline,
) -> Result<PathBuf, String> {
    let generated = directory.join("generated");
    private::directory(&generated)?;
    let corpus = generated.join("corpus");
    match target.name {
        "go_regex" | "archive" => {
            let executable = std::env::current_exe()
                .map_err(|error| format!("cannot locate the xtask executable: {error}"))?;
            let executable = executable.to_str().ok_or("non-UTF-8 xtask path")?;
            let arguments = if target.name == "go_regex" {
                vec![
                    "generate".into(),
                    "regex-fuzz-seeds".into(),
                    root.join("testdata/regex-corpus/requests-v1.jsonl")
                        .to_string_lossy()
                        .into_owned(),
                    corpus.to_string_lossy().into_owned(),
                ]
            } else {
                vec![
                    "generate".into(),
                    "archive-fuzz-seeds".into(),
                    generated.to_string_lossy().into_owned(),
                ]
            };
            // The generator's own output files inherit umask 077 from the
            // wrapper, including retained provenance and license files.
            captured(
                root,
                directory,
                "seed-generation",
                executable,
                &arguments,
                Duration::from_mins(1),
                deadline,
            )?;
        }
        _ => {
            private::directory(&corpus)?;
            corpus::copy(
                &target.directory(root).join("seeds").join(target.name),
                &corpus,
                target.max_len,
            )?;
        }
    }
    for (name, input) in source_frame::seeds(target.name) {
        if input.len() as u64 > target.max_len {
            return Err("source frame seed exceeds the target input bound".into());
        }
        private::write(&corpus.join(name), &input)?;
    }
    if profile == Profile::Deep {
        let input = fuzz_profile::deep_seed(target.name).ok_or("missing structured deep seed")?;
        if input.len() as u64
            <= TARGETS
                .iter()
                .find(|original| original.name == target.name)
                .ok_or("unknown target")?
                .max_len
            || input.len() as u64 > target.max_len
        {
            return Err("deep seed does not cross the smoke input bound".into());
        }
        private::write(&corpus.join("structured-deep-input"), &input)?;
    }
    Ok(corpus)
}

/// One campaign of one target, in the folder of the target in the bundle.
/// Each stage writes the target manifest again, so that it keeps the
/// failure of any stage.
struct Campaign<'a> {
    root: &'a Path,
    bundle: &'a Bundle,
    target: Target,
    /// The identity that [`observe_identity`] recorded.
    environment: &'a Value,
    limits: Limits,
    /// A reviewed corpus that a `run` imports.
    reviewed: Option<&'a Path>,
    /// The target folder and manifest of the saved campaign that the other
    /// operations start from.
    saved: Option<(&'a Path, &'a Value)>,
    request: &'a Request,
    profile: Profile,
    deadline: Deadline,
}

impl Campaign<'_> {
    fn run(&self) -> Result<(), String> {
        let directory = self.directory();
        private::directory(&directory)?;
        private::json(
            &directory.join("manifest.json"),
            &json!({
                "schema_version": 1, "target": self.target.name, "operation": self.request.operation.name(),
                "environment": self.environment, "outcome": "preparing",
                "limits": {"runs": self.limits.runs, "seconds": self.limits.seconds, "seed": self.limits.seed},
            }),
        )?;
        let (seeds, identity) = self.seeded_identity()?;
        let initial_inventory = self.initial_corpus(&seeds, &identity)?;
        let inputs = self.inputs()?;
        let arguments = arguments(
            self.root,
            self.target,
            &directory,
            &inputs,
            self.limits,
            self.request.operation,
            self.host()?,
        );
        let mut record = self.running_record(&identity, &arguments, &initial_inventory)?;
        let outcome = self.fuzz(&mut record, &arguments)?;
        self.record_results(&mut record, outcome)?;
        self.result(&record, outcome)
    }

    fn directory(&self) -> PathBuf {
        self.bundle.path.join(self.target.name)
    }

    fn dictionary(&self) -> PathBuf {
        self.target
            .directory(self.root)
            .join("dictionaries")
            .join(format!("{}.dict", self.target.name))
    }

    fn binary_root(&self) -> PathBuf {
        self.root.join("target/private-fuzz-build")
    }

    fn host(&self) -> Result<&str, String> {
        self.environment["host"]
            .as_str()
            .ok_or_else(|| "missing fuzz host".to_owned())
    }

    /// Writes the seeds and returns them with the target identity, which a
    /// saved campaign must match.
    fn seeded_identity(&self) -> Result<(PathBuf, Value), String> {
        let target = self.target;
        let seeds = seed(
            self.root,
            &self.directory(),
            target,
            self.profile,
            self.deadline,
        )?;
        let identity = json!({"environment": self.environment, "target": target.name, "features": target.features,
            "manifest_sha256": sha256_file(&target.directory(self.root).join("Cargo.toml"))?,
            "dictionary_sha256": sha256_file(&self.dictionary())?, "seeds": corpus::inventory(&seeds, target.max_len)?, "max_len": target.max_len,
            "profile": self.profile.record()});
        if let Some((_, record)) = self.saved
            && record["identity"] != identity
        {
            return Err("saved fuzz target provenance is stale or incompatible".into());
        }
        Ok((seeds, identity))
    }

    /// Fills the initial corpus from the saved campaign, or from the seeds
    /// and the reviewed corpus, copies it to the working corpus unless the
    /// operation minimizes it, copies the dictionary, and returns the
    /// inventory of the initial corpus.
    fn initial_corpus(&self, seeds: &Path, identity: &Value) -> Result<Value, String> {
        let directory = self.directory();
        let max_len = self.target.max_len;
        let initial = directory.join("initial-corpus");
        let working = directory.join("corpus");
        for path in [&initial, &working, &directory.join("artifacts")] {
            private::directory(path)?;
        }
        if let Some((source, record)) = self.saved {
            let (name, inventory) = if self.request.operation == Operation::Minimize {
                if record["outcome"] != "success" {
                    return Err("corpus minimization requires a successful campaign".into());
                }
                ("final-corpus", &record["final_corpus"])
            } else {
                ("initial-corpus", &record["initial_corpus"])
            };
            corpus::verify(&source.join(name), inventory, max_len)?;
            corpus::copy(&source.join(name), &initial, max_len)?;
        } else {
            corpus::copy(seeds, &initial, max_len)?;
            if let Some(reviewed) = self.reviewed {
                corpus::import(reviewed, &initial, identity, self.target.name, max_len)?;
            }
        }
        let initial_inventory = corpus::inventory(&initial, max_len)?;
        if self.request.operation != Operation::Minimize {
            corpus::copy(&initial, &working, max_len)?;
        }
        private::write(
            &directory.join("dictionary.dict"),
            &fs::read(self.dictionary())
                .map_err(|error| format!("cannot read the fuzz dictionary: {error}"))?,
        )?;
        Ok(initial_inventory)
    }

    /// The inputs of libFuzzer: the working corpus, with the initial corpus
    /// to minimize it, or the saved artifact to reproduce or minimize.
    fn inputs(&self) -> Result<Vec<PathBuf>, String> {
        let directory = self.directory();
        let Some(hash) = &self.request.artifact else {
            let mut inputs = vec![directory.join("corpus")];
            if self.request.operation == Operation::Minimize {
                inputs.push(directory.join("initial-corpus"));
            }
            return Ok(inputs);
        };
        let (source, record) = self.saved.ok_or("missing artifact source")?;
        let files = record["artifacts"]["files"]
            .as_object()
            .ok_or("missing artifact inventory")?;
        let (name, _) = files
            .iter()
            .find(|(_, value)| value["sha256"] == hash.as_str())
            .ok_or("artifact hash not found")?;
        corpus::verify(
            &source.join("artifacts"),
            &record["artifacts"],
            self.target.max_len,
        )?;
        let input = directory.join("reproducer");
        private::write(
            &input,
            &fs::read(source.join("artifacts").join(name))
                .map_err(|error| format!("cannot read the saved artifact: {error}"))?,
        )?;
        Ok(vec![input])
    }

    /// Writes and returns the manifest of the campaign before it runs, with
    /// the cache key of its identity, initial corpus and limits.
    fn running_record(
        &self,
        identity: &Value,
        arguments: &[String],
        initial_inventory: &Value,
    ) -> Result<Value, String> {
        let (target, limits) = (self.target, self.limits);
        let mut record = json!({"schema_version": 1, "target": target.name, "operation": self.request.operation.name(), "profile": self.profile.record(),
            "identity": identity, "limits": {"runs": limits.runs, "seconds": limits.seconds, "seed": limits.seed,
                "timeout_seconds": 5, "rss_limit_mb": 2048, "max_len": target.max_len, "log_bytes": process::LOG_LIMIT},
            "program": "cargo", "arguments": arguments, "initial_corpus": initial_inventory,
            "outcome": "running", "source_artifact_sha256": self.request.artifact,
        });
        record["cache_key_sha256"] = json!(sha256_bytes(&serde_json::to_vec(&json!({
            "identity": record["identity"], "initial_corpus": record["initial_corpus"], "limits": record["limits"],
        })).map_err(|error| format!("cannot encode the cache key: {error}"))?));
        private::json(&self.directory().join("manifest.json"), &record)?;
        Ok(record)
    }

    /// Runs cargo fuzz with `arguments` within the deadline while a monitor
    /// keeps the corpus and the artifacts in bounds, and records how it
    /// ended.
    fn fuzz(&self, record: &mut Value, arguments: &[String]) -> Result<Outcome, String> {
        let directory = self.directory();
        let logs = directory.join("logs");
        private::directory(&logs)?;
        let mut command = process::command(self.root, "cargo", arguments);
        command.env("CARGO_TARGET_DIR", self.binary_root());
        command.env("RUSTLEAKS_FUZZ_PROFILE", self.profile.name());
        let (timeout, supervisor) = self
            .deadline
            .supervisor(Duration::from_secs(self.limits.seconds + 120));
        record["supervisor"] = supervisor;
        if timeout.is_zero() {
            record["outcome"] = json!("not-started-deadline");
        }
        private::json(&directory.join("manifest.json"), record)?;
        if timeout.is_zero() {
            return Err("whole-run deadline exhausted".into());
        }
        let working = directory.join("corpus");
        let artifacts = directory.join("artifacts");
        let max_len = self.target.max_len;
        let outcome =
            process::run_monitored(&mut command, &logs, timeout, process::LOG_LIMIT, || {
                let result = corpus::check_bounds(&working, max_len)
                    .and_then(|()| corpus::check_bounds(&artifacts, max_len));
                if let Err(error) = &result
                    && !directory.join("monitor-failure.txt").exists()
                {
                    private::write(&directory.join("monitor-failure.txt"), error.as_bytes())?;
                }
                result
            })?;
        record["outcome"] = json!(outcome.name());
        if directory.join("monitor-failure.txt").is_file() {
            record["monitor_failure_sha256"] =
                json!(sha256_file(&directory.join("monitor-failure.txt"))?);
        }
        // Persist termination first. A malformed/oversized artifact must not hide
        // the original failure or cause the bundle to be discarded.
        private::json(&directory.join("manifest.json"), record)?;
        Ok(outcome)
    }

    /// Records the artifacts, the final corpus, the logs, the feedback, the
    /// classification and the compiled binary, and prints the summary.
    fn record_results(&self, record: &mut Value, outcome: Outcome) -> Result<(), String> {
        let directory = self.directory();
        let max_len = self.target.max_len;
        let logs = directory.join("logs");
        record["artifacts"] = corpus::inventory(&directory.join("artifacts"), max_len)?;
        let final_corpus = directory.join("final-corpus");
        private::directory(&final_corpus)?;
        record["final_corpus"] = corpus::copy(&directory.join("corpus"), &final_corpus, max_len)?;
        record["stdout_sha256"] = json!(sha256_file(&logs.join("stdout.log"))?);
        record["stderr_sha256"] = json!(sha256_file(&logs.join("stderr.log"))?);
        record["feedback"] = feedback(&String::from_utf8_lossy(
            &fs::read(logs.join("stderr.log"))
                .map_err(|error| format!("cannot read the fuzz log: {error}"))?,
        ));
        record["classification"] = json!(classify(outcome, &record["artifacts"]));
        let binary = self
            .binary_root()
            .join(self.host()?)
            .join("release")
            .join(self.target.name);
        record["binary_sha256"] = if binary.is_file() {
            json!(sha256_file(&binary)?)
        } else {
            Value::Null
        };
        record["cargo_target_dir"] = json!(self.binary_root());
        if let Some((_, previous)) = self.saved
            && !previous["binary_sha256"].is_null()
        {
            record["binary_matches_source_bundle"] =
                json!(record["binary_sha256"] == previous["binary_sha256"]);
        }
        private::json(&directory.join("manifest.json"), record)?;
        println!(
            "fuzz: target {}; {}; corpus files {}; artifacts {}; bundle {}",
            self.target.name,
            outcome.name(),
            record["final_corpus"]["files"]
                .as_object()
                .map_or(0, serde_json::Map::len),
            record["artifacts"]["files"]
                .as_object()
                .map_or(0, serde_json::Map::len),
            self.bundle.id
        );
        Ok(())
    }

    /// A campaign passes when libFuzzer succeeded, the compiled binary is
    /// known, and a replay ran the saved binary.
    fn result(&self, record: &Value, outcome: Outcome) -> Result<(), String> {
        if outcome != Outcome::Success {
            return Err(format!("target {}: {}", self.target.name, outcome.name()));
        }
        if record["binary_sha256"].is_null() {
            return Err("successful fuzz run omitted its compiled binary identity".into());
        }
        if record["binary_matches_source_bundle"] == false {
            return Err(
                "replayed fuzz binary differs from the saved binary; reproduction is not exact"
                    .into(),
            );
        }
        Ok(())
    }
}

fn arguments(
    root: &Path,
    target: Target,
    directory: &Path,
    inputs: &[PathBuf],
    limits: Limits,
    operation: Operation,
    host: &str,
) -> Vec<String> {
    let mut arguments = vec![
        format!("+{FUZZ_TOOLCHAIN}"),
        "fuzz".into(),
        "run".into(),
        "--fuzz-dir".into(),
        target.directory(root).to_string_lossy().into_owned(),
        "--no-trace-compares".into(),
        "--sanitizer".into(),
        "address".into(),
        "--target".into(),
        host.into(),
        "--target-dir".into(),
        root.join("target/private-fuzz-build")
            .to_string_lossy()
            .into_owned(),
        target.name.into(),
    ];
    arguments.extend(
        inputs
            .iter()
            .map(|path| path.to_string_lossy().into_owned()),
    );
    arguments.extend([
        "--".into(),
        format!(
            "-runs={}",
            if operation == Operation::Reproduce {
                1
            } else {
                limits.runs
            }
        ),
        format!("-max_total_time={}", limits.seconds),
        "-timeout=5".into(),
        "-rss_limit_mb=2048".into(),
        format!("-seed={}", limits.seed),
        format!("-dict={}", directory.join("dictionary.dict").display()),
        format!(
            "-artifact_prefix={}/",
            directory.join("artifacts").display()
        ),
    ]);
    // libFuzzer's crash minimizer sets its input limit from the validated
    // reproducer and asserts that -max_len has not already initialized it.
    if operation != Operation::Tmin {
        arguments.push(format!("-max_len={}", target.max_len));
    }
    if operation == Operation::Minimize {
        arguments.push("-merge=1".into());
        arguments.push(format!(
            "-merge_control_file={}",
            directory.join("merge-control").display()
        ));
    }
    if operation == Operation::Tmin {
        arguments.push("-minimize_crash=1".into());
        arguments.push(format!(
            "-exact_artifact_path={}",
            directory.join("artifacts/minimized-input").display()
        ));
    }
    arguments
}

/// Parse numeric libFuzzer feedback only; never copy diagnostic lines publicly.
fn feedback(stderr: &str) -> Value {
    let mut coverage = None;
    let mut features = None;
    let mut executions = None;
    for line in stderr.lines().filter(|line| line.starts_with('#')) {
        let mut words = line.split_whitespace();
        if let Some(value) = words
            .next()
            .and_then(|word| word.strip_prefix('#'))
            .and_then(|word| word.parse::<u64>().ok())
        {
            executions = Some(value);
        }
        while let Some(word) = words.next() {
            if word == "cov:" {
                coverage = words
                    .next()
                    .and_then(|word| word.parse::<u64>().ok())
                    .or(coverage);
            } else if word == "ft:" {
                features = words
                    .next()
                    .and_then(|word| word.parse::<u64>().ok())
                    .or(features);
            }
        }
    }
    json!({"scope": "libfuzzer-instrumented-feedback-not-source-coverage", "covered_edges": coverage, "features": features, "executions": executions})
}
fn classify(outcome: Outcome, artifacts: &Value) -> &'static str {
    if outcome == Outcome::Timeout {
        return "runner-timeout";
    }
    if let Some(files) = artifacts["files"].as_object() {
        if files.keys().any(|name| name.starts_with("oom-")) {
            return "out-of-memory";
        }
        if files.keys().any(|name| name.starts_with("timeout-")) {
            return "input-timeout";
        }
        if files
            .keys()
            .any(|name| name.starts_with("crash-") || name.starts_with("leak-"))
        {
            return "crash-or-sanitizer";
        }
    }
    outcome.name()
}

fn fuzz_campaign_bound(name: &str, default: u64, maximum: u64) -> Result<u64, String> {
    let Some(value) = std::env::var_os(name) else {
        return Ok(default);
    };
    let value = value
        .to_str()
        .ok_or_else(|| format!("{name} is not UTF-8"))?
        .parse::<u64>()
        .map_err(|error| format!("{name} is not an unsigned integer: {error}"))?;
    if value == 0 || value > maximum {
        return Err(format!("{name} must be between 1 and {maximum}"));
    }
    Ok(value)
}
