//! Optional serial local review. It does not change release qualification.

mod coverage;
mod evidence;
#[cfg(test)]
mod tests;

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde_json::{Value, json};

use crate::fuzzing::profiles::{self, Deadline, Profile};
use crate::fuzzing::{self, process};
use crate::tooling::{is_inside, private, sha256_file};

const STRESS: &[(&str, &str)] = &[
    ("core", "//crates/rustleaks-core:security_stress_test"),
    ("sources", "//crates/rustleaks-sources:security_stress_test"),
    ("report", "//crates/rustleaks-report:security_stress_test"),
];
const MIRI: &[(&str, &str, &str)] = &[
    (
        "decoder",
        "rustleaks-core",
        "decoder::tests::maps_nested_segments_to_the_original_candidate",
    ),
    (
        "session",
        "rustleaks-core",
        "session::tests::canonical_order_observes_raw_and_nested_state_without_deduplicating",
    ),
];

/// Whether the deep run collects source coverage of the fuzz corpora.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Coverage {
    /// Collect it when the tools are present, and skip it otherwise.
    Auto,
    /// Do not collect it.
    Off,
    /// Collect it, and fail when it cannot be collected.
    Required,
}

impl Coverage {
    fn parse(value: &str) -> Option<Self> {
        match value {
            "auto" => Some(Self::Auto),
            "off" => Some(Self::Off),
            "required" => Some(Self::Required),
            _ => None,
        }
    }
}

const UNKNOWN_OPTION: &str = concat!(
    "unknown security-deep option; expected --output, --profile, --targets, ",
    "--seconds, --seed, --deadline-seconds, --coverage or --baseline",
);

struct Request {
    output: Option<PathBuf>,
    profile: Profile,
    targets: Vec<String>,
    seconds: Option<u64>,
    seed: u64,
    deadline_seconds: u64,
    coverage: Coverage,
    baseline: Option<PathBuf>,
}

impl Request {
    fn parse(arguments: &[String]) -> Result<Self, String> {
        let mut request = Self {
            output: None,
            profile: Profile::Deep,
            targets: fuzzing::TARGETS
                .iter()
                .map(|target| target.name.into())
                .collect(),
            seconds: None,
            seed: 1,
            deadline_seconds: 7200,
            coverage: Coverage::Auto,
            baseline: None,
        };
        if !arguments.len().is_multiple_of(2) {
            return Err("security-deep options require values".into());
        }
        let mut seen = std::collections::BTreeSet::new();
        for pair in arguments.chunks_exact(2) {
            if !seen.insert(&pair[0]) {
                return Err("duplicate security-deep option".into());
            }
            let value = &pair[1];
            match pair[0].as_str() {
                "--output" => request.output = Some(PathBuf::from(value)),
                "--profile" => request.profile = Profile::parse(value)?,
                "--targets" => request.targets = profiles::targets(value)?,
                "--seconds" => request.seconds = Some(profiles::bounded(value, 600, "seconds")?),
                "--seed" => request.seed = profiles::bounded(value, u64::from(u32::MAX), "seed")?,
                "--deadline-seconds" => {
                    request.deadline_seconds = profiles::bounded(value, 7200, "deadline-seconds")?;
                }
                "--coverage" => {
                    request.coverage = Coverage::parse(value)
                        .ok_or("security-deep --coverage must be auto, off or required")?;
                }
                "--baseline" => request.baseline = Some(PathBuf::from(value)),
                _ => return Err(UNKNOWN_OPTION.into()),
            }
        }
        Ok(request)
    }
}

pub(crate) fn run(root: &Path, arguments: &[String]) -> Result<(), String> {
    private::supported()?;
    let request = Request::parse(arguments)?;
    let deadline = Deadline::new(Some(request.deadline_seconds));
    let destination = request.output.clone().unwrap_or_else(std::env::temp_dir);
    if is_inside(&destination, root)? {
        return Err("security-deep: private output must be outside the source checkout".into());
    }
    let bundle = private::Bundle::new(request.output.as_deref())
        .map_err(|error| {
            format!(
                "security-deep: output must be a new private directory with an existing parent: {error}"
            )
        })?
        .retaining_success();
    let result = execute(root, &bundle, &request, deadline);
    bundle.finish_named(result, "security-deep")
}

struct Step {
    status: &'static str,
    reason: Option<&'static str>,
    data: Value,
}
impl Step {
    fn pass(data: Value) -> Self {
        Self {
            status: "pass",
            reason: None,
            data,
        }
    }
    fn fail(reason: &'static str, data: Value) -> Self {
        Self {
            status: "fail",
            reason: Some(reason),
            data,
        }
    }
    fn skipped(reason: &'static str) -> Self {
        Self {
            status: "skipped",
            reason: Some(reason),
            data: Value::Null,
        }
    }
}

struct Run<'a> {
    root: &'a Path,
    bundle: &'a private::Bundle,
    deadline: Deadline,
    started: Instant,
    report: Value,
}

impl Run<'_> {
    fn save(&self) -> Result<(), String> {
        private::json(&self.bundle.path.join("report.json"), &self.report)
    }

    fn stage(
        &mut self,
        name: &str,
        required: bool,
        action: impl FnOnce(&Path, &Path, Deadline) -> Result<Step, String>,
    ) -> Result<bool, String> {
        let directory = self.bundle.path.join(name);
        private::directory(&directory)?;
        let started = Instant::now();
        let step = if self.deadline.expired() {
            Step::skipped("whole-run-deadline")
        } else {
            match action(self.root, &directory, self.deadline) {
                Ok(step) => step,
                Err(error) => {
                    private::write(&directory.join("failure.txt"), error.as_bytes())?;
                    Step::fail("stage-error-see-private-log", Value::Null)
                }
            }
        };
        let passed = step.status == "pass";
        self.report["stages"]
            .as_array_mut()
            .ok_or("invalid report stage list")?
            .push(json!({
                "name": name,
                "required": required,
                "status": step.status,
                "reason": step.reason,
                "elapsed_ms": started.elapsed().as_millis(),
                "evidence": step.data,
            }));
        self.save()?;
        println!(
            "security-deep: stage {name}; {}; bundle {}",
            step.status, self.bundle.id
        );
        Ok(passed)
    }
}

const MEMORY_SCOPE: &str = concat!(
    "fuzz children retain 2048 MiB RSS limit; trusted builds, security tools and Miri ",
    "have time/output limits, not a whole-pass RSS quota",
);

/// Runs the stages in order. Each stage records its outcome in the report,
/// also when an earlier stage failed or the deadline passed.
fn execute(
    root: &Path,
    bundle: &private::Bundle,
    request: &Request,
    deadline: Deadline,
) -> Result<(), String> {
    let root = fs::canonicalize(root)
        .map_err(|error| format!("cannot resolve the source checkout: {error}"))?;
    private::json(
        &bundle.path.join("bundle.json"),
        &json!({
            "schema_version": 1,
            "id": bundle.id,
            "state": "running",
            "operation": "security-deep",
        }),
    )?;
    let mut run = Run {
        root: &root,
        bundle,
        deadline,
        started: Instant::now(),
        report: initial_report(request),
    };
    run.save()?;
    let mut identity = Value::Null;
    let observed = run.stage("identity", true, |root, directory, deadline| {
        identity = fuzzing::observe_identity(root, directory, deadline)?;
        Ok(Step::pass(identity.clone()))
    })?;
    let executable = std::env::current_exe().map_err(|error| error.to_string())?;
    let executable = executable.to_str().ok_or("non-UTF-8 xtask executable")?;
    run.stage("security-policy", true, |root, directory, deadline| {
        if !observed {
            return Ok(Step::skipped("identity-unavailable"));
        }
        security_policy(root, directory, deadline, executable)
    })?;
    run.stage("dependency-evidence", true, |root, directory, deadline| {
        if !observed {
            return Ok(Step::skipped("identity-unavailable"));
        }
        dependency_evidence(root, directory, deadline, &identity, request, bundle)
    })?;
    let stress_build = run.stage("stress-build", true, |root, directory, deadline| {
        if !observed {
            return Ok(Step::skipped("identity-unavailable"));
        }
        build_stress_tests(root, directory, deadline)
    })?;
    for (name, label) in STRESS {
        run.stage(
            &format!("stress-{name}"),
            true,
            |root, directory, deadline| {
                if !stress_build {
                    return Ok(Step::skipped("stress-build-unavailable"));
                }
                stress(root, directory, deadline, name, label)
            },
        )?;
    }
    for (name, package, case) in MIRI {
        run.stage(
            &format!("miri-{name}"),
            true,
            |root, directory, deadline| {
                if !observed {
                    return Ok(Step::skipped("identity-unavailable"));
                }
                miri(root, directory, deadline, package, case)
            },
        )?;
    }
    for target in fuzzing::TARGETS.iter().map(|target| target.name) {
        fuzz_stages(&mut run, request, &identity, observed, target)?;
    }
    run.stage(
        "identity-verification",
        true,
        |root, directory, deadline| {
            if !observed {
                return Ok(Step::skipped("identity-unavailable"));
            }
            let after = fuzzing::observe_identity(root, directory, deadline)?;
            if after != identity {
                return Err("source or tool identity changed during the deep run".into());
            }
            Ok(Step::pass(json!({"unchanged":true})))
        },
    )?;
    finish(run, identity)
}

/// The report before the first stage.
fn initial_report(request: &Request) -> Value {
    json!({
        "schema_version": 1,
        "operation": "security-deep",
        "profile": request.profile.record(),
        "requested_targets": request.targets,
        "campaign_seconds": request.seconds.unwrap_or(request.profile.seconds()),
        "seed": request.seed,
        "whole_run_deadline_seconds": request.deadline_seconds,
        "release_qualification_changed": false,
        "stages": [],
        "complete": false,
        "cleanup_grace_seconds": 5,
        "memory_scope": MEMORY_SCOPE,
    })
}

/// Runs the repository security check with this xtask.
fn security_policy(
    root: &Path,
    directory: &Path,
    deadline: Deadline,
    executable: &str,
) -> Result<Step, String> {
    let result = command(
        root,
        directory,
        "policy",
        executable,
        &["security-check".into()],
        deadline,
        1800,
        &[],
    )?;
    if result != private::Outcome::Success {
        return Ok(Step::fail(
            "policy-command-failed",
            json!({"outcome":result.name()}),
        ));
    }
    Ok(Step::pass(
        json!({"outcome":"success","scope":"unchanged repository security-check"}),
    ))
}

/// Writes the dependency snapshot and its change from the baseline into the
/// bundle.
fn dependency_evidence(
    root: &Path,
    directory: &Path,
    deadline: Deadline,
    identity: &Value,
    request: &Request,
    bundle: &private::Bundle,
) -> Result<Step, String> {
    let snapshot = evidence::snapshot(root, directory, identity, deadline)?;
    let delta = evidence::compare(&snapshot, request.baseline.as_deref())?;
    let snapshot_path = bundle.path.join("dependency-snapshot.json");
    private::json(&snapshot_path, &snapshot)?;
    private::json(&bundle.path.join("dependency-delta.json"), &delta)?;
    Ok(Step::pass(json!({
        "snapshot_sha256": sha256_file(&snapshot_path)?,
        "delta": delta,
    })))
}

/// Builds the stress test binaries in one Bazel batch.
fn build_stress_tests(root: &Path, directory: &Path, deadline: Deadline) -> Result<Step, String> {
    let mut arguments = vec!["--batch".into(), "build".into()];
    arguments.extend(STRESS.iter().map(|(_, target)| (*target).into()));
    let outcome = command(
        root,
        directory,
        "build",
        "bazelisk",
        &arguments,
        deadline,
        1200,
        &[],
    )?;
    Ok(if outcome == private::Outcome::Success {
        Step::pass(json!({
            "scope": "Bazel batch preparation; compiler memory is not bounded by fuzz RSS policy",
        }))
    } else {
        Step::fail("build-failed", json!({"outcome": outcome.name()}))
    })
}

/// Runs the stress driver of the package `name` from the Bazel target
/// `label`, and requires every case record of the package.
fn stress(
    root: &Path,
    directory: &Path,
    deadline: Deadline,
    name: &str,
    label: &str,
) -> Result<Step, String> {
    let resolve = [
        "--batch".into(),
        "cquery".into(),
        label.into(),
        "--output=files".into(),
    ];
    let outcome = command(
        root,
        directory,
        "resolve",
        "bazelisk",
        &resolve,
        deadline,
        120,
        &[],
    )?;
    require_success(outcome)?;
    let output = read_log(&directory.join("resolve/stdout.log"))?;
    let candidates = output
        .lines()
        .filter(|line| line.ends_with("/security_stress_test"))
        .collect::<Vec<_>>();
    let [relative] = candidates.as_slice() else {
        return Err("stress target must resolve exactly one executable".into());
    };
    let binary = root.join(relative);
    let driver = [
        "--exact".into(),
        "security_stress_driver".into(),
        "--ignored".into(),
        "--nocapture".into(),
    ];
    let program = binary.to_str().ok_or("non-UTF-8 stress binary")?;
    let outcome = command(
        root,
        directory,
        "driver",
        program,
        &driver,
        deadline,
        300,
        &[],
    )?;
    require_success(outcome)?;
    let output = read_log(&directory.join("driver/stdout.log"))?;
    let records = stress_records(&output, name)?;
    Ok(Step::pass(json!({
        "binary_sha256": sha256_file(&binary)?,
        "cases": records,
        "coverage_scope": "deterministic structured boundary tests; not fuzz coverage",
    })))
}

/// Runs one test `case` of `package` under Miri.
fn miri(
    root: &Path,
    directory: &Path,
    deadline: Deadline,
    package: &str,
    case: &str,
) -> Result<Step, String> {
    let target = root.join("target/private-deep-miri");
    let arguments = [
        format!("+{}", crate::security::MIRI_TOOLCHAIN),
        "miri".into(),
        "test".into(),
        "-p".into(),
        package.into(),
        "--lib".into(),
        "--locked".into(),
        "--offline".into(),
        case.into(),
        "--".into(),
        "--exact".into(),
    ];
    let environment = [("CARGO_TARGET_DIR", target.to_string_lossy().into_owned())];
    let outcome = command(
        root,
        directory,
        "miri",
        "cargo",
        &arguments,
        deadline,
        600,
        &environment,
    )?;
    require_success(outcome)?;
    let stdout = read_log(&directory.join("miri/stdout.log"))?;
    if !stdout.contains("test result: ok. 1 passed;") {
        return Err("Miri did not execute exactly one selected case".into());
    }
    Ok(Step::pass(json!({
        "toolchain": crate::security::MIRI_TOOLCHAIN,
        "package": package,
        "case": case,
        "scope": "executed Miri path only",
    })))
}

/// The fuzz campaign of one target and the source coverage of its corpus.
fn fuzz_stages(
    run: &mut Run<'_>,
    request: &Request,
    identity: &Value,
    observed: bool,
    target: &str,
) -> Result<(), String> {
    let selected = request.targets.iter().any(|name| name == target);
    let fuzz_output = run.bundle.path.join(format!("campaign-{target}"));
    let passed = run.stage(&format!("fuzz-{target}"), selected, |root, _, deadline| {
        if !selected {
            return Ok(Step::skipped("not-selected"));
        }
        if !observed {
            return Ok(Step::skipped("identity-unavailable"));
        }
        Ok(campaign(root, deadline, request, target, &fuzz_output))
    })?;
    run.stage(
        &format!("coverage-{target}"),
        selected && request.coverage == Coverage::Required,
        |root, directory, deadline| {
            if !selected {
                return Ok(Step::skipped("not-selected"));
            }
            if request.coverage == Coverage::Off {
                return Ok(Step::skipped("operator-disabled"));
            }
            if !passed {
                return Ok(Step::skipped("successful-corpus-unavailable"));
            }
            coverage::collect(
                root,
                directory,
                &fuzz_output,
                target,
                identity,
                request.profile,
                deadline,
                request.coverage == Coverage::Required,
            )
        },
    )?;
    Ok(())
}

/// Runs the fuzz campaign of `target` into `fuzz_output` and summarizes
/// its target manifest.
fn campaign(
    root: &Path,
    deadline: Deadline,
    request: &Request,
    target: &str,
    fuzz_output: &Path,
) -> Step {
    let arguments = vec![
        "run".into(),
        "--profile".into(),
        request.profile.name().into(),
        "--targets".into(),
        target.into(),
        "--seconds".into(),
        request
            .seconds
            .unwrap_or(request.profile.seconds())
            .to_string(),
        "--seed".into(),
        request.seed.to_string(),
        "--output".into(),
        fuzz_output.to_string_lossy().into_owned(),
    ];
    let result = fuzzing::run_bounded(root, &arguments, deadline);
    let record = private::read_json(&fuzz_output.join(target).join("manifest.json")).ok();
    let data = campaign_summary(record.as_ref());
    if result.is_ok() {
        Step::pass(data)
    } else {
        Step::fail("campaign-failed", data)
    }
}

/// Records the result of the deep run in the report and the bundle record.
fn finish(mut run: Run<'_>, identity: Value) -> Result<(), String> {
    let stages = run.report["stages"].as_array().ok_or("invalid stages")?;
    let (failed, skipped) = completion(stages);
    run.report["complete"] = json!(!failed);
    run.report["result"] = json!(if failed {
        "fail-or-incomplete"
    } else if skipped > 0 {
        "pass-with-explicit-skips"
    } else {
        "pass"
    });
    run.report["elapsed_ms"] = json!(run.started.elapsed().as_millis());
    run.report["source_identity"] = identity;
    run.save()?;
    private::json(
        &run.bundle.path.join("bundle.json"),
        &json!({
            "schema_version": 1,
            "id": run.bundle.id,
            "state": if failed { "failure" } else { "success" },
            "operation": "security-deep",
            "report_sha256": sha256_file(&run.bundle.path.join("report.json"))?,
        }),
    )?;
    if failed {
        Err("deep profile has failed or incomplete requested stages".into())
    } else {
        Ok(())
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "all child limits and environment additions are explicit at the call site"
)]
fn command(
    root: &Path,
    directory: &Path,
    label: &str,
    program: &str,
    arguments: &[String],
    deadline: Deadline,
    seconds: u64,
    environment: &[(&str, String)],
) -> Result<private::Outcome, String> {
    let directory = directory.join(label);
    private::directory(&directory)?;
    let (timeout, supervisor) = deadline.supervisor(Duration::from_secs(seconds));
    private::json(
        &directory.join("command.json"),
        &json!({
            "program": program,
            "arguments": arguments,
            "timeout_ms": timeout.as_millis(),
            "supervisor": supervisor,
            "environment": environment,
            "outcome": if timeout.is_zero() { "not-started-deadline" } else { "preparing" },
        }),
    )?;
    if timeout.is_zero() {
        return Err("whole-run deadline exhausted".into());
    }
    let mut command = process::command(root, program, arguments);
    command.env("BUILD_WORKSPACE_DIRECTORY", root);
    for (name, value) in environment {
        command.env(name, value);
    }
    let outcome = process::run(&mut command, &directory, timeout, process::LOG_LIMIT)?;
    private::json(
        &directory.join("command.json"),
        &json!({
            "program": program,
            "arguments": arguments,
            "timeout_ms": timeout.as_millis(),
            "supervisor": supervisor,
            "environment": environment,
            "outcome": outcome.name(),
        }),
    )?;
    Ok(outcome)
}

/// Reads the log of a child command. The log stays private, so the path in
/// the error stays in the private failure file.
fn read_log(path: &Path) -> Result<String, String> {
    fs::read_to_string(path).map_err(|error| format!("cannot read {}: {error}", path.display()))
}

fn require_success(outcome: private::Outcome) -> Result<(), String> {
    if outcome == private::Outcome::Success {
        Ok(())
    } else {
        Err(format!("child command: {}", outcome.name()))
    }
}

fn stress_records(stdout: &str, package: &str) -> Result<Vec<Value>, String> {
    let expected: &[&str] = match package {
        "core" => &[
            "regex-long-haystack",
            "session-large-metadata",
            "core-full-fragment",
            "core-nested-decode",
            "core-many-findings",
            "core-config-selection",
        ],
        "sources" => &[
            "archive-full-frame",
            "archive-member-exact",
            "archive-member-over",
            "archive-depth",
            "archive-entries-exact",
            "archive-entries-over",
            "archive-total-exact",
            "archive-total-over",
            "reader-long-schedule",
        ],
        "report" => &[
            "template-source",
            "template-output-exact",
            "template-output-over",
            "template-actions-exact",
            "template-actions-over",
        ],
        _ => return Err("unknown structured test package".into()),
    };
    let mut observed = std::collections::BTreeSet::new();
    let mut records = Vec::new();
    for line in stdout.lines().filter(|line| line.starts_with('{')) {
        let record: Value = serde_json::from_str(line).map_err(|error| {
            format!(
                "invalid stress report at line {} column {}",
                error.line(),
                error.column()
            )
        })?;
        if record["kind"] != "security-stress" || record["status"] != "pass" {
            return Err("stress driver reported an incomplete case".into());
        }
        let case = record["case"]
            .as_str()
            .ok_or("stress record omits case identity")?;
        if !observed.insert(case.to_owned()) {
            return Err("duplicate structured test case".into());
        }
        records.push(record);
    }
    if observed != expected.iter().map(|name| (*name).to_owned()).collect() {
        return Err("stress driver omitted or changed required case evidence".into());
    }
    Ok(records)
}

fn campaign_summary(record: Option<&Value>) -> Value {
    let Some(record) = record else {
        return json!({"classification":"preparation-failed","manifest_available":false});
    };
    let initial = record["initial_corpus"]["files"]
        .as_object()
        .map_or(0, serde_json::Map::len);
    let final_count = record["final_corpus"]["files"]
        .as_object()
        .map_or(0, serde_json::Map::len);
    let growth = i64::try_from(final_count)
        .ok()
        .zip(i64::try_from(initial).ok())
        .map(|(after, before)| after - before);
    let artifacts = record["artifacts"]["files"]
        .as_object()
        .map_or(0, serde_json::Map::len);
    json!({
        "classification": record["classification"],
        "outcome": record["outcome"],
        "limits": record["limits"],
        "profile": record["profile"],
        "feedback": record["feedback"],
        "initial_files": initial,
        "final_files": final_count,
        "corpus_growth_files": growth,
        "initial_bytes": record["initial_corpus"]["bytes"],
        "final_bytes": record["final_corpus"]["bytes"],
        "artifact_count": artifacts,
        "binary_sha256": record["binary_sha256"],
    })
}

fn completion(stages: &[Value]) -> (bool, usize) {
    let failed = stages.iter().any(|stage| {
        stage["status"] == "fail" || (stage["required"] == true && stage["status"] != "pass")
    });
    let skipped = stages
        .iter()
        .filter(|stage| stage["status"] == "skipped")
        .count();
    (failed, skipped)
}
