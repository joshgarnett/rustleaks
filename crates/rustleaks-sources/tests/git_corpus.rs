//! Replay of the Git source corpus under `testdata/git-corpus/`.
#![cfg(feature = "archives")]
#![forbid(unsafe_code)]

#[allow(dead_code)] // Each test uses part of the shared module.
#[path = "../../rustleaks-core/tests/support/corpus.rs"]
mod corpus;
mod support;

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use corpus::{
    CanonicalFinding as FindingWire, CanonicalFragment as FragmentWire, canonical_commit_info,
    canonical_finding, canonical_fragment, decode_base64 as decode, encode_base64 as encode,
    json_lines, windows_archive_path,
};
use rustleaks_core::Engine;
use rustleaks_core::config::{CompiledConfig, ConfigLoader, FileSystemResolver};
use rustleaks_core::model::{ByteText, Finding, Fragment, ScanOptions};
use rustleaks_core::session::{IgnoreSet, ScanSession, SessionPolicy};
use rustleaks_sources::{
    ArchiveLimits, ArchiveOptions, CancellationToken, GitMode, ScmPlatform, Source, SourceControl,
    SourceError, SourceEvent, SourceIssueKind, SourceStage,
};
use serde::Deserialize;
use support::{TempTree, copy_tree, fixture_root};

#[derive(Deserialize)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "each flag mirrors one optional field of a recorded request"
)]
struct Request {
    id: String,
    operation: String,
    repository: String,
    #[serde(default)]
    log_options: String,
    #[serde(default)]
    staged: bool,
    #[serde(default)]
    mutation: String,
    #[serde(default)]
    config_fixture: String,
    max_archive_depth: Option<usize>,
    #[serde(default)]
    cancel_after_start: bool,
    #[serde(default)]
    detect: bool,
    #[serde(default)]
    load_ignore: bool,
}

#[derive(Deserialize)]
struct Outcome {
    id: String,
    fragments: Vec<FragmentWire>,
    findings: Vec<FindingWire>,
    issues: Vec<IssueWire>,
    error: Option<ErrorWire>,
}

#[derive(Deserialize)]
struct IssueWire {
    class: String,
}

#[derive(Deserialize)]
struct ErrorWire {
    class: String,
}

#[test]
fn isolated_platform_fixtures_use_distinct_private_copies() {
    assert_eq!(windows_archive_path(b"main.go.zst", false), b"main.go.zst");
    assert_eq!(
        windows_archive_path(b"outer.tar!middle/archive.zip!leaf/value", false),
        br"outer.tar!middle/archive.zip!leaf\value"
    );

    let first = TempTree::new("git-corpus-matrix-n");
    let second = TempTree::new("git-corpus-matrix-n");
    assert_ne!(first.path(), second.path());
    assert!(first.path().starts_with(std::env::temp_dir()));
    assert!(second.path().starts_with(std::env::temp_dir()));
}

#[test]
fn allowlist_corpus_retains_source_work_and_downstream_suppression() {
    let requests = json_lines::<Request>(&corpus_root().join("requests-v1.jsonl"));
    let request = requests
        .iter()
        .find(|request| request.id == "ineffective-commit-allowlist")
        .expect("source-level allowlist corpus row");
    assert!(!replay(request).fragments.is_empty());
}

#[test]
fn valid_git_corpus_fragments_match_and_failures_have_safe_dispositions() {
    let root = corpus_root();
    let requests = json_lines::<Request>(&root.join("requests-v1.jsonl"));
    let outcomes = json_lines::<Outcome>(&root.join("outcomes-v1.jsonl"))
        .into_iter()
        .map(|outcome| (outcome.id.clone(), outcome))
        .collect::<BTreeMap<_, _>>();
    let mut equal = 0;
    let mut safe = 0;
    let mut remote = 0;

    for request in requests {
        let expected = &outcomes[&request.id];
        if request.operation == "remote" {
            remote += 1;
            continue;
        }
        let actual = replay(&request);
        match request.id.as_str() {
            "log-options-double-space"
            | "log-options-leading-trailing-space"
            | "log-options-literal-quotes"
            | "log-options-literal-double-quotes"
            | "log-options-tab-not-split"
            | "log-options-shell-metacharacters-literal"
            | "malformed-not-a-repository" => {
                assert_eq!(expected.issues.len(), 1, "{}", request.id);
                assert_eq!(expected.issues[0].class, "stderr", "{}", request.id);
                assert!(
                    matches!(
                        actual.error,
                        Some(SourceError::Terminal {
                            stage: SourceStage::GitExit,
                            ..
                        })
                    ),
                    "{}",
                    request.id
                );
                assert!(actual.fragments.is_empty(), "{}", request.id);
                safe += 1;
            }
            "cancel-after-start" => {
                assert_eq!(
                    expected.error.as_ref().map(|error| error.class.as_str()),
                    Some("canceled")
                );
                assert!(matches!(actual.error, Some(SourceError::Cancelled)));
                safe += 1;
            }
            "staged-malformed-archive-worker-error" => {
                assert!(expected.fragments.is_empty());
                assert!(expected.issues.is_empty());
                assert!(expected.error.is_none());
                assert!(
                    actual.error.is_some()
                        || actual.issues.iter().any(|kind| matches!(
                            kind,
                            SourceIssueKind::CorruptArchive
                                | SourceIssueKind::ArchiveMember
                                | SourceIssueKind::Decode
                        )),
                    "the archive worker error is reported as an error or an archive issue"
                );
                safe += 1;
            }
            _ => {
                assert!(actual.error.is_none(), "{}: {:?}", request.id, actual.error);
                assert!(
                    actual.issues.is_empty(),
                    "{}: {:?}",
                    request.id,
                    actual.issues
                );
                assert_fragments(&request.id, &actual.fragments, &expected.fragments);
                assert_findings(&request.id, &actual.findings, &expected.findings);
                equal += 1;
            }
        }
        assert!(
            !actual.repository.join("proof").exists(),
            "shell metacharacters executed"
        );
    }

    assert_eq!(equal, 12);
    assert_eq!(safe, 9);
    assert_eq!(remote, 13);
}

struct Replay {
    fragments: Vec<FragmentWire>,
    findings: Vec<FindingWire>,
    issues: Vec<SourceIssueKind>,
    error: Option<SourceError>,
    repository: PathBuf,
    _sandbox: TempTree,
}

fn replay(request: &Request) -> Replay {
    let sandbox = TempTree::new(&format!("git-corpus-{}", request.id));
    let repository = sandbox.path().join("repository");
    if request.repository == "empty" {
        fs::create_dir(&repository).expect("create private repository");
    } else {
        copy_tree(
            &fixture_root()
                .join("testdata/repos")
                .join(&request.repository),
            &repository,
        );
        fs::rename(repository.join("dotGit"), repository.join(".git"))
            .expect("activate copied Git metadata");
    }
    let empty_config = sandbox.path().join("empty-gitconfig");
    fs::write(&empty_config, []).expect("write empty Git config");
    let environment = git_environment(&empty_config);
    apply_mutation(&repository, &request.mutation, &environment);

    let mode = match request.operation.as_str() {
        "log" => GitMode::Log {
            options: (!request.log_options.is_empty()).then(|| request.log_options.clone()),
        },
        "diff" => GitMode::Diff {
            staged: request.staged,
        },
        operation => panic!("unsupported Git corpus operation {operation}"),
    };
    let detector_config = load_config(request);
    let mut source = support::git_source(&repository)
        .mode(mode)
        .command_environment(environment.clone());
    if let Some(depth) = request.max_archive_depth {
        let limits = ArchiveLimits::new(depth, 10_000, 64 << 20, 256 << 20, 64 << 20)
            .expect("valid Git corpus archive limits");
        let mut options = ArchiveOptions::new(limits);
        if !request.config_fixture.is_empty() {
            let config = detector_config.clone().expect("Git corpus archive config");
            options = options.path_config(Arc::new(config));
        }
        source = source.archives(options);
    }

    let cancellation = CancellationToken::new();
    if request.cancel_after_start {
        // Rust guarantees the stronger before-spawn form here; the process
        // lifecycle unit tests cover kill/reap after a real spawn.
        cancellation.cancel();
    }
    let mut fragments = Vec::new();
    let mut source_fragments = Vec::new();
    let mut issues = Vec::new();
    let result = source.visit(&cancellation, &mut |event| {
        match event {
            SourceEvent::Fragment { fragment, issue } => {
                fragments.push(fragment_wire(&fragment));
                source_fragments.push((*fragment).clone());
                if let Some(issue) = issue {
                    issues.push(issue.kind());
                }
            }
            SourceEvent::Issue(issue) => issues.push(issue.kind()),
            _ => panic!("unexpected future Git source event"),
        }
        Ok(SourceControl::Continue)
    });
    let findings = detect_findings(request, detector_config, &repository, &source_fragments);
    Replay {
        fragments,
        findings,
        issues,
        error: result.err(),
        repository,
        _sandbox: sandbox,
    }
}

fn load_config(request: &Request) -> Option<CompiledConfig> {
    if request.config_fixture.is_empty() {
        return None;
    }
    let path = fixture_root()
        .join("testdata/config")
        .join(&request.config_fixture);
    Some(
        ConfigLoader::new()
            .with_resolver(FileSystemResolver::new())
            .load_resolved(path.to_str().expect("UTF-8 fixture path"))
            .expect("load Git corpus config"),
    )
}

fn detect_findings(
    request: &Request,
    config: Option<CompiledConfig>,
    repository: &Path,
    fragments: &[Fragment],
) -> Vec<FindingWire> {
    if !request.detect {
        return Vec::new();
    }
    let engine = Engine::builder(config.expect("detector config"))
        .build()
        .expect("build Git corpus engine");
    let policy = if request.load_ignore {
        let parsed = IgnoreSet::parse_go_compatible(
            &fs::read(repository.join(".gitleaksignore")).expect("read repository ignore file"),
        );
        assert!(parsed.issues.is_empty());
        SessionPolicy::builder().ignores(parsed.ignores).build()
    } else {
        SessionPolicy::default()
    };
    let mut session = ScanSession::new(policy);
    for fragment in fragments {
        for finding in engine
            .scan_fragment(fragment, &ScanOptions::default())
            .into_findings()
        {
            session.add_finding(finding);
        }
    }
    let remote =
        support::discover_remote(ScmPlatform::Unknown, repository, &CancellationToken::new())
            .expect("discover fixture remote");
    session
        .into_findings()
        .iter()
        .map(|finding| {
            let link = remote.link_for(finding).expect("construct fixture link");
            finding_wire(finding, link.as_ref().map(ByteText::as_bytes))
        })
        .collect()
}

fn fragment_wire(fragment: &Fragment) -> FragmentWire {
    FragmentWire {
        bytes_nil: Some(true),
        commit_info: fragment.commit_metadata().map(canonical_commit_info),
        ..canonical_fragment(fragment)
    }
}

fn assert_fragments(id: &str, actual: &[FragmentWire], expected: &[FragmentWire]) {
    let comparable = |wire: &FragmentWire| FragmentWire {
        bytes_base64: wire.raw_base64.clone(),
        // A fragment holds its content once, so the recorded flag for an
        // empty `Bytes` field is not compared.
        bytes_nil: None,
        ..wire.clone()
    };
    let actual = actual.iter().map(comparable).collect::<Vec<_>>();
    let expected = expected
        .iter()
        .map(|source| {
            // Recorded Git patch fragments carry Raw only; archive-backed file
            // fragments also populate Bytes and enter the native file path
            // projection on Windows.
            let archive_fragment = source.bytes_nil == Some(false);
            let mut wire = comparable(source);
            if cfg!(windows) && archive_fragment && wire.windows_file_base64.is_empty() {
                wire.windows_file_base64 =
                    encode(&windows_archive_path(&decode(&wire.file_base64), false));
            }
            wire
        })
        .collect::<Vec<_>>();
    if actual != expected {
        let first = actual
            .iter()
            .zip(&expected)
            .position(|(actual, expected)| actual != expected);
        panic!(
            "{id}: Git fragment projection differs at {first:?} (actual {}, expected {})",
            actual.len(),
            expected.len()
        );
    }
}

fn assert_findings(id: &str, actual: &[FindingWire], expected: &[FindingWire]) {
    let mut actual = actual
        .iter()
        .map(|finding| serde_json::to_string(finding).expect("serialize actual finding"))
        .collect::<Vec<_>>();
    let mut expected = expected
        .iter()
        .map(|finding| serde_json::to_string(finding).expect("serialize expected finding"))
        .collect::<Vec<_>>();
    actual.sort_unstable();
    expected.sort_unstable();
    if actual != expected {
        let first = actual
            .iter()
            .zip(&expected)
            .position(|(actual, expected)| actual != expected);
        panic!(
            "{id}: Git finding multiset differs at {first:?} (actual {}, expected {})",
            actual.len(),
            expected.len()
        );
    }
}

fn finding_wire(finding: &Finding, link: Option<&[u8]>) -> FindingWire {
    let mut wire = canonical_finding(finding);
    if let Some(link) = link {
        wire.link_base64 = encode(link);
    }
    wire.fragment = finding.fragment().map(fragment_wire);
    wire
}

fn apply_mutation(repository: &Path, mutation: &str, environment: &[(OsString, OsString)]) {
    match mutation {
        "" => {}
        "working-additions" => fs::write(
            repository.join("main.go"),
            b"this line is added\nand another one",
        )
        .expect("write working additions"),
        "delete-main" => fs::remove_file(repository.join("main.go")).expect("delete main"),
        "binary-main" => fs::write(repository.join("main.go"), b"bin\0ary").expect("write binary"),
        "staged-rename" => run_git(repository, ["mv", "main.go", "renamed.go"], environment),
        "staged-bad-archive" => {
            fs::rename(repository.join("main.go"), repository.join("broken.zip"))
                .expect("rename malformed archive");
            fs::write(repository.join("broken.zip"), b"PK\x03\x04\0x")
                .expect("write malformed archive");
            run_git(
                repository,
                ["add", "-A", "--", "main.go", "broken.zip"],
                environment,
            );
        }
        "binary-archive-worktree" => fs::write(repository.join("main.go.zst"), b"bad\0zst")
            .expect("write divergent worktree archive"),
        value => panic!("unknown Git corpus mutation {value}"),
    }
}

fn run_git<const N: usize>(
    repository: &Path,
    arguments: [&str; N],
    environment: &[(OsString, OsString)],
) {
    let status = support::command()
        .arg("-C")
        .arg(repository)
        .args(arguments)
        .envs(environment.iter().cloned())
        .status()
        .expect("run fixture Git mutation");
    assert!(status.success());
}

fn git_environment(config: &Path) -> Vec<(OsString, OsString)> {
    vec![
        (
            OsString::from("GIT_CONFIG_GLOBAL"),
            config.as_os_str().to_owned(),
        ),
        (OsString::from("GIT_CONFIG_NOSYSTEM"), OsString::from("1")),
        (OsString::from("LC_ALL"), OsString::from("C")),
        (OsString::from("TZ"), OsString::from("UTC")),
    ]
}

fn corpus_root() -> PathBuf {
    support::workspace_root().join("testdata/git-corpus")
}
