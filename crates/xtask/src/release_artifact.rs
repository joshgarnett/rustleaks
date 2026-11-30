//! Deterministic release bundles, target SBOMs, and dry-run provenance.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs;
use std::io::{BufReader, Read, Seek};
use std::path::Path;
use std::process::Command;

use flate2::bufread::GzDecoder;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::RELEASE_VERSION;
use crate::tooling::{command_output, first_difference, hex_lower, sha256_bytes, sha256_file};

mod corresponding_source;
mod executable;
mod linux_packages;
mod notices;
mod package_managers;
mod runtime_inputs;

pub(crate) use corresponding_source::input_urls as source_input_urls;
#[cfg(test)]
pub(crate) use notices::LOAD_INPUTS as NOTICE_LOAD_INPUTS;
#[cfg(test)]
pub(crate) use notices::grants_linking_exception;

const REPOSITORY: &str = "https://github.com/joshgarnett/rustleaks";
const BAZEL_RUST_VERSION: &str = "1.97.1";
const MAX_NATIVE_BINARY_BYTES: u64 = 128 * 1024 * 1024;
const MAX_NATIVE_ARCHIVE_BYTES: u64 = 256 * 1024 * 1024;
/// The largest file that `SHA256SUMS` may list: a compressed archive of
/// [`MAX_NATIVE_ARCHIVE_BYTES`] with room for its compression overhead.
const MAX_RELEASE_FILE_BYTES: u64 = MAX_NATIVE_ARCHIVE_BYTES + 4 * 1024 * 1024;
/// The size limit of `SHA256SUMS`.
const MAX_CHECKSUMS_BYTES: u64 = 4096;
const MAX_RELEASE_METADATA_BYTES: u64 = 8 * 1024 * 1024;

const TARGETS: &[(&str, &str)] = &[
    ("x86_64-unknown-linux-gnu", "release-linux-x86_64-gnu"),
    ("aarch64-unknown-linux-gnu", "release-linux-aarch64-gnu"),
    ("x86_64-unknown-linux-musl", "release-linux-x86_64-musl"),
    ("aarch64-unknown-linux-musl", "release-linux-aarch64-musl"),
    ("x86_64-apple-darwin", "release-macos-x86_64"),
    ("aarch64-apple-darwin", "release-macos-aarch64"),
    ("x86_64-pc-windows-msvc", "release-windows-x86_64-msvc"),
    ("aarch64-pc-windows-msvc", "release-windows-aarch64-msvc"),
];

/// Whether a GNU bundle may still lack its .deb and .rpm packages.
/// `prepare` writes the bundle before the packages exist, and
/// `add-packages` adds them; a finished bundle requires them.
#[derive(Clone, Copy, PartialEq, Eq)]
enum LinuxPackages {
    MayBePending,
    Required,
}

/// The facts a verified bundle provides to later release steps.
struct VerifiedBundle {
    stem: String,
    documents: BTreeMap<String, (Vec<u8>, u32)>,
    binary_sha256: String,
    binary_size: u64,
    package_identity: Option<linux_packages::Identity>,
    has_packages: bool,
}

struct ReleaseEvidence<'a> {
    target: &'a str,
    bazel_config: &'a str,
    versions: &'a BuildVersions,
    commit: &'a str,
    artifact_name: &'a str,
    artifact_sha256: &'a str,
    binary_sha256: &'a str,
    lock_digests: &'a Value,
}

/// The third-party license texts and notices of the release build for
/// `target`, as the CLI archives carry them: paths under `licenses/` and
/// their bytes, checked against the committed notice catalog.
pub(crate) fn target_notice_files(
    root: &Path,
    target: &str,
) -> Result<std::collections::BTreeMap<String, Vec<u8>>, String> {
    notices::load(root, target, None).map(|bundle| bundle.files)
}

/// The third-party notices of a binding library for `target` as one text
/// file: the crates of the `rustleaks-core` closure in `Cargo.lock` and the
/// runtime components whose catalog IDs start with one of `runtimes`, from
/// the committed notice catalog, after `header`.
pub(crate) fn library_notice_text(
    root: &Path,
    target: &str,
    runtimes: &[&str],
    header: &str,
) -> Result<String, String> {
    notices::library::text(root, target, runtimes, header)
}

/// Checks that `bytes` is a macOS dynamic library for the Apple `target`
/// with the `LC_UUID` load command that dyld needs to load it.
pub(crate) fn check_mach_o_library(target: &str, bytes: &[u8]) -> Result<(), String> {
    executable::validate_mach_o(target, executable::MH_DYLIB, bytes)
}

/// Returns the libraries that a 64-bit Mach-O file loads, one entry per
/// load command, in file order.
pub(crate) fn mach_o_dylibs(bytes: &[u8]) -> Result<Vec<String>, String> {
    executable::mach_o_dylibs(bytes)
}

/// The subcommands, with the usage of their arguments.
/// [`crate::run_subcommand`] dispatches on this table, and the usage text
/// and the documentation command check read it.
pub(crate) const COMMANDS: &[(&str, &str, crate::Subcommand)] = &[
    ("notices", "[--check]", |root, arguments| match arguments {
        [] => Some(notices::generate(root, false)),
        [flag] if flag == "--check" => Some(notices::generate(root, true)),
        _ => None,
    }),
    ("fetch-source", "REPOSITORY_CACHE", |_, arguments| {
        let [cache] = arguments else {
            return None;
        };
        Some(corresponding_source::fetch_inputs(Path::new(cache)))
    }),
    (
        "prepare-source",
        "REPOSITORY_CACHE COMMIT OUTPUT",
        |root, arguments| {
            let [cache, commit, output] = arguments else {
                return None;
            };
            Some(
                corresponding_source::prepare(root, Path::new(cache), commit, Path::new(output))
                    .map(|_| ()),
            )
        },
    ),
    (
        "relink-source",
        "ARCHIVE COMMIT TARGET WORK PROOF",
        |root, arguments| {
            let [archive, commit, target, work, proof] = arguments else {
                return None;
            };
            Some(corresponding_source::relink(
                root,
                Path::new(archive),
                commit,
                target,
                Path::new(work),
                Path::new(proof),
            ))
        },
    ),
    ("compare", "LEFT RIGHT PROOF", |_, arguments| {
        let [left, right, proof] = arguments else {
            return None;
        };
        Some(compare(Path::new(left), Path::new(right), Path::new(proof)))
    }),
    ("compare-bundles", "LEFT RIGHT", |_, arguments| {
        let [left, right] = arguments else {
            return None;
        };
        Some(compare_bundles(Path::new(left), Path::new(right)))
    }),
    (
        "prepare",
        "BINARY BAZEL_OUTPUT_ROOT TARGET COMMIT PROOF OUTPUT GLIBC_BASELINE [SOURCE_PROOF]",
        |root, arguments| {
            let (fixed, source_proof) = match arguments {
                [fixed @ .., source_proof] if fixed.len() == 7 => {
                    (fixed, Some(Path::new(source_proof)))
                }
                _ => (arguments, None),
            };
            let [
                binary,
                bazel_output_root,
                target,
                commit,
                proof,
                output,
                glibc,
            ] = fixed
            else {
                return None;
            };
            Some(prepare(
                root,
                &PrepareInputs {
                    binary: Path::new(binary),
                    bazel_output_root: Path::new(bazel_output_root),
                    target,
                    commit,
                    proof: Path::new(proof),
                    output: Path::new(output),
                    glibc,
                    source_proof,
                    windows_evidence: None,
                },
            ))
        },
    ),
    (
        "prepare-windows",
        "BINARY BAZEL_OUTPUT_ROOT TARGET COMMIT PROOF OUTPUT MAP TRACE",
        |root, arguments| {
            let [
                binary,
                bazel_output_root,
                target,
                commit,
                proof,
                output,
                map,
                trace,
            ] = arguments
            else {
                return None;
            };
            Some(prepare(
                root,
                &PrepareInputs {
                    binary: Path::new(binary),
                    bazel_output_root: Path::new(bazel_output_root),
                    target,
                    commit,
                    proof: Path::new(proof),
                    output: Path::new(output),
                    glibc: "none",
                    source_proof: None,
                    windows_evidence: Some((Path::new(map), Path::new(trace))),
                },
            ))
        },
    ),
    ("package-input", "BUNDLE OUTPUT", |root, arguments| {
        let [bundle, output] = arguments else {
            return None;
        };
        Some(package_input(root, Path::new(bundle), Path::new(output)))
    }),
    ("package-contents", "BUNDLE OUTPUT", |root, arguments| {
        let [bundle, output] = arguments else {
            return None;
        };
        Some(package_contents(root, Path::new(bundle), Path::new(output)))
    }),
    ("add-packages", "BUNDLE DEB RPM", |root, arguments| {
        let [bundle, deb, rpm] = arguments else {
            return None;
        };
        Some(add_packages(
            root,
            Path::new(bundle),
            Path::new(deb),
            Path::new(rpm),
        ))
    }),
    (
        "package-managers",
        "ASSETS VERSION OUTPUT",
        |_, arguments| {
            let [assets, version, output] = arguments else {
                return None;
            };
            Some(package_managers::write(
                Path::new(assets),
                version,
                Path::new(output),
            ))
        },
    ),
    (
        "check-upgrade",
        "CURRENT_VERSION NEW_VERSION",
        |_, arguments| {
            let [current, next] = arguments else {
                return None;
            };
            Some(package_managers::check_upgrade(current, next))
        },
    ),
    ("check-executable", "TARGET BINARY", |_, arguments| {
        let [target, binary] = arguments else {
            return None;
        };
        Some(check_executable(target, binary))
    }),
    ("verify", "OUTPUT", |root, arguments| {
        let [output] = arguments else {
            return None;
        };
        Some(verify(root, Path::new(output), LinuxPackages::Required).map(|_| ()))
    }),
];

fn check_executable(target: &str, binary: &str) -> Result<(), String> {
    target_config(target)?;
    let bytes = fs::read(binary)
        .map_err(|error| format!("cannot read release binary {binary}: {error}"))?;
    executable::validate(target, &bytes)?;
    println!("{target} executable {binary} is linked as the release requires");
    Ok(())
}

fn compare_bundles(left: &Path, right: &Path) -> Result<(), String> {
    let left_files = read_bundle_files(left)?;
    let right_files = read_bundle_files(right)?;
    compare_bundle_maps(&left_files, &right_files)?;
    println!(
        "isolated release bundles are byte-identical: {} files",
        left_files.len()
    );
    Ok(())
}

fn compare_bundle_maps(
    left_files: &BTreeMap<String, Vec<u8>>,
    right_files: &BTreeMap<String, Vec<u8>>,
) -> Result<(), String> {
    if left_files.keys().ne(right_files.keys()) {
        return Err(format!(
            "isolated release bundle paths differ: first has {:?}, second has {:?}",
            left_files.keys().collect::<Vec<_>>(),
            right_files.keys().collect::<Vec<_>>()
        ));
    }
    for (name, left_bytes) in left_files {
        let right_bytes = right_files
            .get(name)
            .ok_or("second bundle lost a path after comparison")?;
        if left_bytes != right_bytes {
            let offset = first_difference(left_bytes, right_bytes);
            return Err(format!(
                "isolated release bundle file {name} differs at byte {offset}: first has {} bytes, second has {} bytes",
                left_bytes.len(),
                right_bytes.len()
            ));
        }
    }
    Ok(())
}

fn read_bundle_files(directory: &Path) -> Result<BTreeMap<String, Vec<u8>>, String> {
    let mut files = BTreeMap::new();
    for entry in fs::read_dir(directory).map_err(|error| {
        format!(
            "cannot read release bundle {}: {error}",
            directory.display()
        )
    })? {
        let entry = entry.map_err(|error| {
            format!(
                "cannot inspect release bundle {}: {error}",
                directory.display()
            )
        })?;
        if !entry
            .file_type()
            .map_err(|error| format!("cannot inspect release bundle entry: {error}"))?
            .is_file()
        {
            return Err(format!(
                "release bundle contains a non-file entry: {}",
                entry.path().display()
            ));
        }
        let name = entry
            .file_name()
            .into_string()
            .map_err(|_| "release bundle contains a non-UTF-8 file name".to_owned())?;
        let bytes = fs::read(entry.path())
            .map_err(|error| format!("cannot read release bundle file {name}: {error}"))?;
        if files.insert(name.clone(), bytes).is_some() {
            return Err(format!("release bundle repeats file {name}"));
        }
    }
    Ok(files)
}

fn compare(left: &Path, right: &Path, proof: &Path) -> Result<(), String> {
    let left_bytes = fs::read(left).map_err(|error| {
        format!(
            "cannot read first release binary {}: {error}",
            left.display()
        )
    })?;
    let right_bytes = fs::read(right).map_err(|error| {
        format!(
            "cannot read second release binary {}: {error}",
            right.display()
        )
    })?;
    if left_bytes != right_bytes {
        let offset = first_difference(&left_bytes, &right_bytes);
        return Err(format!(
            "isolated release binaries differ at byte {offset}: first has {} bytes, second has {} bytes",
            left_bytes.len(),
            right_bytes.len()
        ));
    }
    let digest = sha256_bytes(&left_bytes);
    write_json(
        proof,
        &json!({
            "schemaVersion": 1,
            "identical": true,
            "sha256": digest,
            "size": left_bytes.len(),
        }),
    )?;
    println!("isolated release binaries are byte-identical: {digest}");
    Ok(())
}

/// The inputs of `prepare`: a release binary, its build, and the evidence
/// that binds it.
struct PrepareInputs<'a> {
    binary: &'a Path,
    bazel_output_root: &'a Path,
    target: &'a str,
    commit: &'a str,
    /// The reproducibility proof that `compare` wrote.
    proof: &'a Path,
    output: &'a Path,
    /// The newest glibc symbol version that a GNU binary needs, or `none`.
    glibc: &'a str,
    /// The corresponding-source relink proof, which a GNU bundle requires.
    source_proof: Option<&'a Path>,
    /// The linker map and library search trace, which a Windows bundle
    /// requires.
    windows_evidence: Option<(&'a Path, &'a Path)>,
}

/// Writes a release bundle without Linux packages and verifies it. Bundle
/// generation is one fail-closed transaction: any failed check stops it.
fn prepare(root: &Path, inputs: &PrepareInputs<'_>) -> Result<(), String> {
    let (target, commit, output) = (inputs.target, inputs.commit, inputs.output);
    let bazel_config = target_config(target)?;
    validate_commit(commit)?;
    validate_glibc(target, inputs.glibc)?;
    let binary = release_binary(inputs)?;
    let binary_sha256 = sha256_bytes(&binary);
    validate_reproducibility_proof(inputs.proof, &binary_sha256, binary.len())?;
    let graph_text = bazel_graph(root, inputs.bazel_output_root, bazel_config)?;
    let metadata = cargo_metadata(root, target)?;
    let graph = CargoGraph::from_metadata(&metadata)?;
    graph.reconcile_bazel(&graph_text)?;
    let versions = workspace_versions(root)?;
    let (mut notices, runtime_evidence) = release_notices(root, inputs, &graph, &binary_sha256)?;

    prepare_output_directory(output)?;
    let (source, source_relink) = prepare_source(root, inputs, bazel_config, &binary_sha256)?;
    bind_corresponding_source(&mut notices, source.as_ref(), source_relink.as_ref())?;

    let stem = format!("rustleaks-{RELEASE_VERSION}-{target}");
    let (archive_name, archive_sha256) =
        write_release_archive(root, inputs, &stem, &notices, &binary)?;
    let lock_digests = lock_digests(root, commit)?;
    let evidence = ReleaseEvidence {
        target,
        bazel_config,
        versions: &versions,
        commit,
        artifact_name: &archive_name,
        artifact_sha256: &archive_sha256,
        binary_sha256: &binary_sha256,
        lock_digests: &lock_digests,
    };
    let sbom_name = format!("{stem}.cdx.json");
    let sbom_sha256 = write_json_sha256(
        &output.join(&sbom_name),
        &graph.cyclonedx(&evidence, &cargo_lock_checksums(root)?)?,
    )?;
    let provenance_name = format!("{stem}.provenance.json");
    let mut byproducts = vec![(sbom_name.as_str(), sbom_sha256.as_str())];
    for record in [&source, &source_relink].into_iter().flatten() {
        byproducts.push(record_file(record)?);
    }
    let provenance_sha256 = write_json_sha256(
        &output.join(&provenance_name),
        &provenance(&evidence, &byproducts),
    )?;

    fs::copy(inputs.proof, output.join("reproducibility.json"))
        .map_err(|error| format!("cannot copy proof {}: {error}", inputs.proof.display()))?;
    let manifest = json!({
        "schemaVersion": 1,
        "release": {
            "name": "rustleaks",
            "version": RELEASE_VERSION,
            "sourceCommit": commit,
            "repository": REPOSITORY,
        },
        "build": {
            "target": target,
            "bazelConfig": bazel_config,
            "bazelVersion": versions.bazel,
            "rustVersion": BAZEL_RUST_VERSION,
            "rulesRustVersion": versions.rules_rust,
            "features": ["archives"],
            "lockfiles": lock_digests,
        },
        "artifact": {
            "file": archive_name,
            "sha256": archive_sha256,
            "binarySha256": binary_sha256,
            "binarySize": binary.len(),
            "reproducible": true,
            "glibcMinimum": if inputs.glibc == "none" { Value::Null } else { Value::String(inputs.glibc.to_owned()) },
        },
        "notices": notice_manifest(&notices)?,
        "correspondingSource": source,
        "sourceRelink": source_relink,
        "linuxPackages": Value::Null,
        "runtimeInputEvidence": runtime_evidence,
        "sbom": {
            "file": sbom_name,
            "format": "CycloneDX",
            "specVersion": "1.6",
            "sha256": sbom_sha256,
            "bazelReconciled": true,
        },
        "provenance": {
            "file": provenance_name,
            "predicateType": "https://slsa.dev/provenance/v1",
            "sha256": provenance_sha256,
            "signed": false,
        },
    });
    fs::write(
        output.join("SHA256SUMS"),
        checksums(&bundle_entries(&manifest, &[])?),
    )
    .map_err(|error| format!("cannot write release checksums: {error}"))?;
    write_json(&output.join("manifest.json"), &manifest)?;
    verify(root, output, LinuxPackages::MayBePending)?;
    println!("prepared and verified non-publishing release bundle {archive_name}");
    Ok(())
}

/// Loads the notices of the release and reconciles them with the Cargo
/// graph. Binds the runtime input evidence of a Windows build into them, and
/// returns it too.
fn release_notices(
    root: &Path,
    inputs: &PrepareInputs<'_>,
    graph: &CargoGraph<'_>,
    binary_sha256: &str,
) -> Result<(notices::Bundle, Option<Value>), String> {
    let (target, commit) = (inputs.target, inputs.commit);
    let mut notices = notices::load(root, target, Some(commit))?;
    notices::reconcile_graph(&notices, graph)?;
    notices::reconcile_package_documents(root, commit, &notices, graph)?;
    let runtime_evidence = match (target.ends_with("windows-msvc"), inputs.windows_evidence) {
        (true, Some((map, trace))) => Some(runtime_inputs::collect(root, inputs.bazel_output_root, target, commit, binary_sha256, &notices, map, trace)?),
        (false, None) => None,
        _ => return Err("Windows preparation requires the actual configured action and native linker map/trace evidence".into()),
    };
    bind_runtime_evidence(&mut notices, runtime_evidence.as_ref())?;
    Ok((notices, runtime_evidence))
}

/// Writes the release archive, `stem.tar.gz`: the notice documents and the
/// binary under `stem/`. Returns its name and SHA-256.
fn write_release_archive(
    root: &Path,
    inputs: &PrepareInputs<'_>,
    stem: &str,
    notices: &notices::Bundle,
    binary: &[u8],
) -> Result<(String, String), String> {
    let name = format!("{stem}.tar.gz");
    let archive = inputs.output.join(&name);
    let mut files = archive_documents(root, inputs.commit, notices)?;
    let (binary_name, binary_mode) = binary_member(inputs.target);
    files.insert(binary_name.into(), (binary.to_vec(), binary_mode));
    write_archive(&archive, stem, &files)?;
    Ok((name, sha256_file(&archive)?))
}

/// Reads the release binary of `prepare` and checks its size and linking.
fn release_binary(inputs: &PrepareInputs<'_>) -> Result<Vec<u8>, String> {
    validate_binary_size(
        fs::metadata(inputs.binary)
            .map_err(|error| format!("cannot inspect release binary: {error}"))?
            .len(),
    )?;
    let bytes = fs::read(inputs.binary).map_err(|error| {
        format!(
            "cannot read release binary {}: {error}",
            inputs.binary.display()
        )
    })?;
    executable::validate(inputs.target, &bytes)?;
    Ok(bytes)
}

/// Writes the corresponding source of a GNU bundle and keeps its relink
/// proof, and returns the manifest records of both. Other bundles have
/// neither.
fn prepare_source(
    root: &Path,
    inputs: &PrepareInputs<'_>,
    bazel_config: &str,
    binary_sha256: &str,
) -> Result<(Option<Value>, Option<Value>), String> {
    let source = if inputs.target.ends_with("linux-gnu") {
        let cache = bazel_repository_cache(root, inputs.bazel_output_root, bazel_config)?;
        Some(corresponding_source::prepare(
            root,
            &cache,
            inputs.commit,
            inputs.output,
        )?)
    } else {
        None
    };
    let source_relink = match (&source, inputs.source_proof) {
        (Some(source), Some(proof)) => {
            corresponding_source::validate_relink_proof(
                proof,
                source,
                inputs.target,
                inputs.commit,
                binary_sha256,
            )?;
            fs::copy(proof, inputs.output.join("source-relink.json"))
                .map_err(|error| format!("cannot retain source relink proof: {error}"))?;
            Some(json!({"file":"source-relink.json","sha256":sha256_file(proof)?}))
        }
        (None, None) => None,
        _ => return Err(
            "GNU releases require a corresponding-source relink proof; other targets must omit it"
                .into(),
        ),
    };
    Ok((source, source_relink))
}

/// The name and mode of the executable in the release archive of `target`.
fn binary_member(target: &str) -> (&'static str, u32) {
    if target.contains("windows") {
        ("rustleaks.exe", 0o644)
    } else {
        ("rustleaks", 0o755)
    }
}

/// The files that `SHA256SUMS` lists, in its order, with their SHA-256: the
/// archive, SBOM and provenance that the manifest binds, the corresponding
/// source and relink proof of a GNU bundle, and then `packages`.
fn bundle_entries(
    manifest: &Value,
    packages: &[(String, String)],
) -> Result<Vec<(String, String)>, String> {
    let mut entries = Vec::new();
    for (record, optional) in [
        ("artifact", false),
        ("sbom", false),
        ("provenance", false),
        ("correspondingSource", true),
        ("sourceRelink", true),
    ] {
        if optional && manifest[record].is_null() {
            continue;
        }
        let (name, sha256) = record_file(&manifest[record])
            .map_err(|error| format!("release manifest {record}: {error}"))?;
        entries.push((name.to_owned(), sha256.to_owned()));
    }
    entries.extend_from_slice(packages);
    Ok(entries)
}

/// The text of `SHA256SUMS` for `entries`, in the format of `sha256sum`.
fn checksums(entries: &[(String, String)]) -> String {
    let mut text = String::new();
    for (name, sha256) in entries {
        text.push_str(sha256);
        text.push_str("  ");
        text.push_str(name);
        text.push('\n');
    }
    text
}

/// The file name and SHA-256 of a manifest record such as `artifact` or
/// `correspondingSource`.
fn record_file(record: &Value) -> Result<(&str, &str), String> {
    Ok((
        required_pointer(record, "/file")?,
        required_pointer(record, "/sha256")?,
    ))
}

/// The in-toto resource descriptor of a file: a provenance subject or
/// byproduct.
fn resource(name: &str, sha256: &str) -> Value {
    json!({"name": name, "digest": {"sha256": sha256}})
}

fn prepare_output_directory(output: &Path) -> Result<(), String> {
    if !output.exists() {
        return fs::create_dir_all(output).map_err(|error| {
            format!(
                "cannot create release output directory {}: {error}",
                output.display()
            )
        });
    }
    let mut entries = fs::read_dir(output).map_err(|error| {
        format!(
            "cannot inspect release output {}: {error}",
            output.display()
        )
    })?;
    if entries.next().is_some() {
        return Err(format!(
            "release output directory is not empty: {}",
            output.display()
        ));
    }
    Ok(())
}

/// Verifies the complete bound bundle in `output` before any later step
/// extracts or runs its contents.
fn verify(root: &Path, output: &Path, packages: LinuxPackages) -> Result<VerifiedBundle, String> {
    let manifest = read_json(&output.join("manifest.json"))?;
    let commit = required_pointer(&manifest, "/release/sourceCommit")?;
    validate_commit(commit)?;
    let target = required_pointer(&manifest, "/build/target")?;
    target_config(target)?;
    let binary_sha256 = required_pointer(&manifest, "/artifact/binarySha256")?;
    let binary_size = manifest["artifact"]["binarySize"]
        .as_u64()
        .ok_or("release manifest omits exact binary size")?;
    validate_binary_size(binary_size)?;
    if manifest["release"]["version"] != RELEASE_VERSION {
        return Err("release manifest version differs from this verifier".into());
    }
    let notices = verify_bindings(root, output, &manifest, target, commit, binary_sha256)?;
    let committed_lock_digests = lock_digests(root, commit)?;
    if manifest.pointer("/build/lockfiles") != Some(&committed_lock_digests) {
        return Err("release manifest lockfile digests do not match the committed sources".into());
    }
    let stem = format!("rustleaks-{RELEASE_VERSION}-{target}");
    let artifact_name = required_pointer(&manifest, "/artifact/file")?;
    if artifact_name != format!("{stem}.tar.gz") {
        return Err("release archive identity differs from the target and version".into());
    }
    let package_identity = if target.ends_with("linux-gnu") {
        Some(linux_packages::identity(
            target,
            RELEASE_VERSION,
            manifest["artifact"]["glibcMinimum"]
                .as_str()
                .ok_or("GNU release manifest omits its glibc baseline")?,
        )?)
    } else {
        None
    };
    let package_files = bundle_packages(&manifest, package_identity.as_ref(), &stem, packages)?;
    let entries = bundle_entries(&manifest, &package_files)?;
    validate_output_directory(output, &stem, &entries)?;
    verify_checksums(output, &entries)?;
    verify_sbom(output, &manifest, target, commit, &notices)?;
    verify_provenance(output, &manifest, &package_files)?;
    let proof = read_json(&output.join("reproducibility.json"))?;
    if proof["identical"] != true
        || proof["size"].as_u64() != Some(binary_size)
        || proof["sha256"].as_str() != Some(binary_sha256)
    {
        return Err("release reproducibility proof is invalid".into());
    }
    let documents = archive_documents(root, commit, &notices)?;
    let binary = validate_archive(
        &output.join(artifact_name),
        artifact_name,
        &documents,
        binary_sha256,
        binary_size,
    )?;
    // The same link check as `prepare`, on the executable in the archive:
    // ELF type and dynamic linking on Linux, the Mach-O shape and LC_UUID
    // on macOS.
    executable::validate(target, &binary)?;
    // The .deb and .rpm are bound above by their checksums only, because
    // this check also runs where dpkg-deb and rpm are missing. The release
    // dry run reads them with those tools; see `package_contents`.
    println!("verified release bundle checksums, SBOM, provenance, and archive contents");
    Ok(VerifiedBundle {
        stem,
        documents,
        binary_sha256: binary_sha256.to_owned(),
        binary_size,
        package_identity,
        has_packages: !package_files.is_empty(),
    })
}

/// Checks the evidence that the manifest binds into the notices: the
/// Windows runtime inputs, and the corresponding source and relink proof of
/// a GNU bundle. Returns the notices with these bindings.
fn verify_bindings(
    root: &Path,
    output: &Path,
    manifest: &Value,
    target: &str,
    commit: &str,
    binary_sha256: &str,
) -> Result<notices::Bundle, String> {
    let mut notices = notices::load(root, target, Some(commit))?;
    if target.ends_with("windows-msvc") {
        runtime_inputs::validate(
            &notices,
            &manifest["runtimeInputEvidence"],
            target,
            commit,
            binary_sha256,
        )?;
        bind_runtime_evidence(&mut notices, Some(&manifest["runtimeInputEvidence"]))?;
    } else if !manifest["runtimeInputEvidence"].is_null() {
        return Err(
            "non-Windows archive contains unexpected mutable runtime input evidence".into(),
        );
    }
    let source = if target.ends_with("linux-gnu") {
        let source = corresponding_source::verify(
            root,
            &output.join(corresponding_source::source_name()),
            commit,
        )?;
        if manifest["correspondingSource"] != source {
            return Err(
                "release corresponding-source binding differs from verified materials".into(),
            );
        }
        Some(source)
    } else {
        if !manifest["correspondingSource"].is_null() {
            return Err("non-GNU artifact has an unexpected corresponding-source binding".into());
        }
        None
    };
    let source_relink = if let Some(source) = &source {
        let proof = output.join("source-relink.json");
        corresponding_source::validate_relink_proof(&proof, source, target, commit, binary_sha256)?;
        let binding = json!({"file":"source-relink.json","sha256":sha256_file(&proof)?});
        if manifest["sourceRelink"] != binding {
            return Err("source relink proof binding differs from the verified proof".into());
        }
        Some(binding)
    } else {
        if !manifest["sourceRelink"].is_null() {
            return Err("non-GNU artifact has an unexpected source relink proof".into());
        }
        None
    };
    bind_corresponding_source(&mut notices, source.as_ref(), source_relink.as_ref())?;
    if manifest["notices"] != notice_manifest(&notices)? {
        return Err("release manifest notice index binding differs from committed inputs".into());
    }
    Ok(notices)
}

/// The .deb and .rpm that the manifest binds, with their SHA-256. A GNU
/// bundle has both once `add-packages` ran, and other bundles have none.
fn bundle_packages(
    manifest: &Value,
    identity: Option<&linux_packages::Identity>,
    stem: &str,
    packages: LinuxPackages,
) -> Result<Vec<(String, String)>, String> {
    let identity = match (identity, manifest["linuxPackages"].is_null(), packages) {
        (None, true, _) | (Some(_), true, LinuxPackages::MayBePending) => return Ok(Vec::new()),
        (None, false, _) => {
            return Err("non-GNU release bundle has unexpected Linux packages".into());
        }
        (Some(_), true, LinuxPackages::Required) => {
            return Err("GNU release bundle omits its .deb and .rpm packages".into());
        }
        (Some(identity), false, _) => identity,
    };
    let files = ["deb", "rpm"]
        .into_iter()
        .enumerate()
        .map(|(index, extension)| {
            let sha256 = manifest["linuxPackages"][index]["sha256"]
                .as_str()
                .ok_or("release manifest omits a Linux package checksum")?;
            Ok((format!("{stem}.{extension}"), sha256.to_owned()))
        })
        .collect::<Result<Vec<_>, String>>()?;
    if manifest["linuxPackages"] != package_bindings(identity, &files) {
        return Err("release manifest package bindings differ from the bundle packages".into());
    }
    Ok(files)
}

/// Requires that each file of `entries` has its SHA-256, and that
/// `SHA256SUMS` lists exactly `entries`.
fn verify_checksums(output: &Path, entries: &[(String, String)]) -> Result<(), String> {
    for (name, expected) in entries {
        let path = output.join(name);
        let size = fs::metadata(&path)
            .map_err(|error| format!("cannot inspect release file {name}: {error}"))?
            .len();
        if size > MAX_RELEASE_FILE_BYTES {
            return Err(format!("release file {name} exceeds its size limit"));
        }
        let actual = sha256_file(&path)?;
        if actual != *expected {
            return Err(format!(
                "release file {name} has SHA-256 {actual}, expected {expected}"
            ));
        }
    }
    let sums = crate::tooling::read_bounded(&output.join("SHA256SUMS"), MAX_CHECKSUMS_BYTES)
        .map_err(|error| format!("release checksum list: {error}"))?;
    let expected = checksums(entries);
    if sums != expected.as_bytes() {
        return Err(format!(
            "SHA256SUMS differs from the release files, which are:\n{expected}"
        ));
    }
    Ok(())
}

/// Requires a CycloneDX 1.6 SBOM bound to the archive, target and commit,
/// whose components match the notices.
fn verify_sbom(
    output: &Path,
    manifest: &Value,
    target: &str,
    commit: &str,
    notices: &notices::Bundle,
) -> Result<(), String> {
    let sbom = read_json(&output.join(required_pointer(manifest, "/sbom/file")?))?;
    if sbom["bomFormat"] != "CycloneDX" || sbom["specVersion"] != "1.6" {
        return Err("release SBOM is not CycloneDX 1.6".into());
    }
    let sbom_artifact = sbom
        .pointer("/metadata/properties")
        .and_then(Value::as_array)
        .and_then(|properties| {
            properties
                .iter()
                .find(|property| property["name"] == "rustleaks:artifact:sha256")
        })
        .and_then(|property| property["value"].as_str());
    if sbom_artifact != Some(required_pointer(manifest, "/artifact/sha256")?) {
        return Err("release SBOM is not bound to the artifact checksum".into());
    }
    for (name, expected) in [
        ("rustleaks:target", target),
        ("rustleaks:source:commit", commit),
    ] {
        if !sbom["metadata"]["properties"]
            .as_array()
            .is_some_and(|properties| {
                properties
                    .iter()
                    .any(|property| property["name"] == name && property["value"] == expected)
            })
        {
            return Err(format!("release SBOM omits exact identity property {name}"));
        }
    }
    notices::reconcile_sbom(notices, &sbom)
}

/// Requires that the provenance has the archive and `packages` as its
/// subjects, and the corresponding source and relink proof of a GNU bundle
/// among its byproducts.
fn verify_provenance(
    output: &Path,
    manifest: &Value,
    packages: &[(String, String)],
) -> Result<(), String> {
    let provenance = read_json(&output.join(required_pointer(manifest, "/provenance/file")?))?;
    let (archive, archive_sha256) = record_file(&manifest["artifact"])?;
    let subjects = std::iter::once(resource(archive, archive_sha256))
        .chain(packages.iter().map(|(name, sha256)| resource(name, sha256)))
        .collect::<Vec<_>>();
    if provenance["predicateType"] != "https://slsa.dev/provenance/v1"
        || provenance["subject"] != Value::Array(subjects)
    {
        return Err("release provenance subjects are not the archive and package checksums".into());
    }
    for (record, label) in [
        ("correspondingSource", "corresponding-source digest"),
        ("sourceRelink", "source relink proof digest"),
    ] {
        if manifest[record].is_null() {
            continue;
        }
        let (name, sha256) = record_file(&manifest[record])?;
        let expected = resource(name, sha256);
        if !provenance["predicate"]["runDetails"]["byproducts"]
            .as_array()
            .is_some_and(|entries| entries.contains(&expected))
        {
            return Err(format!("release provenance omits the {label}"));
        }
    }
    Ok(())
}

/// The manifest record of a bundle's .deb and .rpm, in that order.
fn package_bindings(identity: &linux_packages::Identity, files: &[(String, String)]) -> Value {
    let formats = [
        ("deb", identity.deb_architecture),
        ("rpm", identity.rpm_architecture),
    ];
    Value::Array(
        files
            .iter()
            .zip(formats)
            .map(|((file, sha256), (format, architecture))| {
                json!({
                    "file": file,
                    "format": format,
                    "sha256": sha256,
                    "version": identity.version,
                    "architecture": architecture,
                })
            })
            .collect(),
    )
}

/// Writes the `//release/linux-packages` input from a verified GNU bundle.
fn package_input(root: &Path, bundle: &Path, output: &Path) -> Result<(), String> {
    let verified = verify(root, bundle, LinuxPackages::MayBePending)?;
    let identity = verified
        .package_identity
        .as_ref()
        .ok_or("only GNU release bundles have Linux packages")?;
    let archive = bundle.join(format!("{}.tar.gz", verified.stem));
    let binary = archive_member(
        &archive,
        &format!("{}/rustleaks", verified.stem),
        verified.binary_size,
    )?;
    if sha256_bytes(&binary) != verified.binary_sha256 {
        return Err("release archive binary differs from the verified binary".into());
    }
    linux_packages::write_input(output, &verified.documents, &binary, identity)?;
    println!("wrote Linux package input to {}", output.display());
    Ok(())
}

/// Adds the .deb and .rpm built from `package-input` to a GNU bundle and
/// binds them in the checksums, provenance subjects and manifest.
fn add_packages(root: &Path, output: &Path, deb: &Path, rpm: &Path) -> Result<(), String> {
    let verified = verify(root, output, LinuxPackages::MayBePending)?;
    let identity = verified
        .package_identity
        .as_ref()
        .ok_or("only GNU release bundles have Linux packages")?;
    if verified.has_packages {
        return Err("release bundle already has its Linux packages".into());
    }
    let mut files = Vec::new();
    for (source, extension) in [(deb, "deb"), (rpm, "rpm")] {
        let name = format!("{}.{extension}", verified.stem);
        let destination = output.join(&name);
        let bytes = linux_packages::read_package(source)?;
        fs::write(&destination, &bytes)
            .map_err(|error| format!("cannot add package {name}: {error}"))?;
        files.push((name, sha256_bytes(&bytes)));
    }

    let manifest_path = output.join("manifest.json");
    let mut manifest = read_json(&manifest_path)?;
    let provenance_path = output.join(required_pointer(&manifest, "/provenance/file")?);
    let mut provenance = read_json(&provenance_path)?;
    provenance["subject"]
        .as_array_mut()
        .ok_or("release provenance has no subjects")?
        .extend(files.iter().map(|(name, sha256)| resource(name, sha256)));
    manifest["provenance"]["sha256"] = json!(write_json_sha256(&provenance_path, &provenance)?);
    manifest["linuxPackages"] = package_bindings(identity, &files);
    write_json(&manifest_path, &manifest)?;
    fs::write(
        output.join("SHA256SUMS"),
        checksums(&bundle_entries(&manifest, &files)?),
    )
    .map_err(|error| format!("cannot write release checksums: {error}"))?;
    verify(root, output, LinuxPackages::Required)?;
    println!("added and verified {} and {}", files[0].0, files[1].0);
    Ok(())
}

/// Writes what the .deb and .rpm of a finished GNU bundle must hold, from
/// the verified bundle, for `release/linux-packages/check_package.sh`.
fn package_contents(root: &Path, bundle: &Path, output: &Path) -> Result<(), String> {
    let verified = verify(root, bundle, LinuxPackages::Required)?;
    let identity = verified
        .package_identity
        .as_ref()
        .ok_or("only GNU release bundles have Linux packages")?;
    let contents = linux_packages::contents(&verified.documents, &verified.binary_sha256)?;
    linux_packages::write_expected(output, &contents, identity)?;
    println!(
        "wrote the expected Linux package contents to {}",
        output.display()
    );
    Ok(())
}

/// Reads one member of a release archive that `verify` already checked.
fn archive_member(archive: &Path, path: &str, size: u64) -> Result<Vec<u8>, String> {
    let file = fs::File::open(archive)
        .map_err(|error| format!("cannot open release archive {}: {error}", archive.display()))?;
    let mut entries = tar::Archive::new(GzDecoder::new(BufReader::new(file)));
    for entry in entries
        .entries()
        .map_err(|error| format!("cannot read release archive: {error}"))?
    {
        let entry = entry.map_err(|error| format!("cannot read release entry: {error}"))?;
        let name = entry
            .path()
            .map_err(|error| error.to_string())?
            .to_str()
            .map(str::to_owned);
        if name.as_deref() == Some(path) {
            if entry.size() != size {
                return Err(format!(
                    "release archive member {path} has an unexpected size"
                ));
            }
            let mut bytes =
                Vec::with_capacity(usize::try_from(size).map_err(|error| error.to_string())?);
            entry
                .take(size + 1)
                .read_to_end(&mut bytes)
                .map_err(|error| format!("cannot read release archive member {path}: {error}"))?;
            return Ok(bytes);
        }
    }
    Err(format!("release archive has no member {path}"))
}

/// Requires that the bundle holds exactly the files of `entries`, the
/// manifest, the reproducibility proof and `SHA256SUMS`, and optionally the
/// attestation bundle, each a non-empty regular file.
fn validate_output_directory(
    output: &Path,
    stem: &str,
    entries: &[(String, String)],
) -> Result<(), String> {
    let attestation_name = format!("{stem}.attestation.jsonl");
    let mut actual = BTreeSet::new();
    for entry in
        fs::read_dir(output).map_err(|error| format!("cannot inspect release bundle: {error}"))?
    {
        let entry = entry.map_err(|error| error.to_string())?;
        if !entry
            .file_type()
            .map_err(|error| error.to_string())?
            .is_file()
            || entry.metadata().map_err(|error| error.to_string())?.len() == 0
        {
            return Err("release bundle contains a non-file or empty entry".into());
        }
        let name = entry
            .file_name()
            .into_string()
            .map_err(|_| "release bundle path is not UTF-8")?;
        actual.insert(name);
        if actual.len() > 11 {
            return Err("release bundle exceeds its file inventory limit".into());
        }
    }
    let mut expected = entries
        .iter()
        .map(|(name, _)| name.clone())
        .chain(["manifest.json", "reproducibility.json", "SHA256SUMS"].map(str::to_owned))
        .collect::<BTreeSet<_>>();
    if actual.contains(&attestation_name) {
        expected.insert(attestation_name);
    }
    if actual != expected {
        return Err(format!(
            "release bundle paths differ: expected {expected:?}, got {actual:?}"
        ));
    }
    Ok(())
}

fn cargo_metadata(root: &Path, target: &str) -> Result<Value, String> {
    let output = command_output(Command::new("cargo").current_dir(root).args([
        "metadata",
        "--locked",
        "--offline",
        "--format-version",
        "1",
        "--filter-platform",
        target,
    ]))?;
    serde_json::from_str(&output).map_err(|error| format!("cannot decode Cargo metadata: {error}"))
}

fn bazel_graph(root: &Path, output_root: &Path, config: &str) -> Result<String, String> {
    let mut command = Command::new("bazelisk");
    command
        .current_dir(root)
        .arg(format!("--output_user_root={}", output_root.display()));
    if cfg!(windows) {
        command.arg("--windows_enable_symlinks");
    }
    command.arg("cquery").args([
        &format!("--config={config}"),
        "deps(//crates/rustleaks-cli:rustleaks)",
        "--output=label",
        "--ui_event_filters=-info,-warning",
        "--noshow_progress",
    ]);
    if cfg!(windows) {
        command.args([
            "--repo_env=BAZEL_DO_NOT_DETECT_CPP_TOOLCHAIN=0",
            "--extra_toolchains=@@rules_cc++cc_configure_extension+local_config_cc_toolchains//:all",
        ]);
    }
    command_output(&mut command)
}

fn bazel_repository_cache(
    root: &Path,
    output_root: &Path,
    config: &str,
) -> Result<std::path::PathBuf, String> {
    let output = command_output(
        Command::new("bazelisk")
            .current_dir(root)
            .arg(format!("--output_user_root={}", output_root.display()))
            .args(["info", &format!("--config={config}"), "repository_cache"]),
    )?;
    let path = std::path::PathBuf::from(output.trim());
    if !path.is_absolute() {
        return Err("Bazel repository cache path is not absolute".into());
    }
    Ok(path)
}

struct CargoGraph<'a> {
    packages: BTreeMap<&'a str, &'a Value>,
    nodes: BTreeMap<&'a str, &'a Value>,
    reached: BTreeSet<&'a str>,
}

impl<'a> CargoGraph<'a> {
    fn from_metadata(metadata: &'a Value) -> Result<Self, String> {
        let packages = metadata["packages"]
            .as_array()
            .ok_or("Cargo metadata omits packages")?
            .iter()
            .map(|package| {
                Ok((
                    package["id"].as_str().ok_or("Cargo package omits id")?,
                    package,
                ))
            })
            .collect::<Result<BTreeMap<_, _>, String>>()?;
        let nodes = metadata
            .pointer("/resolve/nodes")
            .and_then(Value::as_array)
            .ok_or("Cargo metadata omits resolve nodes")?
            .iter()
            .map(|node| Ok((node["id"].as_str().ok_or("Cargo node omits id")?, node)))
            .collect::<Result<BTreeMap<_, _>, String>>()?;
        let roots = packages
            .iter()
            .filter(|(_, package)| package["name"] == "rustleaks-cli")
            .map(|(id, _)| *id)
            .collect::<Vec<_>>();
        let [root] = roots.as_slice() else {
            return Err(format!(
                "Cargo metadata must contain one rustleaks-cli package, got {}",
                roots.len()
            ));
        };
        let mut reached = BTreeSet::new();
        let mut pending = VecDeque::from([*root]);
        while let Some(id) = pending.pop_front() {
            if !reached.insert(id) {
                continue;
            }
            let node = nodes
                .get(id)
                .ok_or_else(|| format!("Cargo resolve omits node {id}"))?;
            for dependency in node["deps"]
                .as_array()
                .ok_or("Cargo node omits dependencies")?
            {
                if dependency_is_selected(
                    packages.get(id).ok_or("Cargo package is unknown")?,
                    node,
                    dependency,
                )? {
                    pending.push_back(
                        dependency["pkg"]
                            .as_str()
                            .ok_or("Cargo dependency omits package id")?,
                    );
                }
            }
        }
        Ok(Self {
            packages,
            nodes,
            reached,
        })
    }

    fn reconcile_bazel(&self, labels: &str) -> Result<(), String> {
        let all_registry = self
            .packages
            .iter()
            .filter(|(_, package)| is_registry(package))
            .map(|(id, package)| Ok::<_, String>((*id, identity(package)?)))
            .collect::<Result<Vec<_>, _>>()?;
        let mut observed = BTreeSet::new();
        for (id, identity) in &all_registry {
            if bazel_mentions(labels, identity) {
                observed.insert(*id);
            }
        }
        let expected = self
            .reached
            .iter()
            .filter(|id| {
                self.packages
                    .get(**id)
                    .is_some_and(|package| is_registry(package))
            })
            .copied()
            .collect::<BTreeSet<_>>();
        if observed != expected {
            let missing = expected.difference(&observed).copied().collect::<Vec<_>>();
            let extra = observed.difference(&expected).copied().collect::<Vec<_>>();
            return Err(format!(
                "Cargo and Bazel registry graphs differ; missing {missing:?}, extra {extra:?}"
            ));
        }
        for id in &self.reached {
            let package = self.packages.get(id).ok_or("reached package is unknown")?;
            if is_registry(package) {
                continue;
            }
            let name = package["name"].as_str().ok_or("package omits name")?;
            let label = format!("//crates/{name}:");
            if !labels.contains(&label) {
                return Err(format!(
                    "Bazel release graph omits first-party package {name}"
                ));
            }
        }
        Ok(())
    }

    fn cyclonedx(
        &self,
        evidence: &ReleaseEvidence<'_>,
        package_checksums: &BTreeMap<(String, String), String>,
    ) -> Result<Value, String> {
        let mut components = Vec::new();
        let mut dependencies = Vec::new();
        let root_id = self
            .reached
            .iter()
            .find(|id| {
                self.packages
                    .get(**id)
                    .is_some_and(|package| package["name"] == "rustleaks-cli")
            })
            .copied()
            .ok_or("release Cargo graph omits rustleaks-cli")?;
        for id in &self.reached {
            let package = self.packages.get(id).ok_or("reached package is unknown")?;
            let reference = purl(package)?;
            if *id != root_id {
                components.push(component(package, &reference, package_checksums)?);
            }
            let node = self.nodes.get(id).ok_or("reached Cargo node is unknown")?;
            let mut depends_on = Vec::new();
            for dependency in node["deps"]
                .as_array()
                .ok_or("Cargo node omits dependencies")?
            {
                let dependency_id = dependency["pkg"]
                    .as_str()
                    .ok_or("dependency omits package id")?;
                if self.reached.contains(dependency_id)
                    && dependency_is_selected(package, node, dependency)?
                {
                    depends_on.push(purl(
                        self.packages
                            .get(dependency_id)
                            .ok_or("dependency package is unknown")?,
                    )?);
                }
            }
            depends_on.sort();
            depends_on.dedup();
            dependencies.push(json!({"ref": reference, "dependsOn": depends_on}));
        }
        components.sort_by(|left, right| left["bom-ref"].as_str().cmp(&right["bom-ref"].as_str()));
        dependencies.sort_by(|left, right| left["ref"].as_str().cmp(&right["ref"].as_str()));
        let root_package = self
            .packages
            .get(root_id)
            .ok_or("root package is unknown")?;
        Ok(json!({
            "$schema": "https://cyclonedx.org/schema/bom-1.6.schema.json",
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "version": 1,
            "metadata": {
                "component": {
                    "type": "application",
                    "bom-ref": purl(root_package)?,
                    "name": "rustleaks",
                    "version": RELEASE_VERSION,
                    "purl": purl(root_package)?,
                },
                "properties": [
                    {"name": "rustleaks:artifact:file", "value": evidence.artifact_name},
                    {"name": "rustleaks:artifact:sha256", "value": evidence.artifact_sha256},
                    {"name": "rustleaks:binary:sha256", "value": evidence.binary_sha256},
                    {"name": "rustleaks:build:bazel", "value": evidence.versions.bazel},
                    {"name": "rustleaks:build:rules-rust", "value": evidence.versions.rules_rust},
                    {"name": "rustleaks:build:rust", "value": BAZEL_RUST_VERSION},
                    {"name": "rustleaks:source:commit", "value": evidence.commit},
                    {"name": "rustleaks:target", "value": evidence.target},
                    {"name": "rustleaks:lockfiles", "value": serde_json::to_string(evidence.lock_digests).map_err(|error| format!("cannot serialize lock digests: {error}"))?},
                ],
            },
            "components": components,
            "dependencies": dependencies,
        }))
    }
}

fn component(
    package: &Value,
    reference: &str,
    package_checksums: &BTreeMap<(String, String), String>,
) -> Result<Value, String> {
    let name = package["name"].as_str().ok_or("Cargo package omits name")?;
    let version = package["version"]
        .as_str()
        .ok_or("Cargo package omits version")?;
    let mut value = json!({
        "type": "library",
        "bom-ref": reference,
        "name": name,
        "version": version,
        "purl": reference,
    });
    if let Some(license) = package["license"].as_str() {
        value["licenses"] = json!([{"expression": license}]);
    } else if let Some(file) = package["license_file"].as_str() {
        let file = Path::new(file)
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or("Cargo license file has no portable name")?;
        value["licenses"] = json!([{"license": {"name": format!("License file: {file}")}}]);
    }
    if is_registry(package) {
        let checksum = package_checksums
            .get(&(name.to_owned(), version.to_owned()))
            .ok_or_else(|| format!("Cargo.lock omits checksum for {name} {version}"))?;
        value["hashes"] = json!([{"alg": "SHA-256", "content": checksum}]);
    }
    Ok(value)
}

/// The provenance statement of the release archive. `byproducts` are the
/// SBOM and, for a GNU bundle, the corresponding source and relink proof.
fn provenance(evidence: &ReleaseEvidence<'_>, byproducts: &[(&str, &str)]) -> Value {
    let workflow = format!(
        "{REPOSITORY}/.github/workflows/release-dry-run.yml@{}",
        evidence.commit
    );
    let mut resolved = vec![json!({
        "uri": format!("git+{REPOSITORY}@{}", evidence.commit),
        "digest": {"gitCommit": evidence.commit},
    })];
    for name in ["Cargo.lock", "cargo-bazel-lock.json", "MODULE.bazel.lock"] {
        resolved.push(json!({
            "name": name,
            "uri": format!("{REPOSITORY}/blob/{}/{name}", evidence.commit),
            "digest": {"sha256": evidence.lock_digests[name]},
        }));
    }
    json!({
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [resource(evidence.artifact_name, evidence.artifact_sha256)],
        "predicateType": "https://slsa.dev/provenance/v1",
        "predicate": {
            "buildDefinition": {
                "buildType": format!("{REPOSITORY}/blob/{}/docs/dev/releasing.md#non-publishing-release-candidate", evidence.commit),
                "externalParameters": {
                    "bazelConfig": evidence.bazel_config,
                    "features": ["archives"],
                    "target": evidence.target,
                },
                "internalParameters": {
                    "bazelVersion": evidence.versions.bazel,
                    "rulesRustVersion": evidence.versions.rules_rust,
                    "rustVersion": BAZEL_RUST_VERSION,
                },
                "resolvedDependencies": resolved,
            },
            "runDetails": {
                "builder": {"id": workflow},
                "metadata": {"invocationId": format!("dry-run:{}:{}", evidence.commit, evidence.target)},
                "byproducts": byproducts
                    .iter()
                    .map(|(name, sha256)| resource(name, sha256))
                    .collect::<Vec<_>>(),
            },
        },
    })
}

fn bind_runtime_evidence(
    notices: &mut notices::Bundle,
    evidence: Option<&Value>,
) -> Result<(), String> {
    if let Some(evidence) = evidence {
        notices.index["runtime_input_evidence"] = evidence.clone();
        notices.files.insert(
            "licenses/index.json".into(),
            notices::json_bytes(&notices.index)?,
        );
    }
    Ok(())
}

fn notice_manifest(notices: &notices::Bundle) -> Result<Value, String> {
    Ok(json!({
        "index": "licenses/index.json",
        "sha256": sha256_bytes(notices.files.get("licenses/index.json").ok_or("notice index is missing")?),
        "components": notices.index["components"].as_array().ok_or("notice components are missing")?.len(),
        "documents": notices.files.len() - 1,
    }))
}

fn bind_corresponding_source(
    notices: &mut notices::Bundle,
    source: Option<&Value>,
    proof: Option<&Value>,
) -> Result<(), String> {
    match (source, proof) {
        (Some(source), Some(proof)) => {
            notices.index["corresponding_source"] = json!({"archive":source,"relink_proof":proof});
            notices.files.insert(
                "licenses/index.json".into(),
                notices::json_bytes(&notices.index)?,
            );
        }
        (None, None) => {}
        _ => return Err("corresponding source and relink proof must be bound together".into()),
    }
    Ok(())
}

fn archive_documents(
    root: &Path,
    commit: &str,
    notices: &notices::Bundle,
) -> Result<BTreeMap<String, (Vec<u8>, u32)>, String> {
    let mut files = notices
        .files
        .iter()
        .map(|(path, bytes)| (path.clone(), (bytes.clone(), 0o644)))
        .collect::<BTreeMap<_, _>>();
    for path in ["LICENSE", "NOTICE", "README.md"] {
        files.insert(
            path.to_owned(),
            (committed_file_bytes(root, commit, path)?, 0o644),
        );
    }
    Ok(files)
}

fn write_archive(
    destination: &Path,
    stem: &str,
    files: &BTreeMap<String, (Vec<u8>, u32)>,
) -> Result<(), String> {
    let file = fs::File::create(destination).map_err(|error| {
        format!(
            "cannot create release archive {}: {error}",
            destination.display()
        )
    })?;
    let mut archive = tar::Builder::new(crate::tooling::deterministic_gzip(file));
    archive.mode(tar::HeaderMode::Deterministic);
    for (name, (bytes, mode)) in files {
        notices::portable_path(name)?;
        let mut header = tar::Header::new_gnu();
        header.set_size(bytes.len() as u64);
        header.set_mode(*mode);
        header.set_uid(0);
        header.set_gid(0);
        header.set_mtime(0);
        header.set_entry_type(tar::EntryType::Regular);
        header.set_cksum();
        archive
            .append_data(&mut header, format!("{stem}/{name}"), bytes.as_slice())
            .map_err(|error| format!("cannot append {name} to release archive: {error}"))?;
    }
    archive
        .into_inner()
        .map_err(|error| format!("cannot finalize release archive: {error}"))?
        .finish()
        .map_err(|error| format!("cannot finalize release gzip stream: {error}"))?;
    Ok(())
}

struct ExpectedArchiveMember {
    size: u64,
    mode: u32,
    sha256: String,
}

/// Checks the release archive against the expected inventory and returns
/// the bytes of its executable, which match `binary_sha256` and
/// `binary_size`.
#[expect(
    clippy::too_many_lines,
    reason = "check each raw header against the trusted inventory before reading its bounded payload"
)]
fn validate_archive(
    path: &Path,
    archive_name: &str,
    documents: &BTreeMap<String, (Vec<u8>, u32)>,
    binary_sha256: &str,
    binary_size: u64,
) -> Result<Vec<u8>, String> {
    validate_binary_size(binary_size)?;
    let stem = archive_name
        .strip_suffix(".tar.gz")
        .ok_or("release archive name must end in .tar.gz")?;
    let (binary_name, binary_mode) = binary_member(stem);
    let mut expected = documents
        .iter()
        .map(|(name, (bytes, mode))| {
            (
                format!("{stem}/{name}"),
                ExpectedArchiveMember {
                    size: bytes.len() as u64,
                    mode: *mode,
                    sha256: sha256_bytes(bytes),
                },
            )
        })
        .collect::<BTreeMap<_, _>>();
    let binary_path = format!("{stem}/{binary_name}");
    expected.insert(
        binary_path.clone(),
        ExpectedArchiveMember {
            size: binary_size,
            mode: binary_mode,
            sha256: binary_sha256.into(),
        },
    );
    let mut binary = Vec::new();
    if expected.len() > 4096 {
        return Err("native archive inventory exceeds its member limit".into());
    }
    let max_path = expected
        .keys()
        .map(String::len)
        .max()
        .ok_or("native archive inventory is empty")?;
    if max_path > 4096 {
        return Err("native archive path exceeds its byte limit".into());
    }
    let mut stream_size = 1024_u64;
    for (path, member) in &expected {
        notices::portable_path(path)?;
        stream_size = add_tar_member_size(stream_size, member.size)?;
        if path.len() > 100 {
            stream_size = add_tar_member_size(stream_size, path.len() as u64 + 1)?;
        }
    }
    let file = canonical_gzip_file(path, stream_size)?;
    let mut archive = tar::Archive::new(GzDecoder::new(BufReader::new(file)).take(stream_size + 1));
    let mut paths = BTreeSet::new();
    let mut previous = String::new();
    let mut long_name: Option<String> = None;
    for (raw_count, entry) in archive
        .entries()
        .map_err(|error| format!("cannot read release archive: {error}"))?
        .raw(true)
        .enumerate()
    {
        if raw_count >= expected.len() * 2 {
            return Err("release archive exceeds its raw member limit".into());
        }
        let mut entry = entry.map_err(|error| format!("cannot read release entry: {error}"))?;
        let header = entry.header();
        if header.as_gnu().is_none()
            || header.uid().map_err(|error| error.to_string())? != 0
            || header.gid().map_err(|error| error.to_string())? != 0
            || header.mtime().map_err(|error| error.to_string())? != 0
        {
            return Err("release entry has unsupported or nondeterministic header metadata".into());
        }
        if header.entry_type().is_gnu_longname() {
            if long_name.is_some()
                || header.path_bytes().as_ref() != b"././@LongLink"
                || header.mode().map_err(|error| error.to_string())? != 0o644
                || entry.size() <= 101
                || entry.size() > max_path as u64 + 1
            {
                return Err(
                    "release archive contains invalid or oversized GNU path metadata".into(),
                );
            }
            let size = entry.size();
            let mut bytes =
                Vec::with_capacity(usize::try_from(size).map_err(|error| error.to_string())?);
            entry
                .read_to_end(&mut bytes)
                .map_err(|error| error.to_string())?;
            if bytes.len() as u64 != size || bytes.pop() != Some(0) || bytes.contains(&0) {
                return Err(
                    "release GNU path metadata is not one bounded NUL-terminated path".into(),
                );
            }
            let path = String::from_utf8(bytes).map_err(|_| "release GNU path is not UTF-8")?;
            if !expected.contains_key(&path) {
                return Err(format!("unexpected release GNU path {path}"));
            }
            long_name = Some(path);
            continue;
        }
        if !header.entry_type().is_file() {
            return Err(
                "release archive contains unsupported non-file or extended metadata".into(),
            );
        }
        let raw_path = header.path_bytes();
        let path = if let Some(path) = long_name.take() {
            let mut truncated = 100;
            while !path.is_char_boundary(truncated) {
                truncated -= 1;
            }
            if raw_path.as_ref() != &path.as_bytes()[..truncated] {
                return Err("release GNU path header does not match its bounded extension".into());
            }
            path
        } else {
            std::str::from_utf8(raw_path.as_ref())
                .map_err(|_| "release entry path is not UTF-8")?
                .to_owned()
        };
        let member = expected
            .get(&path)
            .ok_or_else(|| format!("unexpected release archive entry {path}"))?;
        if path <= previous || !paths.insert(path.clone()) {
            return Err(format!(
                "release archive entries are duplicated or unordered at {path}"
            ));
        }
        if entry.size() != member.size || member.size == 0 {
            return Err(format!(
                "release entry {path} size differs from the exact expected size"
            ));
        }
        if header.mode().map_err(|error| error.to_string())? != member.mode {
            return Err(format!(
                "release entry {path} mode differs from its expected mode"
            ));
        }
        previous.clone_from(&path);
        let is_binary = path == binary_path;
        let mut digest = Sha256::new();
        let mut count = 0_u64;
        let mut buffer = vec![0_u8; 64 * 1024];
        loop {
            let read = entry
                .read(&mut buffer)
                .map_err(|error| format!("cannot read release entry {path}: {error}"))?;
            if read == 0 {
                break;
            }
            count += read as u64;
            if count > member.size {
                return Err("release entry exceeded its exact byte limit".into());
            }
            digest.update(&buffer[..read]);
            if is_binary {
                binary.extend_from_slice(&buffer[..read]);
            }
        }
        let encoded = hex_lower(&digest.finalize());
        if count != member.size || encoded != member.sha256 {
            return Err(format!(
                "release entry {path} differs from its committed bytes or selected binary"
            ));
        }
    }
    if long_name.is_some() || paths.len() != expected.len() {
        return Err(
            "release archive omits expected entries or ends with orphaned GNU path metadata".into(),
        );
    }
    let mut reader = archive.into_inner();
    let mut trailer = [0_u8; 512];
    reader
        .read_exact(&mut trailer)
        .map_err(|error| format!("release archive omits its complete tar trailer: {error}"))?;
    let mut extra = [0_u8; 1];
    if trailer != [0; 512] || reader.read(&mut extra).map_err(|error| error.to_string())? != 0 {
        return Err("release archive has noncanonical or excessive tar trailing data".into());
    }
    let mut compressed = reader.into_inner().into_inner();
    if compressed
        .read(&mut extra)
        .map_err(|error| error.to_string())?
        != 0
    {
        return Err("release archive has trailing compressed data or multiple gzip streams".into());
    }
    Ok(binary)
}

fn add_tar_member_size(total: u64, payload: u64) -> Result<u64, String> {
    let padded = payload
        .checked_add(511)
        .map(|size| size / 512 * 512)
        .ok_or("release archive member size overflow")?;
    total
        .checked_add(512)
        .and_then(|size| size.checked_add(padded))
        .filter(|size| *size <= MAX_NATIVE_ARCHIVE_BYTES)
        .ok_or_else(|| "native archive exceeds its decompressed size limit".into())
}

fn canonical_gzip_file(path: &Path, stream_size: u64) -> Result<fs::File, String> {
    let mut file = fs::File::open(path)
        .map_err(|error| format!("cannot open release archive {}: {error}", path.display()))?;
    if file.metadata().map_err(|error| error.to_string())?.len()
        > stream_size + stream_size / 100 + 65536
    {
        return Err("release archive exceeds its compressed size limit".into());
    }
    let mut header = [0_u8; 10];
    file.read_exact(&mut header)
        .map_err(|error| error.to_string())?;
    if header != [31, 139, 8, 0, 0, 0, 0, 0, 2, 255] {
        return Err("release archive has noncanonical or extensible gzip metadata".into());
    }
    file.rewind().map_err(|error| error.to_string())?;
    Ok(file)
}

fn validate_binary_size(size: u64) -> Result<(), String> {
    if size == 0 || size > MAX_NATIVE_BINARY_BYTES {
        return Err("release binary size exceeds the supported artifact range".into());
    }
    Ok(())
}

fn lock_digests(root: &Path, commit: &str) -> Result<Value, String> {
    Ok(json!({
        "Cargo.lock": committed_file_sha256(root, commit, "Cargo.lock")?,
        "cargo-bazel-lock.json": committed_file_sha256(root, commit, "cargo-bazel-lock.json")?,
        "MODULE.bazel.lock": committed_file_sha256(root, commit, "MODULE.bazel.lock")?,
    }))
}

fn committed_file_sha256(root: &Path, commit: &str, path: &str) -> Result<String, String> {
    Ok(sha256_bytes(&committed_file_bytes(root, commit, path)?))
}

fn committed_file_bytes(root: &Path, commit: &str, path: &str) -> Result<Vec<u8>, String> {
    notices::portable_path(path)?;
    let object = format!("{commit}:{path}");
    let output = Command::new("git")
        .current_dir(root)
        .args(["cat-file", "blob", &object])
        .output()
        .map_err(|error| format!("failed to read committed release input {object}: {error}"))?;
    if !output.status.success() {
        return Err(format!(
            "git cat-file failed for committed release input {object}: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    Ok(output.stdout)
}

fn cargo_lock_checksums(root: &Path) -> Result<BTreeMap<(String, String), String>, String> {
    crate::cargo_lock::LockFile::read(&root.join("Cargo.lock"))?.checksums()
}

/// The Bazel and `rules_rust` versions of the release build.
struct BuildVersions {
    bazel: String,
    rules_rust: String,
}

/// Checks the release settings of `MODULE.bazel` and returns the build
/// versions: Bazel from `.bazelversion`, and `rules_rust` from its
/// `bazel_dep` in `MODULE.bazel`.
fn workspace_versions(root: &Path) -> Result<BuildVersions, String> {
    let module = fs::read_to_string(root.join("MODULE.bazel"))
        .map_err(|error| format!("cannot read MODULE.bazel: {error}"))?;
    let expected = format!("version = \"{RELEASE_VERSION}\"");
    if !module.contains(&expected) {
        return Err(format!(
            "MODULE.bazel omits exact release setting {expected}"
        ));
    }
    let rust = crate::pins::module_rust_version(&module)?;
    if rust != BAZEL_RUST_VERSION {
        return Err(format!(
            "MODULE.bazel builds with Rust {rust}, not the release Rust {BAZEL_RUST_VERSION}"
        ));
    }
    let bazel = read_trimmed(&root.join(".bazelversion"))?;
    if !exact_version(&bazel) {
        return Err(format!(
            ".bazelversion must name one Bazel release, not {bazel:?}"
        ));
    }
    Ok(BuildVersions {
        bazel,
        rules_rust: bazel_dep_version(&module, "rules_rust")?,
    })
}

/// The version of the one `bazel_dep(name = "NAME", version = "VERSION")`
/// line for `name` in `module`.
fn bazel_dep_version(module: &str, name: &str) -> Result<String, String> {
    let prefix = format!("bazel_dep(name = \"{name}\", version = \"");
    let versions = module
        .lines()
        .filter_map(|line| line.trim().strip_prefix(&prefix)?.strip_suffix("\")"))
        .collect::<Vec<_>>();
    match versions.as_slice() {
        [version] if exact_version(version) => Ok((*version).to_owned()),
        _ => Err(format!(
            "MODULE.bazel must have one bazel_dep line for {name} with an exact version"
        )),
    }
}

/// Whether `version` names one release, such as `9.2.0` or `0.72.0`, and
/// not a Bazelisk alias such as `latest` or `9.x`.
fn exact_version(version: &str) -> bool {
    version.starts_with(|first: char| first.is_ascii_digit())
        && version
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'+'))
        && !version
            .split('.')
            .any(|part| part.is_empty() || part.eq_ignore_ascii_case("x"))
}

fn validate_reproducibility_proof(
    proof: &Path,
    binary_sha256: &str,
    size: usize,
) -> Result<(), String> {
    let proof = read_json(proof)?;
    if proof["schemaVersion"] != 1
        || proof["identical"] != true
        || proof["sha256"] != binary_sha256
        || proof["size"].as_u64() != Some(size as u64)
    {
        return Err("reproducibility proof does not match the selected binary".into());
    }
    Ok(())
}

fn validate_commit(commit: &str) -> Result<(), String> {
    if commit.len() != 40
        || !commit
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err("release commit must be a full lowercase Git object ID".into());
    }
    Ok(())
}

fn validate_glibc(target: &str, glibc: &str) -> Result<(), String> {
    let is_gnu = target.ends_with("linux-gnu");
    if is_gnu == (glibc == "none") {
        return Err(if is_gnu {
            "GNU release artifacts require a measured glibc baseline".into()
        } else {
            "non-GNU release artifacts must use glibc baseline `none`".into()
        });
    }
    if is_gnu
        && (!glibc.starts_with("GLIBC_")
            || glibc[6..].is_empty()
            || !glibc[6..]
                .bytes()
                .all(|byte| byte.is_ascii_digit() || byte == b'.'))
    {
        return Err("glibc baseline must use the form GLIBC_X.Y".into());
    }
    Ok(())
}

fn target_config(target: &str) -> Result<&'static str, String> {
    TARGETS
        .iter()
        .find_map(|(candidate, config)| (*candidate == target).then_some(*config))
        .ok_or_else(|| format!("unsupported release target {target}"))
}

fn identity(package: &Value) -> Result<String, String> {
    Ok(format!(
        "{}-{}",
        package["name"].as_str().ok_or("package omits name")?,
        package["version"].as_str().ok_or("package omits version")?
    ))
}

fn is_registry(package: &Value) -> bool {
    package["source"]
        .as_str()
        .is_some_and(|source| source.starts_with("registry+"))
}

fn bazel_mentions(labels: &str, identity: &str) -> bool {
    labels.contains(&format!("@crates//{identity}:"))
        || labels.contains(&format!("crates__{}//:", identity.replace('+', "-")))
}

fn dependency_is_selected(
    package: &Value,
    node: &Value,
    dependency: &Value,
) -> Result<bool, String> {
    let relevant_kind = dependency["dep_kinds"]
        .as_array()
        .ok_or("Cargo dependency omits kinds")?
        .iter()
        .any(|kind| kind["kind"].is_null() || kind["kind"] == "build");
    if !relevant_kind {
        return Ok(false);
    }
    let dependency_name = dependency["name"]
        .as_str()
        .ok_or("Cargo dependency omits name")?;
    let declarations = package["dependencies"]
        .as_array()
        .ok_or("Cargo package omits dependency declarations")?
        .iter()
        .filter(|declaration| {
            declaration["rename"]
                .as_str()
                .or_else(|| declaration["name"].as_str())
                .is_some_and(|name| normalize_dependency_name(name) == dependency_name)
        })
        .collect::<Vec<_>>();
    if declarations.is_empty() {
        return Err(format!(
            "Cargo package omits declaration for resolved dependency {dependency_name}"
        ));
    }
    if declarations
        .iter()
        .any(|declaration| declaration["optional"] == false)
    {
        return Ok(true);
    }
    Ok(active_optional_dependencies(package, node)?.contains(dependency_name))
}

fn active_optional_dependencies(package: &Value, node: &Value) -> Result<BTreeSet<String>, String> {
    let features = package["features"]
        .as_object()
        .ok_or("Cargo package omits features")?;
    let mut pending = node["features"]
        .as_array()
        .ok_or("Cargo node omits active features")?
        .iter()
        .map(|feature| {
            feature
                .as_str()
                .map(str::to_owned)
                .ok_or_else(|| "Cargo feature name is not a string".to_owned())
        })
        .collect::<Result<VecDeque<_>, _>>()?;
    let mut expanded = BTreeSet::new();
    let mut active = BTreeSet::new();
    while let Some(feature) = pending.pop_front() {
        if !expanded.insert(feature.clone()) {
            continue;
        }
        let Some(values) = features.get(&feature).and_then(Value::as_array) else {
            active.insert(feature);
            continue;
        };
        for value in values {
            let value = value
                .as_str()
                .ok_or("Cargo feature value is not a string")?;
            if let Some(dependency) = value.strip_prefix("dep:") {
                active.insert(normalize_dependency_name(dependency));
            } else if let Some((dependency, _)) = value.split_once('/') {
                if dependency.strip_suffix('?').is_none() {
                    active.insert(normalize_dependency_name(dependency));
                }
            } else if features.contains_key(value) {
                pending.push_back(value.to_owned());
            } else {
                active.insert(normalize_dependency_name(value));
            }
        }
    }
    Ok(active)
}

fn normalize_dependency_name(name: &str) -> String {
    name.replace('-', "_")
}

fn purl(package: &Value) -> Result<String, String> {
    Ok(format!(
        "pkg:cargo/{}@{}",
        percent_encode(package["name"].as_str().ok_or("package omits name")?),
        percent_encode(package["version"].as_str().ok_or("package omits version")?)
    ))
}

fn percent_encode(value: &str) -> String {
    let mut encoded = String::new();
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_' | b'~') {
            encoded.push(char::from(byte));
        } else {
            encoded.push('%');
            encoded.push(char::from(b"0123456789ABCDEF"[usize::from(byte >> 4)]));
            encoded.push(char::from(b"0123456789ABCDEF"[usize::from(byte & 0x0f)]));
        }
    }
    encoded
}

fn write_json(path: &Path, value: &Value) -> Result<(), String> {
    let mut bytes = serde_json::to_vec_pretty(value)
        .map_err(|error| format!("cannot encode {}: {error}", path.display()))?;
    bytes.push(b'\n');
    fs::write(path, bytes).map_err(|error| format!("cannot write {}: {error}", path.display()))
}

/// Writes `value` as a JSON file and returns the SHA-256 of the file.
fn write_json_sha256(path: &Path, value: &Value) -> Result<String, String> {
    write_json(path, value)?;
    sha256_file(path)
}

fn read_json(path: &Path) -> Result<Value, String> {
    let bytes = crate::tooling::read_bounded(path, MAX_RELEASE_METADATA_BYTES)
        .map_err(|error| format!("release JSON file: {error}"))?;
    serde_json::from_slice(&bytes)
        .map_err(|error| format!("cannot decode JSON file {}: {error}", path.display()))
}

fn read_trimmed(path: &Path) -> Result<String, String> {
    fs::read_to_string(path)
        .map(|value| value.trim().to_owned())
        .map_err(|error| format!("cannot read {}: {error}", path.display()))
}

/// The non-empty string `key` of a JSON record.
fn string<'a>(value: &'a Value, key: &str) -> Result<&'a str, String> {
    value[key]
        .as_str()
        .filter(|value| !value.is_empty())
        .ok_or_else(|| format!("record omits the non-empty string {key}"))
}

/// Fails unless `bytes` have the SHA-256 digest `expected`. `what` names
/// the file in the error.
fn check_digest(bytes: &[u8], expected: &str, what: &str) -> Result<(), String> {
    if sha256_bytes(bytes) != expected {
        return Err(format!(
            "{what}: SHA-256 digest differs from the reviewed one"
        ));
    }
    Ok(())
}

fn required_pointer<'a>(value: &'a Value, pointer: &str) -> Result<&'a str, String> {
    value
        .pointer(pointer)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("release manifest omits {pointer}"))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::fs;
    use std::io::{Read as _, Write as _};
    use std::process::Command;

    use serde_json::{Value, json};

    use super::{
        active_optional_dependencies, bazel_dep_version, bazel_mentions, bind_corresponding_source,
        bundle_entries, checksums, compare_bundle_maps, dependency_is_selected, exact_version,
        lock_digests, notice_manifest, percent_encode, sha256_bytes, sha256_file, target_config,
        validate_archive, validate_commit, validate_glibc, validate_output_directory,
        verify_checksums, workspace_versions, write_archive,
    };

    #[test]
    fn usage_names_every_subcommand_and_rejects_wrong_arguments() {
        let usage = crate::subcommand_usage("release-artifact", super::COMMANDS);
        for (name, arguments, _) in super::COMMANDS {
            assert!(usage.contains(&format!("{name} {arguments}")), "{name}");
        }
        let root = std::path::Path::new("/nonexistent-release-artifact-root");
        for arguments in [
            vec![],
            vec!["unknown".to_owned()],
            vec!["verify".to_owned()],
            vec!["notices".to_owned(), "--write".to_owned()],
            vec!["prepare".to_owned(); 7],
        ] {
            assert_eq!(
                crate::run_subcommand("release-artifact", super::COMMANDS, root, &arguments)
                    .unwrap_err(),
                usage
            );
        }
    }

    #[test]
    fn accepts_only_the_release_matrix() {
        assert!(
            super::TARGETS
                .iter()
                .map(|(target, _)| *target)
                .eq(crate::REQUIRED_TARGETS.iter().copied())
        );
        assert_eq!(
            target_config("aarch64-unknown-linux-musl").unwrap(),
            "release-linux-aarch64-musl"
        );
        assert!(target_config("wasm32-unknown-unknown").is_err());
    }

    #[test]
    fn native_archive_checks_exact_notices_binary_modes_and_inventory() {
        let root = crate::tooling::ScopedTempDir::new("notice-archive-validation").unwrap();
        let stem = "rustleaks-1.0-x86_64-unknown-linux-gnu";
        let path = root.path.join(format!("{stem}.tar.gz"));
        let document_names = [
            "LICENSE",
            "NOTICE",
            "README.md",
            "licenses/index.json",
            "licenses/packages/example/LICENSE-MIT",
            "licenses/packages/example/LICENSE-APACHE",
            "licenses/packages/example/src/unicode_tables/LICENSE-UNICODE",
            "licenses/packages/example/nested/NOTICE",
            "licenses/packages/custom/COPYING",
        ];
        let documents = document_names
            .into_iter()
            .map(|name| {
                (
                    name.to_owned(),
                    (
                        format!("independent synthetic bytes for {name}\r\n").into_bytes(),
                        0o644,
                    ),
                )
            })
            .collect::<BTreeMap<_, _>>();
        let mut files = documents.clone();
        files.insert("rustleaks".into(), (b"synthetic binary".to_vec(), 0o755));
        let digest = sha256_bytes(b"synthetic binary");
        let archive_name = format!("{stem}.tar.gz");
        write_archive(&path, stem, &files).unwrap();
        // `verify` runs the executable check on the returned bytes.
        let binary = validate_archive(
            &path,
            &archive_name,
            &documents,
            &digest,
            b"synthetic binary".len() as u64,
        )
        .unwrap();
        assert_eq!(binary, b"synthetic binary");
        let first = fs::read(&path).unwrap();
        write_archive(&path, stem, &files).unwrap();
        assert_eq!(fs::read(&path).unwrap(), first);
        for name in document_names {
            let mut missing = files.clone();
            missing.remove(name);
            write_archive(&path, stem, &missing).unwrap();
            assert!(
                validate_archive(
                    &path,
                    &archive_name,
                    &documents,
                    &digest,
                    b"synthetic binary".len() as u64
                )
                .is_err(),
                "accepted missing {name}"
            );
            let mut changed = files.clone();
            changed.get_mut(name).unwrap().0.push(b'x');
            write_archive(&path, stem, &changed).unwrap();
            assert!(
                validate_archive(
                    &path,
                    &archive_name,
                    &documents,
                    &digest,
                    b"synthetic binary".len() as u64
                )
                .is_err(),
                "accepted changed {name}"
            );
        }
        files.get_mut("rustleaks").unwrap().1 = 0o644;
        write_archive(&path, stem, &files).unwrap();
        assert!(
            validate_archive(
                &path,
                &archive_name,
                &documents,
                &digest,
                b"synthetic binary".len() as u64
            )
            .is_err()
        );
        files.get_mut("rustleaks").unwrap().1 = 0o755;
        files.insert("licenses/unindexed".into(), (b"unindexed".to_vec(), 0o644));
        write_archive(&path, stem, &files).unwrap();
        assert!(
            validate_archive(
                &path,
                &archive_name,
                &documents,
                &digest,
                b"synthetic binary".len() as u64
            )
            .is_err()
        );
    }

    fn write_raw_native_tar(path: &std::path::Path, bytes: &[u8]) {
        let file = fs::File::create(path).unwrap();
        let mut gzip = crate::tooling::deterministic_gzip(file);
        gzip.write_all(bytes).unwrap();
        gzip.finish().unwrap();
    }

    fn raw_native_header(name: &[u8], kind: u8, size: u64) -> Vec<u8> {
        let mut header = tar::Header::new_gnu();
        assert!(name.len() <= 100);
        header.as_mut_bytes()[..name.len()].copy_from_slice(name);
        header.set_mode(0o644);
        header.set_uid(0);
        header.set_gid(0);
        header.set_mtime(0);
        header.set_entry_type(tar::EntryType::new(kind));
        header.set_size(size);
        header.set_cksum();
        header.as_bytes().to_vec()
    }

    #[test]
    fn native_archive_rejects_unknown_huge_or_extended_members_before_payload_reads() {
        let root = crate::tooling::ScopedTempDir::new("native-archive-early-limits").unwrap();
        let path = root.path.join("native.tar.gz");
        let digest = sha256_bytes(b"native binary");
        for (name, kind, size, message) in [
            (
                b"native/unexpected".as_slice(),
                b'0',
                1_u64 << 40,
                "unexpected release archive entry",
            ),
            (
                b"native/rustleaks".as_slice(),
                b'0',
                1_u64 << 40,
                "size differs",
            ),
            (b"native/rustleaks".as_slice(), b'0', 0, "size differs"),
            (
                b"././@LongLink".as_slice(),
                b'L',
                1_u64 << 40,
                "oversized GNU path metadata",
            ),
            (
                b"pax".as_slice(),
                b'x',
                1_u64 << 40,
                "unsupported non-file or extended metadata",
            ),
            (
                b"native/../escape".as_slice(),
                b'0',
                1_u64 << 40,
                "unexpected release archive entry",
            ),
        ] {
            let mut raw = raw_native_header(name, kind, size);
            raw.extend_from_slice(&[0; 1024]);
            write_raw_native_tar(&path, &raw);
            let error = validate_archive(&path, "native.tar.gz", &BTreeMap::new(), &digest, 13)
                .unwrap_err();
            assert!(
                error.contains(message),
                "expected early {message}, got {error}"
            );
        }
        assert!(super::validate_binary_size(0).is_err());
        assert!(super::validate_binary_size(128 * 1024 * 1024 + 1).is_err());
    }

    #[test]
    fn native_archive_accepts_bounded_unicode_long_paths_and_rejects_trailer_changes() {
        let root = crate::tooling::ScopedTempDir::new("native-archive-long-path").unwrap();
        let path = root.path.join("native.tar.gz");
        let name = format!("licenses/{}/LICENSE", "unicode-é-".repeat(14));
        let documents =
            BTreeMap::from([(name, (b"synthetic Unicode attribution".to_vec(), 0o644))]);
        let mut files = documents.clone();
        files.insert("rustleaks".into(), (b"native binary".to_vec(), 0o755));
        let digest = sha256_bytes(b"native binary");
        write_archive(&path, "native", &files).unwrap();
        validate_archive(&path, "native.tar.gz", &documents, &digest, 13).unwrap();
        let gzip = fs::read(&path).unwrap();
        let mut raw = Vec::new();
        flate2::read::GzDecoder::new(gzip.as_slice())
            .read_to_end(&mut raw)
            .unwrap();
        write_raw_native_tar(&path, &raw[..raw.len() - 512]);
        assert!(
            validate_archive(&path, "native.tar.gz", &documents, &digest, 13)
                .unwrap_err()
                .contains("complete tar trailer")
        );
        raw.push(b'x');
        write_raw_native_tar(&path, &raw);
        assert!(
            validate_archive(&path, "native.tar.gz", &documents, &digest, 13)
                .unwrap_err()
                .contains("trailing data")
        );
        let mut trailing_gzip = gzip.clone();
        trailing_gzip.push(b'x');
        fs::write(&path, trailing_gzip).unwrap();
        assert!(
            validate_archive(&path, "native.tar.gz", &documents, &digest, 13)
                .unwrap_err()
                .contains("trailing compressed data")
        );
        let mut extra_metadata = gzip;
        extra_metadata[3] = 8;
        fs::write(&path, extra_metadata).unwrap();
        assert!(
            validate_archive(&path, "native.tar.gz", &documents, &digest, 13)
                .unwrap_err()
                .contains("gzip metadata")
        );
    }

    #[test]
    fn native_signed_index_binds_both_source_archive_and_relink_proof() {
        let mut bundle = super::notices::Bundle {
            index: json!({"schema_version":1,"components":[]}),
            files: BTreeMap::from([(
                "licenses/index.json".into(),
                b"independent initial index\n".to_vec(),
            )]),
        };
        let initial = notice_manifest(&bundle).unwrap();
        let source = json!({"file":"source.tar.gz","sha256":"a".repeat(64)});
        let proof = json!({"file":"source-relink.json","sha256":"b".repeat(64)});
        assert!(bind_corresponding_source(&mut bundle, Some(&source), None).is_err());
        bind_corresponding_source(&mut bundle, Some(&source), Some(&proof)).unwrap();
        assert_eq!(
            bundle.index["corresponding_source"],
            json!({"archive":source,"relink_proof":proof})
        );
        let bound = notice_manifest(&bundle).unwrap();
        assert_ne!(initial["sha256"], bound["sha256"]);
        let altered = json!({"file":"source-relink.json","sha256":"c".repeat(64)});
        bind_corresponding_source(&mut bundle, Some(&source), Some(&altered)).unwrap();
        assert_ne!(bound["sha256"], notice_manifest(&bundle).unwrap()["sha256"]);
    }

    #[test]
    fn gnu_bundle_inventory_requires_source_materials_and_proof_together() {
        let root = crate::tooling::ScopedTempDir::new("source-bundle-inventory").unwrap();
        for name in [
            "native.tar.gz",
            "native.cdx.json",
            "native.provenance.json",
            "manifest.json",
            "reproducibility.json",
            "SHA256SUMS",
        ] {
            fs::write(root.path.join(name), b"synthetic contents").unwrap();
        }
        let entries = |names: &[&str]| {
            names
                .iter()
                .map(|name| ((*name).to_owned(), "a".repeat(64)))
                .collect::<Vec<_>>()
        };
        let base = entries(&["native.tar.gz", "native.cdx.json", "native.provenance.json"]);
        let gnu = [
            base.clone(),
            entries(&["source.tar.gz", "source-relink.json"]),
        ]
        .concat();
        let packaged = [gnu.clone(), entries(&["native.deb", "native.rpm"])].concat();
        let check =
            |entries: &[(String, String)]| validate_output_directory(&root.path, "native", entries);
        check(&base).unwrap();
        assert!(check(&gnu).is_err());
        fs::write(root.path.join("source.tar.gz"), b"synthetic source archive").unwrap();
        assert!(check(&gnu).is_err());
        fs::write(
            root.path.join("source-relink.json"),
            b"synthetic relink proof",
        )
        .unwrap();
        check(&gnu).unwrap();
        assert!(check(&base).is_err());

        assert!(check(&packaged).is_err());
        fs::write(root.path.join("native.deb"), b"synthetic deb").unwrap();
        assert!(check(&packaged).is_err());
        fs::write(root.path.join("native.rpm"), b"synthetic rpm").unwrap();
        check(&packaged).unwrap();
        assert!(check(&gnu).is_err());

        // The attestation bundle may be present, but no other file, and no
        // file may be empty.
        fs::write(root.path.join("native.attestation.jsonl"), b"{}").unwrap();
        check(&packaged).unwrap();
        fs::write(root.path.join("native.sig"), b"synthetic").unwrap();
        assert!(check(&packaged).is_err());
        fs::remove_file(root.path.join("native.sig")).unwrap();
        fs::write(root.path.join("native.deb"), b"").unwrap();
        assert!(check(&packaged).is_err());
    }

    #[test]
    fn checksums_list_the_bound_files_once_in_bundle_order() {
        let digest = |byte: char| byte.to_string().repeat(64);
        let mut manifest = json!({
            "artifact": {"file": "native.tar.gz", "sha256": digest('a')},
            "sbom": {"file": "native.cdx.json", "sha256": digest('b')},
            "provenance": {"file": "native.provenance.json", "sha256": digest('c')},
            "correspondingSource": null,
            "sourceRelink": null,
        });
        assert_eq!(
            checksums(&bundle_entries(&manifest, &[]).unwrap()),
            format!(
                "{}  native.tar.gz\n{}  native.cdx.json\n{}  native.provenance.json\n",
                digest('a'),
                digest('b'),
                digest('c')
            )
        );
        manifest["correspondingSource"] = json!({"file": "source.tar.gz", "sha256": digest('d')});
        manifest["sourceRelink"] = json!({"file": "source-relink.json", "sha256": digest('e')});
        let packages = [
            ("native.deb".to_owned(), digest('f')),
            ("native.rpm".to_owned(), digest('0')),
        ];
        assert_eq!(
            checksums(&bundle_entries(&manifest, &packages).unwrap()),
            format!(
                "{}  native.tar.gz\n{}  native.cdx.json\n{}  native.provenance.json\n{}  source.tar.gz\n{}  source-relink.json\n{}  native.deb\n{}  native.rpm\n",
                digest('a'),
                digest('b'),
                digest('c'),
                digest('d'),
                digest('e'),
                digest('f'),
                digest('0')
            )
        );
        manifest["sbom"] = Value::Null;
        assert!(bundle_entries(&manifest, &[]).is_err());
    }

    #[test]
    fn bundle_files_must_match_their_checksums_and_the_exact_list() {
        let root = crate::tooling::ScopedTempDir::new("bundle-checksums").unwrap();
        let mut entries = Vec::new();
        for (name, bytes) in [
            ("native.tar.gz", b"synthetic archive".as_slice()),
            ("native.cdx.json", b"synthetic SBOM"),
            ("native.provenance.json", b"synthetic provenance"),
        ] {
            fs::write(root.path.join(name), bytes).unwrap();
            entries.push((name.to_owned(), sha256_bytes(bytes)));
        }
        let sums = checksums(&entries);
        let check = |text: &str| {
            fs::write(root.path.join("SHA256SUMS"), text).unwrap();
            verify_checksums(&root.path, &entries)
        };
        check(&sums).unwrap();
        // Another order, line ending or entry, or no final newline.
        let lines = sums.lines().collect::<Vec<_>>();
        assert!(check(&format!("{}\n{}\n{}\n", lines[1], lines[0], lines[2])).is_err());
        assert!(check(&sums.replace('\n', "\r\n")).is_err());
        assert!(check(&format!("{sums}{}  extra\n", "0".repeat(64))).is_err());
        assert!(check(sums.trim_end()).is_err());
        assert!(check(&"x".repeat(4097)).is_err());
        // A file that differs from its checksum.
        fs::write(root.path.join("native.cdx.json"), b"changed SBOM").unwrap();
        let error = check(&sums).unwrap_err();
        assert!(error.contains("native.cdx.json has SHA-256"), "{error}");
    }

    #[test]
    fn build_versions_come_from_bazelversion_and_the_rules_rust_dependency() {
        let module = "module(name = \"example\")\n\
            bazel_dep(name = \"rules_rust_extra\", version = \"1.0.0\")\n\
            # bazel_dep(name = \"rules_rust\", version = \"0.1.0\")\n\
            bazel_dep(name = \"rules_rust\", version = \"0.72.0\")\n";
        assert_eq!(bazel_dep_version(module, "rules_rust").unwrap(), "0.72.0");
        assert!(bazel_dep_version(module, "rules_python").is_err());
        let twice = format!("{module}bazel_dep(name = \"rules_rust\", version = \"0.73.0\")\n");
        assert!(bazel_dep_version(&twice, "rules_rust").is_err());
        assert!(
            bazel_dep_version(
                "bazel_dep(name = \"rules_rust\", version = \"latest\")",
                "rules_rust"
            )
            .is_err()
        );
        for (version, exact) in [
            ("9.2.0", true),
            ("9.3.0rc1", true),
            ("0.54.1.bcr.1", true),
            ("latest", false),
            ("9.x", false),
            ("9..0", false),
            ("", false),
            ("9.2.0 ", false),
        ] {
            assert_eq!(exact_version(version), exact, "{version:?}");
        }

        // The repository's own files name the versions of its release builds.
        let root = crate::workspace_root().unwrap();
        let versions = workspace_versions(&root).unwrap();
        assert_eq!(
            versions.bazel,
            fs::read_to_string(root.join(".bazelversion"))
                .unwrap()
                .trim()
        );
        assert!(
            fs::read_to_string(root.join("MODULE.bazel"))
                .unwrap()
                .contains(&format!(
                    "bazel_dep(name = \"rules_rust\", version = \"{}\")",
                    versions.rules_rust
                ))
        );
    }

    #[test]
    fn validates_candidate_identity_and_libc_evidence() {
        assert!(validate_commit(&"a".repeat(40)).is_ok());
        assert!(validate_commit("main").is_err());
        assert!(validate_glibc("x86_64-unknown-linux-gnu", "GLIBC_2.17").is_ok());
        assert!(validate_glibc("x86_64-unknown-linux-gnu", "none").is_err());
        assert!(validate_glibc("x86_64-apple-darwin", "none").is_ok());
    }

    #[test]
    fn matches_both_crate_universe_label_forms() {
        assert!(bazel_mentions(
            "@crates//serde-1.0.229:serde-1.0.229",
            "serde-1.0.229"
        ));
        assert!(bazel_mentions(
            "@@rules_rust++crate+crates__serde-1.0.229//:serde",
            "serde-1.0.229"
        ));
        assert!(!bazel_mentions("@other//serde", "serde-1.0.229"));
    }

    #[test]
    fn encodes_package_url_segments() {
        assert_eq!(percent_encode("1.1.4+spec-1.1.0"), "1.1.4%2Bspec-1.1.0");
    }

    #[test]
    fn complete_bundle_comparison_rejects_path_and_byte_differences() {
        let first = BTreeMap::from([
            ("manifest.json".to_owned(), b"same".to_vec()),
            ("rustleaks.tar.gz".to_owned(), b"archive".to_vec()),
        ]);
        assert!(compare_bundle_maps(&first, &first).is_ok());

        let missing = BTreeMap::from([("manifest.json".to_owned(), b"same".to_vec())]);
        assert!(compare_bundle_maps(&first, &missing).is_err());

        let changed = BTreeMap::from([
            ("manifest.json".to_owned(), b"same".to_vec()),
            ("rustleaks.tar.gz".to_owned(), b"changed".to_vec()),
        ]);
        assert!(compare_bundle_maps(&first, &changed).is_err());
    }

    #[test]
    fn committed_lock_digests_ignore_worktree_line_endings() {
        let directory = crate::tooling::ScopedTempDir::new("release-lock-digests").unwrap();
        let root = directory.path.clone();
        let git = |arguments: &[&str]| {
            let output = Command::new("git")
                .current_dir(&root)
                .args(arguments)
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "git {arguments:?} failed: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            output.stdout
        };
        git(&["init", "--quiet"]);
        git(&["config", "core.autocrlf", "false"]);
        git(&["config", "user.name", "Rustleaks test"]);
        git(&["config", "user.email", "rustleaks-test@example.invalid"]);

        let committed = [
            ("Cargo.lock", b"cargo\nlock\n".as_slice()),
            (
                "cargo-bazel-lock.json",
                b"{\n  \"lock\": true\n}\n".as_slice(),
            ),
            (
                "MODULE.bazel.lock",
                b"{\n  \"module\": true\n}\n".as_slice(),
            ),
        ];
        for (path, bytes) in committed {
            fs::write(root.join(path), bytes).unwrap();
        }
        git(&[
            "add",
            "Cargo.lock",
            "cargo-bazel-lock.json",
            "MODULE.bazel.lock",
        ]);
        git(&["commit", "--quiet", "-m", "test committed inputs"]);
        let commit = String::from_utf8(git(&["rev-parse", "HEAD"]))
            .unwrap()
            .trim()
            .to_owned();

        for (path, bytes) in committed {
            let crlf = String::from_utf8_lossy(bytes).replace('\n', "\r\n");
            fs::write(root.join(path), crlf).unwrap();
        }

        let digests = lock_digests(&root, &commit).unwrap();
        for (path, bytes) in committed {
            let expected = sha256_bytes(bytes);
            assert_eq!(digests[path].as_str(), Some(expected.as_str()));
            assert_ne!(sha256_file(&root.join(path)).unwrap(), expected);
        }
    }

    #[test]
    fn optional_dependencies_follow_the_active_feature_expansion() {
        let package = json!({
            "features": {
                "default": ["parse", "display"],
                "parse": ["dep:parser"],
                "display": ["dep:writer"],
                "preserve_order": ["dep:index-map"]
            },
            "dependencies": [
                {"name": "parser", "rename": null, "optional": true},
                {"name": "writer", "rename": null, "optional": true},
                {"name": "index-map", "rename": null, "optional": true}
            ]
        });
        let node = json!({"features": ["default"]});
        let active = active_optional_dependencies(&package, &node).unwrap();
        assert_eq!(active.into_iter().collect::<Vec<_>>(), ["parser", "writer"]);
        let parser = json!({
            "name": "parser",
            "dep_kinds": [{"kind": null, "target": null}]
        });
        let index_map = json!({
            "name": "index_map",
            "dep_kinds": [{"kind": null, "target": null}]
        });
        assert!(dependency_is_selected(&package, &node, &parser).unwrap());
        assert!(!dependency_is_selected(&package, &node, &index_map).unwrap());
    }
}
