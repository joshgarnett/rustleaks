//! The npm packages of the Node binding.
//!
//! - `npm-packages` writes the eight platform packages
//!   `@rustleaks/binding-<suffix>` from the templates in
//!   `release/node/templates/` and the addon that each lane built, copies
//!   the root package `rustleaks` that Bazel built, and packs all nine with
//!   the npm that ships with the pinned Node, offline and with scripts off.
//!   Each tarball must hold exactly its allowed files.
//! - `node-addon-check` reads one addon with `llvm-nm` and `llvm-readobj`:
//!   it may export only the two Node-API registration functions and the C
//!   functions of `rustleaks.h`, import only the declared Node-API functions
//!   and the system libraries, hold no C++ library, and link exactly the
//!   runtime components that its `THIRD_PARTY_NOTICES.txt` lists.
//! - `npm-local` runs both, and the consumer test, on this host.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde_json::Value;
use sha2::{Digest, Sha512};

use super::{
    PLATFORMS, Platform, check_version, platform_for_config, read, read_text, render, wrap, write,
};
use crate::tooling::command_output;

/// The scope of the platform packages.
const SCOPE: &str = "@rustleaks";
/// The root package.
const ROOT_PACKAGE: &str = "rustleaks";
/// The addon file that each lane keeps, as Bazel names it.
pub(super) const LANE_ADDON: &str = "rustleaks_node.node";
/// The addon file in a platform package, its `main`.
const PACKAGE_ADDON: &str = "rustleaks.node";
/// The third-party notices of a platform package.
const PACKAGE_NOTICES: &str = "THIRD_PARTY_NOTICES.txt";
/// The files of a platform package tarball, and nothing else.
const PLATFORM_FILES: &[&str] = &[
    "LICENSE",
    "NOTICE",
    "README.md",
    PACKAGE_NOTICES,
    "package.json",
    PACKAGE_ADDON,
];
/// Files that the root package tarball must hold.
const ROOT_REQUIRED: &[&str] = &["LICENSE", "README.md", "package.json"];
/// Scripts that npm runs on install or pack. The packages have none, so
/// installing with or without `--ignore-scripts` is the same.
const LIFECYCLE_SCRIPTS: &[&str] = &[
    "preinstall",
    "install",
    "postinstall",
    "prepublish",
    "preprepare",
    "prepare",
    "postprepare",
    "prepack",
    "postpack",
];
/// The functions that Node looks up to register an addon.
const REGISTRATION: &[&str] = &[
    "napi_register_module_v1",
    "node_api_module_get_api_version_v1",
];
/// What the placeholder addon of a local run holds in place of a platform
/// that this host cannot build. Never published.
const PLACEHOLDER: &[u8] = b"placeholder for a local packaging test; not a Node addon\n";

/// The `process.platform` and npm `os` value of a platform.
fn node_os(platform: &Platform) -> &'static str {
    if platform.windows {
        "win32"
    } else if platform.config.starts_with("macos") {
        "darwin"
    } else {
        "linux"
    }
}

/// The `process.arch` and npm `cpu` value of a platform.
fn node_cpu(platform: &Platform) -> &'static str {
    if platform.target.starts_with("x86_64") {
        "x64"
    } else {
        "arm64"
    }
}

/// The npm `libc` value of a Linux platform.
fn node_libc(platform: &Platform) -> Option<&'static str> {
    match node_os(platform) {
        "linux" if platform.musl => Some("musl"),
        "linux" => Some("glibc"),
        _ => None,
    }
}

/// The suffix of a platform package name, such as `linux-x64-gnu`.
pub(super) fn npm_suffix(platform: &Platform) -> String {
    let base = format!("{}-{}", node_os(platform), node_cpu(platform));
    match (node_os(platform), platform.musl) {
        ("linux", true) => format!("{base}-musl"),
        ("linux", false) => format!("{base}-gnu"),
        ("win32", _) => format!("{base}-msvc"),
        _ => base,
    }
}

fn package_name(platform: &Platform) -> String {
    format!("{SCOPE}/binding-{}", npm_suffix(platform))
}

/// The runtime components that the addon of `platform` holds, as ID
/// prefixes in the notice catalog.
///
/// Every addon holds the Rust standard library and compiler-builtins. The
/// Linux addons link the hermetic toolchain's LLVM unwinder statically (on
/// musl too: the link passes `--unwindlib=none` and the toolchain's
/// libunwind search folder, not Rust's self-contained one) and its
/// compiler-rt CRT objects, and the GNU addons also the glibc nonshared
/// `stat64` and `fstat64` wrappers. The Windows addons link the Microsoft C
/// runtime statically. macOS addons take everything else from libSystem.
/// `node-addon-check` ties each of these to symbols in the addon.
fn addon_runtimes(platform: &Platform) -> Vec<&'static str> {
    let mut runtimes = vec![
        "runtime:rust-standard-library-",
        "runtime:rust-compiler-builtins-",
    ];
    match node_os(platform) {
        "win32" => runtimes.push("runtime:microsoft-msvc-runtime-"),
        "linux" => {
            runtimes.push("runtime:hermetic-llvm-libunwind-");
            runtimes.push("runtime:hermetic-llvm-compiler-rt-");
            if !platform.musl {
                runtimes.push("runtime:glibc-");
            }
        }
        _ => {}
    }
    runtimes
}

/// Runtime components and the symbols that only they define in an addon.
/// An addon must define one of the symbols exactly when its notices list
/// the component.
const RUNTIME_EVIDENCE: &[(&str, &[&str])] = &[
    (
        "runtime:hermetic-llvm-libunwind-",
        &["_Unwind_Resume", "_Unwind_RaiseException"],
    ),
    (
        "runtime:hermetic-llvm-compiler-rt-",
        &["__do_init", "__do_fini"],
    ),
    (
        "runtime:glibc-",
        &[
            "stat64",
            "fstat64",
            "lstat64",
            "fstatat64",
            "__stack_chk_fail_local",
        ],
    ),
    (
        "runtime:hermetic-glibc-support-",
        &[
            "atexit",
            "at_quick_exit",
            "pthread_atfork",
            "__libc_csu_init",
        ],
    ),
    (
        "runtime:musl-",
        &["malloc", "memcpy", "__libc_start_main", "__errno_location"],
    ),
];

/// The start of a platform package's `THIRD_PARTY_NOTICES.txt`.
fn notices_header(platform: &Platform, version: &str) -> String {
    let target = platform.target;
    let paragraphs = [
        format!(
            "Third-party notices for {} {version}",
            package_name(platform)
        ),
        format!(
            "This package holds {PACKAGE_ADDON}, the Rustleaks Node-API addon for {}, which \
             Rustleaks {version} built for the Rust target {target}. This file lists the \
             third-party components in that addon and gives each license and notice text \
             once. The LICENSE and NOTICE files next to this file cover Rustleaks itself.",
            platform.description
        ),
        "The crates are those of the rustleaks-ffi closure in Cargo.lock that the release \
         build uses. Some of them, such as procedural macros, run only at build time."
            .to_owned(),
        format!(
            "The full notice catalog of the release build for this target, which also covers \
             the rustleaks command, is the licenses/ folder of \
             rustleaks-{version}-{target}.tar.gz in \
             https://github.com/joshgarnett/rustleaks/releases/tag/v{version}"
        ),
    ];
    std::iter::once(format!("{}\n", paragraphs[0]))
        .chain(paragraphs[1..].iter().map(|paragraph| wrap(paragraph, 76)))
        .collect::<Vec<_>>()
        .join("\n")
}

/// The Cargo workspace version, which every npm package uses as is.
fn workspace_version(root: &Path) -> Result<String, String> {
    let cargo = read_text(&root.join("Cargo.toml"))?
        .parse::<toml::Table>()
        .map_err(|error| format!("cannot parse Cargo.toml: {error}"))?;
    cargo
        .get("workspace")
        .and_then(|workspace| workspace.get("package"))
        .and_then(|package| package.get("version"))
        .and_then(toml::Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| "Cargo.toml has no workspace package version".to_owned())
}

/// The `package.json` of a platform package.
fn platform_manifest(root: &Path, platform: &Platform, version: &str) -> Result<String, String> {
    let libc = node_libc(platform)
        .map(|libc| format!("\n  \"libc\": [\n    \"{libc}\"\n  ],"))
        .unwrap_or_default();
    let suffix = npm_suffix(platform);
    render(
        &read_text(&root.join("release/node/templates/package.json.tmpl"))?,
        &[
            ("suffix", &suffix),
            ("version", version),
            ("description", platform.description),
            ("license", super::wheel::LIBRARY_LICENSE),
            ("os", node_os(platform)),
            ("cpu", node_cpu(platform)),
            ("libc", &libc),
        ],
    )
}

/// Checks the `package.json` of a platform package as npm will see it.
fn check_platform_manifest(
    manifest: &Value,
    platform: &Platform,
    version: &str,
) -> Result<(), String> {
    let name = package_name(platform);
    let text = |key: &str| manifest.get(key).and_then(Value::as_str);
    let list = |key: &str| {
        manifest
            .get(key)
            .and_then(Value::as_array)
            .map(|values| values.iter().filter_map(Value::as_str).collect::<Vec<_>>())
    };
    let mut problems = Vec::new();
    if text("name") != Some(name.as_str()) {
        problems.push(format!("name is {:?}", manifest.get("name")));
    }
    if text("version") != Some(version) {
        problems.push(format!(
            "version is {:?}, not {version}",
            manifest.get("version")
        ));
    }
    if text("main") != Some(PACKAGE_ADDON) {
        problems.push(format!("main is not {PACKAGE_ADDON}"));
    }
    if list("os") != Some(vec![node_os(platform)]) {
        problems.push(format!("os is not [{:?}]", node_os(platform)));
    }
    if list("cpu") != Some(vec![node_cpu(platform)]) {
        problems.push(format!("cpu is not [{:?}]", node_cpu(platform)));
    }
    if list("libc") != node_libc(platform).map(|libc| vec![libc]) {
        problems.push(format!("libc is not {:?}", node_libc(platform)));
    }
    // A newer Node must never make a package manager leave the addon out.
    for key in [
        "engines",
        "scripts",
        "dependencies",
        "optionalDependencies",
        "bin",
    ] {
        if manifest.get(key).is_some() {
            problems.push(format!("has {key}"));
        }
    }
    if text("license") != Some(super::wheel::LIBRARY_LICENSE) {
        problems.push("license is not the linked library's expression".to_owned());
    }
    if problems.is_empty() {
        Ok(())
    } else {
        Err(format!("{name} package.json: {}", problems.join("; ")))
    }
}

/// Checks the `package.json` of the root package.
fn check_root_manifest(manifest: &Value, version: &str) -> Result<(), String> {
    let mut problems = Vec::new();
    if manifest.get("name").and_then(Value::as_str) != Some(ROOT_PACKAGE) {
        problems.push(format!("name is {:?}", manifest.get("name")));
    }
    if manifest.get("version").and_then(Value::as_str) != Some(version) {
        problems.push(format!(
            "version is {:?}, not {version}",
            manifest.get("version")
        ));
    }
    let expected = PLATFORMS
        .iter()
        .map(|platform| (package_name(platform), Value::String(version.to_owned())))
        .collect::<serde_json::Map<_, _>>();
    if manifest.get("optionalDependencies") != Some(&Value::Object(expected)) {
        problems.push(format!(
            "optionalDependencies must name the eight platform packages at exactly {version}"
        ));
    }
    for key in [
        "dependencies",
        "bundleDependencies",
        "bundledDependencies",
        "bin",
    ] {
        if manifest.get(key).is_some() {
            problems.push(format!("has {key}"));
        }
    }
    if manifest.get("private").and_then(Value::as_bool) == Some(true) {
        problems.push("is private".to_owned());
    }
    if let Some(scripts) = manifest.get("scripts").and_then(Value::as_object) {
        for script in LIFECYCLE_SCRIPTS {
            if scripts.contains_key(*script) {
                problems.push(format!("has the lifecycle script {script}"));
            }
        }
    }
    if manifest
        .get("engines")
        .and_then(|engines| engines.get("node"))
        .and_then(Value::as_str)
        .is_none()
    {
        problems.push("has no engines.node".to_owned());
    }
    if problems.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "{ROOT_PACKAGE} package.json: {}",
            problems.join("; ")
        ))
    }
}

/// Checks the file list of the root package tarball against the files that
/// the Bazel target gave: the same set, so that npm's `files` field drops
/// nothing, with the required files, and only readable JavaScript,
/// declarations and documents.
fn root_file_problems(packed: &BTreeSet<String>, staged: &BTreeSet<String>) -> Vec<String> {
    let mut problems = Vec::new();
    for missing in staged.difference(packed) {
        problems.push(format!("npm left out {missing}"));
    }
    for extra in packed.difference(staged) {
        problems.push(format!("npm added {extra}"));
    }
    for required in ROOT_REQUIRED {
        if !packed.contains(*required) {
            problems.push(format!("has no {required}"));
        }
    }
    for file in packed {
        let name = file.rsplit('/').next().unwrap_or(file);
        let allowed = ROOT_REQUIRED.contains(&file.as_str())
            || matches!(file.as_str(), "NOTICE" | PACKAGE_NOTICES)
            || [".js", ".cjs", ".d.ts", ".d.cts"]
                .iter()
                .any(|extension| name.ends_with(extension));
        if !allowed || name.contains("test") || name.ends_with(".node") {
            problems.push(format!("holds {file}, which the package must not ship"));
        }
    }
    problems
}

/// The npm that ships with the pinned Node, run offline with scripts off,
/// with its own cache and empty configuration files.
struct Npm {
    node: PathBuf,
    cli: PathBuf,
    home: PathBuf,
}

impl Npm {
    fn new(node: &Path, cli: &Path, home: &Path) -> Result<Self, String> {
        fs::create_dir_all(home)
            .map_err(|error| format!("cannot create {}: {error}", home.display()))?;
        write(&home.join("user.npmrc"), b"")?;
        write(&home.join("global.npmrc"), b"")?;
        Ok(Self {
            node: node.to_path_buf(),
            cli: cli.to_path_buf(),
            home: home.to_path_buf(),
        })
    }

    fn run(&self, directory: &Path, args: &[&str]) -> Result<String, String> {
        command_output(
            Command::new(&self.node)
                .arg(&self.cli)
                .args(args)
                .current_dir(directory)
                .env_remove("NODE_OPTIONS")
                .env("HOME", &self.home)
                .env("USERPROFILE", &self.home)
                .env("npm_config_cache", self.home.join("cache"))
                .env("npm_config_userconfig", self.home.join("user.npmrc"))
                .env("npm_config_globalconfig", self.home.join("global.npmrc"))
                .env("npm_config_offline", "true")
                .env("npm_config_ignore_scripts", "true")
                .env("npm_config_update_notifier", "false")
                .env("npm_config_fund", "false")
                .env("npm_config_audit", "false")
                .env("npm_config_loglevel", "error"),
        )
    }

    /// Packs the package in `directory` into `destination` and returns
    /// npm's report: the file list, the tarball name and its integrity.
    fn pack(&self, directory: &Path, destination: Option<&Path>) -> Result<Value, String> {
        let destination_text;
        let mut args = vec!["pack", "--json", "--ignore-scripts"];
        match destination {
            Some(destination) => {
                destination_text = destination.display().to_string();
                args.extend(["--pack-destination", destination_text.as_str()]);
            }
            None => args.push("--dry-run"),
        }
        let output = self.run(directory, &args)?;
        let report: Value = serde_json::from_str(&output)
            .map_err(|error| format!("npm pack printed no JSON report: {error}: {output}"))?;
        match report.as_array().map(Vec::as_slice) {
            Some([one]) => Ok(one.clone()),
            _ => Err(format!("npm pack reported {output}")),
        }
    }
}

/// The paths of npm's pack report.
fn reported_files(report: &Value) -> Result<BTreeSet<String>, String> {
    report
        .get("files")
        .and_then(Value::as_array)
        .ok_or("npm pack reported no files")?
        .iter()
        .map(|file| {
            file.get("path")
                .and_then(Value::as_str)
                .map(str::to_owned)
                .ok_or_else(|| "npm pack reported a file without a path".to_owned())
        })
        .collect()
}

/// The npm integrity of a file: `sha512-` and the base64 SHA-512.
pub(super) fn integrity(bytes: &[u8]) -> String {
    format!("sha512-{}", STANDARD.encode(Sha512::digest(bytes)))
}

/// One entry of a packed tarball.
struct Entry {
    mode: u32,
    bytes: Vec<u8>,
}

/// Reads a packed tarball: every entry must be a regular file under
/// `package/`.
fn read_tarball(path: &Path) -> Result<BTreeMap<String, Entry>, String> {
    let file =
        fs::File::open(path).map_err(|error| format!("cannot open {}: {error}", path.display()))?;
    let mut archive = tar::Archive::new(flate2::read::GzDecoder::new(file));
    let mut entries = BTreeMap::new();
    for entry in archive
        .entries()
        .map_err(|error| format!("cannot read {}: {error}", path.display()))?
    {
        let mut entry =
            entry.map_err(|error| format!("cannot read {}: {error}", path.display()))?;
        let name = entry
            .path()
            .map_err(|error| format!("{} has a bad path: {error}", path.display()))?
            .to_string_lossy()
            .into_owned();
        let relative = name
            .strip_prefix("package/")
            .ok_or_else(|| format!("{} holds {name}, outside package/", path.display()))?
            .to_owned();
        if !entry.header().entry_type().is_file() {
            return Err(format!(
                "{} holds {name}, which is not a regular file",
                path.display()
            ));
        }
        let mode = entry
            .header()
            .mode()
            .map_err(|error| format!("{} has a bad mode for {name}: {error}", path.display()))?;
        let mut bytes = Vec::new();
        std::io::Read::read_to_end(&mut entry, &mut bytes)
            .map_err(|error| format!("cannot read {name} in {}: {error}", path.display()))?;
        if entries.insert(relative, Entry { mode, bytes }).is_some() {
            return Err(format!("{} holds {name} twice", path.display()));
        }
    }
    Ok(entries)
}

/// Copies the root package that Bazel built into `staging`. `paths` is what
/// `bazelisk cquery --output=files` printed for the target: one folder with
/// `package.json` at its top, or the files themselves, all below the folder
/// of the one `package.json`.
fn stage_root(paths: &[PathBuf], staging: &Path) -> Result<BTreeSet<String>, String> {
    let mut files = Vec::new();
    let top = match paths {
        [folder] if folder.is_dir() => {
            let mut pending = vec![folder.clone()];
            while let Some(next) = pending.pop() {
                for entry in fs::read_dir(&next)
                    .map_err(|error| format!("cannot read {}: {error}", next.display()))?
                {
                    let path = entry
                        .map_err(|error| format!("cannot read {}: {error}", next.display()))?
                        .path();
                    if path.is_dir() {
                        pending.push(path);
                    } else {
                        files.push(path);
                    }
                }
            }
            folder.clone()
        }
        _ => {
            files.extend(paths.iter().cloned());
            let manifests = paths
                .iter()
                .filter(|path| path.file_name().is_some_and(|name| name == "package.json"))
                .collect::<Vec<_>>();
            match manifests.as_slice() {
                [one] => one
                    .parent()
                    .ok_or("package.json has no folder")?
                    .to_path_buf(),
                _ => {
                    return Err(format!(
                        "the root package has {} package.json files at its top, not one",
                        manifests.len()
                    ));
                }
            }
        }
    };
    let mut staged = BTreeSet::new();
    for file in files {
        let relative = file.strip_prefix(&top).map_err(|_| {
            format!(
                "{} is outside the root package folder {}",
                file.display(),
                top.display()
            )
        })?;
        let relative = relative
            .components()
            .map(|component| component.as_os_str().to_string_lossy().into_owned())
            .collect::<Vec<_>>()
            .join("/");
        write(&staging.join(&relative), &read(&file)?)?;
        staged.insert(relative);
    }
    if !staged.contains("package.json") {
        return Err(format!("{} has no package.json", top.display()));
    }
    Ok(staged)
}

/// Packs the package in `staging` twice, checks that npm packs exactly
/// `expected` files, that both tarballs are byte identical and hold those
/// files with the staged bytes and mode 0644, and that npm's integrity is
/// the tarball's. Returns the tarball's path in `output`.
fn pack_checked(
    npm: &Npm,
    staging: &Path,
    expected: &BTreeSet<String>,
    output: &Path,
    second: &Path,
) -> Result<PathBuf, String> {
    let dry_run = npm.pack(staging, None)?;
    let listed = reported_files(&dry_run)?;
    if &listed != expected {
        return Err(format!(
            "npm pack --dry-run of {} lists {listed:?}, expected {expected:?}",
            staging.display()
        ));
    }
    let report = npm.pack(staging, Some(output))?;
    npm.pack(staging, Some(second))?;
    if reported_files(&report)? != listed {
        return Err(format!(
            "npm pack of {} packed other files than its dry run",
            staging.display()
        ));
    }
    let filename = report
        .get("filename")
        .and_then(Value::as_str)
        .ok_or("npm pack reported no file name")?;
    let tarball = output.join(filename);
    let bytes = read(&tarball)?;
    if bytes != read(&second.join(filename))? {
        return Err(format!("two packs of {filename} differ"));
    }
    let computed = integrity(&bytes);
    if report.get("integrity").and_then(Value::as_str) != Some(computed.as_str()) {
        return Err(format!(
            "npm reported another integrity for {filename} than {computed}"
        ));
    }
    let entries = read_tarball(&tarball)?;
    if entries.keys().cloned().collect::<BTreeSet<_>>() != listed {
        return Err(format!("{filename} holds other files than npm listed"));
    }
    for (name, entry) in &entries {
        if entry.mode & 0o7777 != 0o644 {
            return Err(format!(
                "{filename} holds {name} with mode {:o}, not 644",
                entry.mode
            ));
        }
        if entry.bytes != read(&staging.join(name))? {
            return Err(format!(
                "{filename} holds other bytes for {name} than were staged"
            ));
        }
    }
    Ok(tarball)
}

/// Writes the eight platform packages and the root package and packs them
/// into `output`.
///
/// `libraries` holds one folder per platform, named as under the Go `lib/`
/// folder, with the lane's `rustleaks_node.node`. With `placeholders`, a
/// missing addon is replaced by a placeholder file, for a local run on a
/// host that cannot build every target.
#[allow(clippy::too_many_arguments)] // The inputs of one packaging step.
pub(super) fn npm_packages(
    root: &Path,
    version: &str,
    libraries: &Path,
    node: &Path,
    npm_cli: &Path,
    output: &Path,
    root_package: &[PathBuf],
    placeholders: bool,
) -> Result<Vec<PathBuf>, String> {
    check_version(version)?;
    let workspace = workspace_version(root)?;
    if version != workspace {
        return Err(format!(
            "version {version} is not the Cargo workspace version {workspace}"
        ));
    }
    if output.exists() {
        return Err(format!("{} already exists", output.display()));
    }
    let work = output.with_file_name(format!(
        "{}.work",
        output
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("npm")
    ));
    if work.exists() {
        return Err(format!("{} already exists", work.display()));
    }
    fs::create_dir_all(output)
        .map_err(|error| format!("cannot create {}: {error}", output.display()))?;
    let second = work.join("second");
    fs::create_dir_all(&second)
        .map_err(|error| format!("cannot create {}: {error}", second.display()))?;
    let npm = Npm::new(node, npm_cli, &work.join("npm-home"))?;
    let license = read(&root.join("LICENSE"))?;
    let notice = read(&root.join("NOTICE"))?;
    let readme = read_text(&root.join("release/node/templates/README.md.tmpl"))?;
    let mut tarballs = Vec::new();

    for platform in PLATFORMS {
        let suffix = npm_suffix(platform);
        let staging = work.join(format!("binding-{suffix}"));
        let addon = libraries.join(platform.name).join(LANE_ADDON);
        let addon = if addon.is_file() {
            read(&addon)?
        } else if placeholders {
            println!("warning: no addon for {suffix}; the local package holds a placeholder");
            PLACEHOLDER.to_vec()
        } else {
            return Err(format!("{} does not exist", addon.display()));
        };
        let manifest = platform_manifest(root, platform, version)?;
        let parsed: Value = serde_json::from_str(&manifest)
            .map_err(|error| format!("the {suffix} package.json is not JSON: {error}"))?;
        check_platform_manifest(&parsed, platform, version)?;
        let notices = crate::release_artifact::library_notice_text(
            root,
            platform.target,
            &addon_runtimes(platform),
            &notices_header(platform, version),
        )?;
        let readme = render(
            &readme,
            &[
                ("suffix", &suffix),
                ("description", platform.description),
                ("version", version),
                ("target", platform.target),
            ],
        )?;
        for (name, bytes) in [
            ("package.json", manifest.as_bytes()),
            ("README.md", readme.as_bytes()),
            ("LICENSE", license.as_slice()),
            ("NOTICE", notice.as_slice()),
            (PACKAGE_NOTICES, notices.as_bytes()),
            (PACKAGE_ADDON, addon.as_slice()),
        ] {
            write(&staging.join(name), bytes)?;
        }
        let expected = PLATFORM_FILES
            .iter()
            .map(|file| (*file).to_owned())
            .collect();
        tarballs.push(pack_checked(&npm, &staging, &expected, output, &second)?);
    }

    let staging = work.join(ROOT_PACKAGE);
    let staged = stage_root(root_package, &staging)?;
    let manifest: Value = serde_json::from_slice(&read(&staging.join("package.json"))?)
        .map_err(|error| format!("the root package.json is not JSON: {error}"))?;
    check_root_manifest(&manifest, version)?;
    let listed = reported_files(&npm.pack(&staging, None)?)?;
    let problems = root_file_problems(&listed, &staged);
    if !problems.is_empty() {
        return Err(format!(
            "the {ROOT_PACKAGE} tarball: {}",
            problems.join("; ")
        ));
    }
    tarballs.push(pack_checked(&npm, &staging, &staged, output, &second)?);

    fs::remove_dir_all(&work)
        .map_err(|error| format!("cannot remove {}: {error}", work.display()))?;
    for tarball in &tarballs {
        println!("{}  {}", integrity(&read(tarball)?), tarball.display());
    }
    println!(
        "packed {} npm packages of {version} into {}",
        tarballs.len(),
        output.display()
    );
    Ok(tarballs)
}

/// The C functions that `rustleaks.h` declares.
fn header_functions(root: &Path) -> Result<BTreeSet<String>, String> {
    let header = read_text(&root.join("crates/rustleaks-ffi/include/rustleaks.h"))?;
    let functions = header
        .lines()
        .filter(|line| !line.starts_with(' ') && !line.starts_with("//") && !line.starts_with('#'))
        .filter_map(|line| {
            let start = line.find("rustleaks_")?;
            let rest = &line[start..];
            let end = rest.find('(')?;
            let name = &rest[..end];
            name.bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
                .then(|| name.to_owned())
        })
        .collect::<BTreeSet<_>>();
    if functions.is_empty() {
        return Err("rustleaks.h declares no functions".into());
    }
    Ok(functions)
}

/// The Node-API functions that `src/node/sys.rs` declares, from the list
/// that the macOS link and a unit test of the crate share.
fn declared_node_api(root: &Path) -> Result<BTreeSet<String>, String> {
    let list = read_text(&root.join("crates/rustleaks-ffi/node_api.bzl"))?;
    let functions = list
        .lines()
        .filter_map(|line| {
            line.trim()
                .strip_prefix('"')?
                .strip_suffix("\",")
                .map(str::to_owned)
        })
        .filter(|name| name.starts_with("napi_") || name.starts_with("node_api_"))
        .collect::<BTreeSet<_>>();
    if functions.is_empty() {
        return Err("node_api.bzl lists no Node-API functions".into());
    }
    Ok(functions)
}

/// Shared libraries that a Linux addon may need.
fn allowed_needed(platform: &Platform) -> &'static [&'static str] {
    if platform.musl {
        &["libc.so"]
    } else {
        &[
            "libc.so.6",
            "libm.so.6",
            "libdl.so.2",
            "libpthread.so.0",
            "librt.so.1",
            "ld-linux-x86-64.so.2",
            "ld-linux-aarch64.so.1",
        ]
    }
}

/// Windows system DLLs that an addon may import. The C runtime is linked
/// statically, so `vcruntime`, `msvcp` and `ucrtbase` are not on the list,
/// and the Node-API functions are looked up in the host process at load,
/// so `node.exe` is not either.
const WINDOWS_SYSTEM_DLLS: &[&str] = &[
    "advapi32.dll",
    "bcrypt.dll",
    "bcryptprimitives.dll",
    "kernel32.dll",
    "ntdll.dll",
    "ole32.dll",
    "oleaut32.dll",
    "shell32.dll",
    "synchronization.dll",
    "userenv.dll",
    "ws2_32.dll",
];

/// The `NeededLibraries` list of `llvm-readobj --needed-libs`.
fn needed_libraries(output: &str) -> Vec<String> {
    output
        .lines()
        .skip_while(|line| !line.trim_start().starts_with("NeededLibraries ["))
        .skip(1)
        .take_while(|line| line.trim() != "]")
        .map(|line| line.trim().to_owned())
        .filter(|line| !line.is_empty())
        .collect()
}

/// The symbol names of `llvm-nm --just-symbol-name` output.
fn symbol_names(output: &str) -> BTreeSet<String> {
    output
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(str::to_owned)
        .collect()
}

/// The names of `llvm-nm --defined-only` output, with every symbol kind.
fn defined_symbols(output: &str) -> BTreeSet<String> {
    output
        .lines()
        .filter_map(|line| line.split_whitespace().last())
        .map(str::to_owned)
        .collect()
}

/// An imported symbol: its name, its version or library, and whether it is
/// weak.
#[derive(Debug, PartialEq, Eq)]
struct Import {
    name: String,
    source: Option<String>,
    weak: bool,
}

/// Parses `llvm-nm --dynamic --undefined-only` output of an ELF file, where
/// a versioned import is `name@VERSION`.
fn elf_imports(output: &str) -> Vec<Import> {
    output
        .lines()
        .filter_map(|line| {
            let mut fields = line.split_whitespace();
            let kind = fields.next()?;
            let symbol = fields.next()?;
            let (name, source) = match symbol.split_once('@') {
                Some((name, version)) => (name, Some(version.trim_start_matches('@').to_owned())),
                None => (symbol, None),
            };
            Some(Import {
                name: name.to_owned(),
                source,
                weak: kind == "w" || kind == "v",
            })
        })
        .collect()
}

/// Parses `llvm-nm -m --undefined-only` output of a Mach-O file. Each line
/// is `(undefined) [weak ]external _name (from LIBRARY)` or `(dynamically
/// looked up)` for a symbol that the link left undefined with `-U`.
fn mach_o_imports(output: &str) -> Result<Vec<Import>, String> {
    output
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| {
            let rest = line
                .trim()
                .strip_prefix("(undefined) ")
                .ok_or_else(|| format!("unexpected llvm-nm line {line:?}"))?;
            let (weak, rest) = match rest.strip_prefix("weak ") {
                Some(rest) => (true, rest),
                None => (false, rest),
            };
            let rest = rest
                .strip_prefix("external ")
                .ok_or_else(|| format!("unexpected llvm-nm line {line:?}"))?;
            let (name, source) = rest
                .split_once(' ')
                .ok_or_else(|| format!("unexpected llvm-nm line {line:?}"))?;
            let source = source
                .strip_prefix("(from ")
                .and_then(|source| source.strip_suffix(')'))
                .map(str::to_owned);
            Ok(Import {
                name: name.strip_prefix('_').unwrap_or(name).to_owned(),
                source,
                weak,
            })
        })
        .collect()
}

/// Parses `llvm-readobj --coff-exports` output into export names.
fn coff_exports(output: &str) -> BTreeSet<String> {
    output
        .lines()
        .filter_map(|line| line.trim().strip_prefix("Name: "))
        .map(str::to_owned)
        .collect()
}

/// Parses `llvm-readobj --coff-imports` output into (DLL, symbol) pairs. A
/// DLL with no named symbol is listed with an empty symbol.
fn coff_imports(output: &str) -> Vec<(String, String)> {
    let mut imports = Vec::new();
    let mut dll: Option<String> = None;
    let mut named = false;
    for line in output.lines().map(str::trim) {
        if line == "Import {" || line == "DelayImport {" {
            dll = None;
            named = false;
        } else if let Some(name) = line.strip_prefix("Name: ") {
            if dll.is_none() {
                dll = Some(name.to_owned());
            }
        } else if let Some(symbol) = line.strip_prefix("Symbol: ") {
            let name = symbol.split(" (").next().unwrap_or(symbol);
            if let Some(dll) = &dll {
                imports.push((dll.clone(), name.to_owned()));
                named = true;
            }
        } else if line == "}" {
            if let (Some(dll), false) = (dll.take(), named) {
                imports.push((dll, String::new()));
            }
            named = false;
        }
    }
    imports
}

/// What the addon of `platform` imports, checked against the declared
/// Node-API functions and the system libraries.
fn import_problems(
    platform: &Platform,
    imports: &[Import],
    declared: &BTreeSet<String>,
) -> Vec<String> {
    let mut problems = BTreeSet::new();
    for import in imports {
        let node_api = import.name.starts_with("napi_") || import.name.starts_with("node_api_");
        if node_api {
            if !declared.contains(&import.name) {
                problems.insert(format!(
                    "imports {}, which src/node/sys.rs does not declare",
                    import.name
                ));
            }
            let looked_up = if node_os(platform) == "darwin" {
                import.source.is_none()
            } else {
                import.source.is_none() && !import.weak
            };
            if !looked_up {
                problems.insert(format!(
                    "binds {} to {:?} instead of the Node process",
                    import.name, import.source
                ));
            }
            continue;
        }
        match node_os(platform) {
            "darwin" if import.source.as_deref() != Some("libSystem") => {
                problems.insert(format!(
                    "imports {} from {:?}, not libSystem",
                    import.name, import.source
                ));
            }
            "linux"
                if !platform.musl
                    && !import.weak
                    && !import
                        .source
                        .as_deref()
                        .is_some_and(|source| source.starts_with("GLIBC_")) =>
            {
                problems.insert(format!("imports {} without a glibc version", import.name));
            }
            _ => {}
        }
    }
    problems.into_iter().collect()
}

/// Ties the runtime components of the addon's notices to the symbols it
/// defines, and rejects C++ library symbols.
fn runtime_problems(platform: &Platform, defined: &BTreeSet<String>) -> Vec<String> {
    let runtimes = addon_runtimes(platform);
    let mut problems = Vec::new();
    for (component, symbols) in RUNTIME_EVIDENCE {
        let found = symbols
            .iter()
            .filter(|symbol| defined.contains(**symbol) || defined.contains(&format!("_{symbol}")))
            .collect::<Vec<_>>();
        let listed = runtimes.contains(component);
        if listed && found.is_empty() {
            problems.push(format!(
                "the notices list {component}* but the addon defines none of {symbols:?}"
            ));
        } else if !listed && !found.is_empty() {
            problems.push(format!(
                "the addon defines {found:?}, which come from {component}*, but its notices do not list it"
            ));
        }
    }
    let cxx = defined
        .iter()
        .filter(|name| {
            let name = name
                .strip_prefix('_')
                .filter(|_| node_os(platform) == "darwin")
                .unwrap_or(name);
            super::CXX_LIBRARY_PREFIXES
                .iter()
                .any(|prefix| name.starts_with(prefix))
        })
        .take(5)
        .collect::<Vec<_>>();
    if !cxx.is_empty() {
        problems.push(format!(
            "the addon defines C++ library symbols, such as {cxx:?}"
        ));
    }
    problems
}

/// Checks one addon built with the lane's release-bindings config.
pub(super) fn node_addon_check(
    root: &Path,
    config: &str,
    addon: &Path,
    nm: &Path,
    readobj: &Path,
) -> Result<(), String> {
    let platform = platform_for_config(config)?;
    let expected = REGISTRATION
        .iter()
        .map(|name| (*name).to_owned())
        .chain(header_functions(root)?)
        .collect::<BTreeSet<_>>();
    let declared = declared_node_api(root)?;
    let tool =
        |program: &Path, args: &[&str]| command_output(Command::new(program).args(args).arg(addon));
    let mut problems = Vec::new();
    let exports;
    match node_os(platform) {
        "darwin" => {
            crate::release_artifact::check_mach_o_library(platform.target, &read(addon)?)?;
            let dylibs = crate::release_artifact::mach_o_dylibs(&read(addon)?)?;
            if dylibs != ["/usr/lib/libSystem.B.dylib"] {
                problems.push(format!(
                    "loads {dylibs:?}, not only /usr/lib/libSystem.B.dylib once"
                ));
            }
            exports = symbol_names(&tool(
                nm,
                &["--extern-only", "--defined-only", "--just-symbol-name"],
            )?)
            .into_iter()
            .map(|name| name.strip_prefix('_').unwrap_or(&name).to_owned())
            .collect::<BTreeSet<_>>();
            let imports = mach_o_imports(&tool(nm, &["-m", "--undefined-only"])?)?;
            problems.extend(import_problems(platform, &imports, &declared));
            problems.extend(runtime_problems(
                platform,
                &defined_symbols(&tool(nm, &["--defined-only"])?),
            ));
        }
        "linux" => {
            let needed = needed_libraries(&tool(readobj, &["--needed-libs"])?);
            for library in &needed {
                if !allowed_needed(platform).contains(&library.as_str()) {
                    problems.push(format!("needs {library}"));
                }
            }
            let dynamic = tool(readobj, &["--dynamic-table"])?;
            if !dynamic.contains("BIND_NOW") {
                problems.push("does not bind its symbols at load".to_owned());
            }
            if !platform.musl && !dynamic.contains("NODELETE") {
                problems.push("is not marked never to be unloaded (-z nodelete)".to_owned());
            }
            exports = symbol_names(&tool(
                nm,
                &[
                    "--dynamic",
                    "--extern-only",
                    "--defined-only",
                    "--just-symbol-name",
                ],
            )?);
            let imports = elf_imports(&tool(nm, &["--dynamic", "--undefined-only"])?);
            problems.extend(import_problems(platform, &imports, &declared));
            problems.extend(runtime_problems(
                platform,
                &defined_symbols(&tool(nm, &["--defined-only"])?),
            ));
        }
        _ => {
            exports = coff_exports(&tool(readobj, &["--coff-exports"])?);
            for (dll, symbol) in coff_imports(&tool(readobj, &["--coff-imports"])?) {
                let lower = dll.to_ascii_lowercase();
                if !WINDOWS_SYSTEM_DLLS.contains(&lower.as_str())
                    && !lower.starts_with("api-ms-win-")
                {
                    problems.push(format!(
                        "imports {symbol} from {dll}, which is not a system DLL"
                    ));
                }
                if symbol.starts_with("napi_") {
                    problems.push(format!(
                        "imports {symbol} from {dll} instead of looking it up in the process"
                    ));
                }
            }
        }
    }
    let missing = expected.difference(&exports).collect::<Vec<_>>();
    let extra = exports.difference(&expected).take(10).collect::<Vec<_>>();
    if !missing.is_empty() {
        problems.push(format!("does not export {missing:?}"));
    }
    if !extra.is_empty() {
        problems.push(format!("also exports {extra:?}"));
    }
    if problems.is_empty() {
        println!(
            "{} exports the {} registration and C functions and links only what {PACKAGE_NOTICES} lists",
            addon.display(),
            expected.len()
        );
        Ok(())
    } else {
        problems.dedup();
        Err(format!(
            "{} for {}: {}",
            addon.display(),
            npm_suffix(platform),
            problems.join("; ")
        ))
    }
}

/// The root package manifests that the version check reads, each with the
/// key under which it reports the versions of its optional dependencies:
/// the package's own and the stand-in in `release/node`, whichever exist.
const ROOT_MANIFESTS: &[(&str, &str)] = &[
    (
        "bindings/node/package.json",
        "bindings/node/package.json optionalDependencies",
    ),
    (
        "release/node/standin/package.json",
        "release/node/standin/package.json optionalDependencies",
    ),
];
/// The Node guide, whose `rustleaks@VERSION` install lines the version check
/// reads when it exists.
const NODE_GUIDE: &str = "docs/user/node.md";

/// Adds the versions that the npm manifests and the Node guide name to the
/// version check. The optional dependencies must be the eight platform
/// packages; the check then requires each to be the release version.
pub(super) fn manifest_versions(
    root: &Path,
    versions: &mut BTreeMap<&'static str, String>,
) -> Result<(), String> {
    let mut found = false;
    for (path, dependencies_key) in ROOT_MANIFESTS {
        let file = root.join(path);
        if !file.is_file() {
            continue;
        }
        found = true;
        let manifest: Value = serde_json::from_slice(&read(&file)?)
            .map_err(|error| format!("cannot parse {path}: {error}"))?;
        let version = manifest
            .get("version")
            .and_then(Value::as_str)
            .ok_or_else(|| format!("{path} has no version"))?;
        versions.insert(path, version.to_owned());
        let dependencies = manifest
            .get("optionalDependencies")
            .and_then(Value::as_object)
            .ok_or_else(|| format!("{path} has no optionalDependencies"))?;
        let names = dependencies.keys().cloned().collect::<BTreeSet<_>>();
        let expected = PLATFORMS.iter().map(package_name).collect::<BTreeSet<_>>();
        if names != expected {
            return Err(format!(
                "{path} optionalDependencies name {names:?}, not the eight platform packages"
            ));
        }
        let pinned = dependencies
            .values()
            .map(|value| value.as_str().unwrap_or("not a string"))
            .collect::<BTreeSet<_>>();
        versions.insert(
            dependencies_key,
            pinned.into_iter().collect::<Vec<_>>().join(", "),
        );
    }
    if !found {
        return Err(format!(
            "none of {:?} exists",
            ROOT_MANIFESTS
                .iter()
                .map(|(path, _)| *path)
                .collect::<Vec<_>>()
        ));
    }
    let guide = root.join(NODE_GUIDE);
    if guide.is_file() {
        let pinned = guide_versions(&read_text(&guide)?);
        if !pinned.is_empty() {
            versions.insert(
                NODE_GUIDE,
                pinned.into_iter().collect::<Vec<_>>().join(", "),
            );
        }
    }
    Ok(())
}

/// The versions of the `rustleaks@VERSION` specs in a text. A dist-tag such
/// as `rustleaks@next` and the platform package names are not versions.
fn guide_versions(text: &str) -> BTreeSet<String> {
    let mut versions = BTreeSet::new();
    for (index, _) in text.match_indices("rustleaks@") {
        let before = text[..index].chars().next_back();
        if before
            .is_some_and(|character| character.is_ascii_alphanumeric() || "/-_".contains(character))
        {
            continue;
        }
        let rest = &text[index + "rustleaks@".len()..];
        if !rest.starts_with(|character: char| character.is_ascii_digit()) {
            continue;
        }
        let end = rest
            .find(|character: char| {
                !(character.is_ascii_alphanumeric() || ".-+".contains(character))
            })
            .unwrap_or(rest.len());
        versions.insert(rest[..end].trim_end_matches('.').to_owned());
    }
    versions
}

/// The release-bindings config of this host.
fn host_config() -> Result<&'static str, String> {
    let os = if cfg!(target_os = "macos") {
        "macos"
    } else if cfg!(target_os = "linux") {
        "linux"
    } else if cfg!(target_os = "windows") {
        "windows"
    } else {
        return Err("npm-local runs on Linux, macOS and Windows only".into());
    };
    let cpu = if cfg!(target_arch = "x86_64") {
        "x86_64"
    } else {
        "aarch64"
    };
    let config = match os {
        "linux" if cfg!(target_env = "musl") => format!("linux-{cpu}-musl"),
        "linux" => format!("linux-{cpu}-gnu"),
        "windows" => format!("windows-{cpu}-msvc"),
        _ => format!("macos-{cpu}"),
    };
    PLATFORMS
        .iter()
        .find(|platform| platform.config == config)
        .map(|platform| platform.config)
        .ok_or_else(|| format!("no binding platform for {config}"))
}

fn bazel(root: &Path, args: &[&str]) -> Result<String, String> {
    command_output(Command::new("bazelisk").current_dir(root).args(args))
}

/// The absolute output files of a target, as `bazelisk cquery` names them.
fn bazel_files(root: &Path, config: Option<&str>, target: &str) -> Result<Vec<PathBuf>, String> {
    let config = config.map(|config| format!("--config={config}"));
    let mut args = vec!["build"];
    args.extend(config.as_deref());
    args.push(target);
    bazel(root, &args)?;
    args[0] = "info";
    args.pop();
    let info = |key: &'static str| {
        let mut args = args.clone();
        args.push(key);
        bazel(root, &args).map(|output| PathBuf::from(output.lines().last().unwrap_or_default()))
    };
    let exec_root = info("execution_root")?;
    // Files of external repositories are below the output base, not the
    // execution root.
    let output_base = info("output_base")?;
    let mut args = vec!["cquery", "--output=files"];
    args.extend(config.as_deref());
    args.push(target);
    Ok(bazel(root, &args)?
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(|line| {
            if line.starts_with("external/") {
                output_base.join(line)
            } else {
                exec_root.join(line)
            }
        })
        .collect())
}

fn one(files: Vec<PathBuf>, target: &str) -> Result<PathBuf, String> {
    match files.as_slice() {
        [file] => Ok(file.clone()),
        _ => Err(format!(
            "{target} has {} output files, not one",
            files.len()
        )),
    }
}

/// Builds this host's addon in release config and checks it, packs the
/// nine packages with placeholders for the other targets' addons, unless
/// `libraries` already holds them, and runs the consumer test on Node 24 and
/// 26 against them, in `work`.
pub(super) fn npm_local(root: &Path, work: &Path, libraries: Option<&Path>) -> Result<(), String> {
    if work.exists() {
        return Err(format!("{} already exists", work.display()));
    }
    let config = host_config()?;
    let release = format!("release-bindings-{config}");
    let platform = platform_for_config(config)?;
    let addon = one(
        bazel_files(root, Some(&release), "//release/node:addon")?,
        "//release/node:addon",
    )?;
    let nm = one(
        bazel_files(root, None, "//release/node:llvm_nm")?,
        "llvm-nm",
    )?;
    let readobj = one(
        bazel_files(root, None, "//release/node:llvm_readobj")?,
        "llvm-readobj",
    )?;
    node_addon_check(root, config, &addon, &nm, &readobj)?;

    let collected = work.join("libraries");
    for other in PLATFORMS {
        let source = libraries.map(|folder| folder.join(other.name).join(LANE_ADDON));
        let destination = collected.join(other.name).join(LANE_ADDON);
        if other.config == platform.config {
            write(&destination, &read(&addon)?)?;
        } else if let Some(source) = source.filter(|source| source.is_file()) {
            write(&destination, &read(&source)?)?;
        }
    }
    let node = one(bazel_files(root, None, "//bazel/node:node24")?, "node24")?;
    let npm_cli = bazel_files(root, None, "//bazel/node:npm24")?
        .into_iter()
        .find(|file| file.ends_with("npm/bin/npm-cli.js"))
        .ok_or("//bazel/node:npm24 has no npm/bin/npm-cli.js")?;
    let root_package = bazel_files(root, None, "//release/node:root_package")?;
    let version = workspace_version(root)?;
    let packages = work.join("npm");
    npm_packages(
        root,
        &version,
        &collected,
        &node,
        &npm_cli,
        &packages,
        &root_package,
        true,
    )?;
    let packages = super::absolute_path(&packages)?;
    let mut args = vec![
        "test".to_owned(),
        format!("--config={release}"),
        "--nocache_test_results".to_owned(),
        "--test_output=errors".to_owned(),
        format!("--test_env=RUSTLEAKS_NPM_PACKAGES={}", packages.display()),
    ];
    if cfg!(windows) {
        args.push("--enable_runfiles".to_owned());
    }
    args.push("//release/node:consumer_test".to_owned());
    let args = args.iter().map(String::as_str).collect::<Vec<_>>();
    println!("{}", bazel(root, &args)?);
    println!(
        "npm packages and consumer tests passed for {}",
        npm_suffix(platform)
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn platform(suffix: &str) -> &'static Platform {
        PLATFORMS
            .iter()
            .find(|platform| npm_suffix(platform) == suffix)
            .unwrap()
    }

    fn root() -> PathBuf {
        crate::workspace_root().unwrap()
    }

    #[test]
    fn suffixes_name_the_eight_packages() {
        let suffixes = PLATFORMS.iter().map(npm_suffix).collect::<BTreeSet<_>>();
        assert_eq!(
            suffixes,
            [
                "darwin-arm64",
                "darwin-x64",
                "linux-arm64-gnu",
                "linux-arm64-musl",
                "linux-x64-gnu",
                "linux-x64-musl",
                "win32-arm64-msvc",
                "win32-x64-msvc",
            ]
            .into_iter()
            .map(str::to_owned)
            .collect()
        );
    }

    #[test]
    fn platform_manifests_select_one_system() {
        let root = root();
        for platform in PLATFORMS {
            let text = platform_manifest(&root, platform, "1.2.3-alpha.4").unwrap();
            let manifest: Value = serde_json::from_str(&text).unwrap();
            check_platform_manifest(&manifest, platform, "1.2.3-alpha.4").unwrap();
            assert!(check_platform_manifest(&manifest, platform, "1.2.3").is_err());
        }
        let musl = platform("linux-arm64-musl");
        let manifest: Value =
            serde_json::from_str(&platform_manifest(&root, musl, "1.0.0").unwrap()).unwrap();
        assert_eq!(manifest["libc"], serde_json::json!(["musl"]));
        assert_eq!(manifest["os"], serde_json::json!(["linux"]));
        assert_eq!(manifest["cpu"], serde_json::json!(["arm64"]));
        let mut engines = manifest.clone();
        engines["engines"] = serde_json::json!({ "node": ">=24" });
        assert!(
            check_platform_manifest(&engines, musl, "1.0.0")
                .unwrap_err()
                .contains("has engines")
        );
        let windows: Value = serde_json::from_str(
            &platform_manifest(&root, platform("win32-x64-msvc"), "1.0.0").unwrap(),
        )
        .unwrap();
        assert!(windows.get("libc").is_none());
    }

    #[test]
    fn root_manifest_pins_every_platform_package() {
        let version = "1.2.3";
        let mut manifest = serde_json::json!({
            "name": "rustleaks",
            "version": version,
            "engines": { "node": ">=24" },
            "optionalDependencies": {},
        });
        for platform in PLATFORMS {
            manifest["optionalDependencies"][package_name(platform)] =
                Value::String(version.into());
        }
        check_root_manifest(&manifest, version).unwrap();
        let mut loose = manifest.clone();
        loose["optionalDependencies"]["@rustleaks/binding-linux-x64-gnu"] =
            Value::String("^1.2.3".into());
        assert!(check_root_manifest(&loose, version).is_err());
        let mut scripted = manifest.clone();
        scripted["scripts"] =
            serde_json::json!({ "postinstall": "node x.js", "test": "node --test" });
        assert!(
            check_root_manifest(&scripted, version)
                .unwrap_err()
                .contains("postinstall")
        );
        assert!(check_root_manifest(&manifest, "1.2.4").is_err());
    }

    #[test]
    fn root_files_must_match_what_bazel_built() {
        let set = |files: &[&str]| {
            files
                .iter()
                .map(|file| (*file).to_owned())
                .collect::<BTreeSet<_>>()
        };
        let staged = set(&[
            "LICENSE",
            "NOTICE",
            "README.md",
            "index.d.ts",
            "index.js",
            "package.json",
        ]);
        assert!(root_file_problems(&staged, &staged).is_empty());
        let dropped = set(&[
            "LICENSE",
            "README.md",
            "index.d.ts",
            "index.js",
            "package.json",
        ]);
        assert_eq!(
            root_file_problems(&dropped, &staged),
            ["npm left out NOTICE"]
        );
        let sources = set(&[
            "LICENSE",
            "README.md",
            "package.json",
            "src/index.ts",
            "index.test.js",
        ]);
        let problems = root_file_problems(&sources, &sources);
        assert_eq!(problems.len(), 2, "{problems:?}");
    }

    /// Copies the notice inputs into a new folder as regular files, because
    /// the notice readers refuse the symbolic links that Bazel gives tests.
    fn notice_inputs() -> crate::tooling::ScopedTempDir {
        fn copy(from: &Path, to: &Path) {
            if from.is_dir() {
                for entry in fs::read_dir(from).unwrap() {
                    let entry = entry.unwrap();
                    copy(&entry.path(), &to.join(entry.file_name()));
                }
            } else {
                fs::create_dir_all(to.parent().unwrap()).unwrap();
                fs::write(to, fs::read(from).unwrap()).unwrap();
            }
        }
        let root = root();
        let temp = crate::tooling::ScopedTempDir::new("npm-notices").unwrap();
        let catalog: Value =
            serde_json::from_slice(&fs::read(root.join("release/licenses/index.json")).unwrap())
                .unwrap();
        let bound = catalog["input_sha256"].as_object().unwrap().keys();
        for path in bound.map(String::as_str).chain([
            "release/licenses",
            "release/notice-inputs",
            "Cargo.lock",
        ]) {
            copy(&root.join(path), &temp.path.join(path));
        }
        temp
    }

    #[test]
    fn notices_list_the_addon_runtimes() {
        let inputs = notice_inputs();
        let root = &inputs.path;
        for platform in PLATFORMS {
            let text = crate::release_artifact::library_notice_text(
                root,
                platform.target,
                &addon_runtimes(platform),
                &notices_header(platform, "1.2.3"),
            )
            .unwrap();
            assert!(text.starts_with(&format!(
                "Third-party notices for {}",
                package_name(platform)
            )));
            assert!(text.contains("Rust standard library"));
            assert_eq!(
                text.contains("libunwind"),
                node_os(platform) == "linux",
                "{}",
                platform.name
            );
        }
    }

    #[test]
    fn exports_and_imports_come_from_the_declarations() {
        let root = root();
        assert_eq!(header_functions(&root).unwrap().len(), 25);
        let declared = declared_node_api(&root).unwrap();
        assert!(declared.contains("napi_create_async_work"));
        assert!(!declared.iter().any(|name| name.contains('"')));
    }

    #[test]
    fn imports_are_node_api_or_system() {
        let declared = ["napi_typeof".to_owned()]
            .into_iter()
            .collect::<BTreeSet<_>>();
        let gnu = platform("linux-x64-gnu");
        let imports = elf_imports(
            "                 U napi_typeof\n                 U malloc@GLIBC_2.2.5\n                 w __cxa_finalize@GLIBC_2.2.5\n                 w gettid\n",
        );
        assert_eq!(imports[1].source.as_deref(), Some("GLIBC_2.2.5"));
        assert!(import_problems(gnu, &imports, &declared).is_empty());
        let bad = elf_imports(
            "                 U napi_open_callback_scope\n                 U _ZNSt9exceptionD2Ev\n",
        );
        assert_eq!(import_problems(gnu, &bad, &declared).len(), 2);
        let musl = platform("linux-x64-musl");
        assert!(
            import_problems(
                musl,
                &elf_imports("  U malloc\n  U napi_typeof\n"),
                &declared
            )
            .is_empty()
        );

        let mac = platform("darwin-arm64");
        let imports = mach_o_imports(
            "                 (undefined) external _malloc (from libSystem)\n                 (undefined) external _napi_typeof (dynamically looked up)\n",
        )
        .unwrap();
        assert!(import_problems(mac, &imports, &declared).is_empty());
        let cxx = mach_o_imports("                 (undefined) external __ZdlPv (from libc++)\n")
            .unwrap();
        assert_eq!(import_problems(mac, &cxx, &declared).len(), 1);
        assert!(mach_o_imports("garbage").is_err());
    }

    #[test]
    fn runtime_symbols_match_the_notices() {
        let defined = |names: &[&str]| {
            names
                .iter()
                .map(|name| (*name).to_owned())
                .collect::<BTreeSet<_>>()
        };
        let gnu = platform("linux-arm64-gnu");
        assert!(
            runtime_problems(gnu, &defined(&["_Unwind_Resume", "__do_init", "stat64"])).is_empty()
        );
        let problems = runtime_problems(gnu, &defined(&["_Unwind_Resume", "__do_init"]));
        assert_eq!(problems.len(), 1, "{problems:?}");
        assert!(problems[0].contains("runtime:glibc-"));
        let musl = platform("linux-arm64-musl");
        assert!(runtime_problems(musl, &defined(&["_Unwind_Resume", "__do_init"])).is_empty());
        assert_eq!(
            runtime_problems(
                musl,
                &defined(&["_Unwind_Resume", "__do_init", "stat64", "malloc"])
            )
            .len(),
            2
        );
        let mac = platform("darwin-arm64");
        assert!(runtime_problems(mac, &defined(&["_napi_register_module_v1"])).is_empty());
        assert_eq!(
            runtime_problems(mac, &defined(&["__ZNSt3__14coutE"])).len(),
            1
        );
    }

    #[test]
    fn readobj_listings() {
        let needed =
            "File: x\nFormat: elf64-x86-64\nNeededLibraries [\n  libc.so.6\n  libm.so.6\n]\n";
        assert_eq!(needed_libraries(needed), ["libc.so.6", "libm.so.6"]);
        let exports = "Export {\n  Ordinal: 1\n  Name: napi_register_module_v1\n  RVA: 0x1000\n}\n";
        assert_eq!(
            coff_exports(exports),
            ["napi_register_module_v1".to_owned()].into_iter().collect()
        );
        let imports = "Import {\n  Name: KERNEL32.dll\n  ImportLookupTableRVA: 0x1\n  ImportAddressTableRVA: 0x2\n  Symbol: GetLastError (0)\n  Symbol: LoadLibraryW (1)\n}\nImport {\n  Name: VCRUNTIME140.dll\n}\n";
        assert_eq!(
            coff_imports(imports),
            [
                ("KERNEL32.dll".to_owned(), "GetLastError".to_owned()),
                ("KERNEL32.dll".to_owned(), "LoadLibraryW".to_owned()),
                ("VCRUNTIME140.dll".to_owned(), String::new()),
            ]
        );
    }

    #[test]
    fn guide_versions_read_install_specs() {
        let text = "npm install rustleaks@1.2.3-alpha.4\nnpm install rustleaks@next\n\
                    `@rustleaks/binding-linux-x64-gnu@1.0.0` and rustleaks@1.2.3.\n";
        assert_eq!(
            guide_versions(text),
            ["1.2.3".to_owned(), "1.2.3-alpha.4".to_owned()]
                .into_iter()
                .collect()
        );
    }

    #[test]
    fn the_stand_in_names_the_workspace_version() {
        let root = root();
        let mut versions = BTreeMap::new();
        manifest_versions(&root, &mut versions).unwrap();
        let workspace = workspace_version(&root).unwrap();
        assert!(!versions.is_empty());
        for (path, version) in versions {
            assert_eq!(version, workspace, "{path}");
        }
    }

    #[test]
    fn integrity_is_npm_sha512() {
        assert_eq!(
            integrity(b""),
            "sha512-z4PhNX7vuL3xVChQ1m2AB9Yg5AULVxXcg/SpIdNs6c5H0NE8XYXysP+DGNKHfuwvY7kxvUdBeoGlODJ6+SfaPg=="
        );
    }
}
