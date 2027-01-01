//! Cargo-to-Bazel build contract validation.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use toml::Value;

use crate::REQUIRED_TARGETS;
use crate::tooling::read_toml as parse_toml;

pub(crate) fn check(root: &Path) -> Result<(), String> {
    crate::tooling::generate_core_assets(root, true)?;
    let bazel_ignore = fs::read_to_string(root.join(".bazelignore"))
        .map_err(|error| format!("cannot read .bazelignore: {error}"))?;
    check_bazel_ignore(&bazel_ignore)?;

    let workspace = parse_toml(&root.join("Cargo.toml"))?;
    let members = string_array(&workspace, &["workspace", "members"])?;
    let discovered = discover_crates(root)?;
    if members != discovered {
        return Err(format!(
            "Cargo workspace members {members:?} differ from Bazel crate packages {discovered:?}"
        ));
    }

    check_version(root, &workspace)?;
    let root_targets = root_rust_targets(root)?;
    let mut publishable = Vec::new();
    for member in &members {
        check_crate(root, member, &root_targets, &mut publishable)?;
    }
    if publishable != ["rustleaks-core"] {
        return Err(format!(
            "only rustleaks-core may be publishable, got {publishable:?}"
        ));
    }

    check_profiles(root)?;
    check_module(root)?;
    check_cpython_override(root)?;
    check_interface(root)?;
    check_locks(root, &members)?;
    println!(
        "Cargo and Bazel sources, features, dependencies, assets, tests, packages, and locks match"
    );
    Ok(())
}

fn check_bazel_ignore(source: &str) -> Result<(), String> {
    // Standalone fuzz workspaces own separate Cargo outputs. Excluding only
    // these exact directories keeps changing artifacts out of Bazel globs
    // without allowing source directories to disappear from contract checks.
    let expected = [
        "target",
        "crates/rustleaks-core/fuzz/target",
        "crates/rustleaks-ffi/fuzz/target",
        "crates/rustleaks-report/fuzz/target",
        "crates/rustleaks-sources/fuzz/target",
    ];
    if !source.lines().eq(expected) {
        return Err(
            ".bazelignore must exclude exactly the workspace and four standalone fuzz Cargo target directories"
                .into(),
        );
    }
    Ok(())
}

fn string_array(value: &Value, path: &[&str]) -> Result<BTreeSet<String>, String> {
    let mut current = value;
    for key in path {
        current = current
            .get(*key)
            .ok_or_else(|| format!("missing TOML key {}", path.join(".")))?;
    }
    current
        .as_array()
        .ok_or_else(|| format!("TOML key {} is not an array", path.join(".")))?
        .iter()
        .map(|item| {
            item.as_str()
                .map(str::to_owned)
                .ok_or_else(|| format!("TOML key {} contains a non-string", path.join(".")))
        })
        .collect()
}

fn discover_crates(root: &Path) -> Result<BTreeSet<String>, String> {
    let crates = root.join("crates");
    let mut discovered = BTreeSet::new();
    for entry in fs::read_dir(&crates)
        .map_err(|error| format!("cannot read {}: {error}", crates.display()))?
    {
        let entry = entry.map_err(|error| format!("cannot inspect crates directory: {error}"))?;
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }
        let has_manifest = path.join("Cargo.toml").is_file();
        let has_build = path.join("BUILD.bazel").is_file();
        if has_manifest != has_build {
            return Err(format!(
                "{} must contain both Cargo.toml and BUILD.bazel",
                path.display()
            ));
        }
        if has_manifest {
            let name = entry
                .file_name()
                .into_string()
                .map_err(|_| "crate directory name is not UTF-8".to_owned())?;
            discovered.insert(format!("crates/{name}"));
        }
    }
    Ok(discovered)
}

fn check_crate(
    root: &Path,
    member: &str,
    root_targets: &str,
    publishable: &mut Vec<&'static str>,
) -> Result<(), String> {
    let crate_root = root.join(member);
    let manifest = parse_toml(&crate_root.join("Cargo.toml"))?;
    let build = fs::read_to_string(crate_root.join("BUILD.bazel"))
        .map_err(|error| format!("cannot read {member}/BUILD.bazel: {error}"))?;
    let package = manifest
        .get("package")
        .and_then(Value::as_table)
        .ok_or_else(|| format!("{member}/Cargo.toml has no package table"))?;
    let package_name = package
        .get("name")
        .and_then(Value::as_str)
        .ok_or_else(|| format!("{member}/Cargo.toml has no package name"))?;
    let crate_name = manifest
        .get("lib")
        .and_then(|lib| lib.get("name"))
        .and_then(Value::as_str)
        .map_or_else(|| package_name.replace('-', "_"), str::to_owned);
    require_contains(
        &build,
        &format!("crate_name = \"{crate_name}\""),
        &format!("{member}/BUILD.bazel library identity"),
    )?;

    match package.get("publish") {
        None => {
            if package_name == "rustleaks-core" {
                publishable.push("rustleaks-core");
            } else {
                return Err(format!("{package_name} must set publish = false"));
            }
        }
        Some(Value::Boolean(false)) => {}
        value => {
            return Err(format!(
                "{package_name} has unsupported publish policy {value:?}"
            ));
        }
    }

    if let Some(features) = manifest.get("features").and_then(Value::as_table) {
        for (feature, enables) in features {
            // An empty default feature set is the target without `crate_features`.
            if feature == "default" && enables.as_array().is_some_and(Vec::is_empty) {
                continue;
            }
            require_contains(
                &build,
                &format!("\"{feature}\""),
                &format!("{package_name} feature {feature}"),
            )?;
        }
    }

    check_dependencies(root, member, &manifest, &build)?;
    check_test_membership(&crate_root, member, &build, root_targets)?;
    check_compile_assets(&crate_root, &build)?;
    Ok(())
}

fn dependency_tables(manifest: &Value) -> Vec<&toml::map::Map<String, Value>> {
    let mut tables = Vec::new();
    for name in ["dependencies", "dev-dependencies", "build-dependencies"] {
        if let Some(table) = manifest.get(name).and_then(Value::as_table) {
            tables.push(table);
        }
    }
    if let Some(targets) = manifest.get("target").and_then(Value::as_table) {
        for target in targets.values().filter_map(Value::as_table) {
            for name in ["dependencies", "dev-dependencies", "build-dependencies"] {
                if let Some(table) = target.get(name).and_then(Value::as_table) {
                    tables.push(table);
                }
            }
        }
    }
    tables
}

fn check_dependencies(
    root: &Path,
    member: &str,
    manifest: &Value,
    build: &str,
) -> Result<(), String> {
    let mut has_external = false;
    for table in dependency_tables(manifest) {
        for (alias, dependency) in table {
            if let Some(details) = dependency.as_table() {
                if details.contains_key("git") || details.contains_key("registry") {
                    return Err(format!(
                        "{member} dependency {alias} uses a forbidden Git or alternate registry source"
                    ));
                }
                if let Some(path) = details.get("path").and_then(Value::as_str) {
                    let target = normalize_path(&root.join(member).join(path));
                    if !target.starts_with(normalize_path(&root.join("crates"))) {
                        return Err(format!(
                            "{member} dependency {alias} escapes the workspace: {path}"
                        ));
                    }
                    let directory = Path::new(path)
                        .file_name()
                        .and_then(|name| name.to_str())
                        .ok_or_else(|| format!("invalid path dependency {path}"))?;
                    require_contains(
                        build,
                        &format!("//crates/{directory}:"),
                        &format!("{member} path dependency {alias}"),
                    )?;
                    continue;
                }
            }
            has_external = true;
        }
    }
    if has_external && !build.contains("all_crate_deps") && !build.contains("rustleaks_library") {
        return Err(format!(
            "{member} external dependencies are not connected to crate-universe"
        ));
    }
    Ok(())
}

fn normalize_path(path: &Path) -> PathBuf {
    let mut normalized = PathBuf::new();
    for component in path.components() {
        use std::path::Component;
        match component {
            Component::ParentDir => {
                normalized.pop();
            }
            Component::CurDir => {}
            other => normalized.push(other.as_os_str()),
        }
    }
    normalized
}

/// Requires every integration test file `tests/<stem>.rs` to build as the
/// Bazel target `<stem>_test`, to be listed in the crate's `all_tests` suite,
/// which `//:test` runs, and in the root `_RUST_TARGETS` list, which
/// `//:clippy` and `//:format` check.
fn check_test_membership(
    crate_root: &Path,
    member: &str,
    build: &str,
    root_targets: &str,
) -> Result<(), String> {
    let tests = crate_root.join("tests");
    if !tests.is_dir() {
        return Ok(());
    }
    for entry in
        fs::read_dir(&tests).map_err(|error| format!("cannot read {}: {error}", tests.display()))?
    {
        let path = entry
            .map_err(|error| format!("cannot inspect {}: {error}", tests.display()))?
            .path();
        if path.extension().and_then(|extension| extension.to_str()) != Some("rs") {
            continue;
        }
        let stem = path
            .file_stem()
            .and_then(|stem| stem.to_str())
            .ok_or_else(|| format!("test name is not UTF-8: {}", path.display()))?;
        if !build.contains(&format!("\"{stem}\"")) && !build.contains(&format!("tests/{stem}.rs")) {
            return Err(format!(
                "test {} is not represented in BUILD.bazel",
                path.display()
            ));
        }
        let suite = named_call(build, "test_suite", "all_tests")
            .map_err(|error| format!("{member}: {error}"))?;
        if !suite.contains(&format!("\":{stem}_test\""))
            && !suite_groups_contain(build, suite, stem)
        {
            return Err(format!(
                "{member} all_tests suite is missing '\":{stem}_test\"'"
            ));
        }
        require_contains(
            root_targets,
            &format!("\"//{member}:{stem}_test\""),
            "root _RUST_TARGETS list",
        )?;
    }
    Ok(())
}

/// Reports whether an `all_tests` suite built from grouped name lists, such
/// as `for test in _PLAIN_TESTS + _CORPUS_TESTS`, includes `stem` in one of
/// those lists.
fn suite_groups_contain(build: &str, suite: &str, stem: &str) -> bool {
    let quoted = format!("\"{stem}\"");
    suite
        .split(|character: char| !(character.is_ascii_uppercase() || character == '_'))
        .filter(|word| word.starts_with('_') && word.ends_with("_TESTS"))
        .any(|group| {
            build
                .split(&format!("\n{group} = "))
                .nth(1)
                .and_then(|tail| tail.split("\n]").next())
                .and_then(|tail| tail.split("\n}").next())
                .is_some_and(|list| {
                    list.lines()
                        .any(|line| line.trim_start().starts_with(&quoted))
                })
        })
}

/// Returns the root `_RUST_TARGETS` list, which `//:clippy` and `//:format`
/// check.
fn root_rust_targets(root: &Path) -> Result<String, String> {
    let build = fs::read_to_string(root.join("BUILD.bazel"))
        .map_err(|error| format!("cannot read BUILD.bazel: {error}"))?;
    build
        .split("_RUST_TARGETS = [")
        .nth(1)
        .and_then(|tail| tail.split("\n]").next())
        .map(str::to_owned)
        .ok_or_else(|| "BUILD.bazel omits the _RUST_TARGETS list".to_owned())
}

/// Requires the `RUSTLEAKS_VERSION` that Bazel targets use, the
/// `module()` version in `MODULE.bazel` and the Go package version to equal
/// the Cargo workspace package version, and `RUSTLEAKS_PYTHON_VERSION` and
/// the Python package version to equal its PEP 440 form.
fn check_version(root: &Path, workspace: &Value) -> Result<(), String> {
    let cargo = workspace
        .get("workspace")
        .and_then(|value| value.get("package"))
        .and_then(|value| value.get("version"))
        .and_then(Value::as_str)
        .ok_or("Cargo.toml has no workspace package version")?;
    let rules = fs::read_to_string(root.join("bazel/rust_crate.bzl"))
        .map_err(|error| format!("cannot read bazel/rust_crate.bzl: {error}"))?;
    let module = fs::read_to_string(root.join("MODULE.bazel"))
        .map_err(|error| format!("cannot read MODULE.bazel: {error}"))?;
    check_version_text(cargo, &rules, &module)?;
    check_binding_versions(cargo, &crate::bindings::binding_versions(root)?)
}

fn check_version_text(cargo: &str, rules: &str, module: &str) -> Result<(), String> {
    require_contains(
        rules,
        &format!("\nRUSTLEAKS_VERSION = \"{cargo}\"\n"),
        "bazel/rust_crate.bzl workspace version",
    )?;
    let python = crate::bindings::python_version(cargo)?;
    require_contains(
        rules,
        &format!("\nRUSTLEAKS_PYTHON_VERSION = \"{python}\"\n"),
        "bazel/rust_crate.bzl Python version",
    )?;
    let found = module_version(module).ok_or("MODULE.bazel module() has no version")?;
    if found != cargo {
        return Err(format!(
            "MODULE.bazel module() version {found} differs from the Cargo workspace version {cargo}"
        ));
    }
    Ok(())
}

/// Requires the Go and Node packages to name the Cargo version and the
/// Python package to name its PEP 440 form.
fn check_binding_versions(
    cargo: &str,
    versions: &BTreeMap<&'static str, String>,
) -> Result<(), String> {
    let python = crate::bindings::python_version(cargo)?;
    for (path, version) in versions {
        let expected = if path.starts_with("bindings/python/") {
            python.as_str()
        } else {
            cargo
        };
        if version != expected {
            return Err(format!(
                "{path} names version {version}, not {expected}, the binding form of the \
                 Cargo workspace version {cargo}"
            ));
        }
    }
    Ok(())
}

/// Returns the `version` attribute of the top-level `module(...)` call.
fn module_version(module: &str) -> Option<&str> {
    let start = if module.starts_with("module(") {
        0
    } else {
        module.find("\nmodule(")? + 1
    };
    let call = &module[start..];
    let call = &call[..call.find("\n)")?];
    call.lines().find_map(|line| {
        line.trim()
            .strip_prefix("version = \"")?
            .strip_suffix("\",")
    })
}

fn check_compile_assets(crate_root: &Path, build: &str) -> Result<(), String> {
    let mut sources = Vec::new();
    collect_rs_files(&crate_root.join("src"), &mut sources)?;
    collect_rs_files(&crate_root.join("tests"), &mut sources)?;
    collect_rs_files(&crate_root.join("examples"), &mut sources)?;
    let mut needs_testdata = false;
    let mut needs_default = false;
    for source in sources {
        let text = fs::read_to_string(&source)
            .map_err(|error| format!("cannot read {}: {error}", source.display()))?;
        needs_testdata |= text.contains("testdata/") || text.contains("../testdata");
        needs_default |= text.contains("default/gitleaks.toml");
    }
    if needs_testdata
        && !build.contains("//testdata:")
        && !build.contains("//:build_contract_files")
    {
        return Err(format!(
            "{} reads testdata/ but declares no //testdata: data",
            crate_root.display()
        ));
    }
    if needs_default && !build.contains("default/**") && !build.contains("//:build_contract_files")
    {
        return Err(format!(
            "{} default configuration is not declared",
            crate_root.display()
        ));
    }
    if contains_non_rust_source_asset(&crate_root.join("src"))? {
        require_contains(
            build,
            "compile_data",
            &format!("{} compile-time assets", crate_root.display()),
        )?;
    }
    Ok(())
}

fn collect_rs_files(directory: &Path, output: &mut Vec<PathBuf>) -> Result<(), String> {
    if !directory.is_dir() {
        return Ok(());
    }
    for entry in fs::read_dir(directory)
        .map_err(|error| format!("cannot read {}: {error}", directory.display()))?
    {
        let path = entry
            .map_err(|error| format!("cannot inspect {}: {error}", directory.display()))?
            .path();
        if path.is_dir() {
            collect_rs_files(&path, output)?;
        } else if path.extension().and_then(|extension| extension.to_str()) == Some("rs") {
            output.push(path);
        }
    }
    Ok(())
}

fn contains_non_rust_source_asset(directory: &Path) -> Result<bool, String> {
    if !directory.is_dir() {
        return Ok(false);
    }
    for entry in fs::read_dir(directory)
        .map_err(|error| format!("cannot read {}: {error}", directory.display()))?
    {
        let path = entry
            .map_err(|error| format!("cannot inspect {}: {error}", directory.display()))?
            .path();
        if path.is_dir() {
            if contains_non_rust_source_asset(&path)? {
                return Ok(true);
            }
        } else if path.extension().and_then(|extension| extension.to_str()) != Some("rs") {
            return Ok(true);
        }
    }
    Ok(false)
}

fn check_profiles(root: &Path) -> Result<(), String> {
    let sources = fs::read_to_string(root.join("crates/rustleaks-sources/BUILD.bazel"))
        .map_err(|error| format!("cannot read rustleaks-sources BUILD file: {error}"))?;
    require_contains(
        &sources,
        "feature_profiles",
        "rustleaks-sources feature profiles",
    )?;
    require_contains(
        &sources,
        "profile_fuzzing",
        "rustleaks-sources fuzzing profile",
    )?;
    require_not_contains(
        named_call(&sources, "rustleaks_library", "rustleaks_sources")?,
        "crate_features",
        "rustleaks-sources default target",
    )?;
    let archives = named_call(&sources, "rustleaks_library", "rustleaks_sources_archives")?;
    require_contains(
        archives,
        "crate_features = _ARCHIVE_FEATURES",
        "rustleaks-sources archives target",
    )?;
    require_contains(
        archives,
        "deps = _ARCHIVE_DEPS",
        "rustleaks-sources archives dependencies",
    )?;
    let cli = fs::read_to_string(root.join("crates/rustleaks-cli/BUILD.bazel"))
        .map_err(|error| format!("cannot read rustleaks-cli BUILD file: {error}"))?;
    require_contains(
        &cli,
        "//crates/rustleaks-sources:rustleaks_sources_archives",
        "rustleaks-cli archives feature",
    )?;
    let evaluation = fs::read_to_string(root.join("crates/rustleaks-eval/BUILD.bazel"))
        .map_err(|error| format!("cannot read rustleaks-eval BUILD file: {error}"))?;
    require_contains(
        &evaluation,
        "//crates/rustleaks-sources:rustleaks_sources",
        "rustleaks-eval default source feature",
    )?;
    require_not_contains(
        &evaluation,
        "rustleaks_sources_archives",
        "rustleaks-eval default source feature",
    )?;
    Ok(())
}

fn named_call<'a>(source: &'a str, function: &str, target: &str) -> Result<&'a str, String> {
    let start = format!("{function}(");
    let name = format!("name = \"{target}\"");
    source
        .split(&start)
        .skip(1)
        .filter_map(|tail| tail.split("\n)").next())
        .find(|call| call.contains(&name))
        .ok_or_else(|| format!("BUILD file omits {function} target {target}"))
}

fn calls<'a>(source: &'a str, function: &str) -> Vec<&'a str> {
    source
        .split(&format!("{function}("))
        .skip(1)
        .filter_map(|tail| tail.split("\n)").next())
        .collect()
}

/// The constrained musl Rust repository sets of `MODULE.bazel`: the name
/// and execution triple of each.
const MUSL_REPOSITORY_SETS: [(&str, &str); 6] = [
    ("rust_musl_macos_aarch64", "aarch64-apple-darwin"),
    ("rust_musl_macos_x86_64", "x86_64-apple-darwin"),
    ("rust_musl_linux_aarch64", "aarch64-unknown-linux-gnu"),
    ("rust_musl_linux_x86_64", "x86_64-unknown-linux-gnu"),
    ("rust_musl_windows_aarch64", "aarch64-pc-windows-msvc"),
    ("rust_musl_windows_x86_64", "x86_64-pc-windows-msvc"),
];

fn check_module(root: &Path) -> Result<(), String> {
    let module = fs::read_to_string(root.join("MODULE.bazel"))
        .map_err(|error| format!("cannot read MODULE.bazel: {error}"))?;
    check_module_text(&module)
}

fn check_module_text(module: &str) -> Result<(), String> {
    for required in [
        "cargo_lockfile = \"//:Cargo.lock\"",
        "isolated = True",
        "lockfile = \"//:cargo-bazel-lock.json\"",
        "manifests = [\"//:Cargo.toml\"]",
        "patches = [\"//bazel:git_macos_no_fsmonitor.patch\"]",
        "regen_command = \"just deps-repin\"",
    ] {
        require_contains(module, required, "crate-universe module contract")?;
    }
    let rust = crate::pins::module_rust_version(module)?;
    if rust != "1.97.1" {
        return Err(format!(
            "MODULE.bazel sets RUST_VERSION to {rust}, not the pinned Rust 1.97.1"
        ));
    }
    let rust_toolchain = calls(module, "rust.toolchain")
        .into_iter()
        .next()
        .ok_or_else(|| "MODULE.bazel omits the default Rust toolchain".to_owned())?;
    let crate_universe = calls(module, "crate.from_cargo")
        .into_iter()
        .next()
        .ok_or_else(|| "MODULE.bazel omits crate-universe".to_owned())?;
    for target in REQUIRED_TARGETS {
        require_contains(
            crate_universe,
            &format!("\"{target}\""),
            "crate-universe target set",
        )?;
        if target.ends_with("-musl") {
            require_not_contains(
                rust_toolchain,
                &format!("\"{target}\""),
                "unconstrained default Rust toolchain",
            )?;
        } else {
            require_contains(
                rust_toolchain,
                &format!("\"{target}\""),
                "default Rust toolchain target set",
            )?;
        }
    }
    check_musl_repository_sets(module)?;
    if module.contains("git_override") || module.contains("git_repository") {
        return Err("MODULE.bazel contains a forbidden Git dependency".into());
    }
    crate::pins::check_module_downloads(module)
}

/// Checks the one comprehension that declares the constrained musl Rust
/// repository sets: for each row of [`MUSL_REPOSITORY_SETS`], a first tag
/// that names the execution triple, the edition and `RUST_VERSION` for one
/// musl target, and a second tag that adds the other musl target. `rules_rust`
/// takes the settings of a set from its first tag.
fn check_musl_repository_sets(module: &str) -> Result<(), String> {
    let error = || {
        "MODULE.bazel must declare the musl Rust repository sets in one comprehension over (name, exec_triple) rows"
            .to_owned()
    };
    if module.matches("rust.repository_set(").count() != 2 {
        return Err(error());
    }
    let (_, rest) = module
        .split_once("rust.repository_set(")
        .ok_or_else(error)?;
    let (tags, rest) = rest
        .split_once("\n    for name, exec_triple in [\n")
        .ok_or_else(error)?;
    let (rows, _) = rest.split_once("\n    ]\n").ok_or_else(error)?;
    let (first, second) = tags.split_once("rust.repository_set(").ok_or_else(error)?;
    let musl = |tag: &str, target: &str| {
        tag.contains(" name = name,\n")
            && tag.contains("\"//platforms:musl\"")
            && tag.contains(&format!("target_triple = \"{target}\","))
    };
    if !(musl(first, "aarch64-unknown-linux-musl")
        && first.contains(" exec_triple = exec_triple,\n")
        && first.contains(" edition = \"2024\",\n")
        && first.contains(" versions = [RUST_VERSION],\n")
        && musl(second, "x86_64-unknown-linux-musl")
        && !second.contains("exec_triple"))
    {
        return Err(error());
    }
    let expected = MUSL_REPOSITORY_SETS
        .iter()
        .map(|(name, exec_triple)| format!("(\"{name}\", \"{exec_triple}\"),"))
        .collect::<Vec<_>>();
    let found = rows.lines().map(str::trim).collect::<Vec<_>>();
    if found != expected {
        return Err(format!(
            "MODULE.bazel declares the musl Rust repository sets {found:?}, not {expected:?}"
        ));
    }
    Ok(())
}

/// Checks the aarch64 musl CPython override against the pinned
/// `rules_python`. A test reads its files from the runfiles; a run outside
/// Bazel fetches the module and reads them from the output base.
fn check_cpython_override(root: &Path) -> Result<(), String> {
    let runfiles = ["RUNFILES_DIR", "TEST_SRCDIR"]
        .into_iter()
        .filter_map(std::env::var_os)
        .map(|runfiles| PathBuf::from(runfiles).join("rules_python+"))
        .find(|base| base.join("python/versions.bzl").is_file());
    let base = if let Some(base) = runfiles {
        base
    } else {
        let bazel = |args: &[&str]| {
            crate::tooling::command_output(
                std::process::Command::new("bazelisk")
                    .args(args)
                    .current_dir(root),
            )
        };
        bazel(&["build", "@rules_python//python:versions"])?;
        let output_base = bazel(&["info", "output_base"])?;
        PathBuf::from(output_base.trim()).join("external/rules_python+")
    };
    let read = |path: &str| {
        fs::read_to_string(base.join(path))
            .map_err(|error| format!("cannot read rules_python's {path}: {error}"))
    };
    let module = fs::read_to_string(root.join("MODULE.bazel"))
        .map_err(|error| format!("cannot read MODULE.bazel: {error}"))?;
    crate::pins::check_cpython_override(
        &module,
        &read("python/versions.bzl")?,
        &read("python/private/runtimes_manifest.bzl")?,
    )
}

fn check_interface(root: &Path) -> Result<(), String> {
    // Bazelisk downloads exactly this version; `cargo xtask pins check`
    // reports newer ones.
    let version = fs::read_to_string(root.join(".bazelversion"))
        .map_err(|error| format!("cannot read .bazelversion: {error}"))?;
    let parts = version.trim().split('.').collect::<Vec<_>>();
    if parts.len() != 3
        || parts
            .iter()
            .any(|part| part.is_empty() || !part.bytes().all(|byte| byte.is_ascii_digit()))
    {
        return Err(format!(
            ".bazelversion must pin one exact Bazel release, got {version:?}"
        ));
    }

    let bazelrc = fs::read_to_string(root.join(".bazelrc"))
        .map_err(|error| format!("cannot read .bazelrc: {error}"))?;
    for required in [
        "common --lockfile_mode=error",
        "common --incompatible_strict_action_env",
    ] {
        require_contains(&bazelrc, required, ".bazelrc build contract")?;
    }
    check_lint_levels(&parse_toml(&root.join("Cargo.toml"))?, &bazelrc)?;

    let platforms = fs::read_to_string(root.join("platforms/BUILD.bazel"))
        .map_err(|error| format!("cannot read platforms/BUILD.bazel: {error}"))?;
    for target in REQUIRED_TARGETS {
        require_contains(
            &platforms,
            &format!("name = \"{target}\""),
            "crate-universe platform mapping",
        )?;
    }
    // Each target platform has a config that selects it, such as
    // `--config=linux-x86_64-gnu`.
    for (config, platform) in [
        ("linux-x86_64-gnu", "linux_x86_64_gnu"),
        ("linux-aarch64-gnu", "linux_aarch64_gnu"),
        ("linux-x86_64-musl", "linux_x86_64_musl"),
        ("linux-aarch64-musl", "linux_aarch64_musl"),
        ("macos-x86_64", "macos_x86_64"),
        ("macos-aarch64", "macos_aarch64"),
        ("windows-x86_64-msvc", "windows_x86_64_msvc"),
        ("windows-aarch64-msvc", "windows_aarch64_msvc"),
    ] {
        require_contains(
            &platforms,
            &format!("name = \"{platform}\""),
            "explicit target platform",
        )?;
        require_contains(
            &bazelrc,
            &format!("build:{config} --platforms=//platforms:{platform}"),
            ".bazelrc target config",
        )?;
    }

    check_just_interface(root)
}

/// The `.bazelrc` setting that passes one flag to rustc, and so to Clippy.
const RUSTC_FLAG: &str = "build --@rules_rust//rust/settings:extra_rustc_flag=";
/// The `.bazelrc` setting that passes one flag to Clippy only.
const CLIPPY_FLAG: &str = "build --@rules_rust//rust/settings:clippy_flag=";

/// Checks that `.bazelrc` applies the lint levels of `[workspace.lints]` in
/// `Cargo.toml`, and no other lint level: each rustc lint as an extra rustc
/// flag and each Clippy lint as a Clippy flag, in Cargo's order (by
/// priority, then by name), after `-Dwarnings`, which makes the Clippy gate
/// fail on a warning. `unsafe_code` is the exception: every crate root but
/// that of `rustleaks-ffi` forbids it, and `cargo xtask security-check`
/// checks those roots.
fn check_lint_levels(workspace: &Value, bazelrc: &str) -> Result<(), String> {
    let lints = workspace
        .get("workspace")
        .and_then(|workspace| workspace.get("lints"))
        .and_then(Value::as_table)
        .ok_or("Cargo.toml has no [workspace.lints] table")?;
    check_unread_lint_settings(bazelrc)?;
    let mut expected_rustc = Vec::new();
    let mut expected_clippy = vec!["-Dwarnings".to_owned()];
    for (tool, table) in lints {
        let table = table
            .as_table()
            .ok_or_else(|| format!("[workspace.lints.{tool}] is not a table"))?;
        let mut levels = Vec::new();
        for (lint, value) in table {
            let (level, priority) = match value {
                Value::String(level) => (level.as_str(), 0),
                Value::Table(entry) => (
                    entry.get("level").and_then(Value::as_str).unwrap_or(""),
                    entry
                        .get("priority")
                        .and_then(Value::as_integer)
                        .unwrap_or(0),
                ),
                _ => ("", 0),
            };
            let flag = match level {
                "allow" => 'A',
                "warn" => 'W',
                "deny" => 'D',
                "forbid" => 'F',
                _ => {
                    return Err(format!(
                        "[workspace.lints.{tool}] {lint} has no known level"
                    ));
                }
            };
            levels.push((priority, lint.as_str(), flag));
        }
        levels.sort_unstable();
        for (_, lint, flag) in levels {
            match tool.as_str() {
                "rust" if lint == "unsafe_code" => {}
                "rust" => expected_rustc.push(format!("-{flag}{lint}")),
                "clippy" => expected_clippy.push(format!("-{flag}clippy::{lint}")),
                _ => {
                    return Err(format!("[workspace.lints.{tool}] is not applied in Bazel"));
                }
            }
        }
    }
    for (prefix, expected) in [(RUSTC_FLAG, expected_rustc), (CLIPPY_FLAG, expected_clippy)] {
        let found = bazelrc
            .lines()
            .filter_map(|line| line.strip_prefix(prefix))
            .filter(|flag| {
                prefix == CLIPPY_FLAG
                    || flag
                        .strip_prefix('-')
                        .is_some_and(|rest| rest.starts_with(['A', 'W', 'D', 'F']))
            })
            .map(str::to_owned)
            .collect::<Vec<_>>();
        if found != expected {
            return Err(format!(
                ".bazelrc lint lines `{prefix}...` give {found:?}, but [workspace.lints] gives {expected:?}"
            ));
        }
    }
    Ok(())
}

/// The `rules_rust` settings that can pass a lint level to rustc or Clippy.
const LINT_SETTINGS: &[&str] = &[
    "clippy_flag",
    "clippy_flags",
    "extra_rustc_flag",
    "extra_rustc_flags",
];

/// Whether a rustc or Clippy flag sets a lint level or caps the levels.
fn is_lint_flag(flag: &str) -> bool {
    ["-A", "-W", "-D", "-F"]
        .iter()
        .any(|prefix| flag.starts_with(prefix))
        || [
            "--allow",
            "--warn",
            "--deny",
            "--forbid",
            "--force-warn",
            "--cap-lints",
        ]
        .iter()
        .any(|prefix| flag.starts_with(prefix))
}

/// Fails on a `.bazelrc` line that sets a lint level in a form that
/// [`check_lint_levels`] does not compare with `Cargo.toml`: under another
/// command or config than `build`, in a list setting, in a long form such
/// as `--allow=`, with other options on the same line, or with
/// `--cap-lints`, which would hide every level.
fn check_unread_lint_settings(bazelrc: &str) -> Result<(), String> {
    for line in bazelrc.lines() {
        let words = line
            .split('#')
            .next()
            .unwrap_or_default()
            .split_whitespace()
            .collect::<Vec<_>>();
        let Some((command, options)) = words.split_first() else {
            continue;
        };
        for raw in options {
            let option = raw.trim_matches(['"', '\'']);
            let Some(setting) = option
                .strip_prefix("--@rules_rust//rust/settings:")
                .or_else(|| option.strip_prefix("--@@rules_rust//rust/settings:"))
                .or_else(|| option.strip_prefix("--@rules_rust//rust/settings/"))
            else {
                continue;
            };
            let Some((name, value)) = setting.split_once('=') else {
                continue;
            };
            if !LINT_SETTINGS.contains(&name) {
                continue;
            }
            let flags = if name.ends_with('s') {
                value.split(',').collect::<Vec<_>>()
            } else {
                vec![value]
            };
            for flag in flags.into_iter().filter(|flag| is_lint_flag(flag)) {
                let read = *command == "build"
                    && options.len() == 1
                    && raw.starts_with("--@rules_rust//rust/settings:")
                    && !name.ends_with('s')
                    && !flag.starts_with("--");
                if !read {
                    return Err(format!(
                        ".bazelrc sets the lint flag `{flag}` in `{}`, which the lint level check does not compare with [workspace.lints]; set lint levels in Cargo.toml and one `build --@rules_rust//rust/settings:{{extra_rustc_flag,clippy_flag}}=` line per flag",
                        line.trim()
                    ));
                }
            }
        }
    }
    Ok(())
}

/// The recipes that CI and the pull request checks run, as their header
/// line and command lines. A change to one of them must be deliberate. The
/// documentation check covers the other recipes: every xtask command and
/// subcommand that the justfile runs must exist.
const GATE_RECIPES: &[(&str, &[&str])] = &[
    (
        "actionlint:",
        &["bazelisk run //crates/xtask:xtask -- actionlint"],
    ),
    ("format:", &["bazelisk test //:format"]),
    ("test:", &["bazelisk test //:test"]),
    (
        "docs-check:",
        &["bazelisk run //crates/xtask:xtask -- docs-check"],
    ),
    ("check: docs-check", &["bazelisk test //:check"]),
    (
        "ci: docs-check",
        &[
            "bazelisk build --build_tests_only //:ci",
            "bazelisk test --jobs=1 //:ci",
        ],
    ),
    (
        "security:",
        &["bazelisk run //crates/xtask:xtask -- security-check"],
    ),
    (
        "fuzz-smoke:",
        &["bazelisk run //crates/xtask:xtask -- fuzz-smoke"],
    ),
    (
        "release-dry-run:",
        &["bazelisk run //crates/xtask:xtask -- release-dry-run"],
    ),
];

/// The public recipe names.
const RECIPES: &[&str] = &[
    "actionlint",
    "check",
    "ci",
    "compare",
    "compare-quality",
    "compare-workloads",
    "deps-repin",
    "docs-check",
    "doctor",
    "flake-check",
    "fmt",
    "format",
    "fuzz",
    "fuzz-build",
    "fuzz-smoke",
    "package-check",
    "perf-run",
    "pins",
    "quality-eval",
    "release-dry-run",
    "security",
    "security-deep",
    "test",
    "test-go",
    "test-node",
    "test-python",
];

fn check_just_interface(root: &Path) -> Result<(), String> {
    let justfile = fs::read_to_string(root.join("justfile"))
        .map_err(|error| format!("cannot read justfile: {error}"))?;
    check_justfile(&justfile)
}

fn check_justfile(justfile: &str) -> Result<(), String> {
    require_contains(justfile, "set default-list", "read-only default recipe")?;
    let recipes = crate::docs_check::justfile_recipes(justfile);
    let expected = RECIPES
        .iter()
        .map(|name| (*name).to_owned())
        .collect::<BTreeSet<_>>();
    if recipes != expected {
        return Err(format!(
            "public just recipes differ: expected {expected:?}, got {recipes:?}"
        ));
    }
    let bodies = crate::docs_check::justfile_entries(justfile);
    for (header, commands) in GATE_RECIPES {
        let found = bodies
            .iter()
            .filter(|recipe| recipe.header == *header)
            .collect::<Vec<_>>();
        match found.as_slice() {
            [recipe] if recipe.commands == *commands => {}
            [recipe] => {
                return Err(format!(
                    "just recipe `{header}` runs {:?}, not {commands:?}",
                    recipe.commands
                ));
            }
            _ => {
                return Err(format!(
                    "justfile must have exactly one recipe with the header `{header}`"
                ));
            }
        }
    }
    // PowerShell, the Windows recipe shell, does not expand "$@".
    for recipe in &bodies {
        if recipe
            .commands
            .iter()
            .any(|command| command.contains("\"$@\""))
            && !(recipe.attributes.contains(&"unix")
                && recipe.attributes.contains(&"positional-arguments"))
        {
            return Err(format!(
                "just recipe `{}` forwards \"$@\" but is not marked [unix] and [positional-arguments]",
                recipe.header
            ));
        }
    }
    for forbidden in ["cargo build", "cargo clippy", "cargo doc", "cargo test"] {
        require_not_contains(justfile, forbidden, "normal just recipe")?;
    }
    Ok(())
}

fn check_locks(root: &Path, members: &BTreeSet<String>) -> Result<(), String> {
    let cargo = crate::cargo_lock::LockFile::read(&root.join("Cargo.lock"))?;
    let cargo_ids = cargo
        .packages
        .iter()
        .map(|package| {
            if package.source.as_deref().is_some_and(|source| {
                !source.starts_with("registry+https://github.com/rust-lang/crates.io-index")
            }) {
                return Err(format!(
                    "Cargo.lock package {} uses an unreviewed source",
                    package.name
                ));
            }
            Ok(format!("{} {}", package.name, package.version))
        })
        .collect::<Result<BTreeSet<_>, String>>()?;

    let rendered: serde_json::Value = serde_json::from_str(
        &fs::read_to_string(root.join("cargo-bazel-lock.json"))
            .map_err(|error| format!("cannot read cargo-bazel-lock.json: {error}"))?,
    )
    .map_err(|error| format!("cannot parse cargo-bazel-lock.json: {error}"))?;
    let rendered_crates = rendered
        .get("crates")
        .and_then(serde_json::Value::as_object)
        .ok_or("cargo-bazel-lock.json has no crates object")?;
    // crate-universe keys each crate by "name version".
    let rendered_ids = rendered_crates
        .keys()
        .map(|id| match id.split_once(' ') {
            Some((name, version)) if !name.is_empty() && !version.is_empty() => {
                Ok(format!("{name} {version}"))
            }
            _ => Err(format!("rendered crate id {id:?} is not \"name version\"")),
        })
        .collect::<Result<BTreeSet<_>, String>>()?;
    if cargo_ids != rendered_ids {
        return Err(
            "Cargo.lock and cargo-bazel-lock.json resolve different package versions".into(),
        );
    }

    for member in members {
        let manifest = parse_toml(&root.join(member).join("Cargo.toml"))?;
        let package = manifest
            .get("package")
            .and_then(Value::as_table)
            .ok_or("workspace manifest has no package")?;
        let name = package
            .get("name")
            .and_then(Value::as_str)
            .ok_or("workspace package has no name")?;
        let locked = rendered_crates
            .iter()
            .find(|(id, _)| id.split_once(' ').is_some_and(|(locked, _)| locked == name))
            .map(|(_, locked)| locked)
            .ok_or_else(|| format!("crate-universe lock omits workspace package {name}"))?;
        check_locked_features(
            name,
            locked.pointer("/common_attrs/crate_features"),
            manifest.get("features").and_then(Value::as_table),
        )?;
    }
    Ok(())
}

/// Checks that crate-universe enables only features that the package
/// declares. The lock lists the features of every target as a plain list,
/// or as `common` and per-target `selects` lists when they differ.
fn check_locked_features(
    name: &str,
    locked: Option<&serde_json::Value>,
    declared: Option<&toml::map::Map<String, Value>>,
) -> Result<(), String> {
    let lists =
        match locked {
            None => Vec::new(),
            Some(serde_json::Value::Array(features)) => vec![features],
            Some(serde_json::Value::Object(split)) => {
                let mut lists = Vec::new();
                if let Some(common) = split.get("common") {
                    lists.push(common.as_array().ok_or_else(|| {
                        format!("crate-universe features of {name} are not a list")
                    })?);
                }
                if let Some(selects) = split.get("selects") {
                    let selects = selects.as_object().ok_or_else(|| {
                        format!("crate-universe feature selects of {name} are not a table")
                    })?;
                    for features in selects.values() {
                        lists.push(features.as_array().ok_or_else(|| {
                            format!("crate-universe features of {name} are not a list")
                        })?);
                    }
                }
                lists
            }
            Some(_) => return Err(format!("crate-universe features of {name} are not a list")),
        };
    for feature in lists.into_iter().flatten() {
        let feature = feature
            .as_str()
            .ok_or_else(|| format!("crate-universe feature of {name} is not a string"))?;
        if feature != "default" && declared.is_none_or(|table| !table.contains_key(feature)) {
            return Err(format!(
                "crate-universe enables undeclared {name} feature {feature}"
            ));
        }
    }
    Ok(())
}

fn require_contains(haystack: &str, needle: &str, context: &str) -> Result<(), String> {
    if haystack.contains(needle) {
        Ok(())
    } else {
        Err(format!("{context} is missing '{needle}'"))
    }
}

fn require_not_contains(haystack: &str, needle: &str, context: &str) -> Result<(), String> {
    if haystack.contains(needle) {
        Err(format!("{context} unexpectedly contains '{needle}'"))
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::{
        CLIPPY_FLAG, RUSTC_FLAG, check_bazel_ignore, check_binding_versions, check_justfile,
        check_lint_levels, check_module_text, check_test_membership, check_version_text,
    };

    #[test]
    fn cargo_and_bazel_build_contracts_match() {
        super::check(&crate::workspace_root().unwrap()).unwrap();
    }

    #[test]
    fn locked_features_must_be_declared_in_either_lock_shape() {
        let declared: toml::Table = toml::from_str("archives = []\ngit = []\n").unwrap();
        let check = |locked: serde_json::Value| {
            super::check_locked_features("crate", Some(&locked), Some(&declared))
        };
        check(serde_json::json!(["archives", "default"])).unwrap();
        check(serde_json::json!({"common": ["archives"], "selects": {"cfg(unix)": ["git"]}}))
            .unwrap();
        super::check_locked_features("crate", None, Some(&declared)).unwrap();
        for undeclared in [
            serde_json::json!(["archives", "zstd"]),
            serde_json::json!({"common": ["zstd"], "selects": {}}),
            serde_json::json!({"common": [], "selects": {"cfg(unix)": ["zstd"]}}),
            serde_json::json!("archives"),
            serde_json::json!([1]),
        ] {
            assert!(check(undeclared.clone()).is_err(), "{undeclared}");
        }
        assert!(
            super::check_locked_features("crate", Some(&serde_json::json!(["git"])), None).is_err()
        );
    }

    #[test]
    fn bazel_lint_lines_follow_the_cargo_lint_table() {
        let workspace: toml::Value = toml::from_str(
            r#"
[workspace.lints.rust]
unsafe_code = "forbid"
missing_docs = "warn"

[workspace.lints.clippy]
pedantic = { level = "warn", priority = -1 }
all = "warn"
too_many_lines = "allow"
"#,
        )
        .unwrap();
        let lines = [
            format!("{RUSTC_FLAG}-Wmissing_docs"),
            format!("build:profiling {RUSTC_FLAG}-Cdebuginfo=1"),
            format!("{RUSTC_FLAG}-Cstrip=none"),
            format!("{CLIPPY_FLAG}-Dwarnings"),
            format!("{CLIPPY_FLAG}-Wclippy::pedantic"),
            format!("{CLIPPY_FLAG}-Wclippy::all"),
            format!("{CLIPPY_FLAG}-Aclippy::too_many_lines"),
        ];
        check_lint_levels(&workspace, &lines.join("\n")).unwrap();
        let changed = |index: usize, line: Option<String>| {
            let mut lines = lines.to_vec();
            match line {
                Some(line) => lines[index] = line,
                None => {
                    lines.remove(index);
                }
            }
            lines.join("\n")
        };
        for bazelrc in [
            changed(0, Some(format!("{RUSTC_FLAG}-Dmissing_docs"))),
            changed(0, None),
            changed(3, None),
            changed(4, Some(format!("{CLIPPY_FLAG}-Wclippy::all"))),
            changed(6, Some(format!("{CLIPPY_FLAG}-Wclippy::cargo"))),
        ] {
            let error = check_lint_levels(&workspace, &bazelrc).unwrap_err();
            assert!(error.contains("but [workspace.lints] gives"), "{error}");
        }
        let unknown: toml::Value =
            toml::from_str("[workspace.lints.rustdoc]\nbroken_intra_doc_links = \"deny\"\n")
                .unwrap();
        assert!(check_lint_levels(&unknown, "").is_err());

        // Lint levels in forms that the comparison does not read fail.
        let settings = "--@rules_rust//rust/settings:";
        for extra in [
            format!("build:ci {settings}clippy_flag=-Aclippy::pedantic"),
            format!("build:windows {settings}extra_rustc_flag=-Amissing_docs"),
            format!("common {settings}extra_rustc_flag=-Amissing_docs"),
            format!("test {settings}clippy_flag=-Wclippy::nursery"),
            format!("build {settings}clippy_flags=-Dwarnings,-Wclippy::all"),
            format!("build {settings}extra_rustc_flags=-Wmissing_docs"),
            format!("build {settings}extra_rustc_flag=--allow=missing_docs"),
            format!("build {settings}extra_rustc_flag=--cap-lints=allow"),
            format!("build:profiling {settings}extra_rustc_flag=--cap-lints=warn"),
            format!("build {settings}extra_rustc_flag=-Wmissing_docs --config=ci"),
            "build --@@rules_rust//rust/settings:clippy_flag=-Aclippy::all".to_owned(),
            format!("build:ci \"{settings}clippy_flag=-Aclippy::all\""),
        ] {
            let bazelrc = format!("{}\n{extra}\n", lines.join("\n"));
            let error = check_lint_levels(&workspace, &bazelrc).unwrap_err();
            assert!(error.contains("does not compare"), "{extra}: {error}");
        }
        // Settings that pass no lint level stay allowed.
        for extra in [
            format!("build:profiling {settings}extra_rustc_flag=-Cforce-frame-pointers=yes"),
            format!("build:release-lto {settings}lto=fat"),
            "# build:ci --@rules_rust//rust/settings:clippy_flag=-Aclippy::all".to_owned(),
        ] {
            let bazelrc = format!("{}\n{extra}\n", lines.join("\n"));
            check_lint_levels(&workspace, &bazelrc).unwrap();
        }
    }

    #[test]
    fn justfile_check_pins_the_gate_recipes_and_unix_forwarding() {
        let justfile =
            std::fs::read_to_string(crate::workspace_root().unwrap().join("justfile")).unwrap();
        assert!(check_justfile(&justfile).is_ok());
        for (from, to, message) in [
            ("ci: docs-check", "ci:", "`ci: docs-check`"),
            ("check: docs-check", "check:", "`check: docs-check`"),
            (
                "bazelisk build --build_tests_only //:ci",
                "bazelisk build --build_tests_only //:test",
                "`ci: docs-check` runs",
            ),
            (
                "[unix]\n[positional-arguments]\ncompare *arguments",
                "[positional-arguments]\ncompare *arguments",
                "compare *arguments:` forwards",
            ),
            ("test-go:", "test-golang:", "public just recipes differ"),
        ] {
            assert!(justfile.contains(from), "{from}");
            let changed = justfile.replacen(from, to, 1);
            let error = check_justfile(&changed).unwrap_err();
            assert!(error.contains(message), "{from}: {error}");
        }
        // The two attributes can also share one line.
        let combined = justfile.replacen(
            "[unix]\n[positional-arguments]\ncompare *arguments",
            "[unix, positional-arguments]\ncompare *arguments",
            1,
        );
        assert_ne!(combined, justfile);
        check_justfile(&combined).unwrap();
    }

    #[test]
    fn version_check_requires_bazel_rules_and_module_to_match_cargo() {
        let rules =
            "load(\"x\")\nRUSTLEAKS_VERSION = \"1.2.3\"\n\nRUSTLEAKS_PYTHON_VERSION = \"1.2.3\"\n";
        let module = "module(\n    name = \"rustleaks\",\n    version = \"1.2.3\",\n)\n\nbazel_dep(name = \"git\", version = \"2.55.0\")\n";
        assert!(check_version_text("1.2.3", rules, module).is_ok());
        let stale_module = module.replace("\"1.2.3\"", "\"1.2.2\"");
        assert!(
            check_version_text("1.2.3", rules, &stale_module)
                .unwrap_err()
                .contains("MODULE.bazel")
        );
        let no_version = "module(\n    name = \"rustleaks\",\n)\n\nbazel_dep(name = \"git\", version = \"1.2.3\")\n";
        assert!(check_version_text("1.2.3", rules, no_version).is_err());
        let stale_rules = rules.replace("1.2.3", "1.2.2");
        assert!(check_version_text("1.2.3", &stale_rules, module).is_err());

        // A pre-release: Bazel and Cargo use the semantic version, the
        // Python wheel its PEP 440 form.
        let rules =
            "RUSTLEAKS_VERSION = \"1.2.3-alpha.1\"\nRUSTLEAKS_PYTHON_VERSION = \"1.2.3a1\"\n";
        let module = module.replace("\"1.2.3\"", "\"1.2.3-alpha.1\"");
        let rules = format!("load(\"x\")\n{rules}");
        assert!(check_version_text("1.2.3-alpha.1", &rules, &module).is_ok());
        let semver_python = rules.replace("\"1.2.3a1\"", "\"1.2.3-alpha.1\"");
        assert!(
            check_version_text("1.2.3-alpha.1", &semver_python, &module)
                .unwrap_err()
                .contains("Python version")
        );
        assert!(check_version_text("1.2.3-dev.1", &rules, &module).is_err());
    }

    #[test]
    fn binding_versions_use_the_go_node_and_python_forms() {
        let versions = |go: &str, python: &str| {
            std::collections::BTreeMap::from([
                ("bindings/go/library.go", go.to_owned()),
                ("bindings/node/package.json", go.to_owned()),
                ("bindings/node/README.md", go.to_owned()),
                ("bindings/python/pyproject.toml", python.to_owned()),
                (
                    "bindings/python/src/rustleaks/_version.py",
                    python.to_owned(),
                ),
            ])
        };
        assert!(check_binding_versions("1.2.3", &versions("1.2.3", "1.2.3")).is_ok());
        let cargo = "1.2.3-alpha.1";
        assert!(check_binding_versions(cargo, &versions(cargo, "1.2.3a1")).is_ok());
        for (go, python) in [
            (cargo, cargo),
            ("1.2.3a1", "1.2.3a1"),
            ("1.2.3", "1.2.3a1"),
            (cargo, "1.2.3"),
            (cargo, "1.2.3.alpha1"),
        ] {
            assert!(
                check_binding_versions(cargo, &versions(go, python)).is_err(),
                "{go} {python}"
            );
        }
        let mut npm = versions(cargo, "1.2.3a1");
        npm.insert("bindings/node/package.json", "1.2.3a1".to_owned());
        assert!(
            check_binding_versions(cargo, &npm)
                .unwrap_err()
                .contains("package.json")
        );
        let mut mixed = versions(cargo, "1.2.3a1");
        mixed.insert(
            "bindings/python/src/rustleaks/_version.py",
            cargo.to_owned(),
        );
        assert!(
            check_binding_versions(cargo, &mixed)
                .unwrap_err()
                .contains("_version.py")
        );
    }

    #[test]
    fn test_membership_requires_the_suite_and_root_lists() {
        let directory = crate::tooling::ScopedTempDir::new("build-system").unwrap();
        let crate_root = directory.path.clone();
        std::fs::create_dir_all(crate_root.join("tests")).unwrap();
        std::fs::write(crate_root.join("tests/sample.rs"), "").unwrap();
        let declared = "[\n    rustleaks_integration_test(\n        name = test + \"_test\",\n    )\n    for test in [\"sample\"]\n]\n";
        let suite = "test_suite(\n    name = \"all_tests\",\n    tests = [\":sample_test\"],\n)\n";
        let root = "\n    \"//crates/demo:sample_test\",";
        let check = |build: &str, root: &str| {
            check_test_membership(&crate_root, "crates/demo", build, root)
        };
        assert!(check(&format!("{declared}{suite}"), root).is_ok());
        let without_suite = suite.replace("\":sample_test\"", "");
        assert!(check(&format!("{declared}{without_suite}"), root).is_err());
        assert!(check(&format!("{declared}{suite}"), "").is_err());
        let grouped = "\n_PLAIN_TESTS = [\n    \"sample\",\n]\n\ntest_suite(\n    name = \"all_tests\",\n    tests = [\":\" + test + \"_test\" for test in _PLAIN_TESTS],\n)\n";
        assert!(check(&format!("{declared}{grouped}"), root).is_ok());
        let other_group = grouped.replace("\"sample\",", "\"other\",");
        assert!(check(&format!("{declared}{other_group}"), root).is_err());
        assert!(check(suite, root).is_err());
    }

    #[test]
    fn bazel_ignore_rejects_missing_outputs_and_source_exclusions() {
        let expected = "target\ncrates/rustleaks-core/fuzz/target\ncrates/rustleaks-ffi/fuzz/target\ncrates/rustleaks-report/fuzz/target\ncrates/rustleaks-sources/fuzz/target\n";
        assert!(check_bazel_ignore(expected).is_ok());
        let directories = expected.lines().collect::<Vec<_>>();
        for missing in 0..directories.len() {
            let incomplete = directories
                .iter()
                .enumerate()
                .filter_map(|(index, directory)| (index != missing).then_some(*directory))
                .collect::<Vec<_>>()
                .join("\n");
            assert!(check_bazel_ignore(&incomplete).is_err());
        }
        for forbidden in [
            "crates",
            "crates/rustleaks-sources/fuzz",
            "crates/rustleaks-sources/src",
            "crates/rustleaks-sources/fuzz/**",
            "target",
        ] {
            assert!(check_bazel_ignore(&format!("{expected}{forbidden}\n")).is_err());
        }
    }

    #[test]
    fn module_check_requires_the_musl_repository_set_comprehension() {
        let module =
            std::fs::read_to_string(crate::workspace_root().unwrap().join("MODULE.bazel")).unwrap();
        check_module_text(&module).unwrap();
        let head = "        rust.repository_set(\n            edition = \"2024\",\n";
        let tail = "        rust.repository_set(\n            name = name,\n";
        for (from, to) in [
            // A Rust version other than the pinned one, or a literal copy.
            ("RUST_VERSION = \"1.97.1\"", "RUST_VERSION = \"1.98.0\""),
            (
                "versions = [RUST_VERSION],\n        ),",
                "versions = [\"1.97.1\"],\n        ),",
            ),
            // A missing, changed or extra set.
            (
                "        (\"rust_musl_windows_x86_64\", \"x86_64-pc-windows-msvc\"),\n",
                "",
            ),
            (
                "(\"rust_musl_linux_x86_64\", \"x86_64-unknown-linux-gnu\")",
                "(\"rust_musl_linux_x86_64\", \"x86_64-unknown-linux-musl\")",
            ),
            (
                "    ]\n]\n\nrust.toolchain(",
                "    ]\n]\n\nrust.repository_set(name = \"extra\")\n\nrust.toolchain(",
            ),
            // A tag without the musl constraint or with the wrong target.
            (
                "\"@platforms//cpu:x86_64\", \"@platforms//os:linux\", \"//platforms:musl\"]",
                "\"@platforms//cpu:x86_64\", \"@platforms//os:linux\"]",
            ),
            (
                "target_triple = \"x86_64-unknown-linux-musl\",",
                "target_triple = \"x86_64-unknown-linux-gnu\",",
            ),
            // A first tag without its edition, or a second tag with a
            // setting that rules_rust ignores there.
            (head, "        rust.repository_set(\n"),
            (
                tail,
                "        rust.repository_set(\n            exec_triple = exec_triple,\n            name = name,\n",
            ),
        ] {
            assert!(module.contains(from), "MODULE.bazel has no {from:?}");
            let changed = module.replacen(from, to, 1);
            assert!(check_module_text(&changed).is_err(), "{from:?}");
        }
    }
}
