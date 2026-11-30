//! Release packaging for the Go, Python and Node bindings.
//!
//! - `go-layout` writes the `rustleaks-go` repository: the main module from
//!   `bindings/go/`, one module per platform under `lib/` with the native
//!   library that the release built, and the main module's `go.sum`.
//! - `go-proxy` writes a file-based Go module proxy from that layout, so a
//!   dry run can build a program against the modules exactly as they would
//!   be published.
//! - `finish-wheel` adds the third-party notices of a platform to the wheel
//!   that `//release/python:wheel` built.
//! - `dry-run` builds and runs a Go program from the proxy, and installs the
//!   wheel into a new virtual environment without network access and runs a
//!   scan. On GNU Linux it also checks that the wheel's library holds only
//!   glibc objects whose source grants glibc's linking exception; see the
//!   `glibc` module.
//! - `python-version` prints the PEP 440 form of a release version, which
//!   the Python package and its wheel file names use.
//! - `npm-packages`, `node-addon-check` and `npm-local` write, pack and check
//!   the npm packages of the Node binding; see the `npm` module.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::Command;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use sha2::{Digest, Sha256};

use crate::tooling::{command_output, sha256_bytes};

mod glibc;
mod npm;
mod wheel;
mod zip;

/// The published Go module path.
const GO_MODULE: &str = "github.com/joshgarnett/rustleaks-go";

/// The time recorded in the proxy's `.info` files. Go only displays it.
const PROXY_TIME: &str = "2026-01-01T00:00:00Z";

/// The operating system of a binding platform.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Os {
    Linux,
    Macos,
    Windows,
}

/// One release platform of the Go module, the Python wheel and the npm
/// package.
struct Platform {
    /// The folder under `lib/`, also the last element of the module path.
    name: &'static str,
    /// The Bazel config of the native lane, without the `release-` prefix.
    config: &'static str,
    /// The Rust target, which selects the notice files.
    target: &'static str,
    /// The Go build constraint for this platform.
    build: &'static str,
    description: &'static str,
    /// Linker flags after the static library, from rustc's
    /// `--print native-static-libs`. Empty on Windows. macOS leaves out
    /// `-lSystem`, which the C compiler always adds.
    system_libraries: &'static str,
    /// The wheel platform tag that `//release/python:wheel` writes.
    wheel_tag: &'static str,
    os: Os,
    musl: bool,
}

const PLATFORMS: &[Platform] = &[
    Platform {
        name: "darwin-amd64",
        config: "macos-x86_64",
        target: "x86_64-apple-darwin",
        build: "darwin && amd64",
        description: "macOS on x86_64",
        system_libraries: "-lc -lm",
        wheel_tag: "macosx_14_0_x86_64",
        os: Os::Macos,
        musl: false,
    },
    Platform {
        name: "darwin-arm64",
        config: "macos-aarch64",
        target: "aarch64-apple-darwin",
        build: "darwin && arm64",
        description: "macOS on ARM64",
        system_libraries: "-lc -lm",
        wheel_tag: "macosx_14_0_arm64",
        os: Os::Macos,
        musl: false,
    },
    Platform {
        name: "linux-amd64",
        config: "linux-x86_64-gnu",
        target: "x86_64-unknown-linux-gnu",
        build: "linux && amd64 && !musl",
        description: "Linux on x86_64 with glibc",
        system_libraries: "-lgcc_s -lutil -lrt -lpthread -lm -ldl -lc",
        wheel_tag: "manylinux_2_28_x86_64",
        os: Os::Linux,
        musl: false,
    },
    Platform {
        name: "linux-amd64-musl",
        config: "linux-x86_64-musl",
        target: "x86_64-unknown-linux-musl",
        build: "linux && amd64 && musl",
        description: "Linux on x86_64 with musl",
        system_libraries: "-lc",
        wheel_tag: "musllinux_1_2_x86_64",
        os: Os::Linux,
        musl: true,
    },
    Platform {
        name: "linux-arm64",
        config: "linux-aarch64-gnu",
        target: "aarch64-unknown-linux-gnu",
        build: "linux && arm64 && !musl",
        description: "Linux on ARM64 with glibc",
        system_libraries: "-lgcc_s -lutil -lrt -lpthread -lm -ldl -lc",
        wheel_tag: "manylinux_2_28_aarch64",
        os: Os::Linux,
        musl: false,
    },
    Platform {
        name: "linux-arm64-musl",
        config: "linux-aarch64-musl",
        target: "aarch64-unknown-linux-musl",
        build: "linux && arm64 && musl",
        description: "Linux on ARM64 with musl",
        system_libraries: "-lc",
        wheel_tag: "musllinux_1_2_aarch64",
        os: Os::Linux,
        musl: true,
    },
    Platform {
        name: "windows-amd64",
        config: "windows-x86_64-msvc",
        target: "x86_64-pc-windows-msvc",
        build: "windows && amd64",
        description: "Windows on x86_64",
        system_libraries: "",
        wheel_tag: "win_amd64",
        os: Os::Windows,
        musl: false,
    },
    Platform {
        name: "windows-arm64",
        config: "windows-aarch64-msvc",
        target: "aarch64-pc-windows-msvc",
        build: "windows && arm64",
        description: "Windows on ARM64",
        system_libraries: "",
        wheel_tag: "win_arm64",
        os: Os::Windows,
        musl: false,
    },
];

/// The runtime components that the Go library of `platform` holds, as ID
/// prefixes in the notice catalog. Every library holds the Rust standard
/// library and compiler-builtins, with the compiler-rt code that it builds.
/// The GNU archives also hold the LLVM unwinder of the hermetic toolchain,
/// the musl archives the unwinder of Rust's musl standard library, and the
/// DLLs the static Microsoft C runtime. The archives hold no C library and
/// no C++ library, which the dry run checks on Linux.
fn go_library_runtimes(platform: &Platform) -> Vec<&'static str> {
    let mut runtimes = vec![
        "runtime:rust-standard-library-",
        "runtime:rust-compiler-builtins-",
    ];
    if platform.os == Os::Windows {
        runtimes.push("runtime:microsoft-msvc-runtime-");
    } else if platform.musl {
        runtimes.push("runtime:rust-llvm-runtime-");
    } else if platform.os == Os::Linux {
        runtimes.push("runtime:hermetic-llvm-libunwind-");
    }
    runtimes
}

/// Lines of the cgo preamble of a Linux `native` package that stop the C
/// compiler when the C library does not match the archive. Without them a
/// glibc archive built against musl fails only at link time, with undefined
/// references such as `open64`. glibc defines `__GLIBC__` in `features.h`,
/// and musl does not.
fn c_library_check(platform: &Platform) -> &'static str {
    if platform.musl {
        "// #include <features.h>\n\
         // #ifdef __GLIBC__\n\
         // #error \"rustleaks-go: -tags musl selects the musl library, but the C library is glibc. Build without -tags musl.\"\n\
         // #endif\n"
    } else if platform.os == Os::Linux {
        "// #include <features.h>\n\
         // #ifndef __GLIBC__\n\
         // #error \"rustleaks-go: the C library is not glibc. On musl, such as Alpine Linux, build with -tags musl.\"\n\
         // #endif\n"
    } else {
        ""
    }
}

/// The file the Bazel static library target writes.
const STATIC_LIBRARY: &str = "librustleaks_ffi_static.a";
/// The static library's name in a platform module, for `-lrustleaks_ffi`.
const MODULE_STATIC_LIBRARY: &str = "librustleaks_ffi.a";
/// The Go package of a Unix `lib` module that holds the static library and
/// links it with cgo. Go 1.27 checks every file in a `-L` tree whose name
/// looks like a library, so the folder holds only the archive and Go files.
/// It is a Go package, not a plain folder, so that `go mod vendor` copies
/// the archive.
const MODULE_NATIVE_DIRECTORY: &str = "native";
/// The third-party notices of a `lib` module. `go mod vendor` copies every
/// file of a package folder, so the file sits next to `lib.go`.
const MODULE_NOTICES: &str = "THIRD_PARTY_NOTICES.txt";
/// The test file that the published main module keeps, so that pkg.go.dev
/// and `go doc` show the examples.
const PUBLISHED_TEST_FILE: &str = "example_test.go";
/// The DLL's name, which the Go package also uses for the extracted file.
const DLL: &str = "rustleaks_ffi.dll";

/// The subcommands, with the usage of their arguments.
/// [`crate::run_subcommand`] dispatches on this table, and the usage text
/// and the documentation command check read it.
pub(crate) const COMMANDS: &[(&str, &str, crate::Subcommand)] = &[
    (
        "go-layout",
        "<version> <libraries-dir> <output-dir>",
        |root, arguments| {
            let [version, libraries, output] = arguments else {
                return None;
            };
            Some(go_layout(root, version, Path::new(libraries), Path::new(output)).map(|_| ()))
        },
    ),
    ("go-proxy", "<layout-dir> <proxy-dir>", |_, arguments| {
        let [layout, proxy] = arguments else {
            return None;
        };
        Some(go_proxy(Path::new(layout), Path::new(proxy)).map(|_| ()))
    }),
    (
        "finish-wheel",
        "<config> <wheel> <output-dir>",
        |root, arguments| {
            let [config, wheel, output] = arguments else {
                return None;
            };
            Some(finish_wheel(
                root,
                config,
                Path::new(wheel),
                Path::new(output),
            ))
        },
    ),
    (
        "dry-run",
        "<config> <go-root> <proxy-dir> <wheel> <work-dir> <python>...",
        |root, arguments| {
            let [config, go_root, proxy, wheel, work, pythons @ ..] = arguments else {
                return None;
            };
            if pythons.is_empty() {
                return None;
            }
            Some(dry_run(
                root,
                config,
                Path::new(go_root),
                Path::new(proxy),
                Path::new(wheel),
                Path::new(work),
                pythons,
            ))
        },
    ),
    ("python-version", "<version>", |_, arguments| {
        let [version] = arguments else {
            return None;
        };
        Some(python_version(version).map(|version| println!("{version}")))
    }),
    (
        "npm-packages",
        "<version> <libraries-dir> <node> <npm-cli> <output-dir> <root-package>...",
        |root, arguments| {
            let [version, libraries, node, npm_cli, output, root_package @ ..] = arguments else {
                return None;
            };
            if root_package.is_empty() {
                return None;
            }
            let root_package = root_package.iter().map(PathBuf::from).collect::<Vec<_>>();
            Some(
                npm::npm_packages(
                    root,
                    version,
                    Path::new(libraries),
                    Path::new(node),
                    Path::new(npm_cli),
                    Path::new(output),
                    &root_package,
                    false,
                )
                .map(|_| ()),
            )
        },
    ),
    (
        "node-addon-check",
        "<config> <addon> <llvm-nm> <llvm-readobj>",
        |root, arguments| {
            let [config, addon, nm, readobj] = arguments else {
                return None;
            };
            let tools = LlvmTools {
                nm: PathBuf::from(nm),
                readobj: PathBuf::from(readobj),
            };
            Some(npm::node_addon_check(
                root,
                config,
                Path::new(addon),
                &tools,
            ))
        },
    ),
    (
        "npm-local",
        "<work-dir> [<libraries-dir>]",
        |root, arguments| match arguments {
            [work] => Some(npm::npm_local(root, Path::new(work), None)),
            [work, libraries] => Some(npm::npm_local(
                root,
                Path::new(work),
                Some(Path::new(libraries)),
            )),
            _ => None,
        },
    ),
];

fn finish_wheel(root: &Path, config: &str, wheel: &Path, output: &Path) -> Result<(), String> {
    let platform = platform_for_config(config)?;
    let path = wheel::finish(root, platform.target, wheel, output)?;
    println!(
        "wrote {} with the {} notices",
        path.display(),
        platform.target
    );
    Ok(())
}

fn platform_for_config(config: &str) -> Result<&'static Platform, String> {
    let config = config.strip_prefix("release-").unwrap_or(config);
    PLATFORMS
        .iter()
        .find(|platform| platform.config == config)
        .ok_or_else(|| format!("no binding platform for Bazel config {config}"))
}

/// Requires a release version that Go accepts as a module version and that
/// a module proxy serves without escaping: a semantic version without build
/// metadata or capital letters.
fn check_version(version: &str) -> Result<(), String> {
    let parsed = semver::Version::parse(version)
        .map_err(|error| format!("version {version:?} is not a semantic version: {error}"))?;
    if !parsed.build.is_empty() {
        return Err(format!("version {version:?} has build metadata"));
    }
    if version.bytes().any(|byte| byte.is_ascii_uppercase()) {
        return Err(format!("version {version:?} has a capital letter"));
    }
    Ok(())
}

/// Returns the PEP 440 form of a release version, which the Python package
/// uses: `X.Y.Z` stays `X.Y.Z`, and the pre-releases `X.Y.Z-alpha.N`,
/// `X.Y.Z-beta.N` and `X.Y.Z-rc.N` become `X.Y.ZaN`, `X.Y.ZbN` and
/// `X.Y.ZrcN`. Any other suffix, and build metadata, is an error.
pub(crate) fn python_version(version: &str) -> Result<String, String> {
    let parsed = semver::Version::parse(version)
        .map_err(|error| format!("version {version:?} is not a semantic version: {error}"))?;
    if !parsed.build.is_empty() {
        return Err(format!(
            "version {version:?} has build metadata, which a Python version cannot hold"
        ));
    }
    let release = format!("{}.{}.{}", parsed.major, parsed.minor, parsed.patch);
    if parsed.pre.is_empty() {
        return Ok(release);
    }
    let unsupported = || {
        format!(
            "version {version:?} has a pre-release suffix other than -alpha.N, -beta.N or -rc.N, \
             which has no Python version"
        )
    };
    let (kind, number) = parsed
        .pre
        .as_str()
        .split_once('.')
        .ok_or_else(unsupported)?;
    let kind = match kind {
        "alpha" => "a",
        "beta" => "b",
        "rc" => "rc",
        _ => return Err(unsupported()),
    };
    // Semantic versions already reject a number with a leading zero.
    if number.is_empty() || !number.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(unsupported());
    }
    Ok(format!("{release}{kind}{number}"))
}

/// The pinned `llvm-nm` and `llvm-readobj` of the host, which
/// `//release/node:llvm_nm` and `//release/node:llvm_readobj` name. The
/// checks of the Go archive, the wheel's library and the Node addon read
/// binaries with them, so that every lane reads them with the same tools.
struct LlvmTools {
    nm: PathBuf,
    readobj: PathBuf,
}

impl LlvmTools {
    /// Builds the tools with Bazel in the checkout at `root`.
    fn build(root: &Path) -> Result<Self, String> {
        Ok(Self {
            nm: one(
                bazel_files(root, None, "//release/node:llvm_nm")?,
                "llvm-nm",
            )?,
            readobj: one(
                bazel_files(root, None, "//release/node:llvm_readobj")?,
                "llvm-readobj",
            )?,
        })
    }

    /// Runs `llvm-nm` with `args` on `file`.
    fn nm(&self, args: &[&str], file: &Path) -> Result<String, String> {
        command_output(Command::new(&self.nm).args(args).arg(file))
    }

    /// Runs `llvm-readobj` with `args` on `file`.
    fn readobj(&self, args: &[&str], file: &Path) -> Result<String, String> {
        command_output(Command::new(&self.readobj).args(args).arg(file))
    }
}

fn bazel(root: &Path, args: &[&str]) -> Result<String, String> {
    command_output(Command::new("bazelisk").current_dir(root).args(args))
}

/// Builds a target and returns its absolute output files, as
/// `bazelisk cquery` names them.
fn bazel_files(root: &Path, config: Option<&str>, target: &str) -> Result<Vec<PathBuf>, String> {
    let config = config.map(|config| format!("--config={config}"));
    // `bazelisk <command> [--config=...] <rest>...`
    let run = |command: &str, rest: &[&str]| {
        let mut args = vec![command];
        args.extend(config.as_deref());
        args.extend(rest);
        bazel(root, &args)
    };
    run("build", &[target])?;
    let info = |key: &str| {
        run("info", &[key]).map(|output| PathBuf::from(output.lines().last().unwrap_or_default()))
    };
    let exec_root = info("execution_root")?;
    // Files of external repositories are below the output base, not the
    // execution root.
    let output_base = info("output_base")?;
    Ok(run("cquery", &["--output=files", target])?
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
    let count = files.len();
    let [file] = <[PathBuf; 1]>::try_from(files)
        .map_err(|_| format!("{target} has {count} output files, not one"))?;
    Ok(file)
}

fn read(path: &Path) -> Result<Vec<u8>, String> {
    fs::read(path).map_err(|error| format!("cannot read {}: {error}", path.display()))
}

fn read_text(path: &Path) -> Result<String, String> {
    fs::read_to_string(path).map_err(|error| format!("cannot read {}: {error}", path.display()))
}

fn write(path: &Path, bytes: &[u8]) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|error| format!("cannot create {}: {error}", parent.display()))?;
    }
    fs::write(path, bytes).map_err(|error| format!("cannot write {}: {error}", path.display()))
}

/// Replaces every `{{key}}` in a template and fails on unknown keys.
fn render(template: &str, values: &[(&str, &str)]) -> Result<String, String> {
    let mut text = template.to_owned();
    for (key, value) in values {
        text = text.replace(&format!("{{{{{key}}}}}"), value);
    }
    if let Some(start) = text.find("{{") {
        let end = text[start..]
            .find("}}")
            .map_or(text.len(), |end| start + end + 2);
        return Err(format!("template leaves {} unset", &text[start..end]));
    }
    Ok(text)
}

/// The parts of `bindings/go/go.mod` that the published go.mod keeps.
#[derive(Debug, PartialEq, Eq)]
struct GoMod {
    /// The `go` directive's version.
    go: String,
    /// `retract` directives, line by line, as written. A retraction is how
    /// a bad published version is withdrawn, because it cannot be replaced.
    retract: Vec<String>,
}

/// Reads `bindings/go/go.mod`. It may hold only `module`, `go`, comments and
/// `retract` directives (single lines or a block), because the published
/// main module requires only its own `lib` modules.
fn go_directive(go_mod: &str) -> Result<GoMod, String> {
    let mut module = None;
    let mut go = None;
    let mut retract = Vec::new();
    let mut in_retract_block = false;
    for line in go_mod.lines().map(str::trim) {
        if in_retract_block {
            retract.push(line.to_owned());
            if line == ")" {
                in_retract_block = false;
            }
        } else if let Some(path) = line.strip_prefix("module ") {
            module = Some(path.trim());
        } else if let Some(version) = line.strip_prefix("go ") {
            go = Some(version.trim().to_owned());
        } else if line == "retract (" {
            retract.push(line.to_owned());
            in_retract_block = true;
        } else if line.starts_with("retract ") {
            retract.push(line.to_owned());
        } else if !line.is_empty() && !line.starts_with("//") {
            return Err(format!(
                "bindings/go/go.mod has an unexpected line {line:?}; the binding takes no Go dependencies"
            ));
        }
    }
    if in_retract_block {
        return Err("bindings/go/go.mod has an unclosed retract block".into());
    }
    if module != Some(GO_MODULE) {
        return Err(format!(
            "bindings/go/go.mod must declare module {GO_MODULE}"
        ));
    }
    let go = go.ok_or("bindings/go/go.mod has no go directive")?;
    Ok(GoMod { go, retract })
}

/// Lists the files of the Go module rooted at `root` as module zip paths,
/// relative and with `/`. Folders that hold their own go.mod are other
/// modules and are left out, as `go mod` does.
fn module_files(root: &Path) -> Result<Vec<String>, String> {
    fn walk(root: &Path, directory: &Path, files: &mut Vec<String>) -> Result<(), String> {
        let mut entries = fs::read_dir(directory)
            .map_err(|error| format!("cannot read {}: {error}", directory.display()))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|error| format!("cannot read {}: {error}", directory.display()))?;
        entries.sort_by_key(fs::DirEntry::file_name);
        for entry in entries {
            let path = entry.path();
            let kind = entry
                .file_type()
                .map_err(|error| format!("cannot inspect {}: {error}", path.display()))?;
            if kind.is_dir() {
                let name = entry.file_name();
                if name == ".git" || name == "vendor" || path.join("go.mod").exists() {
                    continue;
                }
                walk(root, &path, files)?;
            } else if kind.is_file() {
                let relative = path.strip_prefix(root).map_err(|error| error.to_string())?;
                files.push(crate::tooling::slash_path(relative));
            } else {
                return Err(format!("{} is not a regular file", path.display()));
            }
        }
        Ok(())
    }
    let mut files = Vec::new();
    walk(root, root, &mut files)?;
    files.sort();
    Ok(files)
}

/// Go's `h1:` hash (`golang.org/x/mod/sumdb/dirhash.Hash1`) over named
/// files: SHA-256 of the lines `<hex sha256 of file>  <name>\n`, sorted by
/// name, encoded in standard base64.
fn hash1<'a>(files: impl IntoIterator<Item = (String, &'a [u8])>) -> String {
    let mut files = files.into_iter().collect::<Vec<_>>();
    files.sort_by(|left, right| left.0.cmp(&right.0));
    let mut summary = Sha256::new();
    for (name, bytes) in files {
        summary.update(format!("{}  {name}\n", sha256_bytes(bytes)).as_bytes());
    }
    format!("h1:{}", STANDARD.encode(summary.finalize()))
}

/// The two go.sum lines of a module version: its zip and its go.mod.
fn go_sum_lines(module: &str, version: &str, root: &Path) -> Result<[String; 2], String> {
    let files = module_files(root)?;
    let contents = files
        .iter()
        .map(|file| read(&root.join(file)).map(|bytes| (file.clone(), bytes)))
        .collect::<Result<Vec<_>, _>>()?;
    let zip = hash1(
        contents
            .iter()
            .map(|(file, bytes)| (format!("{module}@v{version}/{file}"), bytes.as_slice())),
    );
    let go_mod = read(&root.join("go.mod"))?;
    let go_mod = hash1([("go.mod".to_owned(), go_mod.as_slice())]);
    Ok([
        format!("{module} v{version} {zip}"),
        format!("{module} v{version}/go.mod {go_mod}"),
    ])
}

/// Copies `bindings/go/` without Bazel files and tests, except the
/// examples. The README is the user guide and is published as it is.
fn copy_go_sources(source: &Path, output: &Path) -> Result<(), String> {
    for file in module_files(source)? {
        let name = file.rsplit('/').next().unwrap_or(&file);
        let skipped = name == "BUILD.bazel"
            || name == "BUILD"
            || name == "go.mod"
            || (name.ends_with("_test.go") && file != PUBLISHED_TEST_FILE)
            || file.split('/').any(|part| part == "testdata");
        if !skipped {
            write(&output.join(&file), &read(&source.join(&file))?)?;
        }
    }
    Ok(())
}

/// Returns the version of the Go package from `bindings/go/library.go`.
fn go_package_version(library_go: &str) -> Result<&str, String> {
    library_go
        .lines()
        .find_map(|line| line.trim().strip_prefix("const packageVersion = \""))
        .and_then(|rest| rest.strip_suffix('"'))
        .ok_or_else(|| "bindings/go/library.go has no packageVersion constant".into())
}

/// Returns the version that `bindings/node/package.json` names. It is the
/// manifest of the root npm package, so it must pass the root package
/// check, which also requires every platform package at exactly that
/// version.
fn npm_manifest_version(manifest: &str) -> Result<String, String> {
    const PATH: &str = "bindings/node/package.json";
    let manifest: serde_json::Value =
        serde_json::from_str(manifest).map_err(|error| format!("cannot parse {PATH}: {error}"))?;
    let version = manifest
        .get("version")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| format!("{PATH} has no version"))?;
    npm::check_root_manifest(&manifest, version).map_err(|error| format!("{PATH}: {error}"))?;
    Ok(version.to_owned())
}

/// Returns the version that the `go get` lines of the Go README install.
/// Every such line must name the same version.
fn go_readme_version(readme: &str) -> Result<String, String> {
    let needle = format!("go get {GO_MODULE}@v");
    let versions = readme
        .match_indices(&needle)
        .map(|(start, _)| {
            readme[start + needle.len()..]
                .split(|character: char| character.is_whitespace() || character == '`')
                .next()
                .unwrap_or_default()
        })
        .collect::<BTreeSet<_>>();
    match (versions.first(), versions.len()) {
        (Some(version), 1) => Ok((*version).to_owned()),
        (_, 0) => Err(format!(
            "bindings/go/README.md has no `{needle}VERSION` line"
        )),
        _ => Err(format!(
            "bindings/go/README.md installs more than one version: {versions:?}"
        )),
    }
}

fn gzip(bytes: &[u8]) -> Result<Vec<u8>, String> {
    let mut encoder = crate::tooling::deterministic_gzip(Vec::new());
    encoder
        .write_all(bytes)
        .and_then(|()| encoder.finish())
        .map_err(|error| format!("cannot compress the DLL: {error}"))
}

/// Writes the third-party notices file of a platform module for a version.
type Notices<'a> = &'a dyn Fn(&Platform, &str) -> Result<String, String>;

/// The start of a platform module's `THIRD_PARTY_NOTICES.txt`.
fn go_notices_header(platform: &Platform, version: &str) -> String {
    let library = if platform.os == Os::Windows {
        DLL
    } else {
        MODULE_STATIC_LIBRARY
    };
    notices_header(
        &format!("{GO_MODULE}/lib/{} v{version}", platform.name),
        "module",
        library,
        "native library",
        platform,
        version,
    )
}

/// The start of the `THIRD_PARTY_NOTICES.txt` of a Go platform module or an
/// npm platform package. `title` names the module or package with its
/// version, `holder` is `module` or `package`, and `file` is the library
/// file in it. `kind` says what the file is, such as `native library`; the
/// text calls the file by the last word of `kind` after that.
fn notices_header(
    title: &str,
    holder: &str,
    file: &str,
    kind: &str,
    platform: &Platform,
    version: &str,
) -> String {
    let target = platform.target;
    let noun = kind.rsplit(' ').next().unwrap_or(kind);
    let paragraphs = [
        format!("Third-party notices for {title}"),
        format!(
            "This {holder} holds {file}, the Rustleaks {kind} for {}, which Rustleaks \
             {version} built for the Rust target {target}. This file lists the third-party \
             components in that {noun} and gives each license and notice text once. The \
             LICENSE and NOTICE files next to this file cover Rustleaks itself.",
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
    // The title stays on one line.
    std::iter::once(format!("{}\n", paragraphs[0]))
        .chain(paragraphs[1..].iter().map(|paragraph| wrap(paragraph, 76)))
        .collect::<Vec<_>>()
        .join("\n")
}

/// Wraps a paragraph at `width` columns and ends it with a line break. A
/// word longer than the width, such as a URL, gets a line of its own.
fn wrap(paragraph: &str, width: usize) -> String {
    let mut text = String::new();
    let mut line = String::new();
    for word in paragraph.split_whitespace() {
        if !line.is_empty() && line.len() + 1 + word.len() > width {
            text.push_str(&line);
            text.push('\n');
            line.clear();
        }
        if !line.is_empty() {
            line.push(' ');
        }
        line.push_str(word);
    }
    text.push_str(&line);
    text.push('\n');
    text
}

/// Writes the `rustleaks-go` repository for `version` into `output`.
///
/// `libraries` holds one folder per platform, named as under `lib/`, with
/// the release build's `librustleaks_ffi_static.a` or `rustleaks_ffi.dll`.
/// Returns the go.sum lines of the `lib` modules.
fn go_layout(
    root: &Path,
    version: &str,
    libraries: &Path,
    output: &Path,
) -> Result<Vec<String>, String> {
    let notices = |platform: &Platform, version: &str| {
        crate::release_artifact::library_notice_text(
            root,
            platform.target,
            &go_library_runtimes(platform),
            &go_notices_header(platform, version),
        )
    };
    go_layout_from(
        root,
        &root.join("bindings/go"),
        version,
        libraries,
        output,
        &notices,
    )
}

/// [`go_layout`] with the Go package read from `source`.
#[expect(clippy::too_many_lines, reason = "one pass writes the module layout")]
fn go_layout_from(
    root: &Path,
    source: &Path,
    version: &str,
    libraries: &Path,
    output: &Path,
    notices: Notices<'_>,
) -> Result<Vec<String>, String> {
    check_version(version)?;
    if output.exists() {
        return Err(format!("{} already exists", output.display()));
    }
    let templates = root.join("release/go/templates");
    let package_version = read_text(&source.join("library.go"))?;
    let package_version = go_package_version(&package_version)?;
    if package_version != version {
        return Err(format!(
            "bindings/go/library.go is version {package_version}, not {version}"
        ));
    }
    let source_go_mod = go_directive(&read_text(&source.join("go.mod"))?)?;
    let go_version = source_go_mod.go.clone();
    let license = read(&root.join("LICENSE"))?;
    let notice = read(&root.join("NOTICE"))?;

    copy_go_sources(source, output)?;
    for (file, bytes) in [("LICENSE", &license), ("NOTICE", &notice)] {
        write(&output.join(file), bytes)?;
    }
    if !output.join("README.md").is_file() {
        return Err("bindings/go has no README.md".into());
    }
    for file in ["CONTRIBUTING.md", "SECURITY.md"] {
        write(
            &output.join(file),
            &read(&root.join("release/go").join(file))?,
        )?;
    }

    let mut sums = Vec::new();
    let mut requires = String::new();
    for platform in PLATFORMS {
        let module = format!("{GO_MODULE}/lib/{}", platform.name);
        let directory = output.join("lib").join(platform.name);
        let input = libraries.join(platform.name);
        let values_build = [
            ("build", platform.build),
            ("description", platform.description),
            ("platform", platform.name),
            ("version", version),
            ("go_version", go_version.as_str()),
        ];
        let lib_go = if platform.os == Os::Windows {
            let dll = read(&input.join(DLL))?;
            let compressed = gzip(&dll)?;
            let dll_sha256 = sha256_bytes(&dll);
            let gzip_sha256 = sha256_bytes(&compressed);
            write(&directory.join(format!("{DLL}.gz")), &compressed)?;
            let mut values = values_build.to_vec();
            values.push(("dll_sha256", &dll_sha256));
            values.push(("gzip_sha256", &gzip_sha256));
            render(&read_text(&templates.join("lib_windows.go.tmpl"))?, &values)?
        } else {
            write(
                &directory
                    .join(MODULE_NATIVE_DIRECTORY)
                    .join(MODULE_STATIC_LIBRARY),
                &read(&input.join(STATIC_LIBRARY))?,
            )?;
            let mut values = values_build.to_vec();
            values.push(("system_libraries", platform.system_libraries));
            values.push(("c_library_check", c_library_check(platform)));
            for (template, file) in [
                ("native_unix.go.tmpl", "native.go"),
                ("native_nocgo.go.tmpl", "nocgo.go"),
            ] {
                let text = render(&read_text(&templates.join(template))?, &values)?;
                write(
                    &directory.join(MODULE_NATIVE_DIRECTORY).join(file),
                    text.as_bytes(),
                )?;
            }
            render(&read_text(&templates.join("lib_unix.go.tmpl"))?, &values)?
        };
        write(&directory.join("lib.go"), lib_go.as_bytes())?;
        let go_mod = render(
            &read_text(&templates.join("lib.go.mod.tmpl"))?,
            &values_build,
        )?;
        write(&directory.join("go.mod"), go_mod.as_bytes())?;
        write(&directory.join("LICENSE"), &license)?;
        write(&directory.join("NOTICE"), &notice)?;
        write(
            &directory.join(MODULE_NOTICES),
            notices(platform, version)?.as_bytes(),
        )?;

        let import = if platform.os == Os::Windows {
            "import_windows.go.tmpl"
        } else {
            "import_unix.go.tmpl"
        };
        let import = render(&read_text(&templates.join(import))?, &values_build)?;
        write(
            &output.join(format!("library_{}.go", platform.name)),
            import.as_bytes(),
        )?;

        sums.extend(go_sum_lines(&module, version, &directory)?);
        writeln!(requires, "\t{module} v{version}").expect("writing to a String cannot fail");
    }

    let mut go_mod = format!("module {GO_MODULE}\n\ngo {go_version}\n\nrequire (\n{requires})\n");
    if !source_go_mod.retract.is_empty() {
        go_mod.push('\n');
        for line in &source_go_mod.retract {
            let indent = if line.starts_with("retract") || line == ")" {
                ""
            } else {
                "\t"
            };
            writeln!(go_mod, "{indent}{line}").expect("writing to a String cannot fail");
        }
    }
    write(&output.join("go.mod"), go_mod.as_bytes())?;
    sums.sort();
    let go_sum = sums.iter().fold(String::new(), |mut text, line| {
        text.push_str(line);
        text.push('\n');
        text
    });
    write(&output.join("go.sum"), go_sum.as_bytes())?;
    println!(
        "wrote the {GO_MODULE} v{version} layout with {} platform modules to {}",
        PLATFORMS.len(),
        output.display()
    );
    Ok(sums)
}

/// The modules of a layout: the main module and each `lib` module, as
/// (module path, folder).
fn layout_modules(layout: &Path) -> Vec<(String, PathBuf)> {
    std::iter::once((GO_MODULE.to_owned(), layout.to_path_buf()))
        .chain(PLATFORMS.iter().map(|platform| {
            (
                format!("{GO_MODULE}/lib/{}", platform.name),
                layout.join("lib").join(platform.name),
            )
        }))
        .collect()
}

/// Reads the version from the `require` lines of the layout's go.mod.
fn layout_version(layout: &Path) -> Result<String, String> {
    let go_mod = read_text(&layout.join("go.mod"))?;
    let mut versions = go_mod
        .lines()
        .filter_map(|line| line.trim().strip_prefix(&format!("{GO_MODULE}/lib/")))
        .filter_map(|rest| rest.split_whitespace().nth(1))
        .filter_map(|version| version.strip_prefix('v'))
        .collect::<BTreeSet<_>>();
    match (versions.pop_first(), versions.is_empty()) {
        (Some(version), true) => Ok(version.to_owned()),
        _ => Err(format!(
            "{} must require every lib module at one version",
            layout.display()
        )),
    }
}

/// Writes a file-based module proxy (`GOPROXY=file://...`) for every module
/// of a layout, and `go.sum` lines for all of them in `hashes.txt`.
fn go_proxy(layout: &Path, proxy: &Path) -> Result<Vec<String>, String> {
    let version = layout_version(layout)?;
    check_version(&version)?;
    if proxy.exists() {
        return Err(format!("{} already exists", proxy.display()));
    }
    let mut hashes = Vec::new();
    for (module, directory) in layout_modules(layout) {
        let files = module_files(&directory)?;
        let mut entries = Vec::new();
        for file in &files {
            entries.push((
                format!("{module}@v{version}/{file}"),
                read(&directory.join(file))?,
            ));
        }
        let versions = proxy.join(escape_module_path(&module)).join("@v");
        write(&versions.join("list"), format!("v{version}\n").as_bytes())?;
        write(
            &versions.join(format!("v{version}.info")),
            format!("{{\"Version\":\"v{version}\",\"Time\":\"{PROXY_TIME}\"}}\n").as_bytes(),
        )?;
        write(
            &versions.join(format!("v{version}.mod")),
            &read(&directory.join("go.mod"))?,
        )?;
        write(
            &versions.join(format!("v{version}.zip")),
            &zip::write(&entries, false)?,
        )?;
        hashes.extend(go_sum_lines(&module, &version, &directory)?);
    }
    hashes.sort();
    let text = hashes.iter().fold(String::new(), |mut text, line| {
        text.push_str(line);
        text.push('\n');
        text
    });
    write(&proxy.join("hashes.txt"), text.as_bytes())?;
    println!(
        "wrote a module proxy for {} modules at v{version} to {}",
        hashes.len() / 2,
        proxy.display()
    );
    Ok(hashes)
}

/// Escapes a module path for a proxy URL: each capital letter becomes `!`
/// and the lowercase letter.
fn escape_module_path(module: &str) -> String {
    let mut escaped = String::new();
    for character in module.chars() {
        if character.is_ascii_uppercase() {
            escaped.push('!');
            escaped.push(character.to_ascii_lowercase());
        } else {
            escaped.push(character);
        }
    }
    escaped
}

/// Builds and runs a Go program and installs and runs the wheel, as a user
/// on this lane would.
fn dry_run(
    root: &Path,
    config: &str,
    go_root: &Path,
    proxy: &Path,
    wheel: &Path,
    work: &Path,
    pythons: &[String],
) -> Result<(), String> {
    let platform = platform_for_config(config)?;
    if work.exists() {
        return Err(format!("{} already exists", work.display()));
    }
    fs::create_dir_all(work)
        .map_err(|error| format!("cannot create {}: {error}", work.display()))?;
    let work = crate::tooling::absolute_path(work)?;
    // The Linux and macOS checks read the Go archive, the Go program and the
    // wheel's library with the pinned LLVM tools. Windows has no such check.
    let tools = if platform.os == Os::Windows {
        None
    } else {
        Some(LlvmTools::build(root)?)
    };
    // The glibc objects that the wheel's library may hold on GNU Linux.
    let glibc = if platform.os == Os::Linux && !platform.musl {
        Some(glibc::GlibcObjects::build(
            root,
            platform,
            required(tools.as_ref())?,
        )?)
    } else {
        None
    };
    go_dry_run(root, platform, go_root, proxy, &work, tools.as_ref())?;
    for (index, python) in pythons.iter().enumerate() {
        let venv = work.join(format!("venv-{index}"));
        python_dry_run(
            root,
            platform,
            Path::new(python),
            wheel,
            &venv,
            tools.as_ref(),
            glibc.as_ref(),
        )?;
    }
    println!("binding dry run passed for {}", platform.name);
    Ok(())
}

/// Builds and runs a Go program against the modules of the proxy, as a user
/// on this lane would, and checks what the build records and needs.
fn go_dry_run(
    root: &Path,
    platform: &Platform,
    go_root: &Path,
    proxy: &Path,
    work: &Path,
    tools: Option<&LlvmTools>,
) -> Result<(), String> {
    let hashes = read_text(&proxy.join("hashes.txt"))?;
    let version = proxy_version(&hashes)?;
    let program = GoProgram::new(platform, go_root, proxy, work)?;
    program.write_sources(root, &version)?;
    let result = program.build_and_run()?;
    program.check_go_sum(&hashes, &version)?;
    if platform.musl {
        check_static(
            required(tools)?,
            &program.folder.join(program.executable("dryrun")),
        )?;
    }
    program.test_published_examples()?;
    if platform.os != Os::Windows {
        program.check_cgo_message()?;
    }
    if platform.os == Os::Linux {
        program.check_libc_message()?;
    }
    program.vendor_modules(tools)?;
    program.run_vendored(&result)
}

/// The version of the main module in the `hashes.txt` of a proxy, from its
/// zip line, not its `/go.mod` line.
fn proxy_version(hashes: &str) -> Result<String, String> {
    let prefix = format!("{GO_MODULE} v");
    hashes
        .lines()
        .find_map(|line| {
            let version = line.strip_prefix(&prefix)?.split_whitespace().next()?;
            (!version.ends_with("/go.mod")).then(|| version.to_owned())
        })
        .ok_or_else(|| "hashes.txt has no main module line".to_owned())
}

/// The Go program of a dry run, in `go-program` below the dry run folder,
/// and the environment of every `go` command and of the program.
struct GoProgram<'a> {
    platform: &'a Platform,
    go: PathBuf,
    go_root: &'a Path,
    proxy_url: String,
    work: &'a Path,
    folder: PathBuf,
}

impl<'a> GoProgram<'a> {
    fn new(
        platform: &'a Platform,
        go_root: &'a Path,
        proxy: &Path,
        work: &'a Path,
    ) -> Result<Self, String> {
        let go = go_root.join("bin").join(if platform.os == Os::Windows {
            "go.exe"
        } else {
            "go"
        });
        Ok(Self {
            platform,
            go,
            go_root,
            proxy_url: crate::tooling::file_url(proxy)?,
            work,
            folder: work.join("go-program"),
        })
    }

    /// Writes a `go.mod` that requires the main module at `version`, and
    /// `release/go/dryrun/main.go`.
    fn write_sources(&self, root: &Path, version: &str) -> Result<(), String> {
        let go_mod = format!(
            "module example.com/rustleaksdryrun\n\ngo 1.27\n\nrequire {GO_MODULE} v{version}\n"
        );
        write(&self.folder.join("go.mod"), go_mod.as_bytes())?;
        write(
            &self.folder.join("main.go"),
            &read(&root.join("release/go/dryrun/main.go"))?,
        )
    }

    /// Sets the environment of a `go` command or of the program.
    fn configure(&self, command: &mut Command) {
        command
            .current_dir(&self.folder)
            .env("GOROOT", self.go_root)
            .env("GOPROXY", &self.proxy_url)
            .env("GOSUMDB", "off")
            .env("GOFLAGS", "-mod=mod")
            .env("GOTOOLCHAIN", "local")
            .env("GOWORK", "off")
            .env("GOENV", "off")
            .env("GOMODCACHE", self.work.join("go-modules"))
            .env("GOCACHE", self.work.join("go-cache"))
            .env("GOPATH", self.work.join("go-path"))
            .env(
                "CGO_ENABLED",
                if self.platform.os == Os::Windows {
                    "0"
                } else {
                    "1"
                },
            );
        if self.platform.musl {
            command.env("CC", "musl-gcc");
        }
        if self.platform.os == Os::Windows {
            // The package writes the embedded DLL under the user cache
            // folder; keep it inside the dry run folder.
            command.env("LOCALAPPDATA", self.work.join("cache"));
        }
    }

    /// A `go` command with `args`.
    fn go(&self, args: &[&str]) -> Command {
        let mut command = Command::new(&self.go);
        self.configure(&mut command);
        command.args(args);
        command
    }

    /// The file name of the executable `name` on this platform.
    fn executable(&self, name: &str) -> String {
        if self.platform.os == Os::Windows {
            format!("{name}.exe")
        } else {
            name.to_owned()
        }
    }

    /// The flags of a build and a test on this platform: on musl, the musl
    /// tag and a static link.
    fn flags(&self) -> &'static [&'static str] {
        if self.platform.musl {
            &[
                "-tags",
                "musl",
                "-ldflags=-linkmode=external -extldflags=-static",
            ]
        } else {
            &[]
        }
    }

    /// Builds the program into `output`, with the modules of `vendor/` when
    /// `vendored`.
    fn build(&self, output: &str, vendored: bool) -> Result<(), String> {
        let mut args = vec!["build"];
        if vendored {
            args.push("-mod=vendor");
        }
        args.extend(["-trimpath", "-o", output]);
        args.extend(self.flags());
        args.push(".");
        let mut command = self.go(&args);
        if vendored {
            command.env("GOPROXY", "off");
        }
        command_output(&mut command).map(|_| ())
    }

    /// Runs the executable `output` that a build wrote.
    fn run(&self, output: &str) -> Result<String, String> {
        let mut command = Command::new(self.folder.join(output));
        self.configure(&mut command);
        command_output(&mut command)
    }

    /// Resolves the modules from the proxy, builds and runs the program,
    /// and returns what it printed.
    fn build_and_run(&self) -> Result<String, String> {
        command_output(&mut self.go(&["mod", "tidy"]))?;
        let output = self.executable("dryrun");
        self.build(&output, false)?;
        let result = self.run(&output)?;
        if !result.contains("found aws-access-token") {
            return Err(format!("the Go program printed {result:?}"));
        }
        println!("Go program: {result}");
        Ok(result)
    }

    /// Every go.sum line the program recorded must match the hashes that
    /// xtask computed for the layout, and the main module's own go.sum.
    fn check_go_sum(&self, hashes: &str, version: &str) -> Result<(), String> {
        let recorded = read_text(&self.folder.join("go.sum"))?;
        let expected = hashes.lines().collect::<BTreeSet<_>>();
        let recorded = recorded.lines().collect::<BTreeSet<_>>();
        if let Some(line) = recorded.difference(&expected).next() {
            return Err(format!(
                "go recorded a hash that xtask did not compute: {line}"
            ));
        }
        for module in [
            GO_MODULE.to_owned(),
            format!("{GO_MODULE}/lib/{}", self.platform.name),
        ] {
            let prefix = format!("{module} v{version} ");
            if !recorded.iter().any(|line| line.starts_with(&prefix)) {
                return Err(format!("go.sum of the Go program has no line for {module}"));
            }
        }
        Ok(())
    }

    /// The published examples build and pass from the module cache, as
    /// `go test github.com/joshgarnett/rustleaks-go` runs them for a user.
    fn test_published_examples(&self) -> Result<(), String> {
        let mut args = vec!["test", "-count=1"];
        args.extend(self.flags());
        args.push(GO_MODULE);
        let tested = command_output(&mut self.go(&args))?;
        if !tested.starts_with(&format!("ok  \t{GO_MODULE}")) {
            return Err(format!(
                "go test of the published package printed {tested:?}"
            ));
        }
        println!("published examples: {tested}");
        Ok(())
    }

    /// Without cgo, a Linux or macOS build fails with an error that names
    /// the fix.
    fn check_cgo_message(&self) -> Result<(), String> {
        let mut nocgo = self.go(&["build", "-o", "dryrun-nocgo", "."]);
        nocgo.env("CGO_ENABLED", "0");
        match command_output(&mut nocgo) {
            Ok(_) => Err("a build with CGO_ENABLED=0 succeeded".into()),
            Err(error) if error.contains(NOCGO_IDENTIFIER) => Ok(()),
            Err(error) => Err(format!(
                "a build with CGO_ENABLED=0 failed without naming {NOCGO_IDENTIFIER}: {error}"
            )),
        }
    }

    /// On Linux, a build for the other C library fails in the C compiler
    /// with an error that names the fix, not with undefined references at
    /// link time.
    fn check_libc_message(&self) -> Result<(), String> {
        let (wrong, needle): (&[&str], &str) = if self.platform.musl {
            (
                &["build", "-o", "dryrun-glibc", "."],
                "rustleaks-go: the C library is not glibc",
            )
        } else {
            (
                &["build", "-tags", "musl", "-o", "dryrun-musl", "."],
                "rustleaks-go: -tags musl selects the musl library",
            )
        };
        match command_output(&mut self.go(wrong)) {
            Ok(_) => Err(format!("{wrong:?} succeeded with the other C library")),
            Err(error) if error.contains(needle) => Ok(()),
            Err(error) => Err(format!(
                "{wrong:?} failed without the C library message: {error}"
            )),
        }
    }

    /// Vendors the modules. Each platform's notices must come along, and on
    /// Linux and macOS the archive of this platform, which must pass
    /// [`check_archive`].
    fn vendor_modules(&self, tools: Option<&LlvmTools>) -> Result<(), String> {
        command_output(&mut self.go(&["mod", "vendor"]))?;
        let module = |platform: &Platform| {
            self.folder
                .join("vendor")
                .join(format!("{GO_MODULE}/lib/{}", platform.name))
        };
        for other in PLATFORMS {
            let notices = module(other).join(MODULE_NOTICES);
            if !notices.is_file() {
                return Err(format!("go mod vendor did not copy {}", notices.display()));
            }
        }
        if self.platform.os != Os::Windows {
            let archive = module(self.platform)
                .join(MODULE_NATIVE_DIRECTORY)
                .join(MODULE_STATIC_LIBRARY);
            if !archive.is_file() {
                return Err(format!("go mod vendor did not copy {}", archive.display()));
            }
            check_archive(self.platform, required(tools)?, &archive)?;
        }
        Ok(())
    }

    /// A consumer that vendors its dependencies must build from `vendor/`
    /// alone, with no module proxy, and the program must print `expected`
    /// again.
    fn run_vendored(&self, expected: &str) -> Result<(), String> {
        let output = self.executable("dryrun-vendored");
        self.build(&output, true)?;
        let result = self.run(&output)?;
        if result != expected {
            return Err(format!(
                "the vendored Go program printed {result:?}, not {expected:?}"
            ));
        }
        println!("vendored Go program: {result}");
        Ok(())
    }
}

/// Checks a Unix Go archive with `llvm-nm --defined-only`, so that its
/// notices stay true.
///
/// Its member names must match the runtime components that its notices
/// list, so that a runtime that the build starts to copy into the archive
/// fails here instead of being left out of `THIRD_PARTY_NOTICES.txt`. On
/// Linux its symbols must also pass [`archive_problems`].
fn check_archive(platform: &Platform, tools: &LlvmTools, archive: &Path) -> Result<(), String> {
    let symbols = tools.nm(&["--defined-only"], archive)?;
    let mut problems = member_problems(platform, &archive_members(&symbols));
    if platform.os == Os::Linux {
        problems.extend(archive_problems(&symbols));
    }
    if problems.is_empty() {
        Ok(())
    } else {
        Err(format!("{}: {}", archive.display(), problems.join("; ")))
    }
}

/// The member names of `llvm-nm` output for an archive. llvm-nm starts the
/// symbols of each member with a blank line and `<member>:`, also for a
/// member without symbols, and lists no symbol table member.
fn archive_members(output: &str) -> Vec<&str> {
    let mut members = Vec::new();
    let mut after_blank = true;
    for line in output.lines() {
        if after_blank
            && let Some(member) = line.strip_suffix(':')
            && !member.is_empty()
        {
            members.push(member);
        }
        after_blank = line.is_empty();
    }
    members
}

/// The names of `llvm-nm --defined-only` output, with every symbol kind.
fn defined_symbols(output: &str) -> BTreeSet<String> {
    output
        .lines()
        .filter_map(|line| line.split_whitespace().last())
        .map(str::to_owned)
        .collect()
}

/// The objects of the LLVM unwinder, by name without the suffix.
const UNWINDER_OBJECTS: &[&str] = &[
    "Unwind-EHABI",
    "Unwind-seh",
    "Unwind-sjlj",
    "Unwind-wasm",
    "UnwindLevel1",
    "UnwindLevel1-gcc-ext",
    "UnwindRegistersRestore",
    "UnwindRegistersSave",
    "libunwind",
];

/// Lists the members of an archive that no notice component of the
/// platform's Go library covers.
///
/// - One object of the library crate holds Rustleaks, its crates and the
///   Rust standard library, which link-time optimization merges.
/// - `compiler_builtins-*` objects are Rust compiler-builtins.
/// - Objects named `<16 hex digits>-<name>.o` come from Rust's prebuilt
///   standard library: the compiler-rt code that compiler-builtins builds,
///   and on musl the unwinder of Rust's LLVM runtime.
/// - `<name>.pic.o` objects are the hermetic toolchain's LLVM unwinder on
///   GNU Linux.
fn member_problems(platform: &Platform, members: &[&str]) -> Vec<String> {
    let runtimes = go_library_runtimes(platform);
    let covered = |prefix: &str| runtimes.contains(&prefix);
    let mut library_objects = 0;
    let mut problems = BTreeSet::new();
    for &member in members {
        let hashed = member
            .split_once('-')
            .filter(|(hash, _)| hash.len() == 16 && hash.bytes().all(|b| b.is_ascii_hexdigit()))
            .and_then(|(_, rest)| rest.strip_suffix(".o"));
        let allowed = if member.starts_with("rustleaks_ffi_static.")
            && Path::new(member)
                .extension()
                .is_some_and(|extension| extension == "o")
        {
            library_objects += 1;
            true
        } else if member.starts_with("compiler_builtins-") {
            covered("runtime:rust-compiler-builtins-")
        } else if let Some(name) = hashed {
            if UNWINDER_OBJECTS.contains(&name) {
                covered("runtime:rust-llvm-runtime-")
            } else {
                covered("runtime:rust-compiler-builtins-")
            }
        } else if let Some(name) = member.strip_suffix(".pic.o") {
            UNWINDER_OBJECTS.contains(&name) && covered("runtime:hermetic-llvm-libunwind-")
        } else {
            false
        };
        if !allowed {
            problems.insert(format!(
                "member {member} is not covered by the notices of {}",
                platform.name
            ));
        }
    }
    let total = problems.len();
    let mut problems = problems.into_iter().take(10).collect::<Vec<_>>();
    if total > problems.len() {
        problems.push(format!("and {} more", total - problems.len()));
    }
    if library_objects != 1 {
        problems.insert(
            0,
            format!("has {library_objects} objects of the library crate, not one"),
        );
    }
    problems
}

/// The undefined name in the `!cgo` files of the package and of each Unix
/// `native` package, which a build without cgo reports.
const NOCGO_IDENTIFIER: &str = "rustleaks_needs_cgo_on_linux_and_macos_set_CGO_ENABLED_1";

/// C library functions that a C library defines and no Rust archive should.
const C_LIBRARY_SYMBOLS: &[&str] = &[
    "_start",
    "__libc_start_main",
    "__libc_csu_init",
    "__errno_location",
    "abort",
    "atexit",
    "free",
    "fstat",
    "fstat64",
    "malloc",
    "memcpy",
    "memset",
    "open",
    "open64",
    "pthread_atfork",
    "pthread_create",
    "stat",
    "stat64",
    "strlen",
];

/// Prefixes of the symbols that libc++ and libc++abi define.
const CXX_LIBRARY_PREFIXES: &[&str] = &[
    "_ZNSt",
    "_ZNKSt",
    "_ZSt",
    "_ZTVN10__cxxabiv1",
    "__cxa_",
    "__gxx_personality",
];

/// Lists what is wrong with the `llvm-nm --defined-only` output of a Linux
/// Go archive.
///
/// It must define the unwinder once. Two copies, as when the toolchain and
/// a Bazel dependency both bundle one, make a consumer's link depend on
/// which member the linker pulls first. It must define no C library symbol,
/// because the consumer's C toolchain supplies the C library, and no C++
/// library symbol, because the Rust code needs no C++ library.
fn archive_problems(symbols: &str) -> Vec<String> {
    let mut unwinders = 0;
    let mut problems = BTreeSet::new();
    for line in symbols.lines() {
        let mut fields = line.split_whitespace().rev();
        let (Some(name), Some(kind)) = (fields.next(), fields.next()) else {
            continue;
        };
        if kind.len() != 1 || kind == "U" || kind == "w" || kind == "v" {
            continue;
        }
        if name == "_Unwind_Resume" && (kind == "T" || kind == "W") {
            unwinders += 1;
        }
        if C_LIBRARY_SYMBOLS.contains(&name) {
            problems.insert(format!("defines the C library symbol {name}"));
        }
        if CXX_LIBRARY_PREFIXES
            .iter()
            .any(|prefix| name.starts_with(prefix))
        {
            problems.insert(format!("defines the C++ library symbol {name}"));
        }
    }
    let total = problems.len();
    let mut problems = problems.into_iter().take(10).collect::<Vec<_>>();
    if total > problems.len() {
        problems.push(format!("and {} more", total - problems.len()));
    }
    if unwinders != 1 {
        problems.insert(
            0,
            format!("defines _Unwind_Resume {unwinders} times, not once"),
        );
    }
    problems
}

/// Checks that a musl Go program is static: it has no program interpreter.
fn check_static(tools: &LlvmTools, program: &Path) -> Result<(), String> {
    let headers = tools.readobj(&["--program-headers"], program)?;
    if headers
        .lines()
        .any(|line| line.trim().starts_with("Type: PT_INTERP"))
    {
        return Err(format!("{} has a dynamic interpreter", program.display()));
    }
    Ok(())
}

/// The LLVM tools of a dry run on Linux or macOS, where every library check
/// reads binaries with them.
fn required(tools: Option<&LlvmTools>) -> Result<&LlvmTools, String> {
    tools.ok_or_else(|| "the Linux and macOS library checks need the LLVM tools".to_owned())
}

/// Installs the wheel into a new virtual environment at `venv` made by
/// `python`, without network access, and runs `release/python/dryrun.py`.
/// On Linux and macOS it then checks the installed library, and with
/// `glibc` also the glibc objects it holds.
fn python_dry_run(
    root: &Path,
    platform: &Platform,
    python: &Path,
    wheel: &Path,
    venv: &Path,
    tools: Option<&LlvmTools>,
    glibc: Option<&glibc::GlibcObjects>,
) -> Result<(), String> {
    let work = venv
        .parent()
        .ok_or("the virtual environment has no parent folder")?;
    let name = wheel
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or("the wheel path has no file name")?;
    let version = read_text(&root.join("bindings/python/src/rustleaks/_version.py"))?;
    let version = version
        .lines()
        .find_map(|line| line.strip_prefix("__version__ = \""))
        .and_then(|rest| rest.strip_suffix('"'))
        .ok_or("_version.py has no __version__")?;
    let expected = format!("rustleaks-{version}-py3-none-{}.whl", platform.wheel_tag);
    if name != expected {
        return Err(format!("wheel is named {name}, expected {expected}"));
    }
    // The upload form that Publish Python Package sends must be complete
    // and match pyproject.toml, because PyPI keeps the first upload's
    // metadata for good.
    let form = command_output(
        Command::new(python)
            .arg("-I")
            .arg(root.join("release/python/upload.py"))
            .arg("check")
            .arg(wheel)
            .arg(root.join("bindings/python/pyproject.toml"))
            .current_dir(work),
    )?;
    println!("{form}");

    command_output(
        Command::new(python)
            .args(["-I", "-m", "venv"])
            .arg(venv)
            .current_dir(work),
    )?;
    let venv_python = if platform.os == Os::Windows {
        venv.join("Scripts").join("python.exe")
    } else {
        venv.join("bin").join("python")
    };
    command_output(
        Command::new(&venv_python)
            .args([
                "-I",
                "-m",
                "pip",
                "install",
                "--no-index",
                "--no-deps",
                "--disable-pip-version-check",
            ])
            .arg(wheel)
            .env(
                "PIP_CONFIG_FILE",
                if platform.os == Os::Windows {
                    "NUL"
                } else {
                    "/dev/null"
                },
            )
            .current_dir(work),
    )?;
    let result = command_output(
        Command::new(&venv_python)
            .arg("-I")
            .arg(root.join("release/python/dryrun.py"))
            .arg(root.join("bindings/python/pyproject.toml"))
            .current_dir(work),
    )?;
    println!("Python program: {result}");
    if platform.os != Os::Windows {
        let library = command_output(
            Command::new(&venv_python)
                .args([
                    "-I",
                    "-c",
                    "import rustleaks._native as n; print(n.default_library_path())",
                ])
                .current_dir(work),
        )?;
        let library = Path::new(library.trim());
        check_library_dependencies(platform, required(tools)?, library)?;
        if let Some(glibc) = glibc {
            glibc.check(required(tools)?, library, glibc::Artifact::WheelLibrary)?;
        }
    }
    Ok(())
}

/// Checks that the installed shared library needs only system libraries:
/// glibc 2.28 or older symbols on GNU Linux, only `libc.so` on musl, and
/// only system libraries and an `LC_UUID` load command on macOS.
fn check_library_dependencies(
    platform: &Platform,
    tools: &LlvmTools,
    library: &Path,
) -> Result<(), String> {
    if platform.os == Os::Macos {
        let bytes = read(library)?;
        crate::release_artifact::check_mach_o_library(platform.target, &bytes)?;
        // The wheel tag names the oldest macOS the library runs on; the
        // library's own deployment target must not be newer.
        let minimum = minimum_macos(&tools.readobj(&["--macho-version-min"], library)?)
            .ok_or("the library names no minimum macOS version")?
            .to_owned();
        let tag = platform
            .wheel_tag
            .strip_prefix("macosx_")
            .and_then(|rest| rest.rsplit_once('_'))
            .map(|(version, _)| version.replace('_', "."))
            .ok_or("the macOS wheel tag has no version")?;
        if version_tuple(&minimum) > version_tuple(&tag) {
            return Err(format!(
                "{} needs macOS {minimum}, newer than its wheel tag {}",
                library.display(),
                platform.wheel_tag
            ));
        }
        for dependency in crate::release_artifact::mach_o_dylibs(&bytes)? {
            if !dependency.starts_with("/usr/lib/") && !dependency.starts_with("/System/Library/") {
                return Err(format!("{} needs {dependency}", library.display()));
            }
        }
        return Ok(());
    }
    let needed = needed_libraries(&tools.readobj(&["--needed-libs"], library)?);
    let allowed = linux_needed_libraries(platform);
    if let Some(extra) = needed.iter().find(|name| !allowed.contains(&name.as_str())) {
        return Err(format!("{} needs {extra}", library.display()));
    }
    // With immediate binding, loading the library resolves every C library
    // symbol it uses. The dry run loads it under the host's musl 1.2, so a
    // symbol newer than the musllinux_1_2 tag allows fails there.
    if platform.musl
        && !tools
            .readobj(&["--dynamic-table"], library)?
            .contains("BIND_NOW")
    {
        return Err(format!(
            "{} does not bind its symbols at load",
            library.display()
        ));
    }
    if !platform.musl {
        let newest = newest_glibc(&tools.readobj(&["--version-info"], library)?)
            .ok_or("the library names no glibc symbol version")?;
        let floor = platform
            .wheel_tag
            .strip_prefix("manylinux_")
            .and_then(|rest| {
                let mut parts = rest.split('_');
                Some((parts.next()?.parse().ok()?, parts.next()?.parse().ok()?))
            })
            .ok_or("the glibc wheel tag has no manylinux version")?;
        if newest > floor {
            return Err(format!(
                "{} needs GLIBC_{}.{}, newer than its manylinux_2_28 tag allows",
                library.display(),
                newest.0,
                newest.1
            ));
        }
    }
    Ok(())
}

/// The minimum macOS version in `llvm-readobj --macho-version-min` output:
/// the `Version` of its `MinVersion` block, which comes from the
/// `LC_BUILD_VERSION` or `LC_VERSION_MIN_MACOSX` load command.
fn minimum_macos(output: &str) -> Option<&str> {
    output
        .lines()
        .map(str::trim)
        .skip_while(|line| *line != "MinVersion {")
        .find_map(|line| line.strip_prefix("Version: "))
}

/// The newest glibc symbol version, as (major, minor), that the version
/// requirements in `llvm-readobj --version-info` output name.
fn newest_glibc(output: &str) -> Option<(u32, u32)> {
    output
        .lines()
        .filter_map(|line| line.trim().strip_prefix("Name: GLIBC_"))
        .filter_map(|version| {
            let mut parts = version.split('.').map(str::parse::<u32>);
            Some((
                parts.next()?.ok()?,
                parts.next().and_then(Result::ok).unwrap_or(0),
            ))
        })
        .max()
}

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

/// The shared libraries that the wheel's library and the Node addon of a
/// Linux platform may need: the C library and its parts on glibc, and
/// only the C library on musl.
fn linux_needed_libraries(platform: &Platform) -> &'static [&'static str] {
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

/// Parses a dotted version such as `14.0` for comparison.
fn version_tuple(text: &str) -> Vec<u32> {
    text.split('.')
        .map(|part| part.parse().unwrap_or(u32::MAX))
        .collect()
}

/// The release versions that the binding files name, for the version check.
pub(crate) fn binding_versions(root: &Path) -> Result<BTreeMap<&'static str, String>, String> {
    let mut versions = BTreeMap::new();
    let library = read_text(&root.join("bindings/go/library.go"))?;
    versions.insert(
        "bindings/go/library.go",
        go_package_version(&library)?.to_owned(),
    );
    let readme = read_text(&root.join("bindings/go/README.md"))?;
    versions.insert("bindings/go/README.md", go_readme_version(&readme)?);
    let pyproject = read_text(&root.join("bindings/python/pyproject.toml"))?;
    let pyproject = pyproject
        .parse::<toml::Table>()
        .map_err(|error| format!("cannot parse bindings/python/pyproject.toml: {error}"))?;
    let version = pyproject
        .get("project")
        .and_then(|project| project.get("version"))
        .and_then(toml::Value::as_str)
        .ok_or("bindings/python/pyproject.toml has no project.version")?;
    versions.insert("bindings/python/pyproject.toml", version.to_owned());
    let version_py = read_text(&root.join("bindings/python/src/rustleaks/_version.py"))?;
    let version = version_py
        .lines()
        .find_map(|line| line.strip_prefix("__version__ = \""))
        .and_then(|rest| rest.strip_suffix('"'))
        .ok_or("bindings/python/src/rustleaks/_version.py has no __version__")?;
    versions.insert(
        "bindings/python/src/rustleaks/_version.py",
        version.to_owned(),
    );
    let manifest = read_text(&root.join("bindings/node/package.json"))?;
    versions.insert(
        "bindings/node/package.json",
        npm_manifest_version(&manifest)?,
    );
    Ok(versions)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tooling::ScopedTempDir;

    #[test]
    fn usage_names_every_subcommand_and_rejects_wrong_arguments() {
        let usage = crate::subcommand_usage("bindings", COMMANDS);
        for (name, arguments, _) in COMMANDS {
            assert!(
                usage.contains(&format!("cargo xtask bindings {name} {arguments}")),
                "{name}"
            );
        }
        let root = Path::new("/nonexistent-bindings-root");
        for arguments in [
            vec![],
            vec!["unknown".to_owned()],
            vec!["go-proxy".to_owned(), "layout".to_owned()],
            vec!["npm-local".to_owned(); 4],
            vec!["dry-run".to_owned(); 6],
        ] {
            assert_eq!(
                crate::run_subcommand("bindings", COMMANDS, root, &arguments).unwrap_err(),
                usage
            );
        }
    }

    #[test]
    fn hash1_matches_the_dirhash_definition() {
        // dirhash.Hash1 hashes "<sha256 hex>  <name>\n" lines in name order.
        let a = sha256_bytes(b"alpha");
        let b = sha256_bytes(b"beta");
        let summary = format!("{a}  a.txt\n{b}  b/c.txt\n");
        let expected = format!("h1:{}", STANDARD.encode(Sha256::digest(summary.as_bytes())));
        let actual = hash1([
            ("b/c.txt".to_owned(), b"beta".as_slice()),
            ("a.txt".to_owned(), b"alpha".as_slice()),
        ]);
        assert_eq!(actual, expected);
    }

    #[test]
    fn module_files_leave_out_nested_modules() {
        let temp = ScopedTempDir::new("bindings-module-files").unwrap();
        let root = &temp.path;
        write(&root.join("go.mod"), b"module example.com/a\n").unwrap();
        write(&root.join("a.go"), b"package a\n").unwrap();
        write(&root.join("internal/b.go"), b"package b\n").unwrap();
        write(&root.join("lib/x/go.mod"), b"module example.com/a/lib/x\n").unwrap();
        write(&root.join("lib/x/x.go"), b"package x\n").unwrap();
        assert_eq!(
            module_files(root).unwrap(),
            ["a.go", "go.mod", "internal/b.go"]
        );
    }

    #[test]
    fn go_directive_rejects_dependencies() {
        assert_eq!(
            go_directive("module github.com/joshgarnett/rustleaks-go\n\ngo 1.27\n").unwrap(),
            GoMod {
                go: "1.27".into(),
                retract: Vec::new()
            }
        );
        assert!(
            go_directive("module github.com/joshgarnett/rustleaks-go\ngo 1.27\nrequire x v1\n")
                .is_err()
        );
        assert!(go_directive("module example.com/other\ngo 1.27\n").is_err());
    }

    #[test]
    fn go_directive_keeps_retractions() {
        let go_mod = concat!(
            "module github.com/joshgarnett/rustleaks-go\n\ngo 1.27\n\n",
            "// v0.3.0 loads the wrong library.\nretract v0.3.0\n",
            "retract (\n\tv0.2.1 // broken\n\t[v0.1.0, v0.1.5]\n)\n",
        );
        assert_eq!(
            go_directive(go_mod).unwrap().retract,
            [
                "retract v0.3.0",
                "retract (",
                "v0.2.1 // broken",
                "[v0.1.0, v0.1.5]",
                ")"
            ]
        );
        assert!(
            go_directive(
                "module github.com/joshgarnett/rustleaks-go\ngo 1.27\nretract (\nv1.0.0\n"
            )
            .is_err()
        );
    }

    #[test]
    fn render_fails_on_unset_keys() {
        assert_eq!(render("a {{x}} b", &[("x", "1")]).unwrap(), "a 1 b");
        assert!(render("a {{y}}", &[("x", "1")]).is_err());
    }

    #[test]
    fn every_platform_has_a_distinct_folder_config_and_wheel_tag() {
        let names = PLATFORMS.iter().map(|p| p.name).collect::<BTreeSet<_>>();
        let configs = PLATFORMS.iter().map(|p| p.config).collect::<BTreeSet<_>>();
        let tags = PLATFORMS
            .iter()
            .map(|p| p.wheel_tag)
            .collect::<BTreeSet<_>>();
        assert_eq!((names.len(), configs.len(), tags.len()), (8, 8, 8));
        for target in crate::REQUIRED_TARGETS {
            let config = match *target {
                "x86_64-unknown-linux-gnu" => "linux-x86_64-gnu",
                "aarch64-unknown-linux-gnu" => "linux-aarch64-gnu",
                "x86_64-unknown-linux-musl" => "linux-x86_64-musl",
                "aarch64-unknown-linux-musl" => "linux-aarch64-musl",
                "x86_64-apple-darwin" => "macos-x86_64",
                "aarch64-apple-darwin" => "macos-aarch64",
                "x86_64-pc-windows-msvc" => "windows-x86_64-msvc",
                "aarch64-pc-windows-msvc" => "windows-aarch64-msvc",
                other => panic!("unexpected target {other}"),
            };
            assert!(configs.contains(config), "{config}");
            assert!(platform_for_config(&format!("release-{config}")).is_ok());
        }
    }

    #[test]
    fn archive_checks_count_unwinders_and_find_c_and_cxx_libraries() {
        let one = "\nUnwindLevel1.pic.o:\n0000000000000000 T _Unwind_Resume\n0000000000000010 T _Unwind_ResumeOrRethrow\n";
        assert!(archive_problems(one).is_empty());
        let two =
            format!("{one}\n84445457d4afd1cb-UnwindLevel1.o:\n0000000000000000 T _Unwind_Resume\n");
        assert_eq!(
            archive_problems(&two),
            ["defines _Unwind_Resume 2 times, not once"]
        );
        assert_eq!(
            archive_problems("                 U _Unwind_Resume\n"),
            ["defines _Unwind_Resume 0 times, not once"]
        );
        // Undefined and weak references are not definitions.
        let references = format!(
            "{one}                 U malloc\n                 w __cxa_thread_atexit_impl\n"
        );
        assert!(archive_problems(&references).is_empty());
        let libraries = format!(
            "{one}\nmalloc.o:\n0000000000000000 T malloc\n\nlocale.pic.o:\n0000000000000000 B _ZNSt3__14coutE\n0000000000000000 T __cxa_guard_acquire\n"
        );
        assert_eq!(
            archive_problems(&libraries),
            [
                "defines the C library symbol malloc",
                "defines the C++ library symbol _ZNSt3__14coutE",
                "defines the C++ library symbol __cxa_guard_acquire",
            ]
        );
        let many = (0..20).fold(String::new(), |mut text, index| {
            writeln!(text, "0000000000000000 T _ZNSt3__1{index}E").unwrap();
            text
        });
        let problems = archive_problems(&format!("{one}{many}"));
        assert_eq!(problems.len(), 11);
        assert_eq!(problems[10], "and 10 more");
    }

    #[test]
    fn readme_names_one_install_version() {
        let readme = "Install with:\n\n```sh\ngo get github.com/joshgarnett/rustleaks-go@v1.2.3-alpha.1\n```\n\
                      Or `go get github.com/joshgarnett/rustleaks-go@v1.2.3-alpha.1` in a script.\n";
        assert_eq!(go_readme_version(readme).unwrap(), "1.2.3-alpha.1");
        assert!(go_readme_version("no install line\n").is_err());
        let two = format!("{readme}go get github.com/joshgarnett/rustleaks-go@v1.2.2\n");
        assert!(go_readme_version(&two).is_err());
    }

    #[test]
    fn npm_manifest_names_one_version() {
        let root = crate::workspace_root().unwrap();
        let text = read_text(&root.join("bindings/node/package.json")).unwrap();
        let manifest: serde_json::Value = serde_json::from_str(&text).unwrap();
        let version = manifest["version"].as_str().unwrap().to_owned();
        assert_eq!(npm_manifest_version(&text).unwrap(), version);
        let mut other = manifest.clone();
        other["version"] = serde_json::json!("1.2.3-alpha.1");
        let error = npm_manifest_version(&other.to_string()).unwrap_err();
        assert!(
            error.starts_with("bindings/node/package.json: ")
                && error.contains("optionalDependencies"),
            "{error}"
        );
        let mut loose = manifest.clone();
        loose["optionalDependencies"]["@rustleaks/binding-linux-x64-gnu"] =
            serde_json::json!(format!("^{version}"));
        assert!(npm_manifest_version(&loose.to_string()).is_err());
        assert!(npm_manifest_version("{\"name\": \"rustleaks\"}").is_err());
        assert!(npm_manifest_version("not json").is_err());
    }

    #[test]
    fn notices_headers_name_the_holder_and_the_library() {
        let platform = PLATFORMS.iter().find(|p| p.name == "darwin-arm64").unwrap();
        let shared = "\nThe crates are those of the rustleaks-ffi closure in Cargo.lock that the\n\
                      release build uses. Some of them, such as procedural macros, run only at\n\
                      build time.\n\
                      \nThe full notice catalog of the release build for this target, which also\n\
                      covers the rustleaks command, is the licenses/ folder of\n\
                      rustleaks-1.2.3-aarch64-apple-darwin.tar.gz in\n\
                      https://github.com/joshgarnett/rustleaks/releases/tag/v1.2.3\n";
        assert_eq!(
            go_notices_header(platform, "1.2.3"),
            format!(
                "Third-party notices for github.com/joshgarnett/rustleaks-go/lib/darwin-arm64 v1.2.3\n\
                 \nThis module holds librustleaks_ffi.a, the Rustleaks native library for macOS\n\
                 on ARM64, which Rustleaks 1.2.3 built for the Rust target\n\
                 aarch64-apple-darwin. This file lists the third-party components in that\n\
                 library and gives each license and notice text once. The LICENSE and NOTICE\n\
                 files next to this file cover Rustleaks itself.\n{shared}"
            )
        );
        assert_eq!(
            npm::package_notices_header(platform, "1.2.3"),
            format!(
                "Third-party notices for @rustleaks/binding-darwin-arm64 1.2.3\n\
                 \nThis package holds rustleaks.node, the Rustleaks Node-API addon for macOS on\n\
                 ARM64, which Rustleaks 1.2.3 built for the Rust target aarch64-apple-darwin.\n\
                 This file lists the third-party components in that addon and gives each\n\
                 license and notice text once. The LICENSE and NOTICE files next to this file\n\
                 cover Rustleaks itself.\n{shared}"
            )
        );
    }

    #[test]
    fn archive_members_must_be_covered_by_the_notices() {
        let platform = |name: &str| PLATFORMS.iter().find(|p| p.name == name).unwrap();
        let library = "rustleaks_ffi_static.rustleaks_ffi_static.afa7ef1af160399b-cgu.0.rcgu.o\n";
        let builtins = "compiler_builtins-5c0c0b1d0e8f3a2b.compiler_builtins.a1b2-cgu.000.rcgu.o\n\
                        45c91108d938afe8-absvdi2.o\n45c91108d938afe8-int_util.o\n";
        let gnu_unwinder = "UnwindLevel1.pic.o\nlibunwind.pic.o\nUnwindRegistersSave.pic.o\n";
        let rust_unwinder = "84445457d4afd1cb-UnwindLevel1.o\n86638c09e3108cba-libunwind.o\n";
        let problems = |name: &str, members: &str| {
            member_problems(platform(name), &members.lines().collect::<Vec<_>>())
        };
        let darwin = format!("{library}{builtins}");
        assert!(problems("darwin-arm64", &darwin).is_empty());
        let gnu = format!("{library}{builtins}{gnu_unwinder}");
        assert!(problems("linux-amd64", &gnu).is_empty());
        let musl = format!("{library}{builtins}{rust_unwinder}");
        assert!(problems("linux-arm64-musl", &musl).is_empty());
        // libc++ objects, or an unwinder that the notices do not list, fail.
        assert_eq!(
            problems("linux-amd64", &format!("{gnu}locale.pic.o\n")),
            ["member locale.pic.o is not covered by the notices of linux-amd64"]
        );
        assert_eq!(
            problems("linux-arm64-musl", &format!("{musl}{gnu_unwinder}")).len(),
            3
        );
        assert_eq!(
            problems("darwin-amd64", &format!("{darwin}{rust_unwinder}")).len(),
            2
        );
        assert_eq!(
            problems("darwin-arm64", &format!("{darwin}malloc.o\n")),
            ["member malloc.o is not covered by the notices of darwin-arm64"]
        );
        assert_eq!(
            problems("darwin-arm64", builtins),
            ["has 0 objects of the library crate, not one"]
        );
    }

    #[test]
    fn llvm_listings_name_members_versions_and_interpreters() {
        // llvm-nm --defined-only of an archive with a member without
        // symbols. A GNU archive lists its symbol table as no member.
        let archive = "\na.o:\n0000000000000000 T foo\n\nempty.o:\n\nb.pic.o:\n\
                       0000000000000000 T bar\n0000000000000000 b x\n";
        assert_eq!(archive_members(archive), ["a.o", "empty.o", "b.pic.o"]);
        assert_eq!(archive_members("\nonly.o:\n"), ["only.o"]);
        // The member lines are not symbols.
        assert_eq!(
            archive_problems(archive),
            ["defines _Unwind_Resume 0 times, not once"]
        );

        let macos = "File: librustleaks_ffi.dylib\nFormat: Mach-O arm64\nArch: aarch64\n\
                     AddressSize: 64bit\nMinVersion {\n  Cmd: LC_BUILD_VERSION\n  Size: 32\n\
                     Platform: macos\n  Version: 13.5\n  SDK: 15.0\n}\n";
        assert_eq!(minimum_macos(macos), Some("13.5"));
        assert_eq!(minimum_macos("File: x\nFormat: Mach-O arm64\n"), None);

        let versions = "VersionSymbols [\n  Symbol {\n    Version: 2\n    Name: stat64@GLIBC_2.33\n  }\n\
                        ]\nVersionRequirements [\n  Dependency {\n    FileName: libc.so.6\n\
                        Entries [\n      Entry {\n        Index: 3\n        Name: GLIBC_2.2.5\n\
                        }\n      Entry {\n        Index: 2\n        Name: GLIBC_2.28\n      }\n\
                        Entry {\n        Name: GLIBC_PRIVATE\n      }\n    ]\n  }\n]\n";
        assert_eq!(newest_glibc(versions), Some((2, 28)));
        assert_eq!(newest_glibc("VersionRequirements [\n]\n"), None);
    }

    #[test]
    fn go_library_runtimes_match_each_archive() {
        let runtimes =
            |name: &str| go_library_runtimes(PLATFORMS.iter().find(|p| p.name == name).unwrap());
        let base = [
            "runtime:rust-standard-library-",
            "runtime:rust-compiler-builtins-",
        ];
        assert_eq!(runtimes("darwin-arm64"), base);
        assert_eq!(
            runtimes("linux-amd64")[2..],
            ["runtime:hermetic-llvm-libunwind-"]
        );
        assert_eq!(
            runtimes("linux-arm64-musl")[2..],
            ["runtime:rust-llvm-runtime-"]
        );
        assert_eq!(
            runtimes("windows-arm64")[2..],
            ["runtime:microsoft-msvc-runtime-"]
        );
    }

    #[test]
    fn python_version_maps_release_and_pre_release_versions() {
        for (version, expected) in [
            ("0.3.0", "0.3.0"),
            ("10.20.30", "10.20.30"),
            ("0.3.0-alpha.1", "0.3.0a1"),
            ("0.3.0-alpha.12", "0.3.0a12"),
            ("1.0.0-beta.2", "1.0.0b2"),
            ("1.0.0-rc.0", "1.0.0rc0"),
        ] {
            assert_eq!(python_version(version).unwrap(), expected, "{version}");
        }
        for version in [
            "0.3.0-alpha",
            "0.3.0-alpha.1.2",
            "0.3.0-alpha.x",
            "0.3.0-alpha.01",
            "0.3.0-Alpha.1",
            "0.3.0-dev.1",
            "0.3.0-pre.1",
            "0.3.0-rc1",
            "0.3.0+build.1",
            "0.3.0-rc.1+build.1",
            "0.3",
            "v0.3.0",
            "",
        ] {
            assert!(python_version(version).is_err(), "{version}");
        }
    }

    #[test]
    fn proxy_version_reads_the_main_module_zip_line() {
        let hashes = "github.com/joshgarnett/rustleaks-go v1.2.3/go.mod h1:b=\n\
                      github.com/joshgarnett/rustleaks-go/lib/darwin-arm64 v1.2.3 h1:c=\n\
                      github.com/joshgarnett/rustleaks-go v1.2.3 h1:a=\n";
        assert_eq!(proxy_version(hashes).unwrap(), "1.2.3");
        assert!(
            proxy_version("github.com/joshgarnett/rustleaks-go v1.2.3/go.mod h1:b=\n").is_err()
        );
        assert!(proxy_version("").is_err());
    }

    #[test]
    fn go_versions_need_no_proxy_escaping() {
        for version in ["0.3.0", "0.3.0-alpha.1", "1.0.0-rc.2"] {
            check_version(version).unwrap();
        }
        for version in ["0.3.0-RC.1", "0.3.0+build.1", "0.3", "v0.3.0"] {
            assert!(check_version(version).is_err(), "{version}");
        }
    }

    #[test]
    fn layout_and_proxy_agree_on_hashes() {
        for version in ["1.2.3", "1.2.3-alpha.1"] {
            layout_and_proxy_agree_on_hashes_at(version);
        }
    }

    #[expect(
        clippy::too_many_lines,
        reason = "one layout and its proxy, checked against each other"
    )]
    fn layout_and_proxy_agree_on_hashes_at(version: &str) {
        let root = crate::workspace_root().unwrap();
        let temp = ScopedTempDir::new("bindings-layout").unwrap();
        let libraries = temp.path.join("libraries");
        for platform in PLATFORMS {
            let file = if platform.os == Os::Windows {
                DLL
            } else {
                STATIC_LIBRARY
            };
            write(
                &libraries.join(platform.name).join(file),
                format!("synthetic {}", platform.name).as_bytes(),
            )
            .unwrap();
        }
        let source = temp.path.join("source");
        write(
            &source.join("go.mod"),
            format!("module {GO_MODULE}\n\ngo 1.27\n\nretract v1.2.2\n").as_bytes(),
        )
        .unwrap();
        write(
            &source.join("library.go"),
            format!("package rustleaks\n\nconst packageVersion = \"{version}\"\n").as_bytes(),
        )
        .unwrap();
        write(&source.join("library_test.go"), b"package rustleaks\n").unwrap();
        write(&source.join("example_test.go"), b"package rustleaks_test\n").unwrap();
        write(&source.join("README.md"), b"# rustleaks-go\n\nThe guide.\n").unwrap();
        write(&source.join("BUILD.bazel"), b"# Bazel\n").unwrap();
        let layout = temp.path.join("layout");
        let notices = |platform: &Platform, version: &str| {
            Ok(format!(
                "{}synthetic notices for {}\n",
                go_notices_header(platform, version),
                platform.target
            ))
        };
        let sums = go_layout_from(&root, &source, version, &libraries, &layout, &notices).unwrap();
        assert_eq!(sums.len(), 2 * PLATFORMS.len());
        let go_mod = read_text(&layout.join("go.mod")).unwrap();
        assert!(go_mod.contains(&format!("{GO_MODULE}/lib/windows-arm64 v{version}")));
        assert!(go_mod.ends_with(")\n\nretract v1.2.2\n"), "{go_mod}");
        assert!(layout.join("library.go").is_file());
        assert!(!layout.join("library_test.go").exists());
        let windows = read_text(&layout.join("lib/windows-amd64/lib.go")).unwrap();
        assert!(windows.contains(&format!("\tVersion = \"{version}\"\n")));
        assert!(windows.contains(&format!(
            "DLLSHA256 = \"{}\"",
            sha256_bytes(b"synthetic windows-amd64")
        )));
        let linux = read_text(&layout.join("lib/linux-amd64/lib.go")).unwrap();
        assert!(linux.starts_with("//go:build linux && amd64 && !musl\n"));
        assert!(
            layout
                .join("lib/linux-amd64-musl/native/librustleaks_ffi.a")
                .is_file()
        );
        assert!(linux.contains(&format!("import _ \"{GO_MODULE}/lib/linux-amd64/native\"")));
        assert!(!linux.contains("LDFLAGS"));
        let native_go = read_text(&layout.join("lib/linux-amd64/native/native.go")).unwrap();
        assert!(native_go.starts_with("//go:build linux && amd64 && !musl\n"));
        assert!(native_go.contains("package native\n"));
        assert!(native_go.contains("#cgo LDFLAGS: -L${SRCDIR} -lrustleaks_ffi "));
        assert!(native_go.contains(" -lgcc_s -lutil -lrt -lpthread -lm -ldl -lc\n// #include <features.h>\n// #ifndef __GLIBC__\n// #error \"rustleaks-go: the C library is not glibc. On musl, such as Alpine Linux, build with -tags musl.\"\n// #endif\nimport \"C\"\n"), "{native_go}");
        let musl = read_text(&layout.join("lib/linux-arm64-musl/native/native.go")).unwrap();
        assert!(
            musl.contains("-lrustleaks_ffi -lc\n// #include <features.h>\n// #ifdef __GLIBC__\n"),
            "{musl}"
        );
        let darwin = read_text(&layout.join("lib/darwin-arm64/native/native.go")).unwrap();
        assert!(
            darwin.ends_with("-lrustleaks_ffi -lc -lm\nimport \"C\"\n"),
            "{darwin}"
        );
        // Without cgo the package keeps one file, which names the fix.
        let nocgo = read_text(&layout.join("lib/linux-amd64/native/nocgo.go")).unwrap();
        assert!(nocgo.starts_with("//go:build linux && amd64 && !musl && !cgo\n"));
        assert!(nocgo.contains(&format!("var _ = {NOCGO_IDENTIFIER}\n")));
        // Go checks every library-named file under the -L folder, and
        // go mod vendor copies only the files of a package folder. So the
        // folder holds exactly the archive and its Go files.
        let mut native = fs::read_dir(layout.join("lib/linux-amd64/native"))
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect::<Vec<_>>();
        native.sort();
        assert_eq!(native, ["librustleaks_ffi.a", "native.go", "nocgo.go"]);
        assert!(!layout.join("lib/windows-amd64/native").exists());
        assert!(
            layout
                .join("lib/windows-amd64/rustleaks_ffi.dll.gz")
                .is_file()
        );
        // Each platform module has one notices file next to lib.go, which
        // go mod vendor copies, and no licenses folder.
        for platform in PLATFORMS {
            let directory = layout.join("lib").join(platform.name);
            let mut files = fs::read_dir(&directory)
                .unwrap()
                .map(|entry| entry.unwrap().file_name().into_string().unwrap())
                .collect::<Vec<_>>();
            files.sort();
            let library = if platform.os == Os::Windows {
                "rustleaks_ffi.dll.gz"
            } else {
                "native"
            };
            let mut expected = vec![
                "LICENSE",
                "NOTICE",
                MODULE_NOTICES,
                "go.mod",
                "lib.go",
                library,
            ];
            expected.sort_unstable();
            assert_eq!(files, expected, "{}", platform.name);
            let notices = read_text(&directory.join(MODULE_NOTICES)).unwrap();
            assert!(notices.starts_with(&format!(
                "Third-party notices for {GO_MODULE}/lib/{} v{version}\n",
                platform.name
            )));
            assert!(notices.contains(&format!("synthetic notices for {}\n", platform.target)));
            assert!(notices.contains(&format!("rustleaks-{version}-{}.tar.gz", platform.target)));
        }
        // The README and the examples are published as they are; other
        // tests and Bazel files are not.
        assert_eq!(
            read(&layout.join("README.md")).unwrap(),
            b"# rustleaks-go\n\nThe guide.\n"
        );
        assert!(layout.join("example_test.go").is_file());
        assert!(!layout.join("BUILD.bazel").exists());
        assert_eq!(
            module_files(&layout)
                .unwrap()
                .iter()
                .filter(|file| file.ends_with("_test.go"))
                .collect::<Vec<_>>(),
            ["example_test.go"]
        );
        for file in ["CONTRIBUTING.md", "SECURITY.md"] {
            assert_eq!(
                read(&layout.join(file)).unwrap(),
                read(&root.join("release/go").join(file)).unwrap()
            );
        }
        let proxy = temp.path.join("proxy");
        let hashes = go_proxy(&layout, &proxy).unwrap();
        for line in sums {
            assert!(hashes.contains(&line), "{line}");
        }
        assert!(
            hashes
                .iter()
                .any(|line| line.starts_with(&format!("{GO_MODULE} v{version} h1:"))),
            "{hashes:?}"
        );
        assert_eq!(
            read_text(&proxy.join(format!("{GO_MODULE}/@v/list"))).unwrap(),
            format!("v{version}\n")
        );
        assert!(
            proxy
                .join(format!("{GO_MODULE}/lib/darwin-arm64/@v/v{version}.zip"))
                .is_file()
        );
    }
}
