//! Debian and RPM packages built from the verified GNU release archive.
//!
//! `//release/linux-packages` builds the packages with `rules_pkg` from the
//! input that [`write_input`] extracts. [`write_expected`] writes what the
//! finished packages must hold, and `release/linux-packages/check_package.sh`
//! compares each package with it through `dpkg-deb` or `rpm` in the release
//! dry run: exactly the archive's binary and documents, owned by root, with
//! no maintainer scripts.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::io::Read as _;
use std::path::Path;

use super::notices;
use crate::tooling::sha256_bytes;

const BINARY_PATH: &str = "usr/bin/rustleaks";
const DOC_ROOT: &str = "usr/share/doc/rustleaks";
/// The directories above [`BINARY_PATH`] and [`DOC_ROOT`]. A package may
/// list them, with mode 0755, but need not.
const ANCESTORS: [&str; 4] = ["usr", "usr/bin", "usr/share", "usr/share/doc"];
const PACKAGE_NAME: &str = "rustleaks";
const RPM_RELEASE: &str = "1";
const MAX_PACKAGE_BYTES: u64 = super::MAX_NATIVE_ARCHIVE_BYTES + 4 * 1024 * 1024;

/// Package metadata that each package must carry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Identity {
    pub(super) version: String,
    pub(super) deb_architecture: &'static str,
    pub(super) rpm_architecture: &'static str,
    pub(super) depends: String,
}

/// The files, with their SHA-256 and mode, and the directories that a
/// package must install.
#[derive(Debug)]
pub(super) struct Contents {
    files: BTreeMap<String, (String, u32)>,
    directories: BTreeSet<String>,
}

/// Returns the package version for a release version. Debian and RPM sort
/// `~` before the empty string, so `0.2.0-alpha.1` becomes `0.2.0~alpha.1`
/// and sorts before `0.2.0`. `release/linux-packages/BUILD.bazel` applies
/// the same rule.
pub(super) fn package_version(release_version: &str) -> String {
    release_version.replace('-', "~")
}

pub(super) fn identity(
    target: &str,
    release_version: &str,
    glibc: &str,
) -> Result<Identity, String> {
    let (deb_architecture, rpm_architecture) = match target {
        "x86_64-unknown-linux-gnu" => ("amd64", "x86_64"),
        "aarch64-unknown-linux-gnu" => ("arm64", "aarch64"),
        _ => return Err(format!("{target} has no Linux packages")),
    };
    let minimum = glibc
        .strip_prefix("GLIBC_")
        .filter(|version| {
            !version.is_empty()
                && version
                    .split('.')
                    .all(|part| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit()))
        })
        .ok_or_else(|| format!("glibc baseline {glibc:?} is not of the form GLIBC_X.Y"))?;
    Ok(Identity {
        version: package_version(release_version),
        deb_architecture,
        rpm_architecture,
        depends: format!("libc6 (>= {minimum})"),
    })
}

/// Maps the archive documents and binary to the paths the packages install.
pub(super) fn contents(
    documents: &BTreeMap<String, (Vec<u8>, u32)>,
    binary_sha256: &str,
) -> Result<Contents, String> {
    let mut files = BTreeMap::new();
    files.insert(BINARY_PATH.to_owned(), (binary_sha256.to_owned(), 0o755));
    let mut directories = BTreeSet::from([DOC_ROOT.to_owned()]);
    for (name, (bytes, _)) in documents {
        notices::portable_path(name)?;
        let path = format!("{DOC_ROOT}/{name}");
        let mut parent = path.as_str();
        while let Some((directory, _)) = parent.rsplit_once('/') {
            if directory.len() <= DOC_ROOT.len() {
                break;
            }
            directories.insert(directory.to_owned());
            parent = directory;
        }
        files.insert(path, (sha256_bytes(bytes), 0o644));
    }
    Ok(Contents { files, directories })
}

/// Writes the `rules_pkg` input: `rustleaks`, `doc/` and `depends.txt`.
pub(super) fn write_input(
    output: &Path,
    documents: &BTreeMap<String, (Vec<u8>, u32)>,
    binary: &[u8],
    identity: &Identity,
) -> Result<(), String> {
    super::prepare_output_directory(output)?;
    let binary_path = output.join("rustleaks");
    fs::write(&binary_path, binary)
        .map_err(|error| format!("cannot write package input binary: {error}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&binary_path, fs::Permissions::from_mode(0o755))
            .map_err(|error| format!("cannot mark package input binary executable: {error}"))?;
    }
    for (name, (bytes, _)) in documents {
        notices::portable_path(name)?;
        let path = output.join("doc").join(name);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)
                .map_err(|error| format!("cannot create package input folder: {error}"))?;
        }
        fs::write(&path, bytes)
            .map_err(|error| format!("cannot write package input document {name}: {error}"))?;
    }
    fs::write(
        output.join("depends.txt"),
        format!("{}\n", identity.depends),
    )
    .map_err(|error| format!("cannot write package dependencies: {error}"))
}

/// Writes the lists that `release/linux-packages/check_package.sh` compares
/// each package with:
///
/// - `entries`: one `<mode> root/root /<path>` line, with the mode as
///   `ls -l` shows it, for each file and each directory under the
///   documentation root;
/// - `ancestors`: the same line for each directory in [`ANCESTORS`];
/// - `sha256sums`: the SHA-256 of each installed file, for
///   `sha256sum --check`;
/// - `deb-fields`: the identity and the one dependency of the `.deb`, as
///   `dpkg-deb --field PACKAGE Package Version Architecture Depends` prints
///   them; and
/// - `rpm-identity`: the name, version, release and architecture of the
///   `.rpm`.
pub(super) fn write_expected(
    output: &Path,
    contents: &Contents,
    identity: &Identity,
) -> Result<(), String> {
    let mut entries = BTreeSet::new();
    let mut sums = String::new();
    for (path, (sha256, mode)) in &contents.files {
        entries.insert(entry(false, *mode, path)?);
        writeln!(sums, "{sha256}  /{path}").expect("writing to a String cannot fail");
    }
    for directory in &contents.directories {
        entries.insert(entry(true, 0o755, directory)?);
    }
    let ancestors = ANCESTORS
        .iter()
        .map(|directory| entry(true, 0o755, directory))
        .collect::<Result<Vec<_>, _>>()?;
    super::prepare_output_directory(output)?;
    for (name, text) in [
        ("entries", lines(&entries)),
        ("ancestors", lines(&ancestors)),
        ("sha256sums", sums),
        (
            "deb-fields",
            format!(
                "Package: {PACKAGE_NAME}\nVersion: {}\nArchitecture: {}\nDepends: {}\n",
                identity.version, identity.deb_architecture, identity.depends
            ),
        ),
        (
            "rpm-identity",
            format!(
                "{PACKAGE_NAME} {} {RPM_RELEASE} {}\n",
                identity.version, identity.rpm_architecture
            ),
        ),
    ] {
        fs::write(output.join(name), text)
            .map_err(|error| format!("cannot write expected package {name}: {error}"))?;
    }
    Ok(())
}

fn lines<'a>(lines: impl IntoIterator<Item = &'a String>) -> String {
    lines.into_iter().fold(String::new(), |mut text, line| {
        text.push_str(line);
        text.push('\n');
        text
    })
}

/// One line of `entries`. The check splits lines at spaces, so a path may
/// not contain white space.
fn entry(directory: bool, mode: u32, path: &str) -> Result<String, String> {
    if path.contains(char::is_whitespace) {
        return Err(format!("package path {path:?} contains white space"));
    }
    let mut line = String::from(if directory { "d" } else { "-" });
    for shift in [6, 3, 0] {
        let bits = (mode >> shift) & 0o7;
        line.push(if bits & 0o4 == 0 { '-' } else { 'r' });
        line.push(if bits & 0o2 == 0 { '-' } else { 'w' });
        line.push(if bits & 0o1 == 0 { '-' } else { 'x' });
    }
    write!(line, " root/root /{path}").expect("writing to a String cannot fail");
    Ok(line)
}

/// Reads a built package, within the size limit of a release package.
pub(super) fn read_package(path: &Path) -> Result<Vec<u8>, String> {
    let size = fs::metadata(path)
        .map_err(|error| format!("cannot inspect package {}: {error}", path.display()))?
        .len();
    if size > MAX_PACKAGE_BYTES {
        return Err(format!("package {} exceeds its size limit", path.display()));
    }
    let mut bytes = Vec::new();
    fs::File::open(path)
        .and_then(|file| file.take(MAX_PACKAGE_BYTES + 1).read_to_end(&mut bytes))
        .map_err(|error| format!("cannot read package {}: {error}", path.display()))?;
    if bytes.len() as u64 > MAX_PACKAGE_BYTES {
        return Err(format!("package {} exceeds its size limit", path.display()));
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::fmt::Write as _;

    use super::{contents, identity, package_version, write_expected, write_input};
    use crate::tooling::{ScopedTempDir, sha256_bytes};

    fn documents() -> BTreeMap<String, (Vec<u8>, u32)> {
        [
            "LICENSE",
            "NOTICE",
            "README.md",
            "licenses/index.json",
            "licenses/packages/example/LICENSE-MIT",
        ]
        .into_iter()
        .map(|name| {
            (
                name.to_owned(),
                (format!("synthetic bytes for {name}\n").into_bytes(), 0o644),
            )
        })
        .collect()
    }

    #[test]
    fn package_versions_sort_prereleases_first() {
        assert_eq!(package_version("0.2.0"), "0.2.0");
        assert_eq!(package_version("0.2.0-alpha.12"), "0.2.0~alpha.12");
        let arm = identity("aarch64-unknown-linux-gnu", "0.2.0-rc.1", "GLIBC_2.28").unwrap();
        assert_eq!(arm.version, "0.2.0~rc.1");
        assert_eq!(arm.deb_architecture, "arm64");
        assert_eq!(arm.rpm_architecture, "aarch64");
        assert_eq!(arm.depends, "libc6 (>= 2.28)");
        assert!(identity("x86_64-unknown-linux-musl", "0.2.0", "GLIBC_2.28").is_err());
        assert!(identity("x86_64-unknown-linux-gnu", "0.2.0", "none").is_err());
        assert!(identity("x86_64-unknown-linux-gnu", "0.2.0", "GLIBC_2..28").is_err());
    }

    #[test]
    fn expected_lists_hold_exactly_the_archive_files() {
        let root = ScopedTempDir::new("linux-package-expected").unwrap();
        let documents = documents();
        let binary = b"synthetic release binary";
        let identity = identity("x86_64-unknown-linux-gnu", "0.2.0-alpha.1", "GLIBC_2.28").unwrap();
        let output = root.path.join("expected");
        write_expected(
            &output,
            &contents(&documents, &sha256_bytes(binary)).unwrap(),
            &identity,
        )
        .unwrap();
        let read = |name: &str| std::fs::read_to_string(output.join(name)).unwrap();

        // In byte order, so files (`-`) come before directories (`d`).
        assert_eq!(
            read("entries"),
            "\
-rw-r--r-- root/root /usr/share/doc/rustleaks/LICENSE
-rw-r--r-- root/root /usr/share/doc/rustleaks/NOTICE
-rw-r--r-- root/root /usr/share/doc/rustleaks/README.md
-rw-r--r-- root/root /usr/share/doc/rustleaks/licenses/index.json
-rw-r--r-- root/root /usr/share/doc/rustleaks/licenses/packages/example/LICENSE-MIT
-rwxr-xr-x root/root /usr/bin/rustleaks
drwxr-xr-x root/root /usr/share/doc/rustleaks
drwxr-xr-x root/root /usr/share/doc/rustleaks/licenses
drwxr-xr-x root/root /usr/share/doc/rustleaks/licenses/packages
drwxr-xr-x root/root /usr/share/doc/rustleaks/licenses/packages/example
"
        );
        assert_eq!(
            read("ancestors"),
            "\
drwxr-xr-x root/root /usr
drwxr-xr-x root/root /usr/bin
drwxr-xr-x root/root /usr/share
drwxr-xr-x root/root /usr/share/doc
"
        );
        let mut sums = format!("{}  /usr/bin/rustleaks\n", sha256_bytes(binary));
        for (name, (bytes, _)) in &documents {
            writeln!(
                sums,
                "{}  /usr/share/doc/rustleaks/{name}",
                sha256_bytes(bytes)
            )
            .unwrap();
        }
        assert_eq!(read("sha256sums"), sums);
        assert_eq!(
            read("deb-fields"),
            "Package: rustleaks\nVersion: 0.2.0~alpha.1\nArchitecture: amd64\nDepends: libc6 (>= 2.28)\n"
        );
        assert_eq!(read("rpm-identity"), "rustleaks 0.2.0~alpha.1 1 x86_64\n");

        // The output must be new, and a path that the check would split is
        // refused.
        let contents = contents(&documents, &sha256_bytes(binary)).unwrap();
        assert!(write_expected(&output, &contents, &identity).is_err());
        let mut spaced = documents.clone();
        spaced.insert("licenses/two words".into(), (b"text".to_vec(), 0o644));
        let spaced = super::contents(&spaced, &sha256_bytes(binary)).unwrap();
        assert!(write_expected(&root.path.join("spaced"), &spaced, &identity).is_err());
    }

    #[test]
    fn package_input_holds_the_binary_documents_and_dependency() {
        let root = ScopedTempDir::new("linux-package-input").unwrap();
        let documents = documents();
        let identity = identity("x86_64-unknown-linux-gnu", "0.2.0", "GLIBC_2.28").unwrap();
        let output = root.path.join("input");
        write_input(&output, &documents, b"binary", &identity).unwrap();
        assert_eq!(std::fs::read(output.join("rustleaks")).unwrap(), b"binary");
        assert_eq!(
            std::fs::read_to_string(output.join("depends.txt")).unwrap(),
            "libc6 (>= 2.28)\n"
        );
        for (name, (bytes, _)) in &documents {
            assert_eq!(
                &std::fs::read(output.join("doc").join(name)).unwrap(),
                bytes
            );
        }
        assert!(write_input(&output, &documents, b"binary", &identity).is_err());
    }
}
