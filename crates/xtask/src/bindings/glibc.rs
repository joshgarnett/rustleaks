//! The glibc objects in the GNU Linux library of the wheels and the GNU
//! Linux Node addons.
//!
//! glibc is under the LGPL 2.1 or later. The hermetic GNU toolchain can
//! link glibc object code into a binary: the startup objects `Scrt1.o` and
//! `crt1.o`, and members of `libc_nonshared.a`. Most of their source files
//! also grant glibc's linking exception, which permits linking the compiled
//! file into other programs and distributing those programs without
//! restrictions that come from the file. `csu/init.c`, which is part of both
//! startup objects, and the AArch64 `start.S` do not. The CLI executables
//! link a startup object, so the release keeps a corresponding source
//! archive and a relink proof for them. The library and the addon must hold
//! only glibc objects whose source grants the exception, so the release
//! keeps no relink proof for them.
//!
//! [`GlibcObjects::problems`] fails when a binary defines an external symbol
//! of a glibc object of its target, unless [`EXCEPTED`] lists that object.
//! The startup objects are never listed, because each one holds code from
//! `csu/init.c`. A unit test checks that the runtime notice of each listed
//! source holds the exception text. `node-addon-check` and the binding dry
//! run apply the check; `release/corresponding-source/README.md` records
//! the objects that each file links.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use super::{LlvmTools, Os, Platform, bazel_files, defined_symbols};

/// The Bazel target with the glibc objects of the target platform.
const OBJECTS_TARGET: &str = "//bazel:glibc_objects";

/// The static part of the C library in the folder of [`OBJECTS_TARGET`].
const NONSHARED: &str = "libc_nonshared.a";

/// The glibc objects whose single source file grants glibc's linking
/// exception: the object, the notice component of the runtime catalog, as
/// an ID prefix, and the source file as the catalog names it.
const EXCEPTED: &[(&str, &str, &str)] = &[
    ("libc_nonshared.a(stat.pic.o)", "glibc-", "io/stat.c"),
    ("libc_nonshared.a(fstat.pic.o)", "glibc-", "io/fstat.c"),
    ("libc_nonshared.a(lstat.pic.o)", "glibc-", "io/lstat.c"),
    ("libc_nonshared.a(stat64.pic.o)", "glibc-", "io/stat64.c"),
    ("libc_nonshared.a(fstat64.pic.o)", "glibc-", "io/fstat64.c"),
    ("libc_nonshared.a(lstat64.pic.o)", "glibc-", "io/lstat64.c"),
    ("libc_nonshared.a(fstatat.pic.o)", "glibc-", "io/fstatat.c"),
    (
        "libc_nonshared.a(fstatat64.pic.o)",
        "glibc-",
        "io/fstatat64.c",
    ),
    ("libc_nonshared.a(mknod.pic.o)", "glibc-", "io/mknod.c"),
    ("libc_nonshared.a(mknodat.pic.o)", "glibc-", "io/mknodat.c"),
    (
        "libc_nonshared.a(stack_chk_fail_local.pic.o)",
        "glibc-",
        "debug/stack_chk_fail_local.c",
    ),
    (
        "libc_nonshared.a(atexit.pic.o)",
        "hermetic-glibc-support-",
        "3rd_party/libc/glibc/stdlib/atexit.c",
    ),
    (
        "libc_nonshared.a(at_quick_exit.pic.o)",
        "hermetic-glibc-support-",
        "3rd_party/libc/glibc/stdlib/at_quick_exit.c",
    ),
    (
        "libc_nonshared.a(pthread_atfork.pic.o)",
        "hermetic-glibc-support-",
        "3rd_party/libc/glibc/nptl/pthread_atfork.c",
    ),
    (
        "libc_nonshared.a(elf-init-2.31.pic.o)",
        "hermetic-glibc-support-",
        "3rd_party/libc/glibc/csu/elf-init-2.31.c",
    ),
];

/// The source of `object` if [`EXCEPTED`] lists it.
fn excepted_source(object: &str) -> Option<&'static str> {
    EXCEPTED
        .iter()
        .find(|(name, _, _)| *name == object)
        .map(|(_, _, source)| *source)
}

/// The glibc objects that the GNU toolchain of one target can link, with
/// the external symbols that each defines, by object name, such as
/// `Scrt1.o` or `libc_nonshared.a(stat64.pic.o)`.
pub(super) struct GlibcObjects(BTreeMap<String, BTreeSet<String>>);

impl GlibcObjects {
    /// Builds [`OBJECTS_TARGET`] with the binding release config of the
    /// GNU Linux `platform` and reads the symbols of its objects.
    pub(super) fn build(
        root: &Path,
        platform: &Platform,
        tools: &LlvmTools,
    ) -> Result<Self, String> {
        if platform.os != Os::Linux || platform.musl {
            return Err(format!("{} links no glibc objects", platform.name));
        }
        let config = format!("release-bindings-{}", platform.config);
        let mut objects = BTreeMap::new();
        for file in bazel_files(root, Some(&config), OBJECTS_TARGET)? {
            if file.is_dir() {
                let archive = file.join(NONSHARED);
                let output = tools.nm(&["--defined-only", "--extern-only"], &archive)?;
                for (member, symbols) in member_symbols(&output) {
                    objects.insert(format!("{NONSHARED}({member})"), symbols);
                }
            } else {
                let name = file
                    .file_name()
                    .and_then(|name| name.to_str())
                    .ok_or_else(|| format!("{} has no file name", file.display()))?;
                let output = tools.nm(&["--defined-only", "--extern-only"], &file)?;
                objects.insert(name.to_owned(), defined_symbols(&output));
            }
        }
        // A change of the toolchain's glibc layout must fail here, not
        // leave objects unchecked.
        for startup in ["Scrt1.o", "crt1.o"] {
            if objects.get(startup).is_none_or(BTreeSet::is_empty) {
                return Err(format!(
                    "{OBJECTS_TARGET} has no {startup} with symbols; review the glibc check"
                ));
            }
        }
        if !objects.keys().any(|name| name.starts_with(NONSHARED)) {
            return Err(format!(
                "{OBJECTS_TARGET} has no {NONSHARED} members; review the glibc check"
            ));
        }
        Ok(Self(objects))
    }

    /// Lists what is wrong with the glibc objects of a binary that defines
    /// `defined`, the names of `llvm-nm --defined-only`.
    ///
    /// The linker turns the hidden symbols of `libc_nonshared.a` into local
    /// symbols, so `defined` must come from the symbol table, not only the
    /// dynamic one. A binary without a symbol table fails, because the
    /// check cannot see its objects.
    pub(super) fn problems(&self, defined: &BTreeSet<String>) -> Vec<String> {
        let mut problems = Vec::new();
        if defined.is_empty() {
            problems.push("has no symbol table, so its glibc objects cannot be checked".into());
        }
        for (object, symbols) in &self.0 {
            let found = symbols
                .iter()
                .filter(|symbol| defined.contains(*symbol))
                .take(5)
                .collect::<Vec<_>>();
            if !found.is_empty() && excepted_source(object).is_none() {
                problems.push(format!(
                    "defines {found:?} of the glibc object {object}, which is not listed as built \
                     from a source with glibc's linking exception (see \
                     release/corresponding-source/README.md)"
                ));
            }
        }
        problems
    }

    /// The glibc objects of a binary that defines `defined`, each with its
    /// source, such as `libc_nonshared.a(stat64.pic.o) from io/stat64.c`.
    pub(super) fn linked(&self, defined: &BTreeSet<String>) -> Vec<String> {
        self.0
            .iter()
            .filter(|(_, symbols)| symbols.iter().any(|symbol| defined.contains(symbol)))
            .map(|(object, _)| match excepted_source(object) {
                Some(source) => format!("{object} from {source}"),
                None => object.clone(),
            })
            .collect()
    }

    /// Checks the glibc objects of the shared library at `binary` and
    /// prints them.
    pub(super) fn check(&self, tools: &LlvmTools, binary: &Path) -> Result<(), String> {
        let defined = defined_symbols(&tools.nm(&["--defined-only"], binary)?);
        let problems = self.problems(&defined);
        if !problems.is_empty() {
            return Err(format!("{}: {}", binary.display(), problems.join("; ")));
        }
        println!("{}: {}", binary.display(), self.summary(&defined));
        Ok(())
    }

    /// One line that names the glibc objects of a binary that passed.
    pub(super) fn summary(&self, defined: &BTreeSet<String>) -> String {
        let linked = self.linked(defined);
        if linked.is_empty() {
            "links no glibc object".to_owned()
        } else {
            format!(
                "links only glibc objects with glibc's linking exception: {}",
                linked.join(", ")
            )
        }
    }
}

/// The symbol names of each member in `llvm-nm --defined-only` output of an
/// archive. llvm-nm starts the symbols of each member with a blank line and
/// `<member>:`, also for a member without symbols.
fn member_symbols(output: &str) -> BTreeMap<String, BTreeSet<String>> {
    let mut members = BTreeMap::<String, BTreeSet<String>>::new();
    let mut current = None;
    let mut after_blank = true;
    for line in output.lines() {
        if after_blank
            && let Some(member) = line.strip_suffix(':')
            && !member.is_empty()
        {
            members.entry(member.to_owned()).or_default();
            current = Some(member.to_owned());
        } else if let (Some(member), Some(name)) = (&current, line.split_whitespace().last())
            && let Some(symbols) = members.get_mut(member)
        {
            symbols.insert(name.to_owned());
        }
        after_blank = line.is_empty();
    }
    members
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    fn names(values: &[&str]) -> BTreeSet<String> {
        values.iter().map(|value| (*value).to_owned()).collect()
    }

    /// The glibc objects of a GNU target, as the hermetic toolchain builds
    /// them, with a member that no table lists.
    fn objects() -> GlibcObjects {
        let mut objects = member_symbols(
            "\nstat64.pic.o:\n0000000000000000 T stat64\n\nfstat64.pic.o:\n0000000000000000 T fstat64\n\nnew.pic.o:\n0000000000000000 T new_wrapper\n",
        )
        .into_iter()
        .map(|(member, symbols)| (format!("{NONSHARED}({member})"), symbols))
        .collect::<BTreeMap<_, _>>();
        let startup = defined_symbols(
            "0000000000000000 R _IO_stdin_used\n0000000000000000 D __data_start\n0000000000000000 T _start\n0000000000000000 W data_start\n",
        );
        objects.insert("Scrt1.o".into(), startup.clone());
        objects.insert("crt1.o".into(), startup);
        GlibcObjects(objects)
    }

    #[test]
    fn archive_listings_name_each_member_and_its_symbols() {
        let members = member_symbols(
            "\nmknod.pic.o:\n0000000000000000 T __mknod\n0000000000000000 T mknod\n\nempty.pic.o:\n",
        );
        assert_eq!(members["mknod.pic.o"], names(&["__mknod", "mknod"]));
        assert!(members["empty.pic.o"].is_empty());
        assert_eq!(members.len(), 2);
    }

    #[test]
    fn excepted_objects_pass_and_are_named_with_their_source() {
        let objects = objects();
        let defined = names(&["stat64", "fstat64", "rustleaks_scan"]);
        assert!(objects.problems(&defined).is_empty());
        assert_eq!(
            objects.linked(&defined),
            [
                "libc_nonshared.a(fstat64.pic.o) from io/fstat64.c",
                "libc_nonshared.a(stat64.pic.o) from io/stat64.c",
            ]
        );
        assert_eq!(
            objects.summary(&names(&["rustleaks_scan"])),
            "links no glibc object"
        );
    }

    #[test]
    fn a_planted_init_c_symbol_fails() {
        // csu/init.c defines _IO_stdin_used, and its notice grants no
        // linking exception, so neither startup object is excepted.
        let problems = objects().problems(&names(&["stat64", "_IO_stdin_used"]));
        assert_eq!(problems.len(), 2, "{problems:?}");
        assert!(problems[0].contains("\"_IO_stdin_used\""));
        assert!(problems[0].contains("glibc object Scrt1.o"));
        assert!(problems[1].contains("glibc object crt1.o"));
    }

    #[test]
    fn unlisted_members_and_missing_symbol_tables_fail() {
        let problems = objects().problems(&names(&["new_wrapper"]));
        assert_eq!(problems.len(), 1, "{problems:?}");
        assert!(problems[0].contains("libc_nonshared.a(new.pic.o)"));
        let problems = objects().problems(&BTreeSet::new());
        assert_eq!(problems.len(), 1, "{problems:?}");
        assert!(problems[0].contains("no symbol table"));
    }

    /// The document of `source` in the one runtime component whose ID
    /// starts with `prefix`.
    fn catalog_document<'a>(catalog: &'a Value, prefix: &str, source: &str) -> &'a Value {
        let components = catalog["components"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|component| component["id"].as_str().unwrap().starts_with(prefix))
            .collect::<Vec<_>>();
        assert_eq!(components.len(), 1, "{prefix}");
        components[0]["documents"]
            .as_array()
            .unwrap()
            .iter()
            .find(|document| document["original_path"] == source)
            .unwrap_or_else(|| panic!("{prefix}* has no notice of {source}"))
    }

    #[test]
    fn every_excepted_source_has_the_exception_in_its_notice() {
        let root = crate::workspace_root().unwrap();
        let catalog: Value = serde_json::from_slice(
            &std::fs::read(root.join("release/notice-inputs/runtime/catalog.json")).unwrap(),
        )
        .unwrap();
        let notice = |prefix: &str, source: &str| {
            let document = catalog_document(&catalog, prefix, source);
            let text = std::fs::read(root.join(document["input_path"].as_str().unwrap())).unwrap();
            (
                document["linking_exception"].as_bool(),
                crate::release_artifact::grants_linking_exception(&text),
            )
        };
        for (object, prefix, source) in EXCEPTED {
            assert_eq!(
                notice(prefix, source),
                (Some(true), true),
                "{object} from {source}"
            );
        }
        // The startup objects hold code from these sources, so no table
        // lists them.
        for source in ["csu/init.c", "sysdeps/aarch64/start.S"] {
            assert_eq!(notice("glibc-", source), (Some(false), false), "{source}");
        }
    }
}
