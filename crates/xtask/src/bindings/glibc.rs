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
//! `csu/init.c`. It also fails when the glibc objects of the binary differ
//! from the ones that [`Artifact::recorded`] names, so a new object, even
//! one with the exception, is reviewed and recorded before it ships. A
//! binary without its local symbol table fails, because the hidden glibc
//! symbols stay only there. [`GlibcObjects::build`] reads the two toolchain
//! folders that the objects come from, and fails when either holds a static
//! archive or object that the check does not read or know. Unit tests check
//! that the runtime notice of each listed source holds the exception text,
//! and that the tables of `release/corresponding-source/README.md` list the
//! recorded objects. `node-addon-check` and the binding dry run apply the
//! check.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Read as _;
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

/// The `stat64` and `fstat64` wrappers of `libc_nonshared.a`.
const STAT_WRAPPERS: &[&str] = &[
    "libc_nonshared.a(fstat64.pic.o)",
    "libc_nonshared.a(stat64.pic.o)",
];

/// A binding file that links glibc objects on GNU Linux.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Artifact {
    /// `librustleaks_ffi.so` in the `manylinux_2_28` wheels.
    WheelLibrary,
    /// `rustleaks.node` in the GNU Linux npm platform packages.
    NodeAddon,
}

impl Artifact {
    #[cfg(test)]
    const ALL: [Self; 2] = [Self::WheelLibrary, Self::NodeAddon];

    /// The file name, which starts the line above its table in
    /// `release/corresponding-source/README.md`.
    fn file(self) -> &'static str {
        match self {
            Self::WheelLibrary => "librustleaks_ffi.so",
            Self::NodeAddon => "rustleaks.node",
        }
    }

    /// The glibc objects that the file links, on `x86_64` and on AArch64.
    /// This is the record: the tables of
    /// `release/corresponding-source/README.md` must list the same objects,
    /// which a unit test checks, and the check fails when a file links
    /// other objects.
    fn recorded(self) -> &'static [&'static str] {
        match self {
            Self::WheelLibrary | Self::NodeAddon => STAT_WRAPPERS,
        }
    }
}

/// The two toolchain folders of [`OBJECTS_TARGET`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Folder {
    /// The startup object folder that the linker takes `crt*.o` from.
    Startup,
    /// The glibc library search folder, with `libc_nonshared.a`, the stub
    /// shared libraries and the linker scripts that name them.
    Search,
}

/// The glibc startup objects of the startup object folder. The check reads
/// their symbols.
const GLIBC_STARTUP: &[&str] = &["Scrt1.o", "crt1.o"];

/// The objects of the startup object folder that the LLVM module builds
/// from an empty source. They must define no symbol.
const EMPTY_STARTUP: &[&str] = &["crti.o", "crtn.o"];

/// The objects of the startup object folder from LLVM compiler-rt, whose
/// notice the binding libraries list.
const COMPILER_RT_STARTUP: &[&str] = &[
    "crtbegin.o",
    "crtbeginS.o",
    "crtbeginT.o",
    "crtend.o",
    "crtendS.o",
];

/// Lists the static archives and relocatable objects of a toolchain folder
/// that the check neither reads nor knows to hold no glibc code. The linker
/// can link such a file statically, so a new one, for example after an
/// update of the `llvm` module, must fail until the check covers it.
fn unchecked_files(folder: Folder, statics: &BTreeSet<String>) -> Vec<String> {
    let known = match folder {
        Folder::Search => vec![NONSHARED],
        Folder::Startup => GLIBC_STARTUP
            .iter()
            .chain(EMPTY_STARTUP)
            .chain(COMPILER_RT_STARTUP)
            .copied()
            .collect(),
    };
    statics
        .iter()
        .filter(|name| !known.contains(&name.as_str()))
        .map(|name| {
            format!(
                "holds the static file {name}, which the glibc check does not read; review it \
                 and extend crates/xtask/src/bindings/glibc.rs"
            )
        })
        .collect()
}

/// Whether a file starts like a static archive or an ELF relocatable
/// object, the files that a linker links statically. Shared libraries and
/// linker scripts are not.
fn is_static(head: &[u8]) -> bool {
    if head.starts_with(b"!<arch>\n") || head.starts_with(b"!<thin>\n") {
        return true;
    }
    // e_type is at offset 16, in the byte order that EI_DATA names.
    match head {
        [
            0x7f,
            b'E',
            b'L',
            b'F',
            _,
            data,
            _,
            _,
            _,
            _,
            _,
            _,
            _,
            _,
            _,
            _,
            low,
            high,
            ..,
        ] => {
            let kind = if *data == 2 {
                u16::from_be_bytes([*low, *high])
            } else {
                u16::from_le_bytes([*low, *high])
            };
            kind == 1
        }
        _ => false,
    }
}

/// The names of the static archives and relocatable objects in `folder`.
fn static_files(folder: &Path) -> Result<BTreeSet<String>, String> {
    let mut statics = BTreeSet::new();
    let entries = fs::read_dir(folder)
        .map_err(|error| format!("cannot read the folder {}: {error}", folder.display()))?;
    for entry in entries {
        let path = entry
            .map_err(|error| format!("cannot read {}: {error}", folder.display()))?
            .path();
        let mut head = Vec::new();
        fs::File::open(&path)
            .and_then(|file| file.take(18).read_to_end(&mut head))
            .map_err(|error| format!("cannot read {}: {error}", path.display()))?;
        if is_static(&head) {
            let name = path
                .file_name()
                .and_then(|name| name.to_str())
                .ok_or_else(|| format!("{} has no file name", path.display()))?;
            statics.insert(name.to_owned());
        }
    }
    Ok(statics)
}

/// Whether `llvm-readobj --section-headers` output lists a `.symtab`
/// section. It holds the local symbols, which stripping removes.
fn lists_symbol_table(output: &str) -> bool {
    output.lines().any(|line| {
        line.trim()
            .strip_prefix("Name: .symtab")
            .is_some_and(|rest| rest.is_empty() || rest.starts_with(' '))
    })
}

/// Whether the ELF file at `binary` has a symbol table (`.symtab`). The
/// glibc check needs it, because the hidden symbols of `libc_nonshared.a`
/// stay only as local symbols there, not in the dynamic symbol table.
pub(super) fn has_symbol_table(tools: &LlvmTools, binary: &Path) -> Result<bool, String> {
    Ok(lists_symbol_table(
        &tools.readobj(&["--section-headers"], binary)?,
    ))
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
        let symbols = |file: &Path| tools.nm(&["--defined-only", "--extern-only"], file);
        let mut objects = BTreeMap::new();
        let mut folders = BTreeSet::new();
        for folder in bazel_files(root, Some(&config), OBJECTS_TARGET)? {
            let statics = static_files(&folder)?;
            let kind = if statics.contains(NONSHARED) {
                Folder::Search
            } else if statics.contains("Scrt1.o") {
                Folder::Startup
            } else {
                return Err(format!(
                    "{OBJECTS_TARGET} gave {}, which is neither the glibc library search folder \
                     nor the startup object folder; review the glibc check",
                    folder.display()
                ));
            };
            if !folders.insert(kind) {
                return Err(format!("{OBJECTS_TARGET} gave two {kind:?} folders"));
            }
            let problems = unchecked_files(kind, &statics);
            if !problems.is_empty() {
                return Err(format!("{}: {}", folder.display(), problems.join("; ")));
            }
            match kind {
                Folder::Search => {
                    let output = symbols(&folder.join(NONSHARED))?;
                    for (member, symbols) in member_symbols(&output) {
                        objects.insert(format!("{NONSHARED}({member})"), symbols);
                    }
                }
                Folder::Startup => {
                    for name in GLIBC_STARTUP {
                        objects.insert(
                            (*name).to_owned(),
                            defined_symbols(&symbols(&folder.join(name))?),
                        );
                    }
                    for name in EMPTY_STARTUP {
                        if statics.contains(*name)
                            && !symbols(&folder.join(name))?.trim().is_empty()
                        {
                            return Err(format!(
                                "{} defines symbols, so it is no longer the empty object of the \
                                 LLVM module; review the glibc check",
                                folder.join(name).display()
                            ));
                        }
                    }
                }
            }
        }
        // A change of the toolchain's glibc layout must fail here, not
        // leave objects unchecked.
        if folders.len() != 2 {
            return Err(format!(
                "{OBJECTS_TARGET} gave only the {folders:?} folders; review the glibc check"
            ));
        }
        for startup in GLIBC_STARTUP {
            if objects.get(*startup).is_none_or(BTreeSet::is_empty) {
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

    /// Lists what is wrong with the glibc objects of `artifact`, a binary
    /// that defines `defined`, the names of `llvm-nm --defined-only`. It
    /// must link exactly the objects that [`Artifact::recorded`] names, and
    /// no object that [`EXCEPTED`] does not list.
    ///
    /// The linker turns the hidden symbols of `libc_nonshared.a` into local
    /// symbols, so `defined` must come from the symbol table, not only the
    /// dynamic one. A binary without a symbol table (`symbol_table` false),
    /// such as a stripped one, or with an empty one fails, because the
    /// check cannot see its objects, also when the record is empty.
    pub(super) fn problems(
        &self,
        defined: &BTreeSet<String>,
        symbol_table: bool,
        artifact: Artifact,
    ) -> Vec<String> {
        let mut problems = Vec::new();
        if !symbol_table || defined.is_empty() {
            problems.push(
                "has no symbol table (.symtab) with its local symbols, so its glibc objects \
                 cannot be checked"
                    .into(),
            );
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
        let linked = self.linked(defined);
        let recorded = artifact.recorded().iter().copied().collect::<BTreeSet<_>>();
        let file = artifact.file();
        for object in linked.difference(&recorded) {
            // An object without the exception has its problem above.
            if excepted_source(object).is_some() {
                problems.push(format!(
                    "links the glibc object {object}, which is not recorded for {file}. Review \
                     its source and record it in crates/xtask/src/bindings/glibc.rs and \
                     release/corresponding-source/README.md"
                ));
            }
        }
        for object in recorded.difference(&linked) {
            problems.push(format!(
                "does not link the glibc object {object}, which is recorded for {file}. Review \
                 the link and update the record in crates/xtask/src/bindings/glibc.rs and \
                 release/corresponding-source/README.md"
            ));
        }
        problems
    }

    /// The glibc objects of a binary that defines `defined`.
    fn linked(&self, defined: &BTreeSet<String>) -> BTreeSet<&str> {
        self.0
            .iter()
            .filter(|(_, symbols)| symbols.iter().any(|symbol| defined.contains(symbol)))
            .map(|(object, _)| object.as_str())
            .collect()
    }

    /// Checks the glibc objects of `artifact`, the shared library at
    /// `binary`, and prints them.
    pub(super) fn check(
        &self,
        tools: &LlvmTools,
        binary: &Path,
        artifact: Artifact,
    ) -> Result<(), String> {
        let defined = defined_symbols(&tools.nm(&["--defined-only"], binary)?);
        let problems = self.problems(&defined, has_symbol_table(tools, binary)?, artifact);
        if !problems.is_empty() {
            return Err(format!("{}: {}", binary.display(), problems.join("; ")));
        }
        println!("{}: {}", binary.display(), self.summary(&defined));
        Ok(())
    }

    /// One line that names the glibc objects of a binary that passed, each
    /// with its source, such as
    /// `libc_nonshared.a(stat64.pic.o) from io/stat64.c`.
    pub(super) fn summary(&self, defined: &BTreeSet<String>) -> String {
        let linked = self
            .linked(defined)
            .into_iter()
            .map(|object| match excepted_source(object) {
                Some(source) => format!("{object} from {source}"),
                None => object.to_owned(),
            })
            .collect::<Vec<_>>();
        if linked.is_empty() {
            "links no glibc object".to_owned()
        } else {
            format!(
                "links the recorded glibc objects, each with glibc's linking exception: {}",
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
    /// them, with a member that [`EXCEPTED`] does not list.
    fn objects() -> GlibcObjects {
        let mut objects = member_symbols(
            "\nstat64.pic.o:\n0000000000000000 T stat64\n\nfstat64.pic.o:\n0000000000000000 T fstat64\n\natexit.pic.o:\n0000000000000000 T atexit\n\nnew.pic.o:\n0000000000000000 T new_wrapper\n",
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

    /// The names that a binding library defines today: its own symbols and
    /// those of the recorded glibc objects.
    fn library(extra: &[&str]) -> BTreeSet<String> {
        let mut defined = names(&["stat64", "fstat64", "rustleaks_scan"]);
        defined.extend(names(extra));
        defined
    }

    #[test]
    fn recorded_objects_pass_and_are_named_with_their_source() {
        let objects = objects();
        for artifact in Artifact::ALL {
            assert!(objects.problems(&library(&[]), true, artifact).is_empty());
        }
        assert_eq!(
            objects.summary(&library(&[])),
            "links the recorded glibc objects, each with glibc's linking exception: \
             libc_nonshared.a(fstat64.pic.o) from io/fstat64.c, \
             libc_nonshared.a(stat64.pic.o) from io/stat64.c"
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
        let problems = objects().problems(&library(&["_IO_stdin_used"]), true, Artifact::NodeAddon);
        assert_eq!(problems.len(), 2, "{problems:?}");
        assert!(problems[0].contains("\"_IO_stdin_used\""));
        assert!(problems[0].contains("glibc object Scrt1.o"));
        assert!(problems[1].contains("glibc object crt1.o"));
    }

    #[test]
    fn an_unrecorded_member_with_the_exception_fails() {
        // atexit.c grants the exception, but no file records its object.
        let problems = objects().problems(&library(&["atexit"]), true, Artifact::WheelLibrary);
        assert_eq!(problems.len(), 1, "{problems:?}");
        assert!(problems[0].starts_with(
            "links the glibc object libc_nonshared.a(atexit.pic.o), which is not recorded for \
             librustleaks_ffi.so. Review its source and record it"
        ));
        let problems = objects().problems(&names(&["stat64"]), true, Artifact::NodeAddon);
        assert_eq!(problems.len(), 1, "{problems:?}");
        assert!(problems[0].starts_with(
            "does not link the glibc object libc_nonshared.a(fstat64.pic.o), which is recorded \
             for rustleaks.node. Review"
        ));
    }

    #[test]
    fn unlisted_members_and_missing_symbol_tables_fail() {
        let problems = objects().problems(&library(&["new_wrapper"]), true, Artifact::NodeAddon);
        assert_eq!(problems.len(), 1, "{problems:?}");
        assert!(problems[0].contains("libc_nonshared.a(new.pic.o)"));
        let problems = objects().problems(&BTreeSet::new(), true, Artifact::NodeAddon);
        assert_eq!(problems.len(), 3, "{problems:?}");
        assert!(problems[0].contains("no symbol table"));
    }

    #[test]
    fn a_binary_without_its_local_symbol_table_fails() {
        // A stripped library keeps its dynamic symbols, but loses the
        // local ones that the hidden glibc symbols become. Even with every
        // recorded object found, it fails.
        let problems = objects().problems(&library(&[]), false, Artifact::WheelLibrary);
        assert_eq!(problems.len(), 1, "{problems:?}");
        assert!(problems[0].starts_with("has no symbol table (.symtab)"));
        let sections = |names: &[&str]| {
            use std::fmt::Write as _;
            let mut text = String::new();
            for name in names {
                writeln!(
                    text,
                    "  Section {{\n    Name: {name} (1)\n    Type: SHT_PROGBITS\n  }}"
                )
                .unwrap();
            }
            text
        };
        assert!(lists_symbol_table(&sections(&[
            ".dynsym", ".symtab", ".strtab"
        ])));
        assert!(!lists_symbol_table(&sections(&[".dynsym", ".dynstr"])));
        assert!(!lists_symbol_table(&sections(&[
            ".dynsym",
            ".symtab_shndx"
        ])));
    }

    #[test]
    fn unknown_static_files_in_the_toolchain_folders_fail() {
        let known_startup = GLIBC_STARTUP
            .iter()
            .chain(EMPTY_STARTUP)
            .chain(COMPILER_RT_STARTUP)
            .map(|name| (*name).to_owned())
            .collect::<BTreeSet<_>>();
        assert!(unchecked_files(Folder::Startup, &known_startup).is_empty());
        assert!(unchecked_files(Folder::Search, &names(&[NONSHARED])).is_empty());
        let mut startup = known_startup.clone();
        startup.insert("crtfastmath.o".into());
        let problems = unchecked_files(Folder::Startup, &startup);
        assert_eq!(problems.len(), 1, "{problems:?}");
        assert!(problems[0].starts_with("holds the static file crtfastmath.o"));
        let problems = unchecked_files(
            Folder::Search,
            &names(&[NONSHARED, "libpthread_nonshared.a"]),
        );
        assert_eq!(problems.len(), 1, "{problems:?}");
        assert!(problems[0].contains("libpthread_nonshared.a"));
        // A startup object in the search folder is not read there either.
        assert_eq!(
            unchecked_files(Folder::Search, &names(&[NONSHARED, "Scrt1.o"])).len(),
            1
        );

        // Archives and relocatable objects are static files; the stub
        // shared libraries and the linker scripts of the search folder are
        // not.
        let elf = |data: u8, kind: [u8; 2]| {
            let mut head = vec![0x7f, b'E', b'L', b'F', 2, data];
            head.resize(16, 0);
            head.extend(kind);
            head
        };
        let temp = crate::tooling::ScopedTempDir::new("glibc-folder").unwrap();
        let folder = &temp.path;
        for (name, bytes) in [
            (NONSHARED, b"!<arch>\nmember".to_vec()),
            ("libextra.a", b"!<thin>\n".to_vec()),
            ("extra.o", elf(1, [1, 0])),
            ("big-endian.o", elf(2, [0, 1])),
            ("libc.so.6", elf(1, [3, 0])),
            (
                "libc.so",
                b"/* GNU ld script */\nGROUP ( libc.so.6 libc_nonshared.a )\n".to_vec(),
            ),
            ("short", b"\x7fELF".to_vec()),
        ] {
            std::fs::write(folder.join(name), bytes).unwrap();
        }
        assert_eq!(
            static_files(folder).unwrap(),
            names(&[NONSHARED, "big-endian.o", "extra.o", "libextra.a"])
        );
    }

    #[test]
    fn the_readme_tables_list_the_recorded_objects() {
        let root = crate::workspace_root().unwrap();
        let readme =
            std::fs::read_to_string(root.join("release/corresponding-source/README.md")).unwrap();
        // The rows of the table after the line that starts with each file.
        let mut tables = BTreeMap::<&str, Vec<Vec<&str>>>::new();
        let mut current = None;
        for line in readme.lines() {
            if let Some(artifact) = Artifact::ALL
                .iter()
                .find(|artifact| line.starts_with(&format!("`{}` ", artifact.file())))
            {
                current = Some(artifact.file());
                tables.entry(artifact.file()).or_default();
            } else if line.starts_with("## ")
                || (line.is_empty() && current.is_some_and(|file| !tables[file].is_empty()))
            {
                current = None;
            } else if let (Some(file), Some(row)) = (current, line.strip_prefix("| `")) {
                let cells = row.split('|').map(str::trim).collect::<Vec<_>>();
                tables.get_mut(file).unwrap().push(cells);
            }
        }
        for artifact in Artifact::ALL {
            let rows = &tables[artifact.file()];
            let objects = rows
                .iter()
                .map(|cells| cells[0].trim_end_matches('`'))
                .collect::<BTreeSet<_>>();
            assert_eq!(
                objects,
                artifact.recorded().iter().copied().collect(),
                "{}",
                artifact.file()
            );
            assert_eq!(rows.len(), objects.len(), "{}", artifact.file());
            for cells in rows {
                let object = cells[0].trim_end_matches('`');
                let source = excepted_source(object).unwrap();
                assert_eq!(cells[1], format!("glibc `{source}`"), "{object}");
                assert_eq!(cells[2], "Yes", "{object}");
            }
        }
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
