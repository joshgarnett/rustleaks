# GNU corresponding source and relinking

This page is for people who rebuild or relink the GNU Linux executables,
the GNU Linux library of the Python package or the GNU Linux addon of the
Node.js package. The last section, Maintainer generation and proof, is for
Rustleaks maintainers.

The `rustleaks-VERSION-corresponding-source.tar.gz` release asset is the
source archive for these files of the same version:

- the two GNU Linux executables;
- `librustleaks_ffi.so` in the two `manylinux_2_28` wheels; and
- `rustleaks.node` in the two GNU Linux npm platform packages,
  `@rustleaks/binding-linux-x64-gnu` and
  `@rustleaks/binding-linux-arm64-gnu`.

It holds the application source, and the glibc source and build inputs that
they use.

The signed native archive records the SHA-256 digest of the source archive
in `corresponding_source` in `licenses/index.json`. Before you extract the
source archive, verify the GitHub attestation of the native archive and
check that digest. The release also keeps the relink proof for each GNU
target. The proof covers the executables only. The executables link glibc
startup code from `csu/init.c`, and on AArch64 from
`sysdeps/aarch64/start.S`, whose license notices have no linking
exception. The Python library and the Node.js addon link no glibc startup
code. Every glibc object in them is built from a source file whose notice
grants glibc's linking exception. The exception permits linking the
compiled file with other programs and distributing those programs without
any restriction that comes from the use of the file. So the release keeps
no relink proof for them. [glibc objects in the Python library and the
Node.js addon](#glibc-objects-in-the-python-library-and-the-nodejs-addon)
lists the objects, and the binding release checks fail when a glibc object
without the exception appears.

## Contents and provenance

`application.tar` is `git archive --format=tar` of the exact release
candidate. It holds the CLI, the source adapters, the rest of the workspace
source, licenses, the Cargo and Bazel lockfiles and the build definitions,
with Git file modes and symbolic links. The published core crate does not
contain this application source.

`inputs/` holds the upstream archives below, unchanged. They keep their
license files, copyright notices, file modes and symbolic links.
`manifest.json` lists the original URL and the digest of each one.

| Material | Identity and use |
| --- | --- |
| glibc source | 2.28, commit `92d25389c255b0da9b56bc05694f0702cd22921a`, including startup and nonshared support source and `COPYING.LIB` |
| Hermetic LLVM Bazel module | 0.8.28, complete module source with glibc build definitions, helper rules, compiler defines, copied support source and notices |
| Generated glibc headers | Exact x86_64 and AArch64 GNU 2.28 header archives selected by the module's header index |

The `MODULE.bazel` of the LLVM module archive says `version = "0.0.0"`.
Bazel replaces that file with the Bazel Central Registry's `MODULE.bazel` of
the module, which says `version = "0.8.28"` and is otherwise the same. The
application's `MODULE.bazel.lock` records the SHA-256 digest of the
registry file, and `manifest.json` records it too. The steps below make the
same change.

The glibc patches are part of the supplied LLVM module. Apply them in order,
with one leading path component stripped:

1. `0001-Add-empty-config.h.patch` supplies the empty `include/config.h`.
2. `0002-Add-abi-tag.h.patch` supplies the Linux ABI tag header.
3. `0003-Adding-libc-modules.h.patch` supplies the module definitions header.

The module's `3rd_party/libc/glibc/glibc.BUILD.bazel` sets the compiler
defines that a `config.h` from `configure` would set. It also selects copied
support source, such as `csu/abi-note-2.31.S`. The whole module is included,
because the glibc build needs its helper definitions, runtime rules and
source notices. The glibc source archive alone does not have them.

`crates/xtask/src/release_artifact/corresponding_source.rs` generates
`manifest.json`. The manifest names the candidate, the original inputs, the
selected build files, the patches in order, and the SHA-256 digest and mode
of every member of the source archive except itself. The signed native
archive records the digest of the whole source archive, so the manifest
does not need to contain its own digest.

## Reconstruct and substitute glibc startup source

Use a native Linux x86_64 or AArch64 host with the tools named in the
application's `.bazelversion`, `rust-toolchain.toml` and the setup steps in
its `CONTRIBUTING.md`.
These steps change no toolchain or dependency version. Bazel downloads the
other dependencies and build tools from the supplied lockfiles. This archive
is not an offline copy of every dependency or operating system component.

The example below assumes that you extracted the verified source archive to
`/tmp/rustleaks-corresponding-source` and that `/tmp/rustleaks-relink` does
not exist yet. These commands extract the application and library sources,
set the registry version in the module file, check that file against
`llvm.registryModuleFile.sha256` in `manifest.json`, and apply the glibc
patches:

```sh
mkdir -p /tmp/rustleaks-relink/application
tar -xf /tmp/rustleaks-corresponding-source/application.tar -C /tmp/rustleaks-relink/application
tar -xzf /tmp/rustleaks-corresponding-source/inputs/92d25389c255b0da9b56bc05694f0702cd22921a.tar.gz -C /tmp/rustleaks-relink
tar -xzf /tmp/rustleaks-corresponding-source/inputs/hermetic-llvm-v0.8.28.tar.gz -C /tmp/rustleaks-relink
sed -i 's/^    version = "0.0.0",$/    version = "0.8.28",/' /tmp/rustleaks-relink/hermetic-llvm-0.8.28/MODULE.bazel
echo "7fb2b5d9948e852c00804f8eb4d062694749d9fc240937287e011ebbbe242702  /tmp/rustleaks-relink/hermetic-llvm-0.8.28/MODULE.bazel" | sha256sum -c -
git -C /tmp/rustleaks-relink/glibc-92d25389c255b0da9b56bc05694f0702cd22921a apply --no-index -p1 /tmp/rustleaks-relink/hermetic-llvm-0.8.28/3rd_party/libc/glibc/0001-Add-empty-config.h.patch /tmp/rustleaks-relink/hermetic-llvm-0.8.28/3rd_party/libc/glibc/0002-Add-abi-tag.h.patch /tmp/rustleaks-relink/hermetic-llvm-0.8.28/3rd_party/libc/glibc/0003-Adding-libc-modules.h.patch
cp /tmp/rustleaks-relink/hermetic-llvm-0.8.28/3rd_party/libc/glibc/glibc.BUILD.bazel /tmp/rustleaks-relink/glibc-92d25389c255b0da9b56bc05694f0702cd22921a/BUILD.bazel
touch /tmp/rustleaks-relink/glibc-92d25389c255b0da9b56bc05694f0702cd22921a/REPO.bazel
```

For x86_64, edit
`/tmp/rustleaks-relink/glibc-92d25389c255b0da9b56bc05694f0702cd22921a/sysdeps/x86_64/start.S`.
For example, insert sixteen `nop` instruction lines right after
`ENTRY (_start)`. This change does not affect the ABI, and the release proof
uses it. Keep the copyright header and the other startup instructions.

Build and relink with the supplied module and the changed library source:

```sh
cd /tmp/rustleaks-relink/application
bazelisk --output_user_root=/tmp/rustleaks-relink/bazel build --config=release-linux-x86_64-gnu --host_platform=//platforms:linux_x86_64_gnu --distdir=/tmp/rustleaks-corresponding-source/inputs --override_repository=llvm+=/tmp/rustleaks-relink/hermetic-llvm-0.8.28 --override_repository=llvm++glibc+glibc_2.28=/tmp/rustleaks-relink/glibc-92d25389c255b0da9b56bc05694f0702cd22921a //crates/rustleaks-cli:rustleaks
/tmp/rustleaks-relink/application/bazel-bin/crates/rustleaks-cli/rustleaks --help
/tmp/rustleaks-relink/application/bazel-bin/crates/rustleaks-cli/rustleaks --version
```

For AArch64, edit `sysdeps/aarch64/start.S` directly after `_start:` and use
the native AArch64 build command:

```sh
cd /tmp/rustleaks-relink/application
bazelisk --output_user_root=/tmp/rustleaks-relink/bazel build --config=release-linux-aarch64-gnu --host_platform=//platforms:linux_aarch64_gnu --distdir=/tmp/rustleaks-corresponding-source/inputs --override_repository=llvm+=/tmp/rustleaks-relink/hermetic-llvm-0.8.28 --override_repository=llvm++glibc+glibc_2.28=/tmp/rustleaks-relink/glibc-92d25389c255b0da9b56bc05694f0702cd22921a //crates/rustleaks-cli:rustleaks
/tmp/rustleaks-relink/application/bazel-bin/crates/rustleaks-cli/rustleaks --help
/tmp/rustleaks-relink/application/bazel-bin/crates/rustleaks-cli/rustleaks --version
```

The repository overrides replace the startup and nonshared compile inputs.
The generated headers and linker rules stay the same. The application is
rebuilt from source, so no separate application object files are needed.
You can make other ABI-compatible changes to the supplied glibc source or the
module's support source with the same overrides.

## glibc objects in the Python library and the Node.js addon

The hermetic GNU toolchain can link these glibc objects into a binary: the
startup objects `Scrt1.o` and `crt1.o`, built from `csu/init.c`, the
architecture's `start.S` and the module's `csu/abi-note-2.31.S`, and the
members of `libc_nonshared.a`, each built from one source file. Only the
startup objects hold code from a source without the linking exception.

The linker maps of the binding release builds of both architectures list
the input sections of each library. In them, the Python library and the
Node.js addon each hold two glibc objects, and no glibc startup object.
Their other static inputs are the Rust code, Rust's compiler-builtins, the
LLVM unwinder and `crtbeginS.o` of the LLVM compiler runtime. The notices
are in the runtime catalog, `release/notice-inputs/runtime/catalog.json`,
where each glibc document records `linking_exception`. The signed native
archive of a GNU target carries the same records in `licenses/index.json`.

`librustleaks_ffi.so` in the `manylinux_2_28` wheels, on x86_64 and
AArch64:

| Object | Source file | Linking exception |
| --- | --- | --- |
| `libc_nonshared.a(stat64.pic.o)` | glibc `io/stat64.c` | Yes |
| `libc_nonshared.a(fstat64.pic.o)` | glibc `io/fstat64.c` | Yes |

`rustleaks.node` in `@rustleaks/binding-linux-x64-gnu` and
`@rustleaks/binding-linux-arm64-gnu`:

| Object | Source file | Linking exception |
| --- | --- | --- |
| `libc_nonshared.a(stat64.pic.o)` | glibc `io/stat64.c` | Yes |
| `libc_nonshared.a(fstat64.pic.o)` | glibc `io/fstat64.c` | Yes |

`cargo xtask bindings node-addon-check` and the wheel check of
`cargo xtask bindings dry-run` enforce this on the GNU Linux lanes. They
build `//bazel:glibc_objects` with the lane's binding release config and
read the symbols of each glibc object and of the library with the pinned
`llvm-nm`. A check fails when the library defines a symbol of a glibc
object that `crates/xtask/src/bindings/glibc.rs` does not list as built
from a source with the exception. The startup objects are never listed.
Each listed source must have the exception text in its notice, which a
unit test checks. A check also fails when the library links other glibc
objects than its table above, even ones with the exception, so that a new
object is reviewed and recorded before it ships. The file records the same
objects as the tables, and a unit test compares the two.

The target holds the two toolchain folders that the linker takes these
objects from: the startup object folder and the glibc library search
folder. A check fails when either folder holds a static archive or a
relocatable object that it does not read or know. The startup object
folder may also hold `crti.o` and `crtn.o`, which the LLVM module builds
from an empty source and which must define no symbol, and the
`crtbegin*.o` and `crtend*.o` objects of LLVM compiler-rt. The stub shared
libraries and the linker scripts of the search folder are not linked
statically. A check also fails when the library has no symbol table
(`.symtab`), as after stripping, because the hidden glibc symbols stay only
there as local symbols.

## Relink the Python package library

The `manylinux_2_28` wheels hold `rustleaks/_native/librustleaks_ffi.so`,
built from the same candidate with the same GNU link configuration. It
links the glibc objects in its table above, which have the linking
exception, so the release keeps no relink proof for it. These steps relink
it with a changed glibc source. Prepare the sources as above. Then, for
example, insert this line in `io/stat64.c` of the glibc source, right
before `return __xstat64 (_STAT_VER, file, buf);`:

```c
  __asm__ volatile (".rept 16\n\tnop\n\t.endr");
```

Build the library with the binding configuration and the same overrides,
on a native host of the wheel's architecture:

```sh
cd /tmp/rustleaks-relink/application
bazelisk --output_user_root=/tmp/rustleaks-relink/bazel build --config=release-bindings-linux-x86_64-gnu --host_platform=//platforms:linux_x86_64_gnu --distdir=/tmp/rustleaks-corresponding-source/inputs --override_repository=llvm+=/tmp/rustleaks-relink/hermetic-llvm-0.8.28 --override_repository=llvm++glibc+glibc_2.28=/tmp/rustleaks-relink/glibc-92d25389c255b0da9b56bc05694f0702cd22921a //crates/rustleaks-ffi:rustleaks_ffi_shared
```

For AArch64, use `release-bindings-linux-aarch64-gnu` and
`//platforms:linux_aarch64_gnu`. Replace
`rustleaks/_native/librustleaks_ffi.so` in the installed package with
`bazel-bin/crates/rustleaks-ffi/librustleaks_ffi.so`. Without a source
change, the build gives the library of the wheel.

## Relink the Node.js addon

The GNU Linux npm platform packages hold `rustleaks.node`, built from the
same candidate with the same GNU link configuration. It links the glibc
objects in its table above, which have the linking exception, so the
release keeps no relink proof for it. These steps relink it with a changed
glibc source. Prepare the sources and change `io/stat64.c` as for the
Python library.
Then build the addon with the binding configuration and the same overrides,
on a native host of the package's architecture:

```sh
cd /tmp/rustleaks-relink/application
bazelisk --output_user_root=/tmp/rustleaks-relink/bazel build --config=release-bindings-linux-x86_64-gnu --host_platform=//platforms:linux_x86_64_gnu --distdir=/tmp/rustleaks-corresponding-source/inputs --override_repository=llvm+=/tmp/rustleaks-relink/hermetic-llvm-0.8.28 --override_repository=llvm++glibc+glibc_2.28=/tmp/rustleaks-relink/glibc-92d25389c255b0da9b56bc05694f0702cd22921a //release/node:addon
```

For AArch64, use `release-bindings-linux-aarch64-gnu` and
`//platforms:linux_aarch64_gnu`. Replace
`node_modules/@rustleaks/binding-linux-x64-gnu/rustleaks.node`, or
`binding-linux-arm64-gnu` on AArch64, with
`bazel-bin/crates/rustleaks-ffi/rustleaks_node.node`.

## Go modules

The Go modules for GNU Linux hold `native/librustleaks_ffi.a`, a static
archive. It holds no glibc object code: the Go program's own link adds the
C library of the system that builds it, so no relink step applies.

## Maintainer generation and proof

`cargo xtask release-artifact fetch-source REPOSITORY_CACHE` downloads the
four fixed inputs and checks their SHA-256 digests. They are the materials in
the table above, with the generated headers as two archives, one for x86_64
and one for AArch64.
`prepare-source REPOSITORY_CACHE COMMIT OUTPUT` reads only those cached
inputs and the Git blobs of the candidate. It fails when an input is missing
or changed, and it never downloads. Both GNU native jobs build the same
archive bytes, each in its own folder.

`cargo xtask release-artifact relink-source ARCHIVE COMMIT TARGET WORK PROOF`
needs a native GNU Linux host for the target and a new work folder. It
checks the archive against the candidate before it extracts it. Then it runs
the steps above twice: once unchanged, and once with sixteen `nop`
instructions at the glibc startup entry. It checks that the ELF entry of the
changed executable holds those instruction bytes, that the entry of the
unchanged executable does not, and that `--help` and `--version` work for
both. Release preparation also requires the SHA-256 of the unchanged
executable to equal the native release binary.

The proof holds the candidate, the target, the source archive digest, the
original and changed startup digests, the binary digests, the instruction
marker and the `--help` and `--version` results. It holds no local paths or
timestamps. The release keeps the proof and records it in the signed native
archive. Building the source archive alone does not show that the proof
passed.

To list the glibc objects of the Python library again, build it with a
linker map, on a Linux or macOS host. Both binding libraries are built from
`crates/rustleaks-ffi/src/lib.rs`, so build one of them per command, and
use `//release/node:addon` for the Node.js addon:

```sh
bazelisk build --config=release-bindings-linux-x86_64-gnu --strategy=Rustc=local '--@rules_rust//rust/settings:per_crate_rustc_flag=crates/rustleaks-ffi/src/lib.rs@-Clink-arg=-Wl,-Map=/tmp/rustleaks-ffi.map' //crates/rustleaks-ffi:rustleaks_ffi_shared
grep -E 'libc_nonshared|crt1|Scrt1' /tmp/rustleaks-ffi.map
```

The map is written outside the Bazel sandbox, so the command runs the
Rust actions locally. The map does not change the library: the result is
byte-identical to the build without it.
