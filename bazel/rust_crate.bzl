load("@crates//:defs.bzl", "aliases", "all_crate_deps")
load(
    "@rules_rust//rust:defs.bzl",
    "rust_doc",
    "rust_doc_test",
    "rust_library",
    "rust_test",
)

# The workspace package version from Cargo.toml. Bazel targets of workspace
# crates set it as `CARGO_PKG_VERSION`.
RUSTLEAKS_VERSION = "0.4.0"

# The PEP 440 form of RUSTLEAKS_VERSION, which the Python wheel uses: a
# pre-release such as 0.3.0-alpha.1 is 0.3.0a1.
RUSTLEAKS_PYTHON_VERSION = "0.4.0"

# The Bazel-built Git that tests of Git sources run. Windows tests use the
# host Git, so there the Git is not a runfile.
GIT_TEST_DATA = select({
    "@platforms//os:windows": [],
    "//conditions:default": ["//bazel:git"],
})

# Outside their own package, only the root package names test targets: in
# the //:clippy and //:format lists and in its focused test suites.
_TEST_VISIBILITY = ["//:__pkg__"]

def cargo_env():
    """Returns the Cargo variables that a workspace crate's code reads at compile time."""
    return {
        "CARGO_MANIFEST_DIR": native.package_name(),
        "CARGO_PKG_VERSION": RUSTLEAKS_VERSION,
    }

def git_test_env(variable, env = {}):
    """Returns a test `env` that names the test Git in `variable`, after `env`.

    The value is the runfile path of GIT_TEST_DATA, or `git` on Windows,
    where tests run the host Git.
    """
    return select({
        "@platforms//os:windows": env | {variable: "git"},
        "//conditions:default": env | {variable: "$(rlocationpath //bazel:git)"},
    })

_DOC_TEST_INCOMPATIBLE = select({
    "@platforms//os:windows": ["@platforms//:incompatible"],
    # The rules_rust stable-channel doctest writer (seen in 0.72.0) strips
    # every path separator when musl's LLVM link inputs contribute an empty
    # artifact root. The authoritative GNU gate still runs every doctest.
    "//platforms:musl": ["@platforms//:incompatible"],
    "//conditions:default": [],
})

def rustleaks_build_contract_files():
    """Exports a crate's complete checked-in Cargo/Bazel contract to its audit test."""
    native.filegroup(
        name = "build_contract_files",
        srcs = native.glob(["**"]),
        visibility = ["//visibility:public"],
    )

def rustleaks_library(
        name,
        crate_name,
        edition,
        version = RUSTLEAKS_VERSION,
        crate_features = [],
        deps = [],
        compile_data = [],
        data = [],
        srcs = None,
        unit_test = True,
        unit_test_compile_data = [],
        unit_test_data = [],
        unit_test_tags = [],
        unit_test_parts = {},
        docs = True,
        visibility = ["//visibility:public"]):
    """Defines a first-party library and its Cargo-equivalent unit/doc targets.

    `unit_test_compile_data` and `unit_test_data` reach only the unit test,
    for test inputs that the library itself does not read.

    `unit_test_parts` maps a target suffix to a test name prefix, such as
    `{"rule_files": "rule_files::"}`. Each part gets its own unit test target,
    `<name>_<suffix>_test`, that runs only the tests under that prefix, and
    `<name>_unit_test` skips them. Splitting keeps a large unit test binary
    within one test timeout. A part runs without the `exclusive` tag and
    with the `long` timeout.
    """
    if srcs == None:
        srcs = native.glob(["src/**/*.rs"])

    rustc_env = {
        "CARGO_MANIFEST_DIR": native.package_name(),
        "CARGO_PKG_NAME": crate_name.replace("_", "-"),
        "CARGO_PKG_VERSION": version,
    }

    rust_library(
        name = name,
        aliases = aliases(),
        compile_data = compile_data,
        crate_features = crate_features,
        crate_name = crate_name,
        data = data,
        deps = all_crate_deps(normal = True) + deps,
        edition = edition,
        rustc_env = rustc_env,
        srcs = srcs,
        visibility = visibility,
    )

    if unit_test:
        skipped = []
        for prefix in unit_test_parts.values():
            skipped += ["--skip", prefix]
        rust_test(
            name = name + "_unit_test",
            aliases = aliases(normal = True, normal_dev = True),
            args = skipped,
            compile_data = unit_test_compile_data,
            crate = ":" + name,
            crate_features = crate_features,
            data = data + unit_test_data,
            deps = all_crate_deps(normal = True, normal_dev = True) + deps,
            rustc_env = rustc_env,
            tags = unit_test_tags,
            visibility = _TEST_VISIBILITY,
        )
        for suffix, prefix in unit_test_parts.items():
            rust_test(
                name = name + "_" + suffix + "_test",
                aliases = aliases(normal = True, normal_dev = True),
                args = [prefix],
                compile_data = unit_test_compile_data,
                crate = ":" + name,
                crate_features = crate_features,
                data = data + unit_test_data,
                deps = all_crate_deps(normal = True, normal_dev = True) + deps,
                rustc_env = rustc_env,
                tags = [tag for tag in unit_test_tags if tag != "exclusive"],
                timeout = "long",
                visibility = _TEST_VISIBILITY,
            )

    if docs:
        rust_doc(
            name = name + "_docs",
            crate = ":" + name,
            rustdoc_flags = ["-Dwarnings"],
            visibility = visibility,
        )
        rust_doc_test(
            name = name + "_doc_test",
            crate = ":" + name,
            deps = [
                "//bazel:compiler_rt_builtins",
                "//bazel:llvm_unwind",
            ],
            proc_macro_deps = ["//bazel:doctest_path_mapper"],
            rustdoc_flags = ["-Dwarnings"],
            target_compatible_with = _DOC_TEST_INCOMPATIBLE,
            visibility = _TEST_VISIBILITY,
        )

def rustleaks_integration_test(
        name,
        src,
        deps,
        compile_data = [],
        data = [],
        env = {},
        crate_features = [],
        srcs = []):
    """Defines one Cargo integration-test binary as a Bazel test."""
    rust_test(
        name = name,
        aliases = aliases(normal = True, normal_dev = True),
        compile_data = compile_data,
        crate_features = crate_features,
        crate_name = name,
        crate_root = src,
        data = data,
        deps = all_crate_deps(normal = True, normal_dev = True) + deps,
        edition = "2024",
        env = env,
        rustc_env = cargo_env(),
        srcs = [src] + srcs,
        visibility = _TEST_VISIBILITY,
    )
