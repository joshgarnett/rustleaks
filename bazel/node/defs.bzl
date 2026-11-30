"""Node tests and TypeScript builds with the pinned Node and npm archives.

No JavaScript ruleset or package manager is involved. MODULE.bazel pins the
Node archives and npm tarballs, and `//bazel/node` selects the Node
executable for the target platform.

- `node_test` runs `node --test` over test files, once per Node line.
- `ts_compile` runs the pinned TypeScript 6.0.3 compiler in a build action
  and emits CommonJS JavaScript and one declaration file per source file.
- `ts_typecheck_test` type checks a consumer program against declarations
  with TypeScript 5.7.3, 6.0.3 or 7.0.2, and `ts_typecheck_tests` with each
  of them.
- `js_typecheck_test` type checks JavaScript files with the TypeScript
  version that `ts_compile` uses and `javascript.tsconfig.json`.
- `node_binary` runs a script with Node 24 for `bazelisk run`.
- `tool_locations` writes a JSON map from tool names to runfiles paths,
  and `typescript_tools` lists the TypeScript compilers for it.

Test executables are the Node executable itself, started on a small launcher
script that is passed as the first argument. Node runs the same way on every
system, so Windows needs no shell or batch wrapper. The tests need a
runfiles tree, which Windows builds create with `--enable_runfiles`.
"""

load("//bazel:musl_c.bzl", "musl_c_test")

NODE_LINES = ["24", "26"]

# The Node and TypeScript versions are also in MODULE.bazel.
_TYPESCRIPT = {
    "5.7.3": struct(
        compiler = "@npm_typescript_5_7_3//:package",
        entry = "lib/tsc.js",
        native = False,
        target_compatible_with = [],
    ),
    "6.0.3": struct(
        compiler = "@npm_typescript_6_0_3//:package",
        entry = "lib/tsc.js",
        native = False,
        target_compatible_with = [],
    ),
    # TypeScript 7 is a native compiler with one npm package per platform.
    # Type checking does not depend on the platform, so only Linux x86_64
    # runs it. The check starts the compiler of the platform package
    # directly; the typescript 7.0.2 package only holds a script that finds
    # and starts it.
    "7.0.2": struct(
        compiler = "@npm_typescript_linux_x64_7_0_2//:package",
        entry = "lib/tsc",
        native = True,
        target_compatible_with = [
            "@platforms//cpu:x86_64",
            "@platforms//os:linux",
        ],
    ),
}

# The TypeScript versions that ts_typecheck_test takes, oldest first.
TYPESCRIPT_VERSIONS = list(_TYPESCRIPT.keys())

# The TypeScript version that builds the package and checks JavaScript.
_BUILD_TYPESCRIPT = "6.0.3"

_TYPES_NODE = "@npm_types_node_24_19_4//:package"
_UNDICI_TYPES = "@npm_undici_types_7_24_6//:package"
_LAUNCHER_ARGS = ["bazel/node/test_launcher.cjs"]
_TYPECHECK_ARGS = ["bazel/node/typecheck.cjs"]
_INCOMPATIBLE = ["@platforms//:incompatible"]

# Empty unless --//bazel/node:musl_runtime=pinned selects the pinned musl
# runtime libraries of the target platform.
_MUSL_RUNTIME_LIBRARIES = "//bazel/node:musl_runtime_libraries"

def _rlocation(ctx, file):
    """Returns the runfiles path of a file, as $(rlocationpath) would."""
    if file.short_path.startswith("../"):
        return file.short_path[3:]
    return ctx.workspace_name + "/" + file.short_path

def _find(files, suffix, owner):
    matches = [file for file in files if file.short_path.endswith("/" + suffix)]
    if len(matches) != 1:
        fail("{} has {} files ending in /{}, expected one".format(owner, len(matches), suffix))
    return matches[0]

def _node_executable(ctx):
    """Links the target platform's Node executable as the test executable."""
    windows = ctx.attr._windows[platform_common.ConstraintValueInfo]
    suffix = ".exe" if ctx.target_platform_has_constraint(windows) else ""
    executable = ctx.actions.declare_file(ctx.label.name + suffix)
    ctx.actions.symlink(
        output = executable,
        target_file = ctx.file.node,
        is_executable = True,
    )
    return executable

def _merged_runfiles(ctx, files, targets):
    runfiles = ctx.runfiles(files = files)
    for target in targets:
        runfiles = runfiles.merge(target[DefaultInfo].default_runfiles)
    return runfiles

def _library_path(ctx):
    """Returns LD_LIBRARY_PATH entries relative to the test's directory.

    Node needs the musl runtime libraries before it starts, so the entries
    are relative to the working directory, the main repository in the
    runfiles tree. The launcher makes them absolute for child processes.
    """
    directories = {}
    for file in ctx.files.library_dirs:
        directories["../" + _rlocation(ctx, file).rpartition("/")[0]] = True
    return ":".join(directories.keys())

_COMMON_TEST_ATTRS = {
    "data": attr.label_list(allow_files = True),
    "env": attr.string_dict(),
    "library_dirs": attr.label_list(
        allow_files = True,
        doc = "Shared libraries whose directories go on LD_LIBRARY_PATH.",
    ),
    "line": attr.string(mandatory = True, values = NODE_LINES),
    "node": attr.label(allow_single_file = True, mandatory = True),
    "_runfiles_library": attr.label(
        allow_single_file = True,
        default = "//bazel/node:runfiles.cjs",
    ),
    "_windows": attr.label(default = "@platforms//os:windows"),
}

def _node_test_impl(ctx):
    executable = _node_executable(ctx)
    targets = ctx.attr.srcs + ctx.attr.data + ctx.attr.library_dirs
    runfiles = _merged_runfiles(
        ctx,
        [executable, ctx.file._launcher, ctx.file._runfiles_library] + ctx.files.srcs + ctx.files.data + ctx.files.library_dirs,
        targets,
    )
    environment = {
        key: ctx.expand_location(value, targets)
        for key, value in ctx.attr.env.items()
    }
    environment.update({
        "RUSTLEAKS_NODE_LAUNCHER_FILES": json.encode([_rlocation(ctx, file) for file in ctx.files.srcs]),
        "RUSTLEAKS_NODE_LAUNCHER_LINE": ctx.attr.line,
        "RUSTLEAKS_NODE_LAUNCHER_OPTIONS": json.encode(ctx.attr.node_options),
    })
    library_path = _library_path(ctx)
    if library_path:
        environment["LD_LIBRARY_PATH"] = library_path
    return [
        DefaultInfo(executable = executable, runfiles = runfiles),
        RunEnvironmentInfo(environment = environment),
    ]

_node_test = rule(
    implementation = _node_test_impl,
    attrs = dict(_COMMON_TEST_ATTRS, **{
        "node_options": attr.string_list(),
        "srcs": attr.label_list(allow_files = [".cjs", ".js", ".mjs"], mandatory = True),
        "_launcher": attr.label(
            allow_single_file = True,
            default = "//bazel/node:test_launcher.cjs",
        ),
    }),
    test = True,
)

def _musl_gate(musl_c):
    """Returns target_compatible_with for a Node test on each libc.

    A test that loads a shared library built here needs it linked against
    the shared musl libc, so on musl it builds for the musl C platform
    through a `musl_c_test` wrapper, as the Python binding tests do. On musl
    the tests also need the musl runtime libraries; see
    //bazel/node:musl_runtime.
    """
    libc = select({
        "//platforms:musl_c_libc": [],
        "//platforms:musl_any_libc": _INCOMPATIBLE,
        "//conditions:default": [],
    }) if musl_c else []
    return libc + select({
        "//bazel/node:musl_runtime_missing": _INCOMPATIBLE,
        "//conditions:default": [],
    })

def _with_musl_variants(rule_function, name, tests, target_compatible_with, args, kwargs):
    """Declares one test per entry of tests, the musl wrappers and a suite.

    tests maps each test name to its own attributes.
    """
    names = []
    for test_name, attributes in tests.items():
        rule_function(
            name = test_name,
            args = args,
            target_compatible_with = target_compatible_with + _musl_gate(True),
            **dict(kwargs, **attributes)
        )
        musl_c_test(
            name = test_name + "_musl",
            args = args,
            size = kwargs.get("size"),
            tags = kwargs.get("tags"),
            target_compatible_with = ["//platforms:musl"] + target_compatible_with + _musl_gate(False),
            test = ":" + test_name,
            timeout = kwargs.get("timeout"),
        )
        names += [test_name, test_name + "_musl"]
    native.test_suite(
        name = name,
        tags = kwargs.get("tags"),
        tests = [":" + test_name for test_name in names],
    )

def node_test(
        name,
        srcs,
        data = [],
        env = {},
        node_options = [],
        library_dirs = [],
        target_compatible_with = [],
        **kwargs):
    """Runs `node --test` over srcs on each Node line.

    Declares `<name>_node24` and `<name>_node26`, their musl wrappers
    `<name>_node24_musl` and `<name>_node26_musl`, and a test suite `<name>`
    with all four. Wrappers run only on musl, and the plain tests everywhere
    else.

    The launcher checks the Node version, starts the same Node with
    `--preserve-symlinks --preserve-symlinks-main` so that modules resolve
    inside the runfiles tree, and removes its own variables from the
    environment of the tests.

    Args:
      name: Name of the test suite and prefix of the tests.
      srcs: Test files, `.js`, `.cjs` or `.mjs`, in the order to run them.
      data: Runfiles for the tests, such as built JavaScript or an addon.
      env: Environment for the tests. Values expand `$(rlocationpath ...)`
        and `$(rlocationpaths ...)` of srcs, data and library_dirs.
      node_options: Node options before `--test`, such as `--expose-gc`.
      library_dirs: Shared libraries whose directories go on
        LD_LIBRARY_PATH. The pinned musl runtime libraries are added on
        musl; see //bazel/node:musl_runtime.
      target_compatible_with: Added to the libc and musl runtime checks.
      **kwargs: Common test attributes, such as size, tags or timeout.
    """
    _with_musl_variants(
        _node_test,
        name,
        {
            "{}_node{}".format(name, line): {
                "line": line,
                "node": "//bazel/node:node" + line,
            }
            for line in NODE_LINES
        },
        target_compatible_with,
        _LAUNCHER_ARGS,
        dict(
            kwargs,
            data = data,
            env = env,
            library_dirs = library_dirs + [_MUSL_RUNTIME_LIBRARIES],
            node_options = node_options,
            srcs = srcs,
        ),
    )

def _relative_to_execroot(path):
    """Returns the prefix from a directory below the execution root to it."""
    return "../" * len(path.split("/"))

def _ts_outputs(ctx, root):
    """Declares the JavaScript and declaration outputs of each source."""
    outputs = []
    sources = []
    declarations = []
    for source in ctx.files.srcs:
        if source.basename.endswith(".d.ts") or source.basename.endswith(".d.cts"):
            declarations.append(source)
            continue
        if not source.path.startswith(root + "/"):
            fail("{} is not under the root directory {}".format(source.path, root))
        relative = source.path[len(root) + 1:]
        if relative.endswith(".cts"):
            stem, script, declaration = relative[:-len(".cts")], ".cjs", ".d.cts"
        else:
            stem, script, declaration = relative[:-len(".ts")], ".js", ".d.ts"
        for extension in [script, declaration]:
            outputs.append(ctx.actions.declare_file("{}/{}{}".format(ctx.attr.out_dir, stem, extension)))
        sources.append(source)
    return sources, declarations, outputs

def _ts_compile_impl(ctx):
    package = "/".join([part for part in [ctx.label.workspace_root, ctx.label.package] if part])
    root = "/".join([part for part in [package, ctx.attr.root_dir] if part])
    sources, declarations, outputs = _ts_outputs(ctx, root)
    if not sources:
        fail("ts_compile needs at least one .ts or .cts source")
    config = ctx.actions.declare_file(ctx.label.name + ".tsconfig.json")
    up = _relative_to_execroot(config.dirname)
    types_node = _find(ctx.files._types_node, "node/index.d.ts", _TYPES_NODE)
    undici = _find(ctx.files._undici_types, "index.d.ts", _UNDICI_TYPES)
    ctx.actions.write(config, json.encode_indent({
        "compilerOptions": {
            "composite": False,
            "declaration": True,
            "declarationMap": False,
            "emitDeclarationOnly": False,
            "incremental": False,
            "inlineSourceMap": False,
            "newLine": "lf",
            "noEmit": False,
            "outDir": up + ctx.bin_dir.path + "/" + "/".join([part for part in [package, ctx.attr.out_dir] if part]),
            "paths": {"undici-types": [up + undici.path]},
            "preserveSymlinks": True,
            "rootDir": up + root,
            "sourceMap": False,
            "typeRoots": [up + types_node.dirname.rpartition("/")[0]],
            "types": ["node"],
        },
        "extends": up + ctx.file.tsconfig.path,
        "files": [up + file.path for file in sources + declarations],
        "include": [],
    }) + "\n")
    tsc = _find(ctx.files._typescript, "lib/tsc.js", _TYPESCRIPT[_BUILD_TYPESCRIPT].compiler)
    ctx.actions.run(
        executable = ctx.executable._node,
        arguments = [tsc.path, "--project", config.path, "--pretty", "false"],
        inputs = depset(
            [config, ctx.file.tsconfig] + sources + declarations + ctx.files.data,
            transitive = [depset(ctx.files._typescript + ctx.files._types_node + ctx.files._undici_types)],
        ),
        outputs = outputs,
        mnemonic = "TypeScriptCompile",
        progress_message = "Compiling TypeScript %{label}",
    )
    files = depset(outputs)
    return [
        DefaultInfo(files = files, runfiles = ctx.runfiles(transitive_files = files)),
        OutputGroupInfo(
            declarations = depset([file for file in outputs if ".d." in file.basename]),
            javascript = depset([file for file in outputs if ".d." not in file.basename]),
        ),
    ]

ts_compile = rule(
    implementation = _ts_compile_impl,
    doc = """Compiles TypeScript with TypeScript 6.0.3 on Node 24.

The tsconfig sets the language options, such as `module`, `target` and
`strict`. The rule sets the inputs and outputs: the files, `rootDir`,
`outDir`, `declaration`, no maps, LF line ends, and the Node types from
@types/node 24.19.4. Each `.ts` source gives a `.js` and a `.d.ts` file and
each `.cts` source a `.cjs` and a `.d.cts` file, at its path below root_dir
inside out_dir. The JavaScript is not bundled or minified. TypeScript writes
one declaration file per source file: one bundled declaration file needs
`outFile`, which supports only AMD and System modules.

Output groups: `javascript` and `declarations`.
""",
    attrs = {
        "data": attr.label_list(
            allow_files = True,
            doc = "Other inputs the compiler reads, such as a package.json.",
        ),
        "out_dir": attr.string(mandatory = True, doc = "Package-relative output directory."),
        "root_dir": attr.string(doc = "Package-relative directory that holds the sources."),
        "srcs": attr.label_list(allow_files = [".ts", ".cts"], mandatory = True),
        "tsconfig": attr.label(allow_single_file = [".json"], mandatory = True),
        "_node": attr.label(
            cfg = "exec",
            default = "//bazel/node:node24",
            executable = True,
            allow_single_file = True,
        ),
        "_types_node": attr.label(default = _TYPES_NODE),
        "_typescript": attr.label(default = _TYPESCRIPT[_BUILD_TYPESCRIPT].compiler),
        "_undici_types": attr.label(default = _UNDICI_TYPES),
    },
)

def _ts_typecheck_test_impl(ctx):
    executable = _node_executable(ctx)
    entry = _find(ctx.files.compiler, ctx.attr.entry, ctx.attr.compiler.label)
    types_node = _find(ctx.files._types_node, "node/index.d.ts", _TYPES_NODE)
    undici = _find(ctx.files._undici_types, "index.d.ts", _UNDICI_TYPES)
    modules = {}
    for target, module in ctx.attr.modules.items():
        files = [file for file in target[DefaultInfo].files.to_list() if file.basename.endswith(".d.ts") or file.basename.endswith(".d.cts")]
        index = [file for file in files if file.basename in ["index.d.ts", "index.d.cts"]]
        if len(index) == 1:
            modules[module] = _rlocation(ctx, index[0])
        elif len(files) == 1:
            modules[module] = _rlocation(ctx, files[0])
        else:
            fail("{} needs one index.d.ts or a single declaration file".format(target.label))
    targets = [ctx.attr.compiler, ctx.attr._types_node, ctx.attr._undici_types] + ctx.attr.srcs + ctx.attr.data + ctx.attr.modules.keys() + ctx.attr.library_dirs
    files = [executable, ctx.file._typecheck, ctx.file._runfiles_library] + ctx.files.compiler + ctx.files._types_node + ctx.files._undici_types + ctx.files.srcs + ctx.files.data + ctx.files.library_dirs
    if ctx.file.tsconfig:
        targets.append(ctx.attr.tsconfig)
        files.append(ctx.file.tsconfig)
    for target in ctx.attr.modules:
        files += target[DefaultInfo].files.to_list()
    environment = {
        key: ctx.expand_location(value, targets)
        for key, value in ctx.attr.env.items()
    }
    environment.update({
        "RUSTLEAKS_NODE_LAUNCHER_LINE": ctx.attr.line,
        "RUSTLEAKS_TYPECHECK_COMPILER": _rlocation(ctx, entry),
        "RUSTLEAKS_TYPECHECK_FILES": json.encode([_rlocation(ctx, file) for file in ctx.files.srcs]),
        "RUSTLEAKS_TYPECHECK_MODULES": json.encode(modules),
        "RUSTLEAKS_TYPECHECK_NATIVE": "1" if ctx.attr.native else "0",
        "RUSTLEAKS_TYPECHECK_TSCONFIG": _rlocation(ctx, ctx.file.tsconfig) if ctx.file.tsconfig else "",
        "RUSTLEAKS_TYPECHECK_TYPE_ROOT": _rlocation(ctx, types_node).rpartition("/")[0].rpartition("/")[0],
        "RUSTLEAKS_TYPECHECK_UNDICI_TYPES": _rlocation(ctx, undici),
    })
    library_path = _library_path(ctx)
    if library_path:
        environment["LD_LIBRARY_PATH"] = library_path
    return [
        DefaultInfo(executable = executable, runfiles = _merged_runfiles(ctx, files, targets)),
        RunEnvironmentInfo(environment = environment),
    ]

_ts_typecheck_test = rule(
    implementation = _ts_typecheck_test_impl,
    attrs = dict(_COMMON_TEST_ATTRS, **{
        "compiler": attr.label(mandatory = True),
        "entry": attr.string(mandatory = True),
        "modules": attr.label_keyed_string_dict(allow_files = True),
        "native": attr.bool(),
        "srcs": attr.label_list(
            allow_files = [".ts", ".cts", ".mts", ".js", ".cjs", ".mjs"],
            mandatory = True,
        ),
        "tsconfig": attr.label(allow_single_file = [".json"]),
        "_typecheck": attr.label(
            allow_single_file = True,
            default = "//bazel/node:typecheck.cjs",
        ),
        "_types_node": attr.label(default = _TYPES_NODE),
        "_undici_types": attr.label(default = _UNDICI_TYPES),
    }),
    test = True,
)

def ts_typecheck_test(
        name,
        srcs,
        typescript,
        modules = {},
        tsconfig = None,
        data = [],
        env = {},
        library_dirs = [],
        target_compatible_with = [],
        **kwargs):
    """Type checks consumer TypeScript with one TypeScript version.

    Runs the compiler with `noEmit` over srcs, with @types/node 24.19.4 and
    each entry of modules resolvable by its module name. The test runs on
    Node 24, since type checking does not depend on the Node line. It
    declares `<name>_check`, its musl wrapper `<name>_check_musl` and a test
    suite `<name>`.

    Args:
      name: Name of the test suite and prefix of the tests.
      srcs: Consumer `.ts`, `.cts` or `.mts` files, or, for
        js_typecheck_test, JavaScript files.
      typescript: One of TYPESCRIPT_VERSIONS. 7.0.2 runs only on Linux
        x86_64.
      modules: Maps a target with one `index.d.ts`, or with one declaration
        file, to the module name that consumers import, such as
        `{":package_ts": "rustleaks"}`.
      tsconfig: Optional tsconfig that the generated one extends. Without
        it the check uses strict mode, `module` `nodenext` and `target`
        `es2022`.
      data: Other runfiles.
      env: Environment, as for node_test.
      library_dirs: As for node_test.
      target_compatible_with: Added to the version and musl checks.
      **kwargs: Common test attributes, such as size, tags or timeout.
    """
    if typescript not in _TYPESCRIPT:
        fail("typescript must be one of {}".format(", ".join(_TYPESCRIPT.keys())))
    version = _TYPESCRIPT[typescript]
    _with_musl_variants(
        _ts_typecheck_test,
        name,
        {name + "_check": {}},
        target_compatible_with + version.target_compatible_with,
        _TYPECHECK_ARGS,
        dict(
            kwargs,
            compiler = version.compiler,
            data = data,
            entry = version.entry,
            env = env,
            library_dirs = library_dirs + [_MUSL_RUNTIME_LIBRARIES],
            line = NODE_LINES[0],
            modules = modules,
            native = version.native,
            node = "//bazel/node:node" + NODE_LINES[0],
            srcs = srcs,
            tsconfig = tsconfig,
        ),
    )

def js_typecheck_test(name, srcs, **kwargs):
    """Type checks JavaScript files.

    A ts_typecheck_test with the TypeScript version that ts_compile uses and
    `//bazel/node:javascript.tsconfig.json`: strict mode with `allowJs` and
    `checkJs`, where unannotated parameters and caught values are `any`.

    Args:
      name: As for ts_typecheck_test.
      srcs: `.js`, `.cjs` and `.mjs` files.
      **kwargs: Attributes of ts_typecheck_test other than typescript and
        tsconfig, such as modules, data or size.
    """
    ts_typecheck_test(
        name = name,
        srcs = srcs,
        tsconfig = Label("//bazel/node:javascript.tsconfig.json"),
        typescript = _BUILD_TYPESCRIPT,
        **kwargs
    )

def ts_typecheck_tests(name, **kwargs):
    """Declares a ts_typecheck_test for each of TYPESCRIPT_VERSIONS.

    The tests are `<name>_<version>_test`, with the dots of the version as
    underscores, such as `consumer_typescript_5_7_3_test`, and a test suite
    `<name>` holds them.

    Args:
      name: Name of the test suite and prefix of the tests.
      **kwargs: Attributes of ts_typecheck_test other than typescript.
    """
    tests = []
    for version in TYPESCRIPT_VERSIONS:
        test = "{}_{}_test".format(name, version.replace(".", "_"))
        ts_typecheck_test(name = test, typescript = version, **kwargs)
        tests.append(":" + test)
    native.test_suite(
        name = name,
        tags = kwargs.get("tags"),
        tests = tests,
    )

def _node_binary_impl(ctx):
    executable = _node_executable(ctx)
    runfiles = _merged_runfiles(ctx, [executable, ctx.file.main] + ctx.files.data, ctx.attr.data)
    environment = {
        key: ctx.expand_location(value, ctx.attr.data)
        for key, value in ctx.attr.env.items()
    }
    return [
        DefaultInfo(executable = executable, runfiles = runfiles),
        RunEnvironmentInfo(environment = environment),
    ]

_node_binary = rule(
    implementation = _node_binary_impl,
    attrs = {
        "data": attr.label_list(allow_files = True),
        "env": attr.string_dict(),
        "main": attr.label(allow_single_file = [".cjs", ".js", ".mjs"], mandatory = True),
        "node": attr.label(allow_single_file = True, mandatory = True),
        "_windows": attr.label(default = "@platforms//os:windows"),
    },
    executable = True,
)

def node_binary(name, main, data = [], env = {}, **kwargs):
    """Runs a script with the pinned Node 24, for `bazelisk run`.

    The executable is the Node executable, started on main, which is passed
    as the first argument relative to the runfiles tree. Bazel starts it in
    the main repository directory of the runfiles tree, and sets
    BUILD_WORKSPACE_DIRECTORY to the workspace.

    Args:
      name: Name of the target.
      main: The script, a `.js`, `.cjs` or `.mjs` file in this package.
      data: Runfiles for the script.
      env: Environment for the script. Values expand `$(rlocationpath ...)`
        and `$(rlocationpaths ...)` of data.
      **kwargs: Common attributes, such as tags or testonly.
    """
    package = native.package_name()
    _node_binary(
        name = name,
        args = [(package + "/" if package else "") + main] + kwargs.pop("args", []),
        data = data,
        env = env,
        main = main,
        node = "//bazel/node:node" + NODE_LINES[0],
        **kwargs
    )

def typescript_tools(native_setting):
    """Returns the `tools` of a tool_locations target for each TypeScript.

    Each compiler is named `typescript-VERSION`, for every version of
    TYPESCRIPT_VERSIONS. A native compiler, such as TypeScript 7, has one
    package per platform, and only its Linux x86_64 package is pinned, so it
    is listed only where native_setting matches.

    Args:
      native_setting: A config_setting for Linux x86_64.
    """
    portable = {}
    native = {}
    for version, typescript in _TYPESCRIPT.items():
        entries = native if typescript.native else portable
        entries[typescript.compiler] = "typescript-{}={}".format(version, typescript.entry)
    return portable | select({
        native_setting: native,
        "//conditions:default": {},
    })

def _tool_locations_impl(ctx):
    entries = {}
    runfiles = ctx.runfiles()
    for target, spec in ctx.attr.tools.items():
        name, separator, suffix = spec.partition("=")
        if not separator:
            fail("{}: tools values are NAME=SUFFIX, got {}".format(ctx.label, spec))
        matches = [
            file
            for file in target[DefaultInfo].files.to_list()
            if file.short_path.endswith("/" + suffix)
        ]
        if len(matches) != 1:
            fail("{} has {} files ending in /{}, expected one".format(target.label, len(matches), suffix))
        if name in entries:
            fail("{}: tool {} is listed twice".format(ctx.label, name))
        entries[name] = _rlocation(ctx, matches[0])
        runfiles = runfiles.merge(ctx.runfiles(transitive_files = target[DefaultInfo].files))
        runfiles = runfiles.merge(target[DefaultInfo].default_runfiles)
    output = ctx.actions.declare_file(ctx.label.name + ".json")
    ctx.actions.write(output, json.encode_indent(entries, indent = "  ") + "\n")
    return [DefaultInfo(
        files = depset([output]),
        runfiles = runfiles.merge(ctx.runfiles(files = [output])),
    )]

tool_locations = rule(
    implementation = _tool_locations_impl,
    doc = """Writes a JSON file that maps tool names to runfiles paths.

Each key of `tools` is a target, and its value is `NAME=SUFFIX`: the one
file of the target whose path ends in `/SUFFIX` is listed as NAME. The
targets' files are in the runfiles of this target, so a test that has it in
`data` can resolve every path.
""",
    attrs = {
        "tools": attr.label_keyed_string_dict(allow_files = True, mandatory = True),
    },
)
