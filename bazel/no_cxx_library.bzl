"""Builds a target without the C++ standard library of the LLVM toolchain.

rules_rust passes the C toolchain's static runtime libraries to every static
library it links, and rustc copies them into the archive. On Linux these are
libc++, libc++abi and the LLVM unwinder. Rust code needs only the unwinder,
so `--@llvm//config:nostdlibxx` leaves the other two out. The setting keeps
the unwinder, compiler-rt and the C library.
"""

def _no_cxx_library_transition_impl(_settings, _attr):
    return {"@llvm//config:nostdlibxx": True}

_no_cxx_library_transition = transition(
    implementation = _no_cxx_library_transition_impl,
    inputs = [],
    outputs = ["@llvm//config:nostdlibxx"],
)

def _no_cxx_library_impl(ctx):
    files = ctx.attr.src[0][DefaultInfo].files
    return [DefaultInfo(files = files)]

no_cxx_library = rule(
    implementation = _no_cxx_library_impl,
    attrs = {
        "src": attr.label(
            cfg = _no_cxx_library_transition,
            mandatory = True,
        ),
        "_allowlist_function_transition": attr.label(
            default = "@bazel_tools//tools/allowlists/function_transition_allowlist",
        ),
    },
)
