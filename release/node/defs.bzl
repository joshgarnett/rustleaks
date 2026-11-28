"""Rules for the npm package checks in release/node."""

def _rlocation(ctx, file):
    """Returns the runfiles path of a file, as $(rlocationpath) would."""
    if file.short_path.startswith("../"):
        return file.short_path[3:]
    return ctx.workspace_name + "/" + file.short_path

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
