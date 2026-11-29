# Helpers shared by the `comparison`, `comparison_quality` and
# `comparison_workloads` packages, which `just compare`, `just compare-quality`
# and `just compare-workloads` run.
#
# Standard library only. Bazel runs each package with its pinned CPython in
# isolated mode (`-I`), so Python environment variables and user site
# packages are ignored.
import hashlib
import os
import pathlib
import signal
import subprocess
import sys

# The folder that holds this module and the three packages.
HARNESS_ROOT = pathlib.Path(__file__).absolute().parent

# Schema of a workload manifest, written by compare-quality and
# compare-workloads and read by compare.
WORKLOADS_SCHEMA = 'rustleaks-comparison-workloads-v1'

# Fields every labels row has. Quality labels keep this order; workload labels
# sort their keys and may add fields.
LABEL_FIELDS = ('workload', 'path', 'commit', 'start', 'end', 'line', 'secret_sha256',
                'category', 'label', 'source')


class ComparisonError(Exception):
    """A problem with inputs or the environment. The tool prints the message
    without a traceback and exits with status 1."""


def repository_root():
    """The repository checkout. `bazel run` names it in BUILD_WORKSPACE_DIRECTORY.
    Elsewhere, such as in a Bazel test, it is the folder above `benchmarks/`
    next to this file, which holds the files the tool was given."""
    workspace = os.environ.get('BUILD_WORKSPACE_DIRECTORY')
    return pathlib.Path(workspace) if workspace else HARNESS_ROOT.parents[2]


def enter_working_directory():
    """`bazel run` starts a tool in its runfiles folder. Change to the folder
    where the command was typed, so relative paths in arguments work."""
    folder = os.environ.get('BUILD_WORKING_DIRECTORY')
    if folder:
        os.chdir(folder)


def python_path():
    """The real path of the running interpreter, for the `#!` line of a
    generated script. Under Bazel, `sys.executable` is a long runfiles path,
    and Linux limits a `#!` line to 255 bytes."""
    return os.path.realpath(sys.executable)


def files_sha256(names):
    """SHA-256 over the name and bytes of each harness file, in the given order.
    Names are relative to the harness folder, with forward slashes."""
    digest = hashlib.sha256()
    for name in names:
        digest.update(name.encode('utf-8') + b'\0')
        digest.update((HARNESS_ROOT / name).read_bytes() + b'\0')
    return digest.hexdigest()


def package_sha256(package):
    """SHA-256 of this module and every module of one package: the identity of
    the code that a tool runs."""
    modules = sorted(path.name for path in (HARNESS_ROOT / package).glob('*.py'))
    return files_sha256(['comparison_support.py'] + ['%s/%s' % (package, name) for name in modules])


def sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()


def sha256_file(path):
    digest = hashlib.sha256()
    with open(path, 'rb') as handle:
        for block in iter(lambda: handle.read(1 << 20), b''):
            digest.update(block)
    return digest.hexdigest()


def line_of(data, offset):
    """One-based line of a byte offset in a label's `line` field.

    Only `\\n` ends a line, so `\\r\\n` counts once and a lone `\\r` does not
    count. The scanners and the scorer count lines the same way."""
    return data.count(b'\n', 0, offset) + 1


def stop_process_group(process, wait):
    """Kill a process started with `start_new_session=True` and everything it
    started, then collect it. Pipes that a process outside the group still
    holds are closed after `wait` seconds."""
    try:
        os.killpg(process.pid, signal.SIGKILL)
    except OSError:
        process.kill()
    try:
        process.communicate(timeout=wait)
    except (subprocess.TimeoutExpired, ValueError):
        for pipe in (process.stdout, process.stderr):
            if pipe is not None:
                pipe.close()
        try:
            process.wait(timeout=wait)
        except subprocess.TimeoutExpired:
            pass


def is_inside(path, root):
    """Whether `path` names `root` or a folder or file below it. File
    identities are compared, not path text, so a link or a differently cased
    path to `root` on a case-insensitive file system also counts."""
    real = pathlib.Path(os.path.realpath(str(path)))
    return any(candidate.exists() and os.path.samefile(str(candidate), str(root))
               for candidate in [real] + list(real.parents))


def clean_git_environment(home, path):
    """A Git environment without user or system configuration, attributes,
    prompts or optional locks. Nothing from the caller's environment is
    copied."""
    return {'HOME': str(home), 'XDG_CONFIG_HOME': str(home), 'PATH': path,
            'LANG': 'C', 'LC_ALL': 'C', 'TZ': 'UTC',
            'GIT_CONFIG_NOSYSTEM': '1', 'GIT_CONFIG_GLOBAL': os.devnull,
            'GIT_ATTR_NOSYSTEM': '1', 'GIT_TERMINAL_PROMPT': '0',
            'GIT_OPTIONAL_LOCKS': '0', 'GIT_CONFIG_COUNT': '0'}
