//! Maintained documentation checks.
//!
//! The check covers prose style, local Markdown links and their anchors,
//! Rust documentation comments, package descriptions, documented commands,
//! and planning or tracker files that belong outside the repository. It also
//! checks the commands that workflows and the justfile run, and checks that
//! automation does not install or run host Go tooling. Bazel supplies the
//! binding test SDK. Every documentation problem is reported before the check
//! fails. Long sentences are reported as warnings and do not fail the check.
//! I/O errors stop the check early.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::slice;

use crate::tooling::slash_path;

/// Upstream fixture Markdown files that are kept byte for byte.
const VERBATIM_UPSTREAM_FIXTURES: &[&str] = &[
    "testdata/fixtures/upstream/testdata/expected/report/template_markdown.md",
    "testdata/fixtures/upstream/testdata/repos/archives/README.md",
    "testdata/fixtures/upstream/testdata/repos/small/README.md",
    "testdata/fixtures/upstream/testdata/repos/staged/README.md",
];

/// Directory prefixes whose files are not maintained prose.
const UNCHECKED_DOCUMENT_DIRECTORIES: &[&str] = &["release/notice-inputs", "release/licenses"];

/// Marketing phrases that maintained prose must not use.
const BANNED_PHRASES: &[&str] = &[
    "100% safe",
    "blazing fast",
    "best-in-class",
    "production-quality",
    "world-class",
    "ultra-fast",
];

/// Filler and promotional words that maintained prose must not use.
///
/// They are matched as whole words, ignoring case, in Markdown and Rust
/// documentation prose outside code spans, code blocks, and link targets.
/// Dependency audit records are exempt. A match that is
/// part of a [`BANNED_PHRASES`] match is reported only once, by that check.
const STYLE_PHRASES: &[&str] = &[
    "blazing",
    "comprehensive",
    "cutting-edge",
    "delve",
    "game-changer",
    "it is worth noting",
    "it's worth noting",
    "leverage",
    "leverages",
    "robust",
    "seamless",
    "seamlessly",
    "state-of-the-art",
    "supercharge",
    "utilize",
    "utilizes",
];

/// Sentences in Markdown prose longer than this many words are reported as
/// warnings.
const SENTENCE_WORD_LIMIT: usize = 40;

/// Dependency audit records, which keep reviewed wording as written.
const DEPENDENCY_AUDIT_DIRECTORY: &str = "docs/dependency-audits";

/// The folder of the dated scanner comparison protocols and results.
const COMPARISON_RECORD_DIRECTORY: &str = "benchmarks/comparison";

/// Directory that holds first-party crate manifests.
const CRATES_DIRECTORY: &str = "crates";

/// Planning and tracker paths that must not exist in the checkout.
///
/// Plans, progress notes, handoffs, and readiness trackers stay in the
/// ignored `.tmp/` directory. Committed documentation describes the current
/// repository, not work in progress.
const BANNED_TRACKER_DIRECTORIES: &[&str] = &["docs/plans", "docs/validation"];

/// File names that are banned anywhere in the checkout. See
/// [`BANNED_TRACKER_DIRECTORIES`] for the reason.
const BANNED_TRACKER_FILES: &[&str] = &[
    "BETA_READINESS.md",
    "HANDOFF.md",
    "PROGRESS.md",
    "ROADMAP.md",
];

/// Ignored local scratch directory for plans and investigation notes.
const SCRATCH_DIRECTORY: &str = ".tmp";

/// Fenced code block languages that are read as shell commands.
const SHELL_FENCE_LANGUAGES: &[&str] = &[
    "",
    "bash",
    "cmd",
    "console",
    "powershell",
    "ps1",
    "pwsh",
    "sh",
    "shell",
    "yaml",
    "yml",
    "zsh",
];

/// The `just` recipes that run the comparison tools, with the Bazel target
/// that each recipe runs and the Python file that defines its subcommands.
const COMPARISON_TOOLS: &[(&str, &str, &str)] = &[
    (
        "compare",
        "//benchmarks/comparison/harness:compare",
        "benchmarks/comparison/harness/comparison/cli.py",
    ),
    (
        "compare-quality",
        "//benchmarks/comparison/harness:compare_quality",
        "benchmarks/comparison/harness/comparison_quality/main.py",
    ),
    (
        "compare-workloads",
        "//benchmarks/comparison/harness:compare_workloads",
        "benchmarks/comparison/harness/comparison_workloads/main.py",
    ),
];

/// Runs every documentation check against the workspace at `root`.
pub(crate) fn run(root: &Path) -> Result<(), String> {
    let justfile = fs::read_to_string(root.join("justfile"))
        .map_err(|error| format!("cannot read justfile: {error}"))?;
    let commands = KnownCommands::read(root, justfile_recipes(&justfile))?;
    let tree = walk(root)?;
    if tree.documents.is_empty() {
        return Err("documentation check found no maintained prose surfaces".into());
    }
    let mut problems = tracker_problems(&tree);
    problems.extend(automation_problems(root, &justfile, &commands)?);
    let mut warnings = Vec::new();
    let mut prose_files = 0_usize;
    let mut rust_doc_surfaces = 0_usize;
    for relative in &tree.documents {
        let contents = match fs::read_to_string(root.join(relative)) {
            Ok(contents) => contents,
            Err(error) => {
                problems.push(format!("{}: cannot read: {error}", slash_path(relative)));
                continue;
            }
        };
        match check_document(root, relative, &contents, &commands) {
            Checked::Empty => {}
            Checked::Prose(found) => {
                prose_files += 1;
                problems.extend(found.problems);
                warnings.extend(found.warnings);
            }
            Checked::RustDocs(found) => {
                rust_doc_surfaces += 1;
                problems.extend(found.problems);
                warnings.extend(found.warnings);
            }
        }
    }
    for relative in &tree.manifests {
        match fs::read_to_string(root.join(relative)) {
            Ok(contents) => problems.extend(manifest_problems(relative, &contents)),
            Err(error) => problems.push(format!("{}: cannot read: {error}", slash_path(relative))),
        }
    }
    for warning in &warnings {
        eprintln!("warning: {warning}");
    }
    let warning_summary = plural(warnings.len(), "sentence-length warning");
    if !problems.is_empty() {
        for problem in &problems {
            eprintln!("{problem}");
        }
        return Err(format!(
            "documentation check found {} and {warning_summary}",
            plural(problems.len(), "problem")
        ));
    }
    println!(
        "checked {prose_files} maintained prose files, {rust_doc_surfaces} Rust documentation surfaces, and {} package manifests for links, style, and commands; {warning_summary}",
        tree.manifests.len()
    );
    Ok(())
}

/// The commands that code in documents and automation may name.
struct KnownCommands {
    /// The `just` recipes.
    recipes: BTreeSet<String>,
    /// The subcommands of each comparison tool, by the `just` recipe that
    /// runs it.
    comparison: BTreeMap<&'static str, BTreeSet<String>>,
}

impl KnownCommands {
    /// Reads the subcommands of the comparison tools from their Python
    /// sources under `root`.
    fn read(root: &Path, recipes: BTreeSet<String>) -> Result<Self, String> {
        let mut comparison = BTreeMap::new();
        for &(recipe, _, source) in COMPARISON_TOOLS {
            let contents = fs::read_to_string(root.join(source))
                .map_err(|error| format!("cannot read {source}: {error}"))?;
            let subcommands = python_subcommands(&contents);
            if subcommands.is_empty() {
                return Err(format!(
                    "{source} defines no subcommands for `just {recipe}`"
                ));
            }
            comparison.insert(recipe, subcommands);
        }
        Ok(Self {
            recipes,
            comparison,
        })
    }
}

/// Returns the names that `commands.add_parser('NAME', ...)` calls add: the
/// subcommands of a comparison tool.
fn python_subcommands(source: &str) -> BTreeSet<String> {
    const CALL: &str = "commands.add_parser(";
    source
        .match_indices(CALL)
        .filter_map(|(index, _)| {
            let rest = &source[index + CALL.len()..];
            let quote = rest
                .chars()
                .next()
                .filter(|first| matches!(first, '\'' | '"'))?;
            let name = &rest[1..];
            name.find(quote).map(|end| name[..end].to_owned())
        })
        .collect()
}

/// Formats a count with a noun that takes a plain `s` plural.
fn plural(count: usize, noun: &str) -> String {
    format!("{count} {noun}{}", if count == 1 { "" } else { "s" })
}

/// The result of checking one file.
#[derive(Debug, PartialEq, Eq)]
enum Checked {
    /// The file has no prose to check.
    Empty,
    /// Findings in a Markdown or YAML file.
    Prose(Findings),
    /// Findings in Rust documentation comments.
    RustDocs(Findings),
}

/// Problems and warnings found in one file, prefixed with its path.
#[derive(Debug, Default, PartialEq, Eq)]
struct Findings {
    /// Problems that fail the check.
    problems: Vec<String>,
    /// Advice that is printed but does not fail the check.
    warnings: Vec<String>,
}

/// Files found by one walk of the checkout, as paths relative to the root.
#[derive(Debug, Default)]
struct Tree {
    /// Sorted documentation files to check.
    documents: Vec<PathBuf>,
    /// Sorted first-party Cargo manifests whose descriptions are checked.
    manifests: Vec<PathBuf>,
    /// Sorted banned tracker files and directories.
    trackers: Vec<PathBuf>,
}

/// Walks the checkout once, skipping build output, Git metadata, Bazel
/// convenience links, and the local scratch directory.
fn walk(root: &Path) -> Result<Tree, String> {
    let mut tree = Tree::default();
    walk_directory(root, root, &mut tree)?;
    tree.documents.sort();
    tree.manifests.sort();
    tree.trackers.sort();
    Ok(tree)
}

fn walk_directory(directory: &Path, root: &Path, tree: &mut Tree) -> Result<(), String> {
    let mut entries = fs::read_dir(directory)
        .map_err(|error| format!("cannot read directory {}: {error}", directory.display()))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| format!("cannot read entry of {}: {error}", directory.display()))?;
    entries.sort_by_key(fs::DirEntry::file_name);
    for entry in entries {
        let path = entry.path();
        let relative = path
            .strip_prefix(root)
            .map_err(|error| format!("cannot relativize {}: {error}", path.display()))?
            .to_path_buf();
        if is_skipped_tree(&relative) {
            continue;
        }
        let file_type = entry
            .file_type()
            .map_err(|error| format!("cannot inspect {}: {error}", path.display()))?;
        if file_type.is_dir() {
            if BANNED_TRACKER_DIRECTORIES
                .iter()
                .any(|banned| relative == Path::new(banned))
            {
                tree.trackers.push(relative.clone());
            }
            walk_directory(&path, root, tree)?;
            continue;
        }
        if relative
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| BANNED_TRACKER_FILES.contains(&name))
        {
            tree.trackers.push(relative.clone());
        }
        if file_type.is_file() && is_manifest(&relative) {
            tree.manifests.push(relative);
        } else if file_type.is_file() && is_document(&relative) {
            tree.documents.push(relative);
        }
    }
    Ok(())
}

/// Returns whether a top-level entry is outside the maintained checkout.
fn is_skipped_tree(relative: &Path) -> bool {
    let Some(Component::Normal(first)) = relative.components().next() else {
        return false;
    };
    let Some(first) = first.to_str() else {
        return false;
    };
    let top_level = relative.components().count() == 1
        && (matches!(first, ".git" | ".claude" | SCRATCH_DIRECTORY) || first.starts_with("bazel-"));
    // Cargo build output can appear at any depth, for example under fuzz crates.
    top_level || relative.file_name().is_some_and(|name| name == "target")
}

/// Returns whether a file is maintained prose that the style checks cover.
fn is_document(relative: &Path) -> bool {
    let checked_extension = relative
        .extension()
        .is_some_and(|value| matches!(value.to_str(), Some("md" | "rs" | "yml" | "yaml")));
    checked_extension
        && !UNCHECKED_DOCUMENT_DIRECTORIES
            .iter()
            .any(|directory| relative.starts_with(directory))
        && !VERBATIM_UPSTREAM_FIXTURES
            .iter()
            .any(|fixture| relative == Path::new(fixture))
}

/// Returns whether a file is a first-party Cargo manifest: the workspace
/// manifest or a manifest below `crates/`.
fn is_manifest(relative: &Path) -> bool {
    relative
        .file_name()
        .is_some_and(|name| name == "Cargo.toml")
        && (relative.components().count() == 1 || relative.starts_with(CRATES_DIRECTORY))
}

fn tracker_problems(tree: &Tree) -> Vec<String> {
    tree.trackers
        .iter()
        .map(|path| {
            format!(
                "{}: planning and tracker files belong in the ignored .tmp/ directory, not the repository",
                slash_path(path)
            )
        })
        .collect()
}

/// Returns whether documented commands in this file are exempt from command
/// validation. Release notes, dependency audit records and the dated scanner
/// comparison records name the commands as they were run, which may be
/// retired since.
fn is_command_check_exempt(relative: &Path) -> bool {
    relative
        .file_name()
        .is_some_and(|name| name == "CHANGELOG.md")
        || relative.starts_with(DEPENDENCY_AUDIT_DIRECTORY)
        || (relative.parent() == Some(Path::new(COMPARISON_RECORD_DIRECTORY))
            && relative
                .file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| {
                    (name.starts_with("PROTOCOL-") || name.starts_with("results-"))
                        && Path::new(name)
                            .extension()
                            .is_some_and(|extension| extension == "md")
                }))
}

/// Returns whether a file is exempt from the [`STYLE_PHRASES`] and sentence
/// length checks. Dependency audit records keep reviewed wording.
fn is_prose_style_exempt(relative: &Path) -> bool {
    relative.starts_with(DEPENDENCY_AUDIT_DIRECTORY)
}

/// Checks one file. `relative` is the path below `root`, which is used to
/// resolve local Markdown links.
fn check_document(
    root: &Path,
    relative: &Path,
    contents: &str,
    commands: &KnownCommands,
) -> Checked {
    let is_rust = relative.extension().is_some_and(|value| value == "rs");
    let is_markdown = relative.extension().is_some_and(|value| value == "md");
    let lines = if is_rust {
        rust_documentation_lines(contents)
    } else {
        contents
            .lines()
            .enumerate()
            .map(|(index, line)| (index + 1, line))
            .collect()
    };
    let prose = if is_rust {
        lines
            .iter()
            .map(|(_, line)| *line)
            .collect::<Vec<_>>()
            .join("\n")
    } else {
        contents.to_owned()
    };
    if prose.is_empty() {
        return Checked::Empty;
    }
    let path = slash_path(relative);
    let mut messages = style_problems(&prose);
    if is_markdown {
        messages.extend(link_problems(root, relative, contents));
        if !is_command_check_exempt(relative) {
            messages.extend(command_problems(contents, commands));
        }
    }
    let mut findings = Findings {
        problems: messages
            .into_iter()
            .map(|message| format!("{path}: {message}"))
            .collect(),
        warnings: Vec::new(),
    };
    if (is_markdown || is_rust) && !is_prose_style_exempt(relative) {
        let blocks = prose_blocks(&lines, is_markdown);
        findings.problems.extend(
            phrase_problems(&blocks)
                .into_iter()
                .map(|(line, message)| format!("{path}:{line}: {message}")),
        );
        if is_markdown {
            findings.warnings = long_sentences(&blocks)
                .into_iter()
                .map(|(line, words)| {
                    format!(
                        "{path}:{line}: sentence has {words} words (limit {SENTENCE_WORD_LIMIT})"
                    )
                })
                .collect();
        }
    }
    if is_rust {
        Checked::RustDocs(findings)
    } else {
        Checked::Prose(findings)
    }
}

/// Checks the `package.description` of a Cargo manifest with the dash, emoji,
/// and phrase rules that apply to prose.
fn manifest_problems(relative: &Path, contents: &str) -> Vec<String> {
    let path = slash_path(relative);
    let manifest: toml::Value = match toml::from_str(contents) {
        Ok(manifest) => manifest,
        Err(error) => return vec![format!("{path}: cannot parse manifest: {error}")],
    };
    // A manifest without a package, or one whose description is inherited
    // with `description.workspace = true`, has no text of its own to check.
    // The workspace manifest that holds the inherited text is checked on its
    // own when it has a `[package]` table.
    let Some(description) = manifest
        .get("package")
        .and_then(|package| package.get("description"))
        .and_then(toml::Value::as_str)
    else {
        return Vec::new();
    };
    let location =
        package_description_line(contents).map_or(path.clone(), |line| format!("{path}:{line}"));
    let block = Block {
        kind: BlockKind::Metadata,
        first_line: 1,
        text: mask_links(&mask_inline_code(description)),
    };
    style_problems(description)
        .into_iter()
        .chain(
            phrase_problems(slice::from_ref(&block))
                .into_iter()
                .map(|(_, message)| message),
        )
        .map(|message| format!("{location}: package description {message}"))
        .collect()
}

/// Returns the one-based line of the `description` key inside the `[package]`
/// table, ignoring keys with the same name in other tables.
fn package_description_line(contents: &str) -> Option<usize> {
    let mut in_package = false;
    for (index, line) in contents.lines().enumerate() {
        let line = line.trim_start();
        if line.starts_with('[') {
            in_package = line
                .split('#')
                .next()
                .is_some_and(|header| header.trim_end() == "[package]");
            continue;
        }
        let Some(rest) = line.strip_prefix("description") else {
            continue;
        };
        if in_package && rest.trim_start().starts_with('=') {
            return Some(index + 1);
        }
    }
    None
}

/// Returns whether a character is an emoji or an emoji presentation selector.
///
/// The checked ranges are the emoji blocks from U+1F000 to U+1FAFF,
/// Miscellaneous Symbols and Dingbats (U+2600 to U+27BF), Miscellaneous
/// Symbols and Arrows (U+2B00 to U+2BFF), and U+FE0F. The U+2B00 block holds
/// emoji such as U+2B50 and decorative arrows such as U+2B05, so it is
/// rejected as a whole. The Arrows block (U+2190 to U+21FF), mathematical
/// operators, letterlike symbols, and box drawing characters are allowed
/// because technical prose uses them.
fn is_emoji(character: char) -> bool {
    ('\u{1f000}'..='\u{1faff}').contains(&character)
        || ('\u{2600}'..='\u{27bf}').contains(&character)
        || ('\u{2b00}'..='\u{2bff}').contains(&character)
        || character == '\u{fe0f}'
}

fn style_problems(prose: &str) -> Vec<String> {
    let mut problems = Vec::new();
    if prose.contains('\u{2014}') {
        problems.push("contains an em dash".to_owned());
    }
    if prose.contains('\u{2013}') {
        problems.push("contains an en dash".to_owned());
    }
    if prose.chars().any(is_emoji) {
        problems.push("contains an emoji".to_owned());
    }
    let lowercase = prose.to_ascii_lowercase();
    for phrase in BANNED_PHRASES {
        if lowercase.contains(phrase) {
            problems.push(format!("contains disallowed marketing phrase {phrase:?}"));
        }
    }
    problems
}

/// The role of a block of Markdown prose.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BlockKind {
    /// A paragraph or list item.
    Paragraph,
    /// A heading line.
    Heading,
    /// A table row.
    Table,
    /// A frontmatter or manifest description.
    Metadata,
}

/// Prose with code spans and link targets masked. Newlines are kept so that
/// a byte offset maps back to a source line.
#[derive(Debug)]
struct Block {
    kind: BlockKind,
    /// The 1-based source line of the first line of `text`.
    first_line: usize,
    text: String,
}

impl Block {
    fn new(kind: BlockKind, lines: &[(usize, &str)]) -> Option<Self> {
        let first_line = lines.first()?.0;
        let text = lines
            .iter()
            .map(|(_, line)| *line)
            .collect::<Vec<_>>()
            .join("\n");
        Some(Self {
            kind,
            first_line,
            text: mask_links(&mask_inline_code(&text)),
        })
    }

    /// Returns the source line that holds the byte at `offset` in `text`.
    fn line_at(&self, offset: usize) -> usize {
        self.first_line + self.text[..offset].matches('\n').count()
    }
}

/// The role of one Markdown line outside a fenced code block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LineKind {
    /// A blank line, thematic break, HTML comment, or link reference
    /// definition. It ends the current paragraph and holds no prose.
    Boundary,
    Heading,
    Table,
    /// The first line of a list item, which starts a new paragraph.
    ListItem,
    Text,
}

fn line_kind(trimmed: &str) -> LineKind {
    let trimmed = trimmed.trim_end();
    if trimmed.is_empty()
        || trimmed.starts_with("<!--")
        || (trimmed.len() >= 3
            && trimmed
                .chars()
                .all(|character| matches!(character, '-' | '=' | '*' | '_' | ' ')))
        || is_link_definition(trimmed)
    {
        return LineKind::Boundary;
    }
    let hashes = trimmed
        .chars()
        .take_while(|character| *character == '#')
        .count();
    if (1..=6).contains(&hashes)
        && trimmed[hashes..]
            .chars()
            .next()
            .is_none_or(char::is_whitespace)
    {
        return LineKind::Heading;
    }
    if trimmed.starts_with('|') {
        return LineKind::Table;
    }
    let digits = trimmed.chars().take_while(char::is_ascii_digit).count();
    let marker = if digits > 0 {
        trimmed[digits..].strip_prefix(['.', ')'])
    } else {
        trimmed.strip_prefix(['-', '*', '+'])
    };
    if marker.is_some_and(|rest| rest.is_empty() || rest.starts_with(char::is_whitespace)) {
        return LineKind::ListItem;
    }
    LineKind::Text
}

/// Recognizes a link reference definition such as `[name]: target`.
fn is_link_definition(trimmed: &str) -> bool {
    trimmed.strip_prefix('[').is_some_and(|rest| {
        rest.split_once("]:")
            .is_some_and(|(label, _)| !label.is_empty() && !label.contains(']'))
    })
}

/// Splits Markdown into prose blocks, skipping fenced code blocks. `lines`
/// holds 1-based source line numbers; a gap in the numbering, such as code
/// between two Rust documentation comments, ends the current block. When
/// `frontmatter` is set, a leading `---` block contributes only its
/// `description` value.
fn prose_blocks(lines: &[(usize, &str)], frontmatter: bool) -> Vec<Block> {
    fn flush(paragraph: &mut Vec<(usize, &str)>, blocks: &mut Vec<Block>) {
        blocks.extend(Block::new(BlockKind::Paragraph, paragraph));
        paragraph.clear();
    }
    let mut blocks = Vec::new();
    let mut start = 0;
    if frontmatter
        && lines
            .first()
            .is_some_and(|(_, line)| line.trim_end() == "---")
        && let Some(close) = lines[1..]
            .iter()
            .position(|(_, line)| line.trim_end() == "---")
    {
        blocks.extend(frontmatter_description(&lines[1..=close]));
        start = close + 2;
    }
    let mut paragraph = Vec::new();
    let mut fence: Option<(char, usize)> = None;
    let mut previous: Option<usize> = None;
    for &(number, line) in &lines[start..] {
        if previous.is_some_and(|previous| number != previous + 1) {
            flush(&mut paragraph, &mut blocks);
            fence = None;
        }
        previous = Some(number);
        let trimmed = line.trim_start();
        if let Some((marker, length)) = fence {
            if is_fence_close(trimmed, marker, length) {
                fence = None;
            }
            continue;
        }
        if let Some((marker, length, _)) = fence_open(trimmed) {
            flush(&mut paragraph, &mut blocks);
            fence = Some((marker, length));
            continue;
        }
        match line_kind(trimmed) {
            LineKind::Boundary => flush(&mut paragraph, &mut blocks),
            LineKind::Heading => {
                flush(&mut paragraph, &mut blocks);
                blocks.extend(Block::new(BlockKind::Heading, &[(number, line)]));
            }
            LineKind::Table => {
                flush(&mut paragraph, &mut blocks);
                blocks.extend(Block::new(BlockKind::Table, &[(number, line)]));
            }
            LineKind::ListItem => {
                flush(&mut paragraph, &mut blocks);
                paragraph.push((number, line));
            }
            LineKind::Text => paragraph.push((number, line)),
        }
    }
    flush(&mut paragraph, &mut blocks);
    blocks
}

/// Returns the `description` value of a frontmatter block, including indented
/// continuation lines and block scalars.
fn frontmatter_description(lines: &[(usize, &str)]) -> Option<Block> {
    let index = lines
        .iter()
        .position(|(_, line)| line.starts_with("description:"))?;
    let (number, line) = lines[index];
    let value = line["description:".len()..].trim();
    let mut values = vec![(
        number,
        if value.starts_with(['>', '|']) {
            ""
        } else {
            value
        },
    )];
    values.extend(
        lines[index + 1..]
            .iter()
            .take_while(|(_, line)| {
                line.starts_with(char::is_whitespace) && !line.trim().is_empty()
            })
            .map(|(number, line)| (*number, line.trim())),
    );
    Block::new(BlockKind::Metadata, &values)
}

/// Replaces each closed inline code span with the word `code`, keeping any
/// newlines inside the span.
fn mask_inline_code(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut masked = String::with_capacity(text.len());
    let mut copied = 0;
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] != b'`' {
            index += 1;
            continue;
        }
        let open_length = backtick_run(bytes, index);
        let content_start = index + open_length;
        match closing_backticks(bytes, content_start, open_length) {
            Some(close) => {
                masked.push_str(&text[copied..index]);
                masked.push_str("code");
                for _ in text[content_start..close].matches('\n') {
                    masked.push('\n');
                }
                index = close + open_length;
                copied = index;
            }
            None => index = content_start,
        }
    }
    masked.push_str(&text[copied..]);
    masked
}

/// Removes Markdown link targets and replaces bare URLs with the word `link`.
/// Link text is kept.
fn mask_links(text: &str) -> String {
    let mut masked = String::with_capacity(text.len());
    let mut index = 0;
    while let Some(rest) = text.get(index..).filter(|rest| !rest.is_empty()) {
        if let Some(target) = rest.strip_prefix("](") {
            let end = target.find([')', '\n']).unwrap_or(target.len());
            masked.push(']');
            index += 2 + end + usize::from(target[end..].starts_with(')'));
            continue;
        }
        if rest.starts_with("http://") || rest.starts_with("https://") {
            let end = rest
                .find(|character: char| {
                    character.is_whitespace() || matches!(character, ')' | '>' | ']')
                })
                .unwrap_or(rest.len());
            masked.push_str("link");
            index += end;
            continue;
        }
        let Some(character) = rest.chars().next() else {
            break;
        };
        masked.push(character);
        index += character.len_utf8();
    }
    masked
}

/// Returns maximal runs of characters accepted by `keep`, with byte offsets.
fn runs(text: &str, keep: impl Fn(char) -> bool) -> Vec<(usize, &str)> {
    let mut found = Vec::new();
    let mut start = None;
    for (index, character) in text.char_indices() {
        if keep(character) {
            start.get_or_insert(index);
        } else if let Some(begin) = start.take() {
            found.push((begin, &text[begin..index]));
        }
    }
    if let Some(begin) = start {
        found.push((begin, &text[begin..]));
    }
    found
}

/// Splits prose into lowercase words with byte offsets. Hyphens,
/// underscores, and apostrophes inside a word are part of it, so
/// `non-robust` and `robust_name` are single words.
fn words(text: &str) -> Vec<(usize, String)> {
    const EDGES: &[char] = &['-', '_', '\'', '\u{2019}'];
    runs(text, |character| {
        character.is_alphanumeric() || EDGES.contains(&character)
    })
    .into_iter()
    .filter_map(|(offset, word)| {
        let trimmed = word.trim_start_matches(EDGES);
        let offset = offset + (word.len() - trimmed.len());
        let trimmed = trimmed.trim_end_matches(EDGES);
        (!trimmed.is_empty()).then(|| (offset, trimmed.to_lowercase().replace('\u{2019}', "'")))
    })
    .collect()
}

/// Reports [`STYLE_PHRASES`] used as whole words, with their source lines.
fn phrase_problems(blocks: &[Block]) -> Vec<(usize, String)> {
    let phrases = STYLE_PHRASES
        .iter()
        .map(|phrase| (*phrase, phrase.split(' ').collect::<Vec<_>>()))
        .collect::<Vec<_>>();
    let mut problems = Vec::new();
    for block in blocks {
        let mut text = block.text.to_ascii_lowercase();
        for phrase in BANNED_PHRASES {
            text = text.replace(phrase, &" ".repeat(phrase.len()));
        }
        let words = words(&text);
        for start in 0..words.len() {
            for (phrase, parts) in &phrases {
                let matches = words.len() - start >= parts.len()
                    && words[start..]
                        .iter()
                        .zip(parts)
                        .all(|((_, word), part)| word == part);
                if matches {
                    problems.push((
                        block.line_at(words[start].0),
                        format!("uses disallowed phrase {phrase:?}"),
                    ));
                }
            }
        }
    }
    problems
}

/// Returns the starting line and word count of each paragraph sentence that
/// is longer than [`SENTENCE_WORD_LIMIT`].
fn long_sentences(blocks: &[Block]) -> Vec<(usize, usize)> {
    let mut found = Vec::new();
    for block in blocks
        .iter()
        .filter(|block| block.kind == BlockKind::Paragraph)
    {
        let mut count = 0_usize;
        let mut first_line = block.first_line;
        for (offset, token) in runs(&block.text, |character| !character.is_whitespace()) {
            if token.chars().any(char::is_alphanumeric) {
                if count == 0 {
                    first_line = block.line_at(offset);
                }
                count += 1;
            }
            let end =
                token.trim_end_matches([')', '"', '\'', '*', '_', ']', '\u{2019}', '\u{201d}']);
            if end.ends_with(['.', '!', '?']) {
                if count > SENTENCE_WORD_LIMIT {
                    found.push((first_line, count));
                }
                count = 0;
            }
        }
        if count > SENTENCE_WORD_LIMIT {
            found.push((first_line, count));
        }
    }
    found
}

/// Returns the targets of the inline links, such as `[text](target)`,
/// outside fenced code blocks and inline code spans.
fn markdown_local_links(contents: &str) -> Vec<String> {
    fn add_targets(paragraph: &str, targets: &mut Vec<String>) {
        targets.extend(
            mask_inline_code(paragraph)
                .split("](")
                .skip(1)
                .filter_map(|tail| {
                    tail.split_once(')')
                        .map(|(target, _)| target.trim().to_owned())
                }),
        );
    }
    let mut targets = Vec::new();
    let mut paragraph = String::new();
    let mut fence: Option<(char, usize)> = None;
    for line in contents.lines() {
        let trimmed = line.trim_start();
        if let Some((marker, length)) = fence {
            if is_fence_close(trimmed, marker, length) {
                fence = None;
            }
            continue;
        }
        // A code span ends at the end of its paragraph, so each paragraph
        // is masked on its own.
        if let Some((marker, length, _)) = fence_open(trimmed) {
            fence = Some((marker, length));
        } else if !trimmed.is_empty() {
            paragraph.push_str(line);
            paragraph.push('\n');
            continue;
        }
        add_targets(&paragraph, &mut targets);
        paragraph.clear();
    }
    add_targets(&paragraph, &mut targets);
    targets
}

/// Returns the targets of the link reference definitions, such as
/// `[name]: target "title"`, outside fenced code blocks.
fn link_definition_targets(contents: &str) -> Vec<&str> {
    let mut targets = Vec::new();
    let mut fence: Option<(char, usize)> = None;
    for line in contents.lines() {
        let trimmed = line.trim_start();
        if let Some((marker, length)) = fence {
            if is_fence_close(trimmed, marker, length) {
                fence = None;
            }
            continue;
        }
        if let Some((marker, length, _)) = fence_open(trimmed) {
            fence = Some((marker, length));
            continue;
        }
        if line.len() - trimmed.len() > 3 || !is_link_definition(trimmed) {
            continue;
        }
        if let Some(target) = trimmed
            .split_once("]:")
            .and_then(|(_, rest)| rest.split_whitespace().next())
        {
            targets.push(target);
        }
    }
    targets
}

/// Returns the anchors that GitHub gives the headings of a Markdown file.
///
/// GitHub lowercases the heading text, drops punctuation and symbols, and
/// turns each space into `-`. The second heading with the same anchor gets
/// `-1`, the third `-2`, and so on. Headings inside fenced code blocks are
/// not headings.
fn markdown_anchors(contents: &str) -> BTreeSet<String> {
    let mut anchors = BTreeSet::new();
    let mut seen = BTreeMap::<String, usize>::new();
    let mut fence: Option<(char, usize)> = None;
    for line in contents.lines() {
        let trimmed = line.trim_start();
        if let Some((marker, length)) = fence {
            if is_fence_close(trimmed, marker, length) {
                fence = None;
            }
            continue;
        }
        if let Some((marker, length, _)) = fence_open(trimmed) {
            fence = Some((marker, length));
            continue;
        }
        if line.len() - trimmed.len() > 3 || line_kind(trimmed) != LineKind::Heading {
            continue;
        }
        let anchor = heading_anchor(trimmed);
        let count = seen.entry(anchor.clone()).or_default();
        anchors.insert(if *count == 0 {
            anchor
        } else {
            format!("{anchor}-{count}")
        });
        *count += 1;
    }
    anchors
}

/// Returns the GitHub anchor of one ATX heading line, before any number is
/// added for a repeated heading.
fn heading_anchor(heading: &str) -> String {
    let text = heading.trim_end().trim_start_matches('#').trim();
    // An optional closing sequence of `#` follows a space.
    let text = match text.trim_end_matches('#') {
        rest if rest.len() < text.len() && (rest.is_empty() || rest.ends_with(' ')) => {
            rest.trim_end()
        }
        _ => text,
    };
    // Keep only the text that GitHub shows: link text, not link targets.
    let text = mask_links(text);
    text.chars()
        .filter(|character| character.is_alphanumeric() || matches!(character, ' ' | '-' | '_'))
        .flat_map(char::to_lowercase)
        .map(|character| if character == ' ' { '-' } else { character })
        .collect()
}

fn link_problems(root: &Path, relative: &Path, contents: &str) -> Vec<String> {
    let parent = relative.parent().unwrap_or(Path::new(""));
    let mut problems = Vec::new();
    let own_anchors = markdown_anchors(contents);
    let mut anchors = BTreeMap::<PathBuf, Option<BTreeSet<String>>>::new();
    let links = markdown_local_links(contents);
    let targets = links
        .iter()
        .map(String::as_str)
        .chain(link_definition_targets(contents))
        .collect::<Vec<_>>();
    for target in targets {
        let target = target.trim_matches(['<', '>']);
        if target.is_empty()
            || target.starts_with("http://")
            || target.starts_with("https://")
            || target.starts_with("mailto:")
        {
            continue;
        }
        let (path, fragment) = target.split_once('#').unwrap_or((target, ""));
        if path.is_empty() {
            if !fragment.is_empty() && !own_anchors.contains(fragment) {
                problems.push(format!("links to missing anchor \"#{fragment}\""));
            }
            continue;
        }
        if path.starts_with(".tmp/")
            || normalize(&parent.join(path)).is_some_and(|path| path.starts_with(SCRATCH_DIRECTORY))
        {
            problems.push(format!(
                "links to local scratch path {path:?}; keep plans and notes out of committed documentation"
            ));
            continue;
        }
        let file = root.join(parent).join(path);
        if !file.exists() {
            problems.push(format!("broken local documentation link {path:?}"));
            continue;
        }
        if fragment.is_empty()
            || Path::new(path)
                .extension()
                .is_none_or(|extension| extension != "md")
        {
            continue;
        }
        let found = anchors.entry(file.clone()).or_insert_with(|| {
            fs::read_to_string(&file)
                .ok()
                .map(|text| markdown_anchors(&text))
        });
        match found {
            Some(found) if found.contains(fragment) => {}
            Some(_) => problems.push(format!(
                "links to missing anchor \"#{fragment}\" in {path:?}"
            )),
            None => problems.push(format!("cannot read linked file {path:?}")),
        }
    }
    problems
}

/// Lexically resolves `.` and `..` components. Returns `None` for a path that
/// leaves the root.
fn normalize(path: &Path) -> Option<PathBuf> {
    let mut normalized = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                if !normalized.pop() {
                    return None;
                }
            }
            Component::Normal(part) => normalized.push(part),
            Component::RootDir | Component::Prefix(_) => return None,
        }
    }
    Some(normalized)
}

/// Returns the text of Rust documentation comments with 1-based line numbers.
fn rust_documentation_lines(contents: &str) -> Vec<(usize, &str)> {
    contents
        .lines()
        .enumerate()
        .filter_map(|(index, line)| {
            let line = line.trim_start();
            line.strip_prefix("//!")
                .or_else(|| line.strip_prefix("///"))
                .map(|text| (index + 1, text))
        })
        .collect()
}

/// One recipe or alias of a justfile.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Recipe<'a> {
    /// The name that `just` accepts.
    pub(crate) name: &'a str,
    /// The attributes before it, one per entry, such as `unix` for
    /// `[unix]` and `unix` and `private` for `[unix, private]`.
    pub(crate) attributes: Vec<&'a str>,
    /// The header line, or the alias line.
    pub(crate) header: &'a str,
    /// The trimmed command lines. An alias has none.
    pub(crate) commands: Vec<&'a str>,
}

/// Splits a justfile into its recipes and aliases, in order.
///
/// Recipe headers start at column 0, after any attribute lines, and the
/// indented lines that follow are the commands. Comments, settings,
/// imports, modules and variable assignments are not recipes, and blank
/// lines are skipped.
pub(crate) fn justfile_entries(justfile: &str) -> Vec<Recipe<'_>> {
    let mut entries = Vec::new();
    let mut attributes = Vec::new();
    let mut current: Option<Recipe<'_>> = None;
    for line in justfile.lines() {
        if line.trim().is_empty() {
            continue;
        }
        if line.starts_with(char::is_whitespace) {
            if let Some(recipe) = current.as_mut() {
                recipe.commands.push(line.trim());
            }
            continue;
        }
        entries.extend(current.take());
        if line.starts_with('#') {
            continue;
        }
        if let Some(list) = line.strip_prefix('[') {
            attributes.extend(
                list.trim_end()
                    .trim_end_matches(']')
                    .split(',')
                    .map(str::trim),
            );
            continue;
        }
        let first = line.split_whitespace().next().unwrap_or_default();
        let name = if first == "alias" {
            line["alias".len()..]
                .split_once(":=")
                .map(|(name, _)| name.trim())
        } else if matches!(
            first,
            "set" | "export" | "import" | "import?" | "mod" | "mod?"
        ) || line.contains(":=")
        {
            None
        } else {
            line.split_once(':').map(|(header, _)| {
                header
                    .split_whitespace()
                    .next()
                    .unwrap_or_default()
                    .trim_start_matches('@')
            })
        };
        let attributes = std::mem::take(&mut attributes);
        let Some(name) = name.filter(|name| is_recipe_name(name)) else {
            continue;
        };
        let recipe = Recipe {
            name,
            attributes,
            header: line.trim_end(),
            commands: Vec::new(),
        };
        if first == "alias" {
            entries.push(recipe);
        } else {
            current = Some(recipe);
        }
    }
    entries.extend(current);
    entries
}

/// Parses the recipe and alias names that `just` accepts from a justfile.
/// Recipes marked `[private]` or named with a leading underscore are not
/// part of the public interface, so documentation must not name them.
pub(crate) fn justfile_recipes(justfile: &str) -> BTreeSet<String> {
    justfile_entries(justfile)
        .into_iter()
        .filter(|recipe| !recipe.name.starts_with('_') && !recipe.attributes.contains(&"private"))
        .map(|recipe| recipe.name.to_owned())
        .collect()
}

fn is_recipe_name(name: &str) -> bool {
    name.chars()
        .next()
        .is_some_and(|first| first.is_ascii_alphabetic() || first == '_')
        && name
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || matches!(character, '-' | '_'))
}

/// Returns code from inline code spans and shell-like fenced code blocks.
/// Plain prose is not returned, so phrases such as "just as" are ignored.
fn code_snippets(contents: &str) -> Vec<String> {
    let mut snippets = Vec::new();
    let mut paragraph = String::new();
    let mut fence: Option<(char, usize, bool)> = None;
    for line in contents.lines() {
        let trimmed = line.trim_start();
        if let Some((marker, length, shell)) = fence {
            if is_fence_close(trimmed, marker, length) {
                fence = None;
            } else if shell {
                snippets.push(line.to_owned());
            }
            continue;
        }
        if let Some((marker, length, info)) = fence_open(trimmed) {
            snippets.extend(inline_code(&paragraph));
            paragraph.clear();
            let language = info
                .split(|character: char| character.is_whitespace() || character == ',')
                .next()
                .unwrap_or_default()
                .trim_start_matches('{')
                .trim_start_matches('.')
                .to_ascii_lowercase();
            fence = Some((
                marker,
                length,
                SHELL_FENCE_LANGUAGES.contains(&language.as_str()),
            ));
            continue;
        }
        if trimmed.is_empty() {
            snippets.extend(inline_code(&paragraph));
            paragraph.clear();
        } else {
            paragraph.push_str(line);
            paragraph.push('\n');
        }
    }
    snippets.extend(inline_code(&paragraph));
    snippets
}

/// Recognizes an opening code fence and returns its marker, length, and info
/// string.
fn fence_open(trimmed: &str) -> Option<(char, usize, &str)> {
    let marker = trimmed
        .chars()
        .next()
        .filter(|marker| matches!(marker, '`' | '~'))?;
    let length = trimmed
        .chars()
        .take_while(|character| *character == marker)
        .count();
    if length < 3 {
        return None;
    }
    let info = trimmed[length..].trim();
    if marker == '`' && info.contains('`') {
        return None;
    }
    Some((marker, length, info))
}

fn is_fence_close(trimmed: &str, marker: char, length: usize) -> bool {
    let run = trimmed
        .chars()
        .take_while(|character| *character == marker)
        .count();
    run >= length && trimmed[run..].trim().is_empty()
}

/// Extracts inline code spans from one paragraph. A span opens with a run of
/// backticks and closes with the next run of the same length.
fn inline_code(paragraph: &str) -> Vec<String> {
    let bytes = paragraph.as_bytes();
    let mut spans = Vec::new();
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] != b'`' {
            index += 1;
            continue;
        }
        let open_length = backtick_run(bytes, index);
        let content_start = index + open_length;
        match closing_backticks(bytes, content_start, open_length) {
            Some(close) => {
                spans.push(paragraph[content_start..close].replace('\n', " "));
                index = close + open_length;
            }
            None => index = content_start,
        }
    }
    spans
}

/// Returns the offset of the next backtick run of exactly `length` at or
/// after `start`, which closes an inline code span.
fn closing_backticks(bytes: &[u8], start: usize, length: usize) -> Option<usize> {
    let mut search = start;
    while search < bytes.len() {
        if bytes[search] == b'`' {
            let run = backtick_run(bytes, search);
            if run == length {
                return Some(search);
            }
            search += run;
        } else {
            search += 1;
        }
    }
    None
}

fn backtick_run(bytes: &[u8], start: usize) -> usize {
    bytes[start..]
        .iter()
        .take_while(|byte| **byte == b'`')
        .count()
}

/// Validates `just`, `cargo xtask`, and Bazel xtask commands found in code.
fn command_problems(contents: &str, commands: &KnownCommands) -> Vec<String> {
    code_snippets(contents)
        .iter()
        .flat_map(|snippet| snippet_command_problems(snippet, commands))
        .collect()
}

/// Returns problems for `just` recipes, comparison subcommands and xtask
/// commands named in one piece of shell code.
fn snippet_command_problems(snippet: &str, commands: &KnownCommands) -> Vec<String> {
    let mut problems = Vec::new();
    let tokens = command_tokens(snippet);
    for (index, token) in tokens.iter().enumerate() {
        let rest = &tokens[index + 1..];
        match *token {
            "just" => {
                if let Some(recipe) = rest.first().copied().filter(|word| is_literal(word)) {
                    if commands.recipes.contains(recipe) {
                        problems.extend(comparison_problems(
                            commands,
                            recipe,
                            &format!("just {recipe}"),
                            &rest[1..],
                        ));
                    } else {
                        problems.push(format!("names unknown just recipe `just {recipe}`"));
                    }
                }
            }
            "cargo" if rest.first() == Some(&"xtask") => {
                problems.extend(xtask_problems("cargo xtask", &rest[1..]));
            }
            "//crates/xtask:xtask" | "@//crates/xtask:xtask" if rest.first() == Some(&"--") => {
                problems.extend(xtask_problems(
                    "bazelisk run //crates/xtask:xtask --",
                    &rest[1..],
                ));
            }
            target if rest.first() == Some(&"--") => {
                if let Some(&(recipe, _, _)) = COMPARISON_TOOLS
                    .iter()
                    .find(|(_, tool_target, _)| *tool_target == target)
                {
                    problems.extend(comparison_problems(
                        commands,
                        recipe,
                        &format!("bazelisk run {target} --"),
                        &rest[1..],
                    ));
                }
            }
            _ => {}
        }
    }
    problems
}

/// Returns a problem when `arguments` start with a word that is not a
/// subcommand of the comparison tool that `recipe` runs. Other recipes have
/// no subcommands to check.
fn comparison_problems(
    commands: &KnownCommands,
    recipe: &str,
    prefix: &str,
    arguments: &[&str],
) -> Vec<String> {
    let Some(subcommands) = commands.comparison.get(recipe) else {
        return Vec::new();
    };
    match arguments.first().copied().filter(|word| is_literal(word)) {
        Some(subcommand) if !subcommands.contains(subcommand) => vec![format!(
            "names unknown {recipe} subcommand `{prefix} {subcommand}`"
        )],
        _ => Vec::new(),
    }
}

/// Splits code into words, drops shell comments, and trims punctuation that
/// commonly surrounds a command in prose or scripts.
fn command_tokens(snippet: &str) -> Vec<&str> {
    let mut tokens = Vec::new();
    for line in snippet.lines() {
        for word in line.split_whitespace() {
            if word.starts_with('#') {
                break;
            }
            let word = word
                .trim_start_matches(['(', '"', '\'', '$'])
                .trim_end_matches([')', '"', '\'', ',', ';', '.', ':']);
            if !word.is_empty() {
                tokens.push(word);
            }
        }
    }
    tokens
}

/// Returns whether a token is a literal command word rather than a flag or a
/// placeholder such as `<recipe>`, `{name}`, or `[ARGS]`.
fn is_literal(word: &str) -> bool {
    let mut characters = word.chars();
    characters
        .next()
        .is_some_and(|first| first.is_ascii_lowercase() || first.is_ascii_digit())
        && characters.all(|character| {
            character.is_ascii_lowercase() || character.is_ascii_digit() || character == '-'
        })
}

fn xtask_problems(prefix: &str, arguments: &[&str]) -> Vec<String> {
    let Some(command) = arguments.first().copied().filter(|word| is_literal(word)) else {
        return Vec::new();
    };
    if !crate::command_names(crate::COMMANDS).contains(&command) {
        return vec![format!("names unknown xtask command `{prefix} {command}`")];
    }
    let Some(argument) = arguments.get(1).copied().filter(|word| is_literal(word)) else {
        return Vec::new();
    };
    let accepted = match command {
        "bindings" => crate::bindings::COMMANDS
            .iter()
            .map(|(name, _, _)| *name)
            .collect(),
        "pins" => crate::pins::PINS_SUBCOMMANDS.to_vec(),
        "generate" => crate::tooling::GENERATE_TARGETS.to_vec(),
        "fuzz" => crate::fuzzing::Operation::ALL
            .iter()
            .map(|operation| operation.name())
            .collect(),
        "release-artifact" => crate::release_artifact::COMMANDS
            .iter()
            .map(|(name, _, _)| *name)
            .collect(),
        _ => return Vec::new(),
    };
    if accepted.contains(&argument) {
        Vec::new()
    } else {
        vec![format!(
            "names unknown xtask {command} target `{prefix} {command} {argument}`"
        )]
    }
}

/// Text that automation must not contain. Automation must not install or run
/// host Go tools or check out the Gitleaks repository. Binding tests use the
/// Bazel-pinned Go SDK; expected values never come from a Go run.
const FORBIDDEN_GO_TEXT: &[&str] = &[
    "actions/setup-go@",
    "repository: gitleaks/gitleaks",
    ".go-version",
    "package-ecosystem: gomod",
];

/// Go subcommands that automation must not run. See [`FORBIDDEN_GO_TEXT`].
const FORBIDDEN_GO_COMMANDS: &[&str] = &["build", "env", "install", "run", "test", "version"];

/// Checks the workflows, the justfile and the Dependabot configuration: every
/// `just` recipe and xtask command they run must exist, and none may restore Go.
fn automation_problems(
    root: &Path,
    justfile: &str,
    commands: &KnownCommands,
) -> Result<Vec<String>, String> {
    let mut files = vec![("justfile".to_owned(), justfile.to_owned())];
    let mut paths = crate::tooling::workflow_files(root)?;
    paths.push(root.join(".github/dependabot.yml"));
    paths.sort();
    for path in paths {
        let contents = fs::read_to_string(&path)
            .map_err(|error| format!("cannot read {}: {error}", path.display()))?;
        let relative = path.strip_prefix(root).unwrap_or(&path);
        files.push((slash_path(relative), contents));
    }
    let mut problems = Vec::new();
    for (path, contents) in &files {
        let found = snippet_command_problems(contents, commands)
            .into_iter()
            .chain(go_tooling_problems(contents));
        problems.extend(found.map(|problem| format!("{path}: {problem}")));
    }
    if root.join(".go-version").exists() {
        problems.push(".go-version: a Go toolchain pin must not exist".into());
    }
    Ok(problems)
}

/// Returns problems for text that would install or run Go tooling.
fn go_tooling_problems(contents: &str) -> Vec<String> {
    let mut problems = FORBIDDEN_GO_TEXT
        .iter()
        .filter(|text| contents.contains(**text))
        .map(|text| format!("installs or runs Go tooling `{text}`"))
        .collect::<Vec<_>>();
    let words = contents.split_whitespace().collect::<Vec<_>>();
    for pair in words.windows(2) {
        if pair[0] == "go" && FORBIDDEN_GO_COMMANDS.contains(&pair[1]) {
            problems.push(format!("runs a host Go command `go {}`", pair[1]));
        }
    }
    problems
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::fs;
    use std::path::Path;

    use super::{
        Checked, Findings, KnownCommands, Recipe, automation_problems, check_document,
        command_problems, go_tooling_problems, is_command_check_exempt, justfile_entries,
        justfile_recipes, manifest_problems, python_subcommands, snippet_command_problems,
        tracker_problems, walk,
    };
    use crate::tooling::ScopedTempDir;

    fn names(names: &[&str]) -> BTreeSet<String> {
        names.iter().copied().map(str::to_owned).collect()
    }

    fn commands() -> KnownCommands {
        KnownCommands {
            recipes: names(&["check", "compare", "docs-check", "test"]),
            comparison: [("compare", names(&["run", "self-test"]))]
                .into_iter()
                .collect(),
        }
    }

    fn problems(relative: &str, contents: &str) -> Vec<String> {
        problems_in(
            Path::new("/nonexistent-docs-check-root"),
            relative,
            contents,
        )
    }

    fn problems_in(root: &Path, relative: &str, contents: &str) -> Vec<String> {
        findings(root, relative, contents).problems
    }

    fn warnings(relative: &str, contents: &str) -> Vec<String> {
        findings(
            Path::new("/nonexistent-docs-check-root"),
            relative,
            contents,
        )
        .warnings
    }

    fn findings(root: &Path, relative: &str, contents: &str) -> Findings {
        match check_document(root, Path::new(relative), contents, &commands()) {
            Checked::Empty => Findings::default(),
            Checked::Prose(found) | Checked::RustDocs(found) => found,
        }
    }

    /// Returns one sentence of `count` synthetic words.
    fn sentence(count: usize) -> String {
        let words = (1..=count)
            .map(|index| format!("w{index}"))
            .collect::<Vec<_>>();
        format!("{}.", words.join(" "))
    }

    #[test]
    fn reports_en_dash() {
        assert_eq!(
            problems("docs/A.md", "pages 1\u{2013}2\n"),
            ["docs/A.md: contains an en dash"]
        );
    }

    #[test]
    fn reports_star_and_emoji_presentation_selector() {
        assert_eq!(
            problems("docs/A.md", "rated \u{2b50}\n"),
            ["docs/A.md: contains an emoji"]
        );
        assert_eq!(
            problems("docs/A.md", "mark 1\u{fe0f}\n"),
            ["docs/A.md: contains an emoji"]
        );
    }

    #[test]
    fn reports_decorative_arrow_but_allows_arrows_block() {
        assert_eq!(
            problems("docs/A.md", "go \u{2b05}\n"),
            ["docs/A.md: contains an emoji"]
        );
        assert!(problems("docs/A.md", "a \u{2190} b \u{21d2} c\n").is_empty());
    }

    #[test]
    fn marketing_phrase_is_reported_once() {
        assert_eq!(
            problems("docs/A.md", "A best-in-class tool.\n"),
            ["docs/A.md: contains disallowed marketing phrase \"best-in-class\""]
        );
    }

    #[test]
    fn locates_package_description_line() {
        let manifest = "[features]\ndescription = []\n\n[package]\nname = \"demo\"\ndescriptions = 1\ndescription = \"A robust tool\"\n";
        assert_eq!(
            manifest_problems(Path::new("crates/demo/Cargo.toml"), manifest),
            ["crates/demo/Cargo.toml:7: package description uses disallowed phrase \"robust\""]
        );
        assert!(
            manifest_problems(
                Path::new("crates/demo/Cargo.toml"),
                "[package]\nname = \"demo\"\ndescription.workspace = true\n"
            )
            .is_empty()
        );
    }

    #[test]
    fn allows_technical_symbols() {
        let symbols = "a \u{2192} b, x \u{2265} y, 5 \u{212a}, \u{a7}3, wait\u{2026}, \u{2502} \u{d7} \u{b5}s\n";
        assert!(problems("docs/A.md", symbols).is_empty());
    }

    #[test]
    fn reports_style_phrases_as_whole_words_with_lines() {
        let contents = "# Title\n\nA Robust design.\nIt\u{2019}s worth noting that it is\nworth noting twice.\n\n| col | We leverage it |\n";
        assert_eq!(
            problems("docs/A.md", contents),
            [
                "docs/A.md:3: uses disallowed phrase \"robust\"",
                "docs/A.md:4: uses disallowed phrase \"it's worth noting\"",
                "docs/A.md:4: uses disallowed phrase \"it is worth noting\"",
                "docs/A.md:7: uses disallowed phrase \"leverage\"",
            ]
        );
    }

    #[test]
    fn ignores_style_phrases_in_code_links_and_compound_words() {
        let contents = "Use `robust` and ``seamless``, a non-robust path, robustness, robust_name.\n\
            See [the guide](https://example.com/robust) and https://example.com/leverage.\n\
            [ref]: https://example.com/utilize\n\
            \n```toml\nrobust = true\n```\n\n    ~~~\n    utilize\n    ~~~\n";
        assert!(problems("docs/A.md", contents).is_empty());
    }

    #[test]
    fn reports_marketing_phrase_once() {
        assert_eq!(
            problems("docs/A.md", "A blazing fast tool, blazing ahead.\n"),
            [
                "docs/A.md: contains disallowed marketing phrase \"blazing fast\"",
                "docs/A.md:1: uses disallowed phrase \"blazing\"",
            ]
        );
    }

    #[test]
    fn checks_style_phrases_in_rust_documentation() {
        let source = "//! Module docs.\nfn f() {} // robust\n/// A seamless helper.\n///\n/// ```\n/// let robust = 1;\n/// ```\nfn g() {}\n";
        assert_eq!(
            check_document(Path::new("."), Path::new("src/lib.rs"), source, &commands()),
            Checked::RustDocs(Findings {
                problems: vec!["src/lib.rs:3: uses disallowed phrase \"seamless\"".to_owned()],
                warnings: Vec::new(),
            })
        );
    }

    #[test]
    fn exempts_audits_from_style_phrases() {
        let contents = "A robust design.\n";
        assert_eq!(
            problems("testdata/allowlist-corpus/README.md", contents),
            ["testdata/allowlist-corpus/README.md:1: uses disallowed phrase \"robust\""]
        );
        assert!(problems("docs/dependency-audits/crate.md", contents).is_empty());
        assert_eq!(
            problems("CHANGELOG.md", contents),
            ["CHANGELOG.md:1: uses disallowed phrase \"robust\""]
        );
        assert_eq!(
            problems("docs/dependency-audits/crate.md", "a \u{2013} b\n"),
            ["docs/dependency-audits/crate.md: contains an en dash"]
        );
    }

    #[test]
    fn checks_frontmatter_description() {
        let contents = "---\nname: robust-skill\ndescription: Seamless\n  sync of state.\n---\n\nUse it to leverage data.\n";
        assert_eq!(
            problems(".agents/skills/demo/SKILL.md", contents),
            [
                ".agents/skills/demo/SKILL.md:3: uses disallowed phrase \"seamless\"",
                ".agents/skills/demo/SKILL.md:7: uses disallowed phrase \"leverage\"",
            ]
        );
        assert_eq!(
            problems(
                ".agents/skills/demo/SKILL.md",
                "---\ndescription: >\n  A robust tool.\n---\n"
            ),
            [".agents/skills/demo/SKILL.md:3: uses disallowed phrase \"robust\""]
        );
        assert_eq!(
            problems(
                ".agents/skills/demo/SKILL.md",
                "---\ndescription: Sync \u{2014} state.\n---\n"
            ),
            [".agents/skills/demo/SKILL.md: contains an em dash"]
        );
    }

    #[test]
    fn warns_about_long_sentences_in_paragraphs_only() {
        let long = sentence(41);
        let limit = sentence(40);
        let contents = format!(
            "# {long}\n\n{limit} Short one.\n\nIntro line\n{long}\n\n| {long} |\n\n```text\n{long}\n```\n\n- {limit}\n- {limit}\n"
        );
        assert_eq!(
            warnings("docs/A.md", &contents),
            ["docs/A.md:5: sentence has 43 words (limit 40)"]
        );
        assert!(problems("docs/A.md", &contents).is_empty());
        let unterminated = format!("Start {}\n", sentence(40).trim_end_matches('.'));
        assert_eq!(
            warnings("docs/A.md", &unterminated),
            ["docs/A.md:1: sentence has 41 words (limit 40)"]
        );
    }

    #[test]
    fn exempts_audits_and_rust_from_sentence_warnings() {
        let contents = format!("{}\n", sentence(41));
        assert_eq!(warnings("docs/A.md", &contents).len(), 1);
        assert_eq!(
            warnings("testdata/allowlist-corpus/README.md", &contents).len(),
            1
        );
        assert!(warnings("docs/dependency-audits/crate.md", &contents).is_empty());
        assert!(warnings("src/lib.rs", &format!("/// {contents}")).is_empty());
    }

    #[test]
    fn checks_package_descriptions() {
        let manifest = "[package]\nname = \"demo\"\ndescription = \"A robust \u{2013} seamless tool \u{2b50}\"\n";
        assert_eq!(
            manifest_problems(Path::new("crates/demo/Cargo.toml"), manifest),
            [
                "crates/demo/Cargo.toml:3: package description contains an en dash",
                "crates/demo/Cargo.toml:3: package description contains an emoji",
                "crates/demo/Cargo.toml:3: package description uses disallowed phrase \"robust\"",
                "crates/demo/Cargo.toml:3: package description uses disallowed phrase \"seamless\"",
            ]
        );
        assert!(
            manifest_problems(
                Path::new("crates/demo/Cargo.toml"),
                "[package]\nname = \"demo\"\ndescription = \"Safe bounded decoder\"\n"
            )
            .is_empty()
        );
        assert!(
            manifest_problems(Path::new("Cargo.toml"), "[workspace]\nmembers = []\n").is_empty()
        );
        assert_eq!(
            manifest_problems(Path::new("Cargo.toml"), "[package\n").len(),
            1
        );
    }

    #[test]
    fn collects_first_party_manifests() {
        let root = ScopedTempDir::new("docs-check-manifests").unwrap();
        for directory in [
            "crates/a/fuzz",
            "crates/a/target",
            ".tmp/copy",
            "testdata/allowlist-corpus",
            "vendor/b",
        ] {
            fs::create_dir_all(root.path.join(directory)).unwrap();
        }
        for file in [
            "Cargo.toml",
            "crates/a/Cargo.toml",
            "crates/a/fuzz/Cargo.toml",
            "crates/a/target/Cargo.toml",
            ".tmp/copy/Cargo.toml",
            "testdata/allowlist-corpus/Cargo.toml",
            "vendor/b/Cargo.toml",
        ] {
            fs::write(root.path.join(file), "[workspace]\n").unwrap();
        }
        let tree = walk(&root.path).unwrap();
        let manifests = tree
            .manifests
            .iter()
            .map(|path| super::slash_path(path))
            .collect::<Vec<_>>();
        assert_eq!(
            manifests,
            [
                "Cargo.toml",
                "crates/a/Cargo.toml",
                "crates/a/fuzz/Cargo.toml"
            ]
        );
        assert!(tree.documents.is_empty());
    }

    #[test]
    fn reports_em_dash() {
        assert_eq!(
            problems("docs/A.md", "one \u{2014} two\n"),
            ["docs/A.md: contains an em dash"]
        );
    }

    #[test]
    fn reports_emoji() {
        assert_eq!(
            problems("docs/A.md", "done \u{1f680}\n"),
            ["docs/A.md: contains an emoji"]
        );
    }

    #[test]
    fn reports_banned_phrase() {
        assert_eq!(
            problems("docs/A.md", "A Blazing Fast scanner.\n"),
            ["docs/A.md: contains disallowed marketing phrase \"blazing fast\""]
        );
    }

    #[test]
    fn checks_rust_documentation_comments_only() {
        let source = "//! Module docs \u{2014} here.\nfn f() {} // blazing fast\n";
        assert_eq!(
            check_document(Path::new("."), Path::new("src/lib.rs"), source, &commands()),
            Checked::RustDocs(Findings {
                problems: vec!["src/lib.rs: contains an em dash".to_owned()],
                warnings: Vec::new(),
            })
        );
        assert_eq!(
            check_document(
                Path::new("."),
                Path::new("src/a.rs"),
                "fn f() {}\n",
                &commands()
            ),
            Checked::Empty
        );
    }

    #[test]
    fn reports_broken_links_and_missing_anchors() {
        let root = ScopedTempDir::new("docs-check-links").unwrap();
        fs::create_dir(root.path.join("docs")).unwrap();
        fs::write(
            root.path.join("docs/B.md"),
            "# B\n\n## The `run` command (Unix)\n\n## Notes\n\n## Notes\n\n```md\n# Not a heading\n```\n",
        )
        .unwrap();
        fs::write(root.path.join("docs/data.json"), "{}\n").unwrap();
        let contents = "# Top\n\n[ok](B.md#the-run-command-unix) [twice](B.md#notes-1) \
                        [self](#top) [web](https://example.com/#x) [data](data.json#key) \
                        [gone](C.md#x) [lost](B.md#not-a-heading) [missing](#nowhere)\n\n\
                        [defined]: B.md#notes\n[undefined]: B.md#other \"Title\"\n\
                        [absent]: D.md\n\n```md\n[fenced]: E.md\n```\n";
        assert_eq!(
            problems_in(&root.path, "docs/A.md", contents),
            [
                "docs/A.md: broken local documentation link \"C.md\"",
                "docs/A.md: links to missing anchor \"#not-a-heading\" in \"B.md\"",
                "docs/A.md: links to missing anchor \"#nowhere\"",
                "docs/A.md: links to missing anchor \"#other\" in \"B.md\"",
                "docs/A.md: broken local documentation link \"D.md\"",
            ]
        );
    }

    #[test]
    fn link_check_skips_links_in_code() {
        let root = ScopedTempDir::new("docs-check-code-links").unwrap();
        fs::create_dir(root.path.join("docs")).unwrap();
        let contents = "# Top\n\nSee [`code`](C.md), `[x](inline.md)` and\n\
                        ``a `[y](double.md)` b``.\n\n\
                        ```md\n[fenced](fenced.md)\n```\n\n\
                        ~~~~\n```\n[tilde](tilde.md)\n~~~~\n\n\
                        An open ` here, then [after](after.md).\n";
        assert_eq!(
            problems_in(&root.path, "docs/A.md", contents),
            [
                "docs/A.md: broken local documentation link \"C.md\"",
                "docs/A.md: broken local documentation link \"after.md\"",
            ]
        );
    }

    #[test]
    fn heading_anchors_follow_the_github_rules() {
        let anchors = super::markdown_anchors(
            "# Moving from Gitleaks\n## Names to use ##\n### `just ci` and `just security`\n\
             ## Go, Python & Node.js\n## [Linked](other.md) text\n## Notes\n## Notes\n\
             #NoSpace\n    # Indented code\n## Caf\u{e9} 1.2\n",
        );
        assert_eq!(
            anchors.into_iter().collect::<Vec<_>>(),
            [
                "caf\u{e9}-12",
                "go-python--nodejs",
                "just-ci-and-just-security",
                "linked-text",
                "moving-from-gitleaks",
                "names-to-use",
                "notes",
                "notes-1",
            ]
        );
    }

    #[test]
    fn reports_every_problem_in_one_run() {
        let found = problems("docs/A.md", "one \u{2014} two, world-class\n");
        assert_eq!(
            found,
            [
                "docs/A.md: contains an em dash",
                "docs/A.md: contains disallowed marketing phrase \"world-class\"",
            ]
        );
    }

    #[test]
    fn reports_links_into_local_scratch() {
        let found = problems(
            "docs/A.md",
            "[plan](../.tmp/plan/GOAL.md) [other](.tmp/x.md)\n",
        );
        assert_eq!(found.len(), 2);
        assert!(
            found
                .iter()
                .all(|problem| problem.contains("local scratch path"))
        );
    }

    #[test]
    fn parses_justfile_recipes() {
        let justfile = "set default-list\n\
            set windows-shell := [\"powershell.exe\"]\n\
            version := \"1\"\n\
            # Comment: not a recipe\n\
            alias t := test\n\
            \n\
            [unix]\n\
            doctor:\n    just --version\n\
            [windows]\n\
            doctor:\n    just --version\n\
            test:\n    echo test\n\
            check: docs-check\n    echo check\n\
            [positional-arguments]\n\
            compare *arguments:\n    echo \"$@\"\n\
            build target='x':\n    echo\n\
            @quiet:\n    echo\n\
            [private]\n\
            hidden:\n    echo\n\
            [unix, private]\n\
            hidden-too:\n    echo\n\
            _helper:\n    echo\n";
        let parsed = justfile_recipes(justfile);
        let expected = ["build", "check", "compare", "doctor", "quiet", "t", "test"]
            .into_iter()
            .map(str::to_owned)
            .collect::<BTreeSet<_>>();
        assert_eq!(parsed, expected);
    }

    #[test]
    fn justfile_entries_keep_attributes_headers_and_commands() {
        let justfile = "set default-list\n\n# Run tests.\ntest:\n    bazelisk test //:test\n\n\
                        [unix]\n[positional-arguments]\nfuzz *arguments:\n    run \"$@\"\n\n\
                        [unix, private]\nalias f := fuzz\n\
                        name := \"value\"\nci: test\n    first\n\n    second\n";
        assert_eq!(
            justfile_entries(justfile),
            [
                Recipe {
                    name: "test",
                    attributes: vec![],
                    header: "test:",
                    commands: vec!["bazelisk test //:test"],
                },
                Recipe {
                    name: "fuzz",
                    attributes: vec!["unix", "positional-arguments"],
                    header: "fuzz *arguments:",
                    commands: vec!["run \"$@\""],
                },
                Recipe {
                    name: "f",
                    attributes: vec!["unix", "private"],
                    header: "alias f := fuzz",
                    commands: vec![],
                },
                Recipe {
                    name: "ci",
                    attributes: vec![],
                    header: "ci: test",
                    commands: vec!["first", "second"],
                },
            ]
        );
    }

    #[test]
    fn parses_repository_justfile() {
        let root = crate::workspace_root().unwrap();
        let justfile = fs::read_to_string(root.join("justfile")).unwrap();
        let parsed = justfile_recipes(&justfile);
        for recipe in ["check", "docs-check", "doctor", "perf-run", "test"] {
            assert!(parsed.contains(recipe), "missing {recipe}");
        }
        assert!(!parsed.contains("set"));
    }

    #[test]
    fn validates_just_commands_in_code_only() {
        let commands = commands();
        assert!(command_problems("Run `just check` and `just --list`.\n", &commands).is_empty());
        assert!(command_problems("Use `just <recipe>` or `just {name}`.\n", &commands).is_empty());
        assert!(
            command_problems("This works just as before, just the same.\n", &commands).is_empty()
        );
        assert_eq!(
            command_problems("Run `just lint`.\n", &commands),
            ["names unknown just recipe `just lint`"]
        );
        assert_eq!(
            command_problems(
                "```sh\njust test # just as before\njust lint\n```\n",
                &commands
            ),
            ["names unknown just recipe `just lint`"]
        );
        assert!(command_problems("```rust\n// just lint\n```\n", &commands).is_empty());
    }

    #[test]
    fn reads_inline_code_across_wrapped_lines() {
        let contents = "Run `bazelisk run\n//crates/xtask:xtask -- nope-check` now.\n";
        assert_eq!(
            command_problems(contents, &commands()),
            ["names unknown xtask command `bazelisk run //crates/xtask:xtask -- nope-check`"]
        );
    }

    #[test]
    fn validates_cargo_xtask_commands() {
        let commands = commands();
        assert!(command_problems("`cargo xtask docs-check`\n", &commands).is_empty());
        assert!(command_problems("`cargo xtask fuzz [ARGS]`\n", &commands).is_empty());
        assert!(
            command_problems(
                "`bazelisk run //crates/xtask:xtask -- pins check`\n",
                &commands
            )
            .is_empty()
        );
        assert_eq!(
            command_problems("`cargo xtask nope-check`\n", &commands),
            ["names unknown xtask command `cargo xtask nope-check`"]
        );
        assert_eq!(
            command_problems("`cargo xtask pins compare`\n", &commands),
            ["names unknown xtask pins target `cargo xtask pins compare`"]
        );
    }

    #[test]
    fn validates_generate_targets() {
        let commands = commands();
        assert!(
            command_problems(
                "`cargo xtask generate archive-fuzz-seeds OUTPUT --check`\n",
                &commands
            )
            .is_empty()
        );
        assert!(command_problems("`cargo xtask generate <target>`\n", &commands).is_empty());
        assert_eq!(
            command_problems("`cargo xtask generate nope-corpus`\n", &commands),
            ["names unknown xtask generate target `cargo xtask generate nope-corpus`"]
        );
    }

    #[test]
    fn skips_command_checks_for_release_notes() {
        assert!(is_command_check_exempt(Path::new("CHANGELOG.md")));
        assert!(!is_command_check_exempt(Path::new(
            "testdata/allowlist-corpus/README.md"
        )));
        assert!(!is_command_check_exempt(Path::new("docs/TESTING.md")));
        assert!(is_command_check_exempt(Path::new(
            "docs/dependency-audits/compcol-0.7.8.md"
        )));
        assert!(is_command_check_exempt(Path::new(
            "benchmarks/comparison/PROTOCOL-2026-11.md"
        )));
        assert!(is_command_check_exempt(Path::new(
            "benchmarks/comparison/results-0.2.0.md"
        )));
        assert!(!is_command_check_exempt(Path::new(
            "benchmarks/comparison/workloads/README.md"
        )));
        assert!(!is_command_check_exempt(Path::new(
            "docs/dev/comparison.md"
        )));
        let retired = "Run `cargo xtask nope-check`.\n";
        assert_eq!(
            problems("testdata/allowlist-corpus/README.md", retired).len(),
            1
        );
        assert!(problems("CHANGELOG.md", retired).is_empty());
        assert_eq!(problems("docs/TESTING.md", retired).len(), 1);
        assert_eq!(
            problems("CHANGELOG.md", "one \u{2014} two\n"),
            ["CHANGELOG.md: contains an em dash"]
        );
    }

    #[test]
    fn bans_tracker_paths_outside_scratch() {
        let root = ScopedTempDir::new("docs-check-trackers").unwrap();
        for directory in [
            "docs/plans",
            "docs/validation",
            "crates/a",
            ".tmp/work",
            "target",
        ] {
            fs::create_dir_all(root.path.join(directory)).unwrap();
        }
        for file in [
            "docs/ROADMAP.md",
            "docs/GUIDE.md",
            "crates/a/HANDOFF.md",
            "PROGRESS.md",
            "BETA_READINESS.md",
            ".tmp/work/PROGRESS.md",
            "target/ROADMAP.md",
        ] {
            fs::write(root.path.join(file), "# Note\n").unwrap();
        }
        let tree = walk(&root.path).unwrap();
        let found = tracker_problems(&tree);
        let paths = found
            .iter()
            .map(|problem| problem.split_once(':').unwrap().0)
            .collect::<Vec<_>>();
        assert_eq!(
            paths,
            [
                "BETA_READINESS.md",
                "PROGRESS.md",
                "crates/a/HANDOFF.md",
                "docs/ROADMAP.md",
                "docs/plans",
                "docs/validation",
            ]
        );
        assert!(
            tree.documents
                .iter()
                .all(|path| !path.starts_with(".tmp") && !path.starts_with("target"))
        );
    }

    #[test]
    fn binding_and_pin_subcommands_are_checked() {
        for (command, valid) in [("bindings", "python-version"), ("pins", "check")] {
            assert!(super::xtask_problems("cargo xtask", &[command, valid]).is_empty());
            assert_eq!(
                super::xtask_problems("cargo xtask", &[command, "not-a-command"]),
                [format!(
                    "names unknown xtask {command} target `cargo xtask {command} not-a-command`"
                )]
            );
        }
    }

    #[test]
    fn automation_commands_and_go_tooling_are_checked() {
        let commands = commands();
        let workflow = "      - run: cargo xtask nope-check\n      - run: just check\n";
        assert_eq!(
            snippet_command_problems(workflow, &commands),
            ["names unknown xtask command `cargo xtask nope-check`"]
        );
        assert!(go_tooling_problems("run: bazelisk test //:ci\n").is_empty());
        assert_eq!(go_tooling_problems("run: go version\n").len(), 1);
        assert_eq!(go_tooling_problems("uses: actions/setup-go@v5\n").len(), 1);
        let root = crate::workspace_root().unwrap();
        let justfile = fs::read_to_string(root.join("justfile")).unwrap();
        let commands = KnownCommands::read(&root, justfile_recipes(&justfile)).unwrap();
        assert_eq!(
            automation_problems(&root, &justfile, &commands).unwrap(),
            Vec::<String>::new()
        );
    }

    #[test]
    fn validates_comparison_subcommands() {
        let commands = commands();
        for contents in [
            "Run `just compare run --out RUN`.\n",
            "Run `just compare self-test` or `just compare --help`.\n",
            "Run `bazelisk run //benchmarks/comparison/harness:compare -- run`.\n",
            "```sh\njust compare <command>\n```\n",
        ] {
            assert!(
                command_problems(contents, &commands).is_empty(),
                "{contents}"
            );
        }
        assert_eq!(
            command_problems("Run `just compare scan --out RUN`.\n", &commands),
            ["names unknown compare subcommand `just compare scan`"]
        );
        assert_eq!(
            command_problems(
                "```sh\nbazelisk run //benchmarks/comparison/harness:compare -- scan\n```\n",
                &commands
            ),
            ["names unknown compare subcommand \
                 `bazelisk run //benchmarks/comparison/harness:compare -- scan`"]
        );
    }

    #[test]
    fn reads_the_comparison_subcommands_from_the_python_tools() {
        let source = "commands = parser.add_subparsers(dest='command')\n\
                      run = commands.add_parser('run', help='measure')\n\
                      commands.add_parser(\"self-test\")\n\
                      run.add_argument('--mode', choices=('dir', 'git'))\n";
        assert_eq!(python_subcommands(source), names(&["run", "self-test"]));

        let root = crate::workspace_root().unwrap();
        let commands = KnownCommands::read(&root, BTreeSet::new()).unwrap();
        for (recipe, expected) in [
            ("compare", &["report", "run", "score", "self-test"][..]),
            (
                "compare-quality",
                &["credata", "generate", "self-test", "verify"],
            ),
            (
                "compare-workloads",
                &["fetch", "generate", "matrix", "self-test", "verify"],
            ),
        ] {
            assert_eq!(commands.comparison[recipe], names(expected), "{recipe}");
        }
    }
}
