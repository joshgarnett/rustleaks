//! The third-party notices of one binding library as one plain-text file.
//!
//! The catalog in `release/licenses/` covers the build graph of the CLI. A
//! binding library holds less: `rustleaks-core` and the crates it depends
//! on, and the runtime components that the caller names. This module picks
//! those components from the catalog of one target and writes a component
//! table followed by each distinct license and notice text once. An HTML
//! notice, such as the Rust standard library's `COPYRIGHT-library.html`, is
//! written as text, and each license block in it joins the shared texts.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::Path;

use serde_json::Value;

use super::{CATALOG, array, components, read_json, read_regular, string};

/// The crate that the binding libraries build.
const LIBRARY_CRATE: &str = "rustleaks-ffi";

/// The crates of the `rustleaks-ffi` closure in `Cargo.lock` that the
/// notice catalog does not list. `Cargo.lock` lists `indexmap` as a
/// dependency of `toml`, and `equivalent` and `hashbrown` as dependencies of
/// `indexmap`, but `toml` and `serde_json` use `indexmap` only through an
/// optional feature that the release build does not turn on, so the release
/// build of the library does not link them.
const OMITTED_FROM_CATALOG: &[&str] = &["equivalent", "hashbrown", "indexmap"];

/// Returns the notices file of the binding library for `target`.
///
/// `runtimes` lists catalog ID prefixes of the runtime components that the
/// library holds, such as `runtime:rust-standard-library-`. Each prefix must
/// match exactly one runtime component of the target. `header` starts the
/// file.
pub(in crate::release_artifact) fn text(
    root: &Path,
    target: &str,
    runtimes: &[&str],
    header: &str,
) -> Result<String, String> {
    let bundle = super::load(root, target, None)?;
    let catalog = read_json(root, CATALOG)?;
    let lock = String::from_utf8(read_regular(root, "Cargo.lock")?)
        .map_err(|error| format!("Cargo.lock is not UTF-8: {error}"))?;
    let selected = select(&catalog, &bundle.index, &lock, runtimes)?;
    render(&selected, &bundle.files, header)
}

/// Picks the target components that the library holds: the crates of the
/// `Cargo.lock` closure of `rustleaks-ffi` that the catalog lists for the
/// target, and one runtime component for each prefix.
///
/// `Cargo.lock` records the dependencies of the features that any workspace
/// crate turns on, so the closure can hold crates that the release build
/// does not use; the catalog, which follows the release build of the
/// command, leaves those out. The library links `rustleaks-core` as the
/// command does, so each crate it reaches through `rustleaks-core` is in the
/// catalog. A direct dependency of the library crate that the catalog lacks
/// is an error, because its notices would be missing.
fn select<'a>(
    catalog: &Value,
    target_index: &'a Value,
    lock: &str,
    runtimes: &[&str],
) -> Result<Vec<&'a Value>, String> {
    let lock = LockFile::parse(lock)?;
    let closure = lock.closure(LIBRARY_CRATE)?;
    let known = components(catalog)?
        .iter()
        .filter(|component| is_package(component))
        .map(|component| {
            Ok((
                string(component, "name")?.to_owned(),
                string(component, "version")?.to_owned(),
            ))
        })
        .collect::<Result<BTreeSet<_>, String>>()?;
    // The closure crates that the catalog leaves out are reviewed: each is
    // a dependency of a feature that only another workspace crate turns
    // on. A change to the set must be reviewed again. The library crate
    // itself is Rustleaks, which the module's LICENSE and NOTICE cover.
    let omitted = closure
        .iter()
        .filter(|key| key.0 != LIBRARY_CRATE && !known.contains(*key))
        .map(|(name, _)| name.as_str())
        .collect::<BTreeSet<_>>();
    if omitted != OMITTED_FROM_CATALOG.iter().copied().collect() {
        return Err(format!(
            "the {LIBRARY_CRATE} closure in Cargo.lock has the crates {omitted:?} outside the \
             notice catalog, not the reviewed {OMITTED_FROM_CATALOG:?}; check whether the \
             library links them and update OMITTED_FROM_CATALOG"
        ));
    }
    for dependency in lock.direct(LIBRARY_CRATE)? {
        let key = (dependency.name.clone(), dependency.version.clone());
        if !known.contains(&key) {
            return Err(format!(
                "{} {} is a dependency of {LIBRARY_CRATE} but not in the notice catalog",
                key.0, key.1
            ));
        }
    }
    let mut packages = Vec::new();
    let mut found = vec![0_usize; runtimes.len()];
    let mut runtime_components = Vec::new();
    for component in components(target_index)? {
        let id = string(component, "id")?;
        if is_package(component) {
            let key = (
                string(component, "name")?.to_owned(),
                string(component, "version")?.to_owned(),
            );
            if closure.contains(&key) {
                packages.push(component);
            }
        } else if let Some(index) = runtimes.iter().position(|prefix| id.starts_with(prefix)) {
            found[index] += 1;
            runtime_components.push(component);
        }
    }
    for (prefix, count) in runtimes.iter().zip(found) {
        if count != 1 {
            return Err(format!(
                "the notice catalog has {count} runtime components that start with {prefix}, not one"
            ));
        }
    }
    if packages.is_empty() {
        return Err(format!(
            "the notice catalog lists no crate of the {LIBRARY_CRATE} closure for this target"
        ));
    }
    packages.sort_by_key(|component| component["name"].as_str());
    runtime_components.sort_by_key(|component| component["name"].as_str());
    packages.extend(runtime_components);
    Ok(packages)
}

fn is_package(component: &Value) -> bool {
    component["id"]
        .as_str()
        .is_some_and(|id| id.starts_with("pkg:"))
}

/// One package of `Cargo.lock`.
struct LockPackage {
    name: String,
    version: String,
    /// The dependencies as `Cargo.lock` writes them: "name",
    /// "name version" or "name version (source)".
    dependencies: Vec<String>,
}

struct LockFile {
    packages: Vec<LockPackage>,
}

impl LockFile {
    fn parse(text: &str) -> Result<Self, String> {
        let table: toml::Table = text
            .parse()
            .map_err(|error| format!("cannot parse Cargo.lock: {error}"))?;
        let packages = table
            .get("package")
            .and_then(toml::Value::as_array)
            .ok_or("Cargo.lock has no packages")?
            .iter()
            .map(|package| {
                let field = |key: &str| {
                    package
                        .get(key)
                        .and_then(toml::Value::as_str)
                        .map(str::to_owned)
                        .ok_or_else(|| format!("a Cargo.lock package has no {key}"))
                };
                let dependencies = package
                    .get("dependencies")
                    .and_then(toml::Value::as_array)
                    .map(|values| {
                        values
                            .iter()
                            .filter_map(toml::Value::as_str)
                            .map(str::to_owned)
                            .collect()
                    })
                    .unwrap_or_default();
                Ok(LockPackage {
                    name: field("name")?,
                    version: field("version")?,
                    dependencies,
                })
            })
            .collect::<Result<Vec<_>, String>>()?;
        Ok(Self { packages })
    }

    fn find(&self, reference: &str) -> Result<&LockPackage, String> {
        let mut parts = reference.split(' ');
        let name = parts.next().unwrap_or_default();
        let version = parts.next();
        let matches = self
            .packages
            .iter()
            .filter(|package| {
                package.name == name && version.is_none_or(|version| version == package.version)
            })
            .collect::<Vec<_>>();
        match matches.as_slice() {
            [package] => Ok(package),
            _ => Err(format!(
                "Cargo.lock dependency {reference:?} matches {} packages",
                matches.len()
            )),
        }
    }

    /// The packages that `start` names as dependencies.
    fn direct(&self, start: &str) -> Result<Vec<&LockPackage>, String> {
        self.find(start)?
            .dependencies
            .iter()
            .map(|dependency| self.find(dependency))
            .collect()
    }

    /// The packages reachable from `start`, as name and version, `start`
    /// included.
    fn closure(&self, start: &str) -> Result<BTreeSet<(String, String)>, String> {
        let mut reached = BTreeSet::new();
        let mut pending = vec![self.find(start)?];
        while let Some(package) = pending.pop() {
            if !reached.insert((package.name.clone(), package.version.clone())) {
                continue;
            }
            for dependency in &package.dependencies {
                pending.push(self.find(dependency)?);
            }
        }
        Ok(reached)
    }
}

/// The distinct texts of the file, in order of first use, with the
/// documents that use each one.
#[derive(Default)]
struct Texts {
    entries: Vec<(String, Vec<String>)>,
    numbers: BTreeMap<String, usize>,
}

impl Texts {
    /// Adds a text used by `user` and returns its number, counting from 1.
    fn add(&mut self, text: String, user: String) -> usize {
        if let Some(&number) = self.numbers.get(&text) {
            let users = &mut self.entries[number - 1].1;
            if !users.contains(&user) {
                users.push(user);
            }
            return number;
        }
        self.entries.push((text.clone(), vec![user]));
        let number = self.entries.len();
        self.numbers.insert(text, number);
        number
    }
}

fn render(
    components: &[&Value],
    files: &BTreeMap<String, Vec<u8>>,
    header: &str,
) -> Result<String, String> {
    let mut texts = Texts::default();
    let mut details = String::new();
    let mut html_sections = String::new();
    let mut rows = Vec::new();
    for component in components {
        let name = string(component, "name")?;
        let version = string(component, "version")?;
        let label = format!("{name} {version}");
        let license = component["license_expression"]
            .as_str()
            .unwrap_or("not one SPDX expression; see its texts");
        rows.push([name, version, license]);
        let _ = writeln!(details, "{label}");
        let _ = writeln!(details, "  License: {license}");
        let _ = writeln!(details, "  Source: {}", source_text(&component["source"]));
        let documents = array(component, "documents")?;
        for document in documents {
            let path = string(document, "archive_path")?;
            let original = string(document, "original_path")?;
            let bytes = files
                .get(path)
                .ok_or_else(|| format!("the notice bundle has no {path}"))?;
            let Ok(content) = std::str::from_utf8(bytes) else {
                // A binary document, such as a .docx file, needs a reviewed
                // text copy of the same original document.
                let copied = documents.iter().any(|other| {
                    other["original_path"].as_str() == Some(original)
                        && other["archive_path"].as_str() != Some(path)
                        && other["archive_path"]
                            .as_str()
                            .and_then(|other| files.get(other))
                            .is_some_and(|bytes| std::str::from_utf8(bytes).is_ok())
                });
                if !copied {
                    return Err(format!("{path} is not text and has no text copy"));
                }
                continue;
            };
            let user = format!("{label}, {original}");
            if original.ends_with(".html") {
                let section = html_text(content, &mut |block| {
                    format!("text {}", texts.add(block, user.clone()))
                })?;
                let _ = writeln!(details, "  {original}: section 3");
                let _ = writeln!(html_sections, "{label}: {original}\n\n{section}");
            } else {
                let number = texts.add(normalize(content), user);
                // A reviewed text copy of another document, such as the
                // text of a .docx file, names its own file too.
                let file = path.rsplit('/').next().unwrap_or(path);
                if original.ends_with(".docx") && !file.ends_with(".docx") {
                    let _ = writeln!(details, "  {original} as text ({file}): text {number}");
                } else {
                    let _ = writeln!(details, "  {original}: text {number}");
                }
            }
        }
        details.push('\n');
    }

    let mut out = String::new();
    out.push_str(header.trim_end());
    out.push_str("\n\n");
    heading(&mut out, "1. Components");
    table(&mut out, ["Component", "Version", "License"], &rows);
    out.push('\n');
    heading(&mut out, "2. License and notice files of each component");
    out.push_str(&details);
    heading(&mut out, "3. Notices written as HTML");
    if html_sections.is_empty() {
        out.push_str("None.\n\n");
    } else {
        out.push_str(
            "These notices are converted from HTML to text. Each license block in\n\
             them is replaced by the number of its text in section 4.\n\n",
        );
        out.push_str(&html_sections);
    }
    heading(&mut out, "4. Texts");
    for (index, (text, users)) in texts.entries.iter().enumerate() {
        let title = format!("Text {}", index + 1);
        let _ = writeln!(out, "{title}\n{}", "-".repeat(title.len()));
        out.push_str("Used by:\n");
        for user in users {
            let _ = writeln!(out, "- {user}");
        }
        out.push('\n');
        out.push_str(text);
        out.push('\n');
    }
    Ok(out)
}

fn heading(out: &mut String, title: &str) {
    let _ = writeln!(out, "{title}\n{}\n", "=".repeat(title.len()));
}

fn table(out: &mut String, columns: [&str; 3], rows: &[[&str; 3]]) {
    let mut widths = columns.map(str::len);
    for row in rows {
        for (width, cell) in widths.iter_mut().zip(row) {
            *width = (*width).max(cell.len());
        }
    }
    let line = |out: &mut String, cells: [&str; 3]| {
        let text = format!(
            "{:w0$}  {:w1$}  {}",
            cells[0],
            cells[1],
            cells[2],
            w0 = widths[0],
            w1 = widths[1]
        );
        out.push_str(text.trim_end());
        out.push('\n');
    };
    line(out, columns);
    line(
        out,
        [
            &"-".repeat(widths[0]),
            &"-".repeat(widths[1]),
            &"-".repeat(widths[2]),
        ],
    );
    for row in rows {
        line(out, *row);
    }
}

fn source_text(source: &Value) -> String {
    match source["kind"].as_str() {
        Some("registry") => "crates.io".to_owned(),
        Some("workspace") => "https://github.com/joshgarnett/rustleaks".to_owned(),
        _ => {
            if let Some(url) = source["url"].as_str() {
                url.to_owned()
            } else if let (Some(provider), Some(version)) = (
                source["provider"].as_str(),
                source["toolset_version"].as_str(),
            ) {
                format!("{provider} toolset {version}")
            } else {
                source["kind"].as_str().unwrap_or("unknown").to_owned()
            }
        }
    }
}

/// Ends a text with exactly one line break, so texts that differ only in
/// trailing blank lines are stored once.
fn normalize(text: &str) -> String {
    let mut text = text.trim_end().to_owned();
    text.push('\n');
    text
}

/// Converts an HTML notice to text. Tags are dropped, block elements start
/// new lines, and link targets that differ from the link text follow it in
/// parentheses. Each `<pre>` block goes to `block`, which returns the words
/// to write in its place. Unknown character references are an error, so no
/// text is lost.
fn html_text(html: &str, block: &mut dyn FnMut(String) -> String) -> Result<String, String> {
    let mut out = String::new();
    let mut line = String::new();
    let mut link: Option<(String, usize)> = None;
    let mut rest = html;
    while let Some(start) = rest.find('<') {
        push_inline(&mut line, &decode(&rest[..start])?);
        rest = &rest[start..];
        let end = rest
            .find('>')
            .ok_or("an HTML notice has a tag without an end")?;
        let tag = &rest[1..end];
        rest = &rest[end + 1..];
        let closing = tag.starts_with('/');
        let name = tag
            .trim_start_matches('/')
            .split(|character: char| character.is_whitespace() || character == '/')
            .next()
            .unwrap_or_default()
            .to_ascii_lowercase();
        match (name.as_str(), closing) {
            ("head", false) => {
                let close = rest
                    .find("</head>")
                    .ok_or("an HTML notice has no </head>")?;
                rest = &rest[close + "</head>".len()..];
            }
            ("pre", false) => {
                let close = rest.find("</pre>").ok_or("an HTML notice has no </pre>")?;
                let content = decode(&rest[..close])?;
                rest = &rest[close + "</pre>".len()..];
                let content = content.strip_prefix('\n').unwrap_or(&content);
                let words = block(normalize(content));
                let label = line.trim().trim_end_matches(':').to_owned();
                line.clear();
                if label.is_empty() {
                    let _ = writeln!(out, "{words}");
                } else {
                    let _ = writeln!(out, "{label}: {words}");
                }
            }
            ("a", false) => {
                let href = attribute(tag, "href").unwrap_or_default();
                link = Some((decode(&href)?, line.len()));
            }
            ("a", true) => {
                if let Some((href, start)) = link.take() {
                    let text = line.get(start..).unwrap_or_default().trim().to_owned();
                    if !href.is_empty() && !href.starts_with('#') && href != text {
                        push_inline(&mut line, &format!(" ({href})"));
                    }
                }
            }
            ("p" | "div" | "li" | "ul" | "br" | "details" | "body" | "html", _) => {
                flush(&mut out, &mut line);
                if closing && name == "div" {
                    blank_line(&mut out);
                }
            }
            ("h1" | "h2" | "h3", _) => {
                flush(&mut out, &mut line);
                blank_line(&mut out);
            }
            // Inline markup and the document type carry no text of their
            // own.
            ("b" | "code" | "summary" | "!doctype", _) => {}
            // An element that this function does not know might hold text
            // that needs its own treatment, so it is an error.
            _ => return Err(format!("an HTML notice has the unknown tag <{tag}>")),
        }
    }
    push_inline(&mut line, &decode(rest)?);
    flush(&mut out, &mut line);
    let mut text = String::new();
    let mut blank = false;
    for line in out.lines() {
        if line.is_empty() {
            blank = !text.is_empty();
            continue;
        }
        if blank {
            text.push('\n');
            blank = false;
        }
        text.push_str(line);
        text.push('\n');
    }
    text.push('\n');
    Ok(text)
}

/// Appends HTML text to a line, with each run of white space as one space.
fn push_inline(line: &mut String, text: &str) {
    if text.starts_with(char::is_whitespace) && !line.is_empty() && !line.ends_with(' ') {
        line.push(' ');
    }
    let words = text.split_whitespace().collect::<Vec<_>>();
    line.push_str(&words.join(" "));
    if !words.is_empty() && text.ends_with(char::is_whitespace) {
        line.push(' ');
    }
}

fn flush(out: &mut String, line: &mut String) {
    let text = line.trim();
    if !text.is_empty() {
        out.push_str(text);
        out.push('\n');
    }
    line.clear();
}

fn blank_line(out: &mut String) {
    if !out.is_empty() && !out.ends_with("\n\n") {
        out.push('\n');
    }
}

fn attribute(tag: &str, name: &str) -> Option<String> {
    let start = tag.find(&format!("{name}=\""))? + name.len() + 2;
    let end = tag[start..].find('"')?;
    Some(tag[start..start + end].to_owned())
}

/// Decodes the character references of HTML text.
fn decode(text: &str) -> Result<String, String> {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(start) = rest.find('&') {
        out.push_str(&rest[..start]);
        rest = &rest[start..];
        let end = rest
            .find(';')
            .filter(|end| *end <= 10)
            .ok_or_else(|| format!("an HTML notice has a bare & before {:?}", rest.get(..10)))?;
        let reference = &rest[1..end];
        let character = match reference {
            "amp" => '&',
            "lt" => '<',
            "gt" => '>',
            "quot" => '"',
            "apos" => '\'',
            "nbsp" => '\u{a0}',
            _ => {
                let number = if let Some(hex) = reference
                    .strip_prefix("#x")
                    .or_else(|| reference.strip_prefix("#X"))
                {
                    u32::from_str_radix(hex, 16).ok()
                } else {
                    reference
                        .strip_prefix('#')
                        .and_then(|decimal| decimal.parse().ok())
                };
                number.and_then(char::from_u32).ok_or_else(|| {
                    format!("an HTML notice has the unknown reference &{reference};")
                })?
            }
        };
        out.push(character);
        rest = &rest[end + 1..];
    }
    out.push_str(rest);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tooling::ScopedTempDir;

    /// Copies the notice inputs into a new folder as regular files. Bazel
    /// gives tests their inputs as symbolic links, which the notice readers
    /// refuse.
    fn regular_inputs() -> ScopedTempDir {
        fn copy(from: &Path, to: &Path) {
            if from.is_dir() {
                for entry in std::fs::read_dir(from).unwrap() {
                    let entry = entry.unwrap();
                    copy(&entry.path(), &to.join(entry.file_name()));
                }
            } else {
                std::fs::create_dir_all(to.parent().unwrap()).unwrap();
                std::fs::write(to, std::fs::read(from).unwrap()).unwrap();
            }
        }
        let root = crate::workspace_root().unwrap();
        let temp = ScopedTempDir::new("library-notices").unwrap();
        let catalog: Value =
            serde_json::from_slice(&std::fs::read(root.join(CATALOG)).unwrap()).unwrap();
        let bound = catalog["input_sha256"].as_object().unwrap().keys();
        for path in bound.map(String::as_str).chain([
            "release/licenses",
            "release/notice-inputs",
            "Cargo.lock",
        ]) {
            copy(&root.join(path), &temp.path.join(path));
        }
        temp
    }

    const STD_HTML: &str = "release/notice-inputs/runtime/rust-standard-library-1.95.0/share/doc/rust/COPYRIGHT-library.html";

    /// Decodes the references that the reviewed HTML uses, independently of
    /// `decode`.
    fn simple_decode(text: &str) -> String {
        text.replace("&#34;", "\"")
            .replace("&#39;", "'")
            .replace("&#60;", "<")
            .replace("&#62;", ">")
            .replace("&amp;", "&")
    }

    #[test]
    fn std_notice_keeps_every_license_block_and_copyright_line() {
        let inputs = regular_inputs();
        let root = &inputs.path;
        let html = String::from_utf8(read_regular(root, STD_HTML).unwrap()).unwrap();
        let mut texts = Texts::default();
        let section = html_text(&html, &mut |block| {
            format!("text {}", texts.add(block, "std".into()))
        })
        .unwrap();
        let mut rendered = section.clone();
        for (text, _) in &texts.entries {
            rendered.push_str(text);
        }

        let blocks = html.split("<pre>").skip(1).collect::<Vec<_>>();
        assert_eq!(blocks.len(), 69);
        for block in &blocks {
            let content = simple_decode(block.split("</pre>").next().unwrap());
            assert!(rendered.contains(content.trim()), "lost a license block");
        }
        assert!(
            texts.entries.len() < blocks.len(),
            "license blocks are not shared"
        );

        let mut copyright_lines = 0;
        for part in html.split("<pre>") {
            // Text outside the license blocks.
            let outside = part.rsplit("</pre>").next().unwrap();
            for line in outside.lines().filter(|line| line.contains("Copyright")) {
                let mut words = String::new();
                let mut rest = line;
                while let Some(start) = rest.find('<') {
                    words.push_str(&rest[..start]);
                    words.push(' ');
                    rest = &rest[rest[start..].find('>').unwrap() + start + 1..];
                }
                words.push_str(rest);
                let words = simple_decode(&words)
                    .split_whitespace()
                    .collect::<Vec<_>>()
                    .join(" ");
                if words.is_empty() {
                    continue;
                }
                copyright_lines += 1;
                assert!(section.contains(&words), "lost {words:?}");
            }
        }
        assert!(copyright_lines >= 10, "{copyright_lines}");
        assert!(section.contains("License: Apache-2.0 OR MIT"));
        assert!(section.contains("LICENSE-MIT: text "));
        for tag in ["<p", "<div", "<b>", "<code", "<pre", "<a ", "</"] {
            assert!(!section.contains(tag), "{tag} is left");
        }
    }

    #[test]
    fn html_text_decodes_references_and_keeps_link_targets() {
        let mut blocks = Vec::new();
        let text = html_text(
            "<h2>Title</h2><p>A <a href=\"https://example.com/x\">license</a> and \
             <a href=\"https://example.com\">https://example.com</a>, &#34;quoted&#34; &amp; &#x41;.</p>\
             <details><summary><code>LICENSE</code></summary><pre>\n  Line &#60;1&#62;\n</pre></details>",
            &mut |block| {
                blocks.push(block);
                "text 1".into()
            },
        )
        .unwrap();
        assert_eq!(
            text,
            "Title\n\nA license (https://example.com/x) and https://example.com, \"quoted\" & A.\nLICENSE: text 1\n\n"
        );
        assert_eq!(blocks, ["  Line <1>\n"]);
        assert!(html_text("<p>&bogus;</p>", &mut |_| String::new()).is_err());
        assert!(html_text("<pre>never closed", &mut |_| String::new()).is_err());
        assert!(
            html_text("<p><span>hidden</span></p>", &mut |_| String::new())
                .unwrap_err()
                .contains("unknown tag <span>")
        );
    }

    #[test]
    fn lock_closure_follows_names_and_versions() {
        let lock = r#"
version = 4

[[package]]
name = "a"
version = "1.0.0"
dependencies = ["b", "c 2.0.0"]

[[package]]
name = "b"
version = "1.0.0"

[[package]]
name = "c"
version = "1.0.0"

[[package]]
name = "c"
version = "2.0.0"
dependencies = ["b"]

[[package]]
name = "unused"
version = "1.0.0"
"#;
        let lock = LockFile::parse(lock).unwrap();
        let closure = lock.closure("a").unwrap();
        let names = closure
            .iter()
            .map(|(name, version)| format!("{name} {version}"))
            .collect::<Vec<_>>();
        assert_eq!(names, ["a 1.0.0", "b 1.0.0", "c 2.0.0"]);
        assert!(lock.closure("c").is_err());
        assert_eq!(lock.direct("a").unwrap().len(), 2);
    }

    #[test]
    fn texts_are_stored_once_and_list_their_users() {
        let mut texts = Texts::default();
        assert_eq!(texts.add("MIT\n".into(), "a".into()), 1);
        assert_eq!(texts.add("Apache\n".into(), "b".into()), 2);
        assert_eq!(texts.add("MIT\n".into(), "c".into()), 1);
        assert_eq!(texts.entries[0].1, ["a", "c"]);
    }

    #[test]
    fn every_target_renders_with_the_library_components() {
        let inputs = regular_inputs();
        let root = &inputs.path;
        for (target, runtimes, absent) in [
            (
                "x86_64-unknown-linux-gnu",
                &[
                    "runtime:rust-standard-library-",
                    "runtime:rust-compiler-builtins-",
                    "runtime:hermetic-llvm-libunwind-",
                ][..],
                &["GNU C Library", "libcxx", "musl libc"][..],
            ),
            (
                "aarch64-unknown-linux-musl",
                &[
                    "runtime:rust-standard-library-",
                    "runtime:rust-compiler-builtins-",
                    "runtime:rust-llvm-runtime-",
                ][..],
                &["GNU C Library", "libcxx", "musl libc", "Hermetic LLVM"][..],
            ),
            (
                "aarch64-pc-windows-msvc",
                &[
                    "runtime:rust-standard-library-",
                    "runtime:rust-compiler-builtins-",
                    "runtime:microsoft-msvc-runtime-",
                ][..],
                &["GNU C Library", "Hermetic LLVM", "Rust LLVM runtime"][..],
            ),
        ] {
            let text = text(root, target, runtimes, "Header\n").unwrap();
            assert!(text.starts_with("Header\n\n1. Components\n"), "{target}");
            let table = &text[..text.find("2. License and notice files").unwrap()];
            for name in [
                "rustleaks-core",
                "regex-automata",
                "serde_json",
                "Rust standard library",
                "Rust compiler-builtins",
            ] {
                assert!(table.contains(name), "{target} lacks {name}");
            }
            for name in
                absent
                    .iter()
                    .chain(&["rustleaks-cli", "rustleaks-sources", "lzma-rust2", "sha2"])
            {
                assert!(!table.contains(name), "{target} has {name}");
            }
            // Every text document of the selected components appears whole.
            let bundle = super::super::load(root, target, None).unwrap();
            let catalog = read_json(root, CATALOG).unwrap();
            let lock = String::from_utf8(read_regular(root, "Cargo.lock").unwrap()).unwrap();
            for component in select(&catalog, &bundle.index, &lock, runtimes).unwrap() {
                for document in array(component, "documents").unwrap() {
                    let path = string(document, "archive_path").unwrap();
                    let Ok(content) = std::str::from_utf8(&bundle.files[path]) else {
                        continue;
                    };
                    if !path.ends_with(".html") {
                        assert!(text.contains(content.trim_end()), "{target} lost {path}");
                    }
                }
            }
        }
        assert!(
            text(root, "x86_64-unknown-linux-gnu", &["runtime:no-such-"], "")
                .unwrap_err()
                .contains("0 runtime components")
        );
        // A new crate in the closure that the catalog lacks changes the
        // reviewed set, so the file is not written.
        let bundle = super::super::load(root, "x86_64-unknown-linux-gnu", None).unwrap();
        let catalog = read_json(root, CATALOG).unwrap();
        let lock = String::from_utf8(read_regular(root, "Cargo.lock").unwrap()).unwrap();
        let core = "name = \"rustleaks-core\"\n";
        let start = lock.find(core).unwrap();
        let list = start + lock[start..].find("dependencies = [\n").unwrap() + 17;
        let changed = format!(
            "{} \"synthetic-new-crate\",\n{}\n[[package]]\nname = \"synthetic-new-crate\"\nversion = \"1.0.0\"\n",
            &lock[..list],
            &lock[list..]
        );
        let runtimes = ["runtime:rust-standard-library-"];
        assert!(select(&catalog, &bundle.index, &lock, &runtimes).is_ok());
        assert!(
            select(&catalog, &bundle.index, &changed, &runtimes)
                .unwrap_err()
                .contains("synthetic-new-crate")
        );
    }
}
