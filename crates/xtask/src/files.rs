//! File helpers that several commands share: bounded reads, the workflow
//! list, slash paths, `file://` URLs, deterministic gzip and little-endian
//! fields of binary files.

use std::fs;
use std::io::{Read as _, Write};
use std::path::{Path, PathBuf};

use flate2::Compression;
use flate2::write::GzEncoder;

/// The folder that holds the GitHub workflows.
pub(crate) const WORKFLOWS: &str = ".github/workflows";

/// Reads the regular file at `path`, which must not be a symlink and must
/// hold at most `limit` bytes. The read stops after `limit + 1` bytes, so a
/// file that grows while it is read is rejected too.
pub(crate) fn read_bounded(path: &Path, limit: u64) -> Result<Vec<u8>, String> {
    let metadata = fs::symlink_metadata(path)
        .map_err(|error| format!("cannot inspect {}: {error}", path.display()))?;
    if !metadata.is_file() {
        return Err(format!("{} is not a regular file", path.display()));
    }
    if metadata.len() > limit {
        return Err(format!(
            "{} has {} bytes, more than its limit of {limit}",
            path.display(),
            metadata.len()
        ));
    }
    let mut bytes = Vec::new();
    fs::File::open(path)
        .map_err(|error| format!("cannot open {}: {error}", path.display()))?
        .take(limit.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|error| format!("cannot read {}: {error}", path.display()))?;
    if bytes.len() as u64 > limit {
        return Err(format!(
            "{} grew beyond its limit of {limit} bytes while it was read",
            path.display()
        ));
    }
    Ok(bytes)
}

/// Lists the workflow files under `root`, sorted: the `.yml` and `.yaml`
/// files of [`WORKFLOWS`], which are the extensions GitHub reads.
pub(crate) fn workflow_files(root: &Path) -> Result<Vec<PathBuf>, String> {
    let directory = root.join(WORKFLOWS);
    let mut files = fs::read_dir(&directory)
        .map_err(|error| format!("cannot read {}: {error}", directory.display()))?
        .map(|entry| entry.map(|entry| entry.path()))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| format!("cannot inspect {}: {error}", directory.display()))?;
    files.retain(|path| {
        path.extension()
            .and_then(|extension| extension.to_str())
            .is_some_and(|extension| matches!(extension, "yml" | "yaml"))
    });
    files.sort();
    Ok(files)
}

/// Formats a relative path with `/` between its parts on every system.
pub(crate) fn slash_path(relative: &Path) -> String {
    relative
        .components()
        .map(|component| component.as_os_str().to_string_lossy())
        .collect::<Vec<_>>()
        .join("/")
}

/// Resolves a path to an absolute one. On Windows it drops the `\\?\`
/// prefix that `canonicalize` adds before a drive letter, because Go does
/// not match `go:embed` patterns under such a path.
pub(crate) fn absolute_path(path: &Path) -> Result<PathBuf, String> {
    let absolute = fs::canonicalize(path)
        .map_err(|error| format!("cannot resolve {}: {error}", path.display()))?;
    let text = absolute.to_string_lossy();
    match text.strip_prefix(r"\\?\") {
        Some(rest) if rest.as_bytes().get(1) == Some(&b':') => Ok(PathBuf::from(rest)),
        _ => Ok(absolute),
    }
}

/// Turns a local path into a `file://` URL that Go and Cargo accept on
/// every system. Bytes other than letters, digits and `/:-._~` are
/// percent-encoded.
pub(crate) fn file_url(path: &Path) -> Result<String, String> {
    let absolute = absolute_path(path)?;
    let text = absolute.to_string_lossy().replace('\\', "/");
    let text = text.strip_prefix("//?/").unwrap_or(&text);
    let mut encoded = String::with_capacity(text.len());
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'/' | b':' | b'-' | b'.' | b'_' | b'~') {
            encoded.push(char::from(byte));
        } else {
            encoded.push_str(&format!("%{byte:02x}"));
        }
    }
    if encoded.starts_with('/') {
        Ok(format!("file://{encoded}"))
    } else {
        Ok(format!("file:///{encoded}"))
    }
}

/// Returns a gzip writer with a fixed header: no file name, modification
/// time 0 and operating system 255 (unknown). The output then depends only
/// on the input.
pub(crate) fn deterministic_gzip<W: Write>(writer: W) -> GzEncoder<W> {
    flate2::GzBuilder::new()
        .mtime(0)
        .operating_system(255)
        .write(writer, Compression::best())
}

/// Returns the `N` bytes at `offset`, or `None` when `bytes` is too short.
fn field<const N: usize>(bytes: &[u8], offset: usize) -> Option<[u8; N]> {
    let end = offset.checked_add(N)?;
    bytes.get(offset..end)?.try_into().ok()
}

/// Returns the little-endian `u16` at `offset`.
pub(crate) fn le_u16(bytes: &[u8], offset: usize) -> Option<u16> {
    field(bytes, offset).map(u16::from_le_bytes)
}

/// Returns the little-endian `u32` at `offset`.
pub(crate) fn le_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    field(bytes, offset).map(u32::from_le_bytes)
}

/// Returns the little-endian `u64` at `offset`.
pub(crate) fn le_u64(bytes: &[u8], offset: usize) -> Option<u64> {
    field(bytes, offset).map(u64::from_le_bytes)
}

#[cfg(test)]
mod tests {
    use std::io::{Read as _, Write as _};
    use std::path::Path;

    use super::{
        deterministic_gzip, file_url, le_u16, le_u32, le_u64, read_bounded, slash_path,
        workflow_files,
    };
    use crate::tooling::ScopedTempDir;

    #[test]
    fn bounded_reads_reject_large_files_and_links() {
        let directory = ScopedTempDir::new("files-bounded").unwrap();
        let path = directory.path.join("data.bin");
        std::fs::write(&path, b"12345").unwrap();
        assert_eq!(read_bounded(&path, 5).unwrap(), b"12345");
        assert!(read_bounded(&path, 4).unwrap_err().contains("limit of 4"));
        assert!(
            read_bounded(&directory.path, 5)
                .unwrap_err()
                .contains("not a regular file")
        );
        #[cfg(unix)]
        {
            let link = directory.path.join("link.bin");
            std::os::unix::fs::symlink(&path, &link).unwrap();
            assert!(
                read_bounded(&link, 5)
                    .unwrap_err()
                    .contains("not a regular file")
            );
        }
    }

    #[test]
    fn workflow_files_are_the_sorted_yaml_files() {
        let directory = ScopedTempDir::new("files-workflows").unwrap();
        let workflows = directory.path.join(super::WORKFLOWS);
        std::fs::create_dir_all(&workflows).unwrap();
        for name in ["b.yaml", "a.yml", "notes.md", "c.json"] {
            std::fs::write(workflows.join(name), "").unwrap();
        }
        let names = workflow_files(&directory.path)
            .unwrap()
            .iter()
            .map(|path| path.file_name().unwrap().to_string_lossy().into_owned())
            .collect::<Vec<_>>();
        assert_eq!(names, ["a.yml", "b.yaml"]);
    }

    #[test]
    fn slash_paths_and_file_urls() {
        assert_eq!(slash_path(Path::new("a").join("b").as_path()), "a/b");
        let directory = ScopedTempDir::new("files url").unwrap();
        let url = file_url(&directory.path).unwrap();
        assert!(url.starts_with("file:///"), "{url}");
        assert!(url.contains("files%20url"), "{url}");
        assert!(!url.contains(' '), "{url}");
    }

    #[test]
    fn deterministic_gzip_depends_only_on_the_input() {
        let compress = || {
            let mut encoder = deterministic_gzip(Vec::new());
            encoder.write_all(b"same input").unwrap();
            encoder.finish().unwrap()
        };
        let first = compress();
        assert_eq!(first, compress());
        // The header has modification time 0 and operating system 255.
        assert_eq!(&first[4..8], &[0, 0, 0, 0]);
        assert_eq!(first[9], 255);
        let mut decoded = Vec::new();
        flate2::read::GzDecoder::new(first.as_slice())
            .read_to_end(&mut decoded)
            .unwrap();
        assert_eq!(decoded, b"same input");
    }

    #[test]
    fn little_endian_fields_check_their_bounds() {
        let bytes = [1, 2, 3, 4, 5, 6, 7, 8];
        assert_eq!(le_u16(&bytes, 0), Some(0x0201));
        assert_eq!(le_u32(&bytes, 4), Some(0x0807_0605));
        assert_eq!(le_u64(&bytes, 0), Some(0x0807_0605_0403_0201));
        assert_eq!(le_u16(&bytes, 7), None);
        assert_eq!(le_u32(&bytes, usize::MAX), None);
    }
}
