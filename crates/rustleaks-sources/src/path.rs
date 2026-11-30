use std::collections::TryReserveError;
use std::ffi::OsStr;
use std::fmt;
use std::path::{Component, Path, PathBuf};

use rustleaks_core::model::ByteText;

/// Separator between an archive container path and its logical member path.
pub const INNER_PATH_SEPARATOR: &str = "!";

/// Byte-preserving logical path metadata derived from a native path.
///
/// On Unix, native path bytes are retained exactly. On Windows, each
/// ill-formed UTF-16 code unit is replaced with U+FFFD, and the normalized
/// form replaces native backslashes with `/`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LogicalPath {
    normalized: ByteText,
    windows_original: Option<ByteText>,
}

impl LogicalPath {
    /// Converts a physical native path without filesystem canonicalization or
    /// Unicode normalization.
    #[must_use]
    pub fn from_native(path: &Path) -> Self {
        let original = native_path_bytes(path);
        #[cfg(windows)]
        {
            let normalized: Vec<u8> = original
                .iter()
                .map(|byte| if *byte == b'\\' { b'/' } else { *byte })
                .collect();
            Self {
                normalized: ByteText::new(normalized),
                windows_original: Some(ByteText::new(original)),
            }
        }
        #[cfg(not(windows))]
        {
            Self {
                normalized: ByteText::new(original),
                windows_original: None,
            }
        }
    }

    /// Returns the logical path supplied to the engine.
    #[must_use]
    pub const fn normalized(&self) -> &ByteText {
        &self.normalized
    }

    /// Returns the original Windows spelling retained for dual-path matching.
    #[must_use]
    pub fn windows_original(&self) -> Option<&ByteText> {
        self.windows_original.as_ref()
    }

    #[cfg(feature = "archives")]
    pub(crate) fn joined_archive(&self, inner: &[u8], _native_inner: &[u8]) -> Self {
        let mut normalized = self.normalized.as_bytes().to_vec();
        normalized.extend_from_slice(INNER_PATH_SEPARATOR.as_bytes());
        normalized.extend_from_slice(inner);
        #[cfg(windows)]
        let windows_original = {
            // Every completed outer archive path uses `/`. Only the current
            // inner member keeps its native separators.
            let mut original = self.normalized.as_bytes().to_vec();
            original.extend_from_slice(INNER_PATH_SEPARATOR.as_bytes());
            original.extend_from_slice(_native_inner);
            Some(ByteText::new(original))
        };
        #[cfg(not(windows))]
        let windows_original = None;
        Self {
            normalized: ByteText::new(normalized),
            windows_original,
        }
    }
}

#[cfg(unix)]
fn native_path_bytes(path: &Path) -> Vec<u8> {
    use std::os::unix::ffi::OsStrExt;
    path.as_os_str().as_bytes().to_vec()
}

#[cfg(windows)]
fn native_path_bytes(path: &Path) -> Vec<u8> {
    use std::os::windows::ffi::OsStrExt;

    let mut result = Vec::new();
    for decoded in char::decode_utf16(path.as_os_str().encode_wide()) {
        let character = decoded.unwrap_or(char::REPLACEMENT_CHARACTER);
        let mut encoded = [0_u8; 4];
        result.extend_from_slice(character.encode_utf8(&mut encoded).as_bytes());
    }
    result
}

// Targets other than Unix and Windows, which are not supported, still build.
#[cfg(not(any(unix, windows)))]
fn native_path_bytes(path: &Path) -> Vec<u8> {
    path.to_string_lossy().into_owned().into_bytes()
}

/// The most parts that [`clean_path`] keeps in a path.
pub const MAX_PATH_COMPONENTS: usize = 4_096;

/// Why [`clean_path`] could not clean a path.
#[derive(Debug)]
#[non_exhaustive]
pub enum CleanPathError {
    /// More than [`MAX_PATH_COMPONENTS`] parts are left after cleaning.
    TooManyComponents,
    /// Memory for the clean path could not be reserved.
    Allocation(TryReserveError),
}

impl fmt::Display for CleanPathError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooManyComponents => write!(
                formatter,
                "path exceeds the {MAX_PATH_COMPONENTS}-component safety limit"
            ),
            Self::Allocation(error) => {
                write!(formatter, "not enough memory for clean path: {error}")
            }
        }
    }
}

impl std::error::Error for CleanPathError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::TooManyComponents => None,
            Self::Allocation(error) => Some(error),
        }
    }
}

/// Cleans `path` by its text alone, without reading the file system. It
/// drops `.` parts, removes each `..` part together with the part before
/// it, keeps the leading `..` parts of a relative path, and drops a `..`
/// right after the root. A path with no parts left is `.`.
///
/// Archive member names follow the same rule on bytes.
///
/// # Errors
///
/// Returns [`CleanPathError::TooManyComponents`] when more than
/// [`MAX_PATH_COMPONENTS`] parts are left, and
/// [`CleanPathError::Allocation`] when memory cannot be reserved.
pub fn clean_path(path: &Path) -> Result<PathBuf, CleanPathError> {
    let mut prefix = None;
    let mut rooted = false;
    let mut parts: Vec<&OsStr> = Vec::new();
    for component in path.components() {
        let part = match component {
            Component::Prefix(value) => {
                prefix = Some(value.as_os_str());
                continue;
            }
            Component::RootDir => {
                rooted = true;
                continue;
            }
            Component::CurDir => continue,
            Component::ParentDir if parts.last().is_some_and(|part| *part != "..") => {
                parts.pop();
                continue;
            }
            Component::ParentDir if rooted => continue,
            Component::ParentDir => component.as_os_str(),
            Component::Normal(value) => value,
        };
        if parts.len() == MAX_PATH_COMPONENTS {
            return Err(CleanPathError::TooManyComponents);
        }
        parts.try_reserve(1).map_err(CleanPathError::Allocation)?;
        parts.push(part);
    }

    let mut cleaned = PathBuf::new();
    cleaned
        .try_reserve(path.as_os_str().len())
        .map_err(CleanPathError::Allocation)?;
    if let Some(prefix) = prefix {
        cleaned.push(prefix);
    }
    if rooted {
        cleaned.push(std::path::MAIN_SEPARATOR_STR);
    }
    for part in parts {
        cleaned.push(part);
    }
    if cleaned.as_os_str().is_empty() {
        cleaned.push(".");
    }
    Ok(cleaned)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lexical_clean_preserves_leading_parent() {
        let clean = |path: &str| clean_path(Path::new(path)).unwrap();
        assert_eq!(clean("../a/./b/../c"), Path::new("../a/c"));
        assert_eq!(clean("a/../../b"), Path::new("../b"));
        assert_eq!(clean("/../a/.."), Path::new("/"));
        assert_eq!(clean("a/.."), Path::new("."));
        assert_eq!(clean(""), Path::new("."));
    }

    #[test]
    fn clean_paths_keep_at_most_the_component_limit() {
        let parts = |count: usize| vec!["a"; count].join("/");
        let at_limit = parts(MAX_PATH_COMPONENTS);
        assert_eq!(
            clean_path(Path::new(&at_limit)).unwrap(),
            Path::new(&at_limit)
        );
        // Parts that a later `..` removes do not count.
        let removed = format!("{}/..", parts(MAX_PATH_COMPONENTS));
        assert_eq!(
            clean_path(Path::new(&removed)).unwrap(),
            Path::new(&parts(MAX_PATH_COMPONENTS - 1))
        );
        for over in [
            parts(MAX_PATH_COMPONENTS + 1),
            vec![".."; MAX_PATH_COMPONENTS + 1].join("/"),
        ] {
            let error = clean_path(Path::new(&over)).unwrap_err();
            assert!(matches!(error, CleanPathError::TooManyComponents));
            assert_eq!(
                error.to_string(),
                "path exceeds the 4096-component safety limit"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn logical_path_preserves_invalid_unix_bytes() {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;

        let path = Path::new(OsStr::from_bytes(b"bad-\xff-name"));
        let logical = LogicalPath::from_native(path);
        assert_eq!(logical.normalized().as_bytes(), b"bad-\xff-name");
        assert!(logical.windows_original().is_none());
    }

    #[cfg(windows)]
    #[test]
    fn logical_windows_path_retains_original_and_normalizes_slashes() {
        let logical = LogicalPath::from_native(Path::new(r"C:\work\mixed/path"));
        assert_eq!(logical.normalized().as_bytes(), b"C:/work/mixed/path");
        assert_eq!(
            logical
                .windows_original()
                .expect("Windows original")
                .as_bytes(),
            br"C:\work\mixed/path"
        );
    }

    #[cfg(all(windows, feature = "archives"))]
    #[test]
    fn windows_archive_path_normalizes_completed_outer_segments() {
        let outer = LogicalPath::from_native(Path::new(r"C:\work\outer.zip"));
        let inner = outer.joined_archive(b"dir/member.tar", br"dir\member.tar");
        assert_eq!(
            inner.normalized().as_bytes(),
            b"C:/work/outer.zip!dir/member.tar"
        );
        assert_eq!(
            inner
                .windows_original()
                .expect("Windows archive path")
                .as_bytes(),
            br"C:/work/outer.zip!dir\member.tar"
        );

        let nested = inner.joined_archive(b"leaf/value", br"leaf\value");
        assert_eq!(
            nested
                .windows_original()
                .expect("nested Windows archive path")
                .as_bytes(),
            br"C:/work/outer.zip!dir/member.tar!leaf\value"
        );
    }
}
