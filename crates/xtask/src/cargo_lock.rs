//! Reading `Cargo.lock`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

/// One `[[package]]` entry of `Cargo.lock`.
#[derive(Debug)]
pub(crate) struct LockPackage {
    pub(crate) name: String,
    pub(crate) version: String,
    /// Where the package comes from, such as
    /// `registry+https://github.com/rust-lang/crates.io-index`. Workspace
    /// and path packages have none.
    pub(crate) source: Option<String>,
    /// The SHA-256 of the registry archive. Workspace and path packages have
    /// none.
    pub(crate) checksum: Option<String>,
    /// The dependencies as `Cargo.lock` writes them: "name",
    /// "name version" or "name version (source)".
    pub(crate) dependencies: Vec<String>,
}

/// The packages of one `Cargo.lock`, in file order.
#[derive(Debug)]
pub(crate) struct LockFile {
    pub(crate) packages: Vec<LockPackage>,
}

impl LockFile {
    /// Reads and parses the `Cargo.lock` at `path`.
    pub(crate) fn read(path: &Path) -> Result<Self, String> {
        let text = fs::read_to_string(path)
            .map_err(|error| format!("cannot read {}: {error}", path.display()))?;
        Self::parse(&text).map_err(|error| format!("{}: {error}", path.display()))
    }

    pub(crate) fn parse(text: &str) -> Result<Self, String> {
        let table: toml::Table = text
            .parse()
            .map_err(|error| format!("cannot parse Cargo.lock: {error}"))?;
        let packages = table
            .get("package")
            .and_then(toml::Value::as_array)
            .ok_or("Cargo.lock has no packages")?
            .iter()
            .map(|package| {
                let optional = |key: &str| {
                    package
                        .get(key)
                        .and_then(toml::Value::as_str)
                        .map(str::to_owned)
                };
                let required = |key: &str| {
                    optional(key).ok_or_else(|| format!("a Cargo.lock package has no {key}"))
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
                    name: required("name")?,
                    version: required("version")?,
                    source: optional("source"),
                    checksum: optional("checksum"),
                    dependencies,
                })
            })
            .collect::<Result<Vec<_>, String>>()?;
        Ok(Self { packages })
    }

    /// The registry archive checksum of each package that has one, by name
    /// and version. A repeated name and version is an error.
    pub(crate) fn checksums(&self) -> Result<BTreeMap<(String, String), String>, String> {
        let mut checksums = BTreeMap::new();
        for package in &self.packages {
            let Some(checksum) = &package.checksum else {
                continue;
            };
            if checksums
                .insert(
                    (package.name.clone(), package.version.clone()),
                    checksum.clone(),
                )
                .is_some()
            {
                return Err(format!(
                    "Cargo.lock repeats checksummed package {} {}",
                    package.name, package.version
                ));
            }
        }
        Ok(checksums)
    }

    /// The one package that a dependency reference names.
    pub(crate) fn find(&self, reference: &str) -> Result<&LockPackage, String> {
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
    pub(crate) fn direct(&self, start: &str) -> Result<Vec<&LockPackage>, String> {
        self.find(start)?
            .dependencies
            .iter()
            .map(|dependency| self.find(dependency))
            .collect()
    }

    /// The packages reachable from `start`, as name and version, `start`
    /// included.
    pub(crate) fn closure(&self, start: &str) -> Result<BTreeSet<(String, String)>, String> {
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

#[cfg(test)]
mod tests {
    use super::LockFile;

    const LOCK: &str = r#"
version = 4

[[package]]
name = "a"
version = "1.0.0"
dependencies = ["b", "c 2.0.0"]

[[package]]
name = "b"
version = "1.0.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "aa"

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

    #[test]
    fn parses_packages_and_follows_dependencies() {
        let lock = LockFile::parse(LOCK).unwrap();
        assert_eq!(lock.packages.len(), 5);
        let b = lock.find("b").unwrap();
        assert_eq!(
            b.source.as_deref(),
            Some("registry+https://github.com/rust-lang/crates.io-index")
        );
        assert_eq!(b.checksum.as_deref(), Some("aa"));
        assert!(lock.find("a").unwrap().source.is_none());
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
    fn checksums_hold_registry_packages_once() {
        let lock = LockFile::parse(LOCK).unwrap();
        let checksums = lock.checksums().unwrap();
        assert_eq!(checksums.len(), 1);
        assert_eq!(checksums[&("b".to_owned(), "1.0.0".to_owned())], "aa");
        let repeated =
            format!("{LOCK}\n[[package]]\nname = \"b\"\nversion = \"1.0.0\"\nchecksum = \"bb\"\n");
        assert!(
            LockFile::parse(&repeated)
                .unwrap()
                .checksums()
                .unwrap_err()
                .contains("repeats")
        );
        assert!(LockFile::parse("version = 4\n").is_err());
        assert!(
            LockFile::parse("[[package]]\nname = \"a\"\n")
                .unwrap_err()
                .contains("no version")
        );
    }
}
