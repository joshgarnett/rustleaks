use std::ffi::OsString;
use std::fs;
use std::io::{self, BufRead, BufReader, Read};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use rustleaks_core::config::{
    CompiledConfig, ConfigError, ConfigLoader, ConfigOrigin, ConfigResolver, ConfigWarning,
    MAX_CONFIG_FILE_BYTES, ResolvedConfig, ResolverError,
};
use rustleaks_core::model::ByteText;
use rustleaks_core::session::{Baseline, BaselineLoadError, IgnoreIssue, IgnoreSet, SessionPolicy};
use rustleaks_sources::{LogicalPath, MAX_PATH_COMPONENTS, clean_path};

use crate::args::{CommandKind, Invocation};

/// Newest Gitleaks version whose configuration settings this build supports.
///
/// A config `minVersion` names the Gitleaks version that the configuration
/// was written for. A `minVersion` above this version produces an advisory
/// warning.
const IMPLEMENTED_GITLEAKS_VERSION: &str = "8.30.0";

/// Largest accepted baseline file, in bytes.
///
/// A baseline is a JSON report with one entry for each finding, so it can be
/// much larger than a configuration. Bounded reads use at most one extra
/// byte to detect an oversized file, which is treated as an unreadable baseline.
const MAX_BASELINE_FILE_BYTES: u64 = 256 * 1024 * 1024;

/// Bytes in the longest ignore file line, without its line feed, that the
/// core parser rejects. It matches the default Go scanner token limit.
const IGNORE_LINE_LIMIT: u64 = 64 * 1024;

pub(crate) struct ConfigAssembly {
    pub full: Arc<CompiledConfig>,
    pub selected: CompiledConfig,
    pub policy: SessionPolicy,
    pub excluded_paths: Vec<ByteText>,
    pub warnings: Vec<String>,
    pub errors: Vec<String>,
    pub origin: String,
}

#[derive(Clone, Copy, Default)]
pub(crate) struct ConfigEnvironment<'a> {
    pub path: Option<&'a OsString>,
    pub inline: Option<&'a OsString>,
    pub legacy_path: Option<&'a OsString>,
    pub legacy_inline: Option<&'a OsString>,
}

#[derive(Clone, Debug)]
struct CwdResolver {
    cwd: PathBuf,
}

impl ConfigResolver for CwdResolver {
    fn resolve(
        &self,
        _origin: Option<&ConfigOrigin>,
        requested: &str,
    ) -> Result<ResolvedConfig, ResolverError> {
        let path = resolve(&self.cwd, Path::new(requested));
        let contents = read_config_file(&path).map_err(|error| {
            ResolverError::new(requested, self.cwd.display().to_string(), error.to_string())
                .with_io_kind(error.kind())
        })?;
        Ok(ResolvedConfig::new(contents, ConfigOrigin::Path(path)))
    }
}

/// Reads a UTF-8 configuration file of at most [`MAX_CONFIG_FILE_BYTES`], the
/// limit of `FileSystemResolver` in `rustleaks-core`. Metadata rejects a file
/// already over the limit; the bounded read uses at most one extra byte to
/// detect growth.
///
/// Errors other than the size limit are the errors of `fs::read_to_string`.
fn read_config_file(path: &Path) -> io::Result<String> {
    let bytes = read_limited(path, MAX_CONFIG_FILE_BYTES, "configuration")?;
    String::from_utf8(bytes).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "stream did not contain valid UTF-8",
        )
    })
}

/// Reads a file of at most `limit` bytes.
///
/// Reads at most one byte beyond `limit` to detect an oversized file, which
/// fails with `InvalidData`. A regular file whose size is already over the limit is
/// not read at all. `kind` names the file in the error.
pub(crate) fn read_limited(path: &Path, limit: u64, kind: &str) -> io::Result<Vec<u8>> {
    let too_large = || {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "{kind} file is larger than the {} MiB limit",
                limit / (1024 * 1024)
            ),
        )
    };
    let file = fs::File::open(path)?;
    if file
        .metadata()
        .is_ok_and(|metadata| metadata.is_file() && metadata.len() > limit)
    {
        return Err(too_large());
    }
    let mut bytes = Vec::new();
    file.take(limit.saturating_add(1)).read_to_end(&mut bytes)?;
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > limit {
        return Err(too_large());
    }
    Ok(bytes)
}

pub(crate) fn assemble(
    invocation: &Invocation,
    environment: ConfigEnvironment<'_>,
    cwd: &Path,
    enabled_rules: &mut dyn FnMut(&[String]),
) -> Result<ConfigAssembly, String> {
    let loader = ConfigLoader::new()
        .with_current_version(IMPLEMENTED_GITLEAKS_VERSION)
        .map_err(|error| format!("could not configure current version: {error}"))?
        .with_resolver(CwdResolver {
            cwd: cwd.to_path_buf(),
        });
    let source = select_config_source(invocation, environment, cwd)?;
    let (full, origin) = load_config(source, cwd, &loader)?;
    let selected = run_rules(&full, &invocation.options, enabled_rules)?;

    let mut ignores = IgnoreSet::default();
    let mut warnings = Vec::new();
    if full.requires_newer_version() {
        warnings.push(minimum_version_warning(&full, &origin));
    }
    warnings.extend(
        full.warnings()
            .iter()
            .map(|warning| ignored_setting_warning(warning, &origin)),
    );
    if full.warnings_omitted() > 0 {
        warnings.push(format!(
            "{} more config warnings are not shown",
            full.warnings_omitted()
        ));
    }
    if full.rules().is_empty() {
        warnings.push(no_rules_warning(&origin));
    }
    let mut errors = missing_required_rule_errors(&selected);
    let named = invocation.options.ignore_path.as_path();
    let source = if invocation.command == CommandKind::Stdin {
        Path::new(".")
    } else {
        invocation.source.as_path()
    };
    let mut loader = IgnoreLoader {
        cwd,
        loaded: Vec::new(),
        ignores: &mut ignores,
        warnings: &mut warnings,
    };
    loader.append_if_file(named)?;
    for directory in [named, source] {
        loader.append_if_file(&directory.join(".rustleaksignore"))?;
        loader.append_if_file(&directory.join(".gitleaksignore"))?;
    }

    let mut policy = SessionPolicy::builder()
        .ignores(ignores)
        .redaction_percent(invocation.options.redact);
    let mut excluded_paths = config_exclusions(invocation)?;
    if let Some(path) = &invocation.options.baseline_path {
        let physical = resolve(cwd, path);
        match load_baseline(&physical) {
            Ok(baseline) => match baseline_exclusion(invocation, cwd, &physical) {
                Ok(exclusion) => {
                    policy = policy.baseline(baseline);
                    excluded_paths.push(exclusion);
                }
                Err(error) => errors.push(format!(
                    "could not find the baseline path relative to the scanned path: {error}"
                )),
            },
            Err(error) => errors.push(format!(
                "could not load baseline {}: {error}",
                path.display()
            )),
        }
    }
    Ok(ConfigAssembly {
        full: Arc::new(full),
        selected,
        policy: policy.build(),
        excluded_paths,
        warnings,
        errors,
        origin,
    })
}

/// The rules of one scan: the configuration's rules, or those that
/// `--enable-rule` selects, without those that `--disable-rule` removes.
fn run_rules(
    full: &CompiledConfig,
    options: &crate::args::Options,
    enabled_rules: &mut dyn FnMut(&[String]),
) -> Result<CompiledConfig, String> {
    Ok(
        if options.enable_rules.is_empty() && options.disable_rules.is_empty() {
            full.clone()
        } else if options.disable_rules.is_empty() {
            enabled_rules(&options.enable_rules);
            full.select_rules(options.enable_rules.iter().map(String::as_str))
                .map_err(|error| error.to_string())?
        } else {
            if !options.enable_rules.is_empty() {
                enabled_rules(&options.enable_rules);
            }
            // A rule that the user removes for this run must be one that the
            // run would report, as one that the user selects must. A helper
            // rule that `[extend] disabledRules` turned off is not.
            let listed = full.ordered_rule_ids();
            if let Some(unknown) = options.disable_rules.iter().find(|id| !listed.contains(id)) {
                return Err(format!("--disable-rule: rule {unknown} not found in rules"));
            }
            let remaining = if options.enable_rules.is_empty() {
                listed.iter().map(String::as_str).collect::<Vec<_>>()
            } else {
                options.enable_rules.iter().map(String::as_str).collect()
            }
            .into_iter()
            .filter(|id| !options.disable_rules.iter().any(|removed| removed == id))
            .collect::<Vec<_>>();
            if remaining.is_empty() {
                return Err("--disable-rule removes every rule".to_owned());
            }
            full.select_rules(remaining)
                .map_err(|error| error.to_string())?
        },
    )
}

fn minimum_version_warning(config: &CompiledConfig, origin: &str) -> String {
    format!(
        "config minVersion {} is newer than Gitleaks \
         {IMPLEMENTED_GITLEAKS_VERSION}, the newest configuration version that Rustleaks supports, \
         so some settings may not be supported; config path={origin}",
        config.min_version(),
    )
}

/// A setting that `[extend]` ignores, with the path of the file that has
/// it. A top-level configuration without an origin, such as
/// `RUSTLEAKS_CONFIG_TOML`, is named by `origin`.
fn ignored_setting_warning(warning: &ConfigWarning, origin: &str) -> String {
    match warning.origin() {
        Some(path) => format!("{warning}; config path={path}"),
        None => format!("{warning}; config path={origin}"),
    }
}

/// A configuration with no rules, such as a `.gitleaks.toml` with only an
/// allowlist and no `[extend]`, loads but detects nothing.
fn no_rules_warning(origin: &str) -> String {
    format!(
        "config has no rules and does not extend the built-in rules, so the scan will find \
         nothing; to scan with the built-in rules, set useDefault = true in [extend]; \
         config path={origin}"
    )
}

/// One error for each required rule that a selected rule names but the
/// selected configuration does not contain.
fn missing_required_rule_errors(config: &CompiledConfig) -> Vec<String> {
    config
        .rules()
        .iter()
        .flat_map(|(primary_id, rule)| {
            rule.required_rules()
                .iter()
                .map(move |required| (primary_id, required))
        })
        .filter(|(_, required)| config.rule(&required.id).is_none())
        .map(|(primary_id, required)| {
            format!(
                "rule {primary_id} requires rule {}, which is not in the configuration",
                required.id
            )
        })
        .collect()
}

enum ConfigSource<'a> {
    Path(PathBuf, &'static str),
    Inline(&'a OsString, &'static str),
    EmbeddedDefault,
}

impl ConfigSource<'_> {
    #[cfg(test)]
    fn category(&self) -> &'static str {
        match self {
            Self::Path(_, source) | Self::Inline(_, source) => source,
            Self::EmbeddedDefault => "embedded default",
        }
    }
}

fn select_config_source<'a>(
    invocation: &Invocation,
    environment: ConfigEnvironment<'a>,
    cwd: &Path,
) -> Result<ConfigSource<'a>, String> {
    if let Some(path) = invocation
        .options
        .config
        .as_deref()
        .filter(|path| !path.as_os_str().is_empty())
    {
        return Ok(ConfigSource::Path(path.to_path_buf(), "--config"));
    }
    if let Some(path) = environment.path.filter(|value| !value.is_empty()) {
        return Ok(ConfigSource::Path(PathBuf::from(path), "RUSTLEAKS_CONFIG"));
    }
    if let Some(contents) = environment.inline.filter(|value| !value.is_empty()) {
        return Ok(ConfigSource::Inline(contents, "RUSTLEAKS_CONFIG_TOML"));
    }
    if let Some(path) = environment.legacy_path.filter(|value| !value.is_empty()) {
        return Ok(ConfigSource::Path(PathBuf::from(path), "GITLEAKS_CONFIG"));
    }
    if let Some(contents) = environment.legacy_inline.filter(|value| !value.is_empty()) {
        return Ok(ConfigSource::Inline(contents, "GITLEAKS_CONFIG_TOML"));
    }

    let discovery = if invocation.command == CommandKind::Stdin {
        Path::new(".")
    } else {
        invocation.source.as_path()
    };
    let physical_source = resolve(cwd, discovery);
    let metadata = fs::metadata(&physical_source).map_err(|error| {
        format!(
            "could not inspect source {} during config selection: {error}",
            discovery.display()
        )
    })?;
    if metadata.is_dir() {
        for name in [".rustleaks.toml", ".gitleaks.toml"] {
            let local = physical_source.join(name);
            match fs::metadata(&local) {
                Ok(metadata) if metadata.is_file() => {
                    return Ok(ConfigSource::Path(local, "source-local config"));
                }
                Ok(_) => {}
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => {
                    return Err(format!(
                        "could not inspect source-local config {}: {error}",
                        local.display()
                    ));
                }
            }
        }
    }
    Ok(ConfigSource::EmbeddedDefault)
}

fn load_config(
    source: ConfigSource<'_>,
    cwd: &Path,
    loader: &ConfigLoader,
) -> Result<(CompiledConfig, String), String> {
    match source {
        ConfigSource::Path(path, source) => load_path(loader, cwd, &path, source),
        ConfigSource::Inline(contents, source) => {
            let contents = contents
                .to_str()
                .ok_or_else(|| format!("{source} is not valid UTF-8"))?;
            let config = loader.load_toml_at(contents, None).map_err(|error| {
                format!(
                    "could not load config from {source}: {}",
                    config_error_summary(&error)
                )
            })?;
            Ok((config, source.to_owned()))
        }
        ConfigSource::EmbeddedDefault => loader
            .load_default()
            .map(|config| (config, "<embedded-default>".to_owned()))
            .map_err(|error| format!("could not load embedded config: {error}")),
    }
}

fn config_error_category(error: &ConfigError) -> &'static str {
    match error {
        ConfigError::Parse { .. } => "parse error",
        ConfigError::Decode { .. } => "decode error",
        ConfigError::Resolve(_) => "extension resolution error",
        ConfigError::Extended(_) => "extended config error",
        _ => "validation error",
    }
}

fn load_path(
    loader: &ConfigLoader,
    cwd: &Path,
    path: &Path,
    source: &str,
) -> Result<(CompiledConfig, String), String> {
    let physical = resolve(cwd, path);
    let contents = read_config_file(&physical).map_err(|error| {
        format!(
            "could not read config {} from {source}: {error}",
            path.display()
        )
    })?;
    loader
        .load_toml_at(&contents, Some(ConfigOrigin::Path(physical.clone())))
        .map(|config| (config, physical.display().to_string()))
        .map_err(|error| {
            format!(
                "could not compile config {} from {source}: {}",
                path.display(),
                config_error_summary(&error)
            )
        })
}

/// Describes a configuration error without the text of the file.
///
/// A parse or decode error message can quote the file, and a configuration
/// found in the scanned folder can name any readable file in `[extend]` or
/// through a symbolic link. These errors show only their kind and position.
/// An error in a file read through `[extend]` also leaves out the keys,
/// patterns and values of that file; see [`extended_error_summary`]. Other
/// errors are reported after the file decoded as a configuration and keep
/// their full message.
fn config_error_summary(error: &ConfigError) -> String {
    match error {
        ConfigError::Parse { at, source } | ConfigError::Decode { at, source } => {
            let position = source
                .line()
                .zip(source.column())
                .map(|(line, column)| format!(" at line {line}, column {column}"))
                .unwrap_or_default();
            format!("{}{at}{position}", config_error_category(error))
        }
        ConfigError::Extended(inner) => format!(
            "{}: {}",
            config_error_category(error),
            extended_error_summary(inner)
        ),
        _ => error.to_string(),
    }
}

/// Describes an error of a file read through `[extend]`, which can be any
/// file that the user can read. A key, pattern or value of that file is left
/// out; the table or rule ID and the kind of problem remain, as in the other
/// errors of such a file.
fn extended_error_summary(error: &ConfigError) -> String {
    match error {
        ConfigError::UnknownKey { scope, .. } => format!("{scope} has an unknown key"),
        ConfigError::AllowlistMatchesEverything { scope, field, .. } => {
            format!("{scope} has a {field} pattern that matches everything")
        }
        ConfigError::NegativeRequiredDistance {
            rule_id,
            required_id,
            field,
            ..
        } => format!(
            "{rule_id}: [[rules.required]] rule ID '{required_id}' has a negative |{field}|"
        ),
        ConfigError::UnreachableEntropy { rule_id, .. } => {
            format!("{rule_id}: |entropy| is above the highest entropy any secret can reach")
        }
        _ => config_error_summary(error),
    }
}

/// Loads ignore files and reports each physical file at most once.
///
/// The named ignore path and the scanned source often resolve to the same
/// folder, so files are deduplicated by canonical path.
struct IgnoreLoader<'a> {
    cwd: &'a Path,
    loaded: Vec<PathBuf>,
    ignores: &'a mut IgnoreSet,
    warnings: &'a mut Vec<String>,
}

impl IgnoreLoader<'_> {
    fn append_if_file(&mut self, path: &Path) -> Result<(), String> {
        let physical = resolve(self.cwd, path);
        // Errors name the lexically cleaned path; file access uses the
        // resolved path so symlinked parents are not bypassed.
        let shown = clean_native_path(&physical).unwrap_or_else(|_| physical.clone());
        match fs::metadata(&physical) {
            Ok(metadata) if metadata.is_file() => {}
            Ok(_) => return Ok(()),
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
                ) =>
            {
                return Ok(());
            }
            Err(error) => {
                return Err(format!(
                    "could not inspect ignore path {}: {error}",
                    shown.display()
                ));
            }
        }
        let canonical = fs::canonicalize(&physical).unwrap_or_else(|_| physical.clone());
        if self.loaded.contains(&canonical) {
            return Ok(());
        }
        self.loaded
            .try_reserve(1)
            .map_err(|error| format!("not enough memory for ignore file path: {error}"))?;
        self.loaded.push(canonical);
        let read_error =
            |error: io::Error| format!("could not read ignore file {}: {error}", shown.display());
        let mut reader = BufReader::new(fs::File::open(&physical).map_err(read_error)?);
        let display = clean_native_path(path).unwrap_or_else(|_| shown.clone());
        let file = display.display();
        // The scanned repository controls this file, so read one line at a
        // time and never hold more than one line. Each diagnostic can then
        // name its line. The parser splits on line feeds, so the installed
        // entries are the same as for one call over the whole file.
        let mut line = Vec::new();
        for index in 0_usize.. {
            line.clear();
            // A line of IGNORE_LINE_LIMIT bytes or more is rejected by the
            // parser whatever follows, so reading one more byte than the
            // limit is enough to report it.
            (&mut reader)
                .take(IGNORE_LINE_LIMIT + 1)
                .read_until(b'\n', &mut line)
                .map_err(read_error)?;
            if line.is_empty() {
                break;
            }
            let line_number = index.saturating_add(1);
            let mut stop = false;
            for issue in self.ignores.extend_go_compatible(&line) {
                let warning = match issue {
                    IgnoreIssue::InvalidFieldCount { fields, .. } => {
                        let noun = if fields == 1 { "field" } else { "fields" };
                        format!(
                            "ignore file entry has {fields} {noun}, expected 3 or 4 \
                             file={file} line={line_number}"
                        )
                    }
                    IgnoreIssue::TokenTooLong { .. } => {
                        stop = true;
                        format!(
                            "ignore file line is {} KiB or longer, so it and later \
                             lines are skipped file={file} line={line_number}",
                            IGNORE_LINE_LIMIT / 1024
                        )
                    }
                    _ => format!("ignore file entry is not valid file={file} line={line_number}"),
                };
                self.warnings
                    .try_reserve(1)
                    .map_err(|error| format!("not enough memory for ignore warning: {error}"))?;
                self.warnings.push(warning);
            }
            if stop {
                break;
            }
        }
        Ok(())
    }
}

/// Reads a baseline report and parses it with the file-free core parser.
///
/// The CLI reads the file itself so that the core engine reads no files.
/// The errors are those of `Baseline::load_go_json`. A file larger than
/// [`MAX_BASELINE_FILE_BYTES`] gives `BaselineLoadError::Io`.
fn load_baseline(path: &Path) -> Result<Baseline, BaselineLoadError> {
    load_baseline_limited(path, MAX_BASELINE_FILE_BYTES)
}

fn load_baseline_limited(path: &Path, limit: u64) -> Result<Baseline, BaselineLoadError> {
    let bytes = read_limited(path, limit, "baseline").map_err(|source| BaselineLoadError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    Baseline::from_go_json(&bytes).map_err(|source| BaselineLoadError::Parse {
        path: path.to_path_buf(),
        source,
    })
}

fn config_exclusions(invocation: &Invocation) -> Result<Vec<ByteText>, String> {
    if let Some(path) = &invocation.options.config {
        return Ok(vec![logical_native(path)]);
    }
    Ok(vec![
        logical_native(&clean_native_path(
            &invocation.source.join(".rustleaks.toml"),
        )?),
        logical_native(&clean_native_path(
            &invocation.source.join(".gitleaks.toml"),
        )?),
    ])
}

fn baseline_exclusion(
    invocation: &Invocation,
    cwd: &Path,
    baseline: &Path,
) -> Result<ByteText, String> {
    let source = clean_native_path(&resolve(cwd, &invocation.source))?;
    let baseline = clean_native_path(baseline)?;
    relative_native_path(&source, &baseline).map(|path| {
        let logical = LogicalPath::from_native(&path);
        logical
            .windows_original()
            .unwrap_or_else(|| logical.normalized())
            .clone()
    })
}

fn logical_native(path: &Path) -> ByteText {
    LogicalPath::from_native(path).normalized().clone()
}

/// [`clean_path`] with its error as text.
fn clean_native_path(path: &Path) -> Result<PathBuf, String> {
    clean_path(path).map_err(|error| error.to_string())
}

fn relative_native_path(from: &Path, to: &Path) -> Result<PathBuf, String> {
    use std::path::Component;

    fn components(path: &Path) -> Result<Vec<Component<'_>>, String> {
        let mut retained = Vec::new();
        for component in path.components() {
            if retained.len() == MAX_PATH_COMPONENTS {
                return Err(format!(
                    "path exceeds the {MAX_PATH_COMPONENTS}-component safety limit"
                ));
            }
            retained
                .try_reserve(1)
                .map_err(|error| format!("not enough memory for path components: {error}"))?;
            retained.push(component);
        }
        Ok(retained)
    }
    let from = components(from)?;
    let to = components(to)?;
    if matches!(
        from.first(),
        Some(Component::Prefix(_) | Component::RootDir)
    ) && matches!(to.first(), Some(Component::Prefix(_) | Component::RootDir))
        && from.first() != to.first()
    {
        return Err("source and baseline are on different filesystem volumes".to_owned());
    }
    let common = from
        .iter()
        .zip(&to)
        .take_while(|(left, right)| left == right)
        .count();
    let mut relative = PathBuf::new();
    let capacity = from
        .iter()
        .chain(&to)
        .try_fold(0_usize, |size, component| {
            size.checked_add(component.as_os_str().as_encoded_bytes().len())
                .and_then(|value| value.checked_add(1))
        })
        .ok_or_else(|| "relative path length overflowed".to_owned())?;
    relative
        .try_reserve(capacity)
        .map_err(|error| format!("could not allocate relative path: {error}"))?;
    for component in &from[common..] {
        if matches!(component, Component::Normal(_) | Component::ParentDir) {
            relative.push("..");
        }
    }
    for component in &to[common..] {
        relative.push(component.as_os_str());
    }
    if relative.as_os_str().is_empty() {
        relative.push(".");
    }
    Ok(relative)
}

pub(crate) fn resolve(cwd: &Path, path: &Path) -> PathBuf {
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        cwd.join(path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::args::Options;
    use crate::test_support::temporary_directory;

    fn assemble_inline(root: &Path, inline: Option<&str>) -> ConfigAssembly {
        let inline = inline.map(OsString::from);
        let invocation = Invocation {
            command: CommandKind::Stdin,
            source: PathBuf::from("."),
            options: Options::default(),
        };
        assemble(
            &invocation,
            ConfigEnvironment {
                inline: inline.as_ref(),
                ..ConfigEnvironment::default()
            },
            root,
            &mut |_| {},
        )
        .unwrap()
    }

    #[test]
    fn ignore_warnings_name_the_line_and_stop_after_an_overlong_line() {
        let root = temporary_directory("ignore-warnings");
        let mut ignore = b"one:two\n".to_vec();
        ignore.extend(std::iter::repeat_n(b'x', 64 * 1024));
        ignore.extend_from_slice(b"\nthree\n");
        std::fs::write(root.join(".rustleaksignore"), ignore).unwrap();
        let assembly = assemble_inline(&root, None);
        assert_eq!(
            assembly.warnings,
            [
                "ignore file entry has 2 fields, expected 3 or 4 file=.rustleaksignore line=1",
                "ignore file line is 64 KiB or longer, so it and later lines are skipped \
                 file=.rustleaksignore line=2",
            ]
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    fn load_ignore_file(name: &str, contents: &[u8]) -> (IgnoreSet, Vec<String>) {
        let root = temporary_directory(name);
        std::fs::write(root.join(".gitleaksignore"), contents).unwrap();
        let mut ignores = IgnoreSet::default();
        let mut warnings = Vec::new();
        IgnoreLoader {
            cwd: &root,
            loaded: Vec::new(),
            ignores: &mut ignores,
            warnings: &mut warnings,
        }
        .append_if_file(Path::new(".gitleaksignore"))
        .unwrap();
        std::fs::remove_dir_all(root).unwrap();
        (ignores, warnings)
    }

    fn entries(ignores: &IgnoreSet) -> Vec<&[u8]> {
        ignores.iter().map(ByteText::as_bytes).collect()
    }

    #[test]
    fn ignore_file_lines_keep_their_entries_and_line_numbers() {
        let (ignores, warnings) = load_ignore_file(
            "ignore-lines",
            b"a.txt:rule:1\r\n# comment\n\n  dir\\b.txt:rule:2  \nabc:dir\\c.txt:rule:3\nbad\nlast:rule:4",
        );
        assert_eq!(
            entries(&ignores),
            [
                b"a.txt:rule:1".as_slice(),
                b"abc:dir/c.txt:rule:3",
                b"bad",
                b"dir/b.txt:rule:2",
                b"last:rule:4",
            ]
        );
        assert_eq!(
            warnings,
            ["ignore file entry has 1 field, expected 3 or 4 file=.gitleaksignore line=6"]
        );
    }

    #[test]
    fn ignore_file_line_limit_is_64_kib_without_the_line_feed() {
        let limit = 64 * 1024;
        let mut below = b"x:y:".to_vec();
        below.resize(limit - 2, b'z');
        below.extend_from_slice(b"\r\nnext:rule:1\n");
        let (ignores, warnings) = load_ignore_file("ignore-below", &below);
        assert_eq!(ignores.len(), 2);
        assert!(ignores.contains(b"next:rule:1"));
        assert!(warnings.is_empty());

        let mut at = b"first:rule:1\n".to_vec();
        at.resize(at.len() + limit, b'z');
        at.extend_from_slice(b"\nnext:rule:2\n");
        let (ignores, warnings) = load_ignore_file("ignore-at", &at);
        assert_eq!(entries(&ignores), [b"first:rule:1".as_slice()]);
        assert_eq!(
            warnings,
            [
                "ignore file line is 64 KiB or longer, so it and later lines are skipped \
              file=.gitleaksignore line=2"
            ]
        );
    }

    #[test]
    fn ignore_file_stops_at_a_long_final_line_without_a_line_feed() {
        let mut contents = b"first:rule:1\n".to_vec();
        contents.resize(contents.len() + 4 * 1024 * 1024, b'z');
        let (ignores, warnings) = load_ignore_file("ignore-long-final", &contents);
        assert_eq!(entries(&ignores), [b"first:rule:1".as_slice()]);
        assert_eq!(
            warnings,
            [
                "ignore file line is 64 KiB or longer, so it and later lines are skipped \
              file=.gitleaksignore line=2"
            ]
        );
    }

    #[test]
    fn ignore_file_reading_matches_parsing_the_whole_file() {
        let limit = 64 * 1024;
        let mut cases: Vec<Vec<u8>> = vec![
            Vec::new(),
            b"\n".to_vec(),
            b"\r\n\r\n".to_vec(),
            b"a:b:c".to_vec(),
            b"a:b:c\n\n\nd:e:f:g\n".to_vec(),
            b"one\ntwo:three\nfour:five:six:seven:eight\n".to_vec(),
            b"\xef\xbb\xbfa:b:c\n\x85x:y:z\x85\n".to_vec(),
        ];
        for length in [limit - 1, limit, limit + 1] {
            for suffix in [&b""[..], b"\n", b"\r\n", b"\nafter:rule:1\n"] {
                let mut case = b"before:rule:1\n".to_vec();
                case.resize(case.len() + length, b'q');
                case.extend_from_slice(suffix);
                cases.push(case);
            }
        }
        for (index, case) in cases.iter().enumerate() {
            let expected = IgnoreSet::parse_go_compatible(case);
            let (ignores, warnings) = load_ignore_file(&format!("ignore-equal-{index}"), case);
            assert_eq!(ignores, expected.ignores, "case {index}");
            assert_eq!(warnings.len(), expected.issues.len(), "case {index}");
        }
    }

    fn assemble_directory(root: &Path) -> Result<ConfigAssembly, String> {
        let invocation = Invocation {
            command: CommandKind::Directory,
            source: root.to_path_buf(),
            options: Options::default(),
        };
        assemble(&invocation, ConfigEnvironment::default(), root, &mut |_| {})
    }

    fn padded_config(length: usize) -> Vec<u8> {
        let mut contents = b"[[rules]]\nid = 'padded'\nregex = 'padded'\n".to_vec();
        contents.resize(length, b'#');
        contents
    }

    #[test]
    fn source_local_config_is_read_up_to_16_mib() {
        let limit = 16 * 1024 * 1024;
        assert_eq!(MAX_CONFIG_FILE_BYTES, 16 * 1024 * 1024);
        let root = temporary_directory("config-cap");
        let local = root.join(".gitleaks.toml");
        std::fs::write(&local, padded_config(limit)).unwrap();
        let assembly = assemble_directory(&root).ok().unwrap();
        assert!(assembly.full.rule("padded").is_some());

        std::fs::write(&local, padded_config(limit + 1)).unwrap();
        assert_eq!(
            assemble_directory(&root).err().unwrap(),
            format!(
                "could not read config {} from source-local config: \
                 configuration file is larger than the 16 MiB limit",
                local.display()
            )
        );

        // An extension is read with the same limit.
        std::fs::write(root.join("base.toml"), padded_config(limit + 1)).unwrap();
        std::fs::write(&local, "[extend]\npath = 'base.toml'\n").unwrap();
        let error = assemble_directory(&root).err().unwrap();
        assert!(
            error.starts_with(&format!(
                "could not compile config {} from source-local config: ",
                local.display()
            )),
            "{error}"
        );
        assert!(
            error.contains("unable to resolve config path 'base.toml' from "),
            "{error}"
        );
        assert!(
            error.ends_with(": configuration file is larger than the 16 MiB limit"),
            "{error}"
        );
        std::fs::write(root.join("base.toml"), padded_config(limit)).unwrap();
        let assembly = assemble_directory(&root).ok().unwrap();
        assert!(assembly.full.rule("padded").is_some());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn baseline_is_read_by_the_cli_with_unchanged_results_and_errors() {
        let root = temporary_directory("baseline-read");
        let report = br#"[{"RuleID":"fixture-token","Description":"fixture token",
            "StartLine":1,"EndLine":1,"StartColumn":7,"EndColumn":16,
            "Match":"token=AB12","Secret":"AB12","File":"secret.txt",
            "Commit":"","Entropy":2,"Author":"","Email":"","Date":"",
            "Message":"","Tags":[],"Fingerprint":"secret.txt:fixture-token:1"}]"#;
        std::fs::write(root.join("baseline.json"), report).unwrap();
        std::fs::write(root.join("null.json"), b"null").unwrap();
        std::fs::write(root.join("bad.json"), b"{}").unwrap();

        let baseline = load_baseline(&root.join("baseline.json")).unwrap();
        assert_eq!(baseline, Baseline::from_go_json(report).unwrap());
        assert_eq!(baseline.len(), 1);
        let entry = &baseline.entries()[0];
        assert_eq!(entry.rule_id().as_bytes(), b"fixture-token");
        assert_eq!(entry.file().as_bytes(), b"secret.txt");
        assert_eq!(entry.start_line(), 1);
        assert_eq!(entry.secret().as_bytes(), b"AB12");
        let null = load_baseline(&root.join("null.json")).unwrap();
        assert!(null.is_empty() && null.was_null());

        for name in ["bad.json", "missing.json"] {
            let path = root.join(name);
            let actual = load_baseline(&path).unwrap_err();
            let expected = Baseline::load_go_json(&path).unwrap_err();
            assert_eq!(actual.to_string(), expected.to_string(), "{name}");
            assert_eq!(
                matches!(actual, BaselineLoadError::Io { .. }),
                name == "missing.json"
            );
        }
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn baseline_over_256_mib_is_not_read() {
        assert_eq!(MAX_BASELINE_FILE_BYTES, 256 * 1024 * 1024);
        let root = temporary_directory("baseline-cap");
        let path = root.join("baseline.json");
        let expected_error = format!(
            "could not read baseline {}: baseline file is larger than the 256 MiB limit",
            path.display()
        );

        // A file one byte over the limit fails without being read. The file
        // is sparse, so the test writes no data.
        let file = std::fs::File::create(&path).unwrap();
        file.set_len(MAX_BASELINE_FILE_BYTES + 1).unwrap();
        drop(file);
        let error = load_baseline(&path).unwrap_err();
        assert!(matches!(error, BaselineLoadError::Io { .. }), "{error}");
        assert_eq!(error.to_string(), expected_error);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn baseline_of_exactly_the_limit_is_read() {
        // A smaller limit keeps the test fast. `load_baseline` passes
        // MAX_BASELINE_FILE_BYTES to the same function.
        let root = temporary_directory("baseline-limit");
        let path = root.join("baseline.json");
        let report = b"[]   ";
        std::fs::write(&path, report).unwrap();
        let limit = u64::try_from(report.len()).unwrap();
        assert!(load_baseline_limited(&path, limit).unwrap().is_empty());
        let error = load_baseline_limited(&path, limit - 1).unwrap_err();
        assert!(matches!(error, BaselineLoadError::Io { .. }), "{error}");
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn baseline_limit_applies_to_a_stream() {
        // /dev/zero has no size and never ends, so only the read limit stops it.
        let error = read_limited(Path::new("/dev/zero"), 1024 * 1024, "baseline").unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert_eq!(
            error.to_string(),
            "baseline file is larger than the 1 MiB limit"
        );
    }

    #[test]
    fn embedded_default_minimum_version_is_satisfied() {
        let root = temporary_directory("default-version");
        let assembly = assemble_inline(&root, None);
        assert_eq!(assembly.origin, "<embedded-default>");
        assert_eq!(assembly.full.min_version(), "v8.25.0");
        assert!(!assembly.full.requires_newer_version());
        assert!(assembly.warnings.is_empty(), "{:?}", assembly.warnings);
        std::fs::remove_dir_all(root).unwrap();
    }

    /// One rule, so that a test configuration warns only for what it tests.
    const RULE: &str = "[[rules]]\nid = 'token'\nregex = 'token'\n";

    #[test]
    fn a_config_without_rules_warns_once() {
        let root = temporary_directory("no-rules");
        let warning = "config has no rules and does not extend the built-in rules, so the \
                       scan will find nothing; to scan with the built-in rules, set \
                       useDefault = true in [extend]; config path=RUSTLEAKS_CONFIG_TOML";
        for config in [
            "title = 'no rules'\n",
            "title = 'allowlist only'\n[allowlist]\npaths = ['vendor/']\n",
            "[[allowlists]]\nregexes = ['example']\n",
        ] {
            let assembly = assemble_inline(&root, Some(config));
            assert!(assembly.full.rules().is_empty(), "{config}");
            assert_eq!(assembly.warnings, [warning], "{config}");
        }
        for config in [
            RULE,
            "[extend]\nuseDefault = true\n[allowlist]\npaths = ['vendor/']\n",
        ] {
            let assembly = assemble_inline(&root, Some(config));
            assert!(
                assembly.warnings.is_empty(),
                "{config}: {:?}",
                assembly.warnings
            );
        }
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn minimum_version_warns_only_above_the_implemented_gitleaks_version() {
        let root = temporary_directory("minimum-version");
        for satisfied in [
            "v8.30.0",
            "8.30.0",
            "v8.29.9",
            "v8.30.0-rc.1",
            "v8.30.0+meta",
        ] {
            let config = format!("minVersion = '{satisfied}'\n{RULE}");
            let assembly = assemble_inline(&root, Some(&config));
            assert!(!assembly.full.requires_newer_version(), "{satisfied}");
            assert!(assembly.warnings.is_empty(), "{satisfied}");
        }
        for (required, expected) in [
            (
                "v8.30.1",
                "config minVersion v8.30.1 is newer than Gitleaks 8.30.0, the newest configuration version that Rustleaks supports, so some settings may not be supported; config path=RUSTLEAKS_CONFIG_TOML",
            ),
            (
                "v99.0.0",
                "config minVersion v99.0.0 is newer than Gitleaks 8.30.0, the newest configuration version that Rustleaks supports, so some settings may not be supported; config path=RUSTLEAKS_CONFIG_TOML",
            ),
        ] {
            let config = format!("minVersion = '{required}'\n{RULE}");
            let assembly = assemble_inline(&root, Some(&config));
            assert!(assembly.full.requires_newer_version(), "{required}");
            assert_eq!(assembly.warnings, [expected]);
        }
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn settings_that_extend_ignores_warn_with_the_path_of_their_file() {
        let root = temporary_directory("ignored-settings");
        std::fs::write(
            root.join("base.toml"),
            format!("{RULE}[[allowlists]]\ntargetRules = ['absent']\npaths = ['vendor/']\n"),
        )
        .unwrap();
        let assembly = assemble_inline(
            &root,
            Some(
                "[extend]\npath = 'base.toml'\ndisabledRules = ['tokens']\n\
                 [[rules]]\nid = 'token'\nskipReport = true\n",
            ),
        );
        let base = root.join("base.toml");
        assert_eq!(
            assembly.warnings,
            [
                "[extend] disabledRules ID 'tokens' names no rule of the base config, so it \
                 turns nothing off; config path=RUSTLEAKS_CONFIG_TOML"
                    .to_owned(),
                "token: |skipReport| is ignored, because 'token' overrides a rule of a base \
                 config; to change it, list 'token' in [extend] disabledRules and define the \
                 rule again in full; config path=RUSTLEAKS_CONFIG_TOML"
                    .to_owned(),
                format!(
                    "[[allowlists]] target rule ID 'absent' does not exist in this extended \
                     config, so the allowlist does not apply to it; config path={}",
                    base.display()
                ),
            ]
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn at_most_100_ignored_settings_are_logged_and_the_rest_are_counted() {
        let root = temporary_directory("many-ignored-settings");
        std::fs::write(root.join("base.toml"), RULE).unwrap();
        let ids = (0..130)
            .map(|index| format!("'unknown-{index}'"))
            .collect::<Vec<_>>()
            .join(", ");
        let assembly = assemble_inline(
            &root,
            Some(&format!(
                "[extend]\npath = 'base.toml'\ndisabledRules = [{ids}]\n"
            )),
        );
        assert_eq!(assembly.warnings.len(), 101, "{:?}", assembly.warnings);
        assert!(
            assembly.warnings[99].starts_with("[extend] disabledRules ID 'unknown-99' "),
            "{:?}",
            assembly.warnings
        );
        assert_eq!(
            assembly.warnings[100],
            "30 more config warnings are not shown"
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn selected_composite_keeps_its_required_rule() {
        let root = temporary_directory("selected-composite");
        std::fs::write(
            root.join("composite.toml"),
            "[[rules]]\nid='primary'\nregex='primary'\n[[rules.required]]\nid='secondary'\n[[rules]]\nid='secondary'\nregex='secondary'\nskipReport=true\n",
        )
        .unwrap();
        let invocation = Invocation {
            command: CommandKind::Stdin,
            source: PathBuf::from("."),
            options: Options {
                config: Some(PathBuf::from("composite.toml")),
                enable_rules: vec!["primary".to_owned()],
                ..Options::default()
            },
        };
        let assembly = assemble(
            &invocation,
            ConfigEnvironment::default(),
            &root,
            &mut |_| {},
        )
        .unwrap();
        assert!(assembly.errors.is_empty());
        assert_eq!(assembly.selected.ordered_rule_ids(), ["primary"]);
        assert!(assembly.selected.rule("secondary").unwrap().skip_report());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn config_exclusion_covers_rustleaks_and_legacy_names() {
        let explicit = Invocation {
            command: CommandKind::Directory,
            source: PathBuf::from("repo"),
            options: Options {
                config: Some(PathBuf::from("other/config.toml")),
                ..Options::default()
            },
        };
        assert_eq!(
            config_exclusions(&explicit).unwrap(),
            [ByteText::from("other/config.toml")]
        );

        let default = Invocation {
            command: CommandKind::Directory,
            source: PathBuf::from("repo/./nested/.."),
            options: Options::default(),
        };
        assert_eq!(
            config_exclusions(&default).unwrap(),
            [
                ByteText::from("repo/.rustleaks.toml"),
                ByteText::from("repo/.gitleaks.toml")
            ]
        );
    }

    #[test]
    fn baseline_exclusion_matches_host_filepath_rel_for_outside_and_file_sources() {
        let cwd = Path::new("/workspace");
        let directory = Invocation {
            command: CommandKind::Directory,
            source: PathBuf::from("repo/./nested/.."),
            options: Options::default(),
        };
        let outside = if cfg!(windows) {
            ByteText::from(r"..\other\base.json")
        } else {
            ByteText::from("../other/base.json")
        };
        assert_eq!(
            baseline_exclusion(&directory, cwd, Path::new("/workspace/other/base.json")).unwrap(),
            outside
        );

        let file = Invocation {
            command: CommandKind::Directory,
            source: PathBuf::from("repo/secret.txt"),
            options: Options::default(),
        };
        let sibling = if cfg!(windows) {
            ByteText::from(r"..\base.json")
        } else {
            ByteText::from("../base.json")
        };
        assert_eq!(
            baseline_exclusion(&file, cwd, Path::new("/workspace/repo/base.json")).unwrap(),
            sibling
        );

        let mut excessive = PathBuf::from("/workspace");
        for _ in 0..=4_096 {
            excessive.push("component");
        }
        assert!(
            relative_native_path(Path::new("/workspace"), &excessive)
                .unwrap_err()
                .contains("4096-component safety limit")
        );
    }

    #[cfg(unix)]
    #[test]
    fn explicit_config_exclusion_preserves_native_unix_bytes() {
        use std::ffi::OsString;
        use std::os::unix::ffi::OsStringExt;

        let native = OsString::from_vec(b"config-\xff.toml".to_vec());
        let invocation = Invocation {
            command: CommandKind::Directory,
            source: PathBuf::from("."),
            options: Options {
                config: Some(PathBuf::from(native)),
                ..Options::default()
            },
        };
        assert_eq!(
            config_exclusions(&invocation).unwrap()[0].as_bytes(),
            b"config-\xff.toml"
        );
    }

    #[cfg(windows)]
    #[test]
    fn baseline_relative_path_is_drive_and_unc_aware() {
        assert_eq!(
            relative_native_path(
                Path::new(r"C:\workspace\repo"),
                Path::new(r"C:\workspace\other\base.json"),
            )
            .unwrap(),
            PathBuf::from(r"..\other\base.json")
        );
        assert!(
            relative_native_path(
                Path::new(r"C:\workspace\repo"),
                Path::new(r"D:\baseline.json"),
            )
            .is_err()
        );
        assert_eq!(
            relative_native_path(
                Path::new(r"\\server\share\repo"),
                Path::new(r"\\server\share\baseline.json"),
            )
            .unwrap(),
            PathBuf::from(r"..\baseline.json")
        );
    }

    #[test]
    fn rule_selection_keeps_builtin_byte_predicates() {
        let full = ConfigLoader::new().load_default().unwrap();
        for id in [
            "rustleaks.dockerhub-personal-access-token",
            "rustleaks.dockerhub-organization-access-token",
            "rustleaks.neon-api-key",
            "rustleaks.render-api-key",
            "rustleaks.deno-account-token",
            "rustleaks.apify-api-token",
        ] {
            let selected = full.select_rules([id]).unwrap();
            assert_eq!(
                selected.rule(id).unwrap().native_entropy(),
                Some(("byte-shannon-f64-v1", "lt", 3.5))
            );
            assert_eq!(full.rule(id), selected.rule(id));
        }
    }

    #[test]
    fn config_source_selection_keeps_rustleaks_then_legacy_order() {
        let mut invocation = Invocation {
            command: CommandKind::Stdin,
            source: PathBuf::from("."),
            options: crate::args::Options::default(),
        };
        let path = OsString::from("absent.toml");
        let inline = OsString::from("PRIVATE_SOURCE_SENTINEL");
        let mut environment = ConfigEnvironment {
            path: Some(&path),
            inline: Some(&inline),
            legacy_path: Some(&path),
            legacy_inline: Some(&inline),
        };
        invocation.options.config = Some(PathBuf::from("explicit.toml"));
        assert_eq!(
            select_config_source(&invocation, environment, Path::new("absent"))
                .unwrap()
                .category(),
            "--config"
        );
        invocation.options.config = None;
        assert_eq!(
            select_config_source(&invocation, environment, Path::new("absent"))
                .unwrap()
                .category(),
            "RUSTLEAKS_CONFIG"
        );
        environment.path = None;
        assert_eq!(
            select_config_source(&invocation, environment, Path::new("absent"))
                .unwrap()
                .category(),
            "RUSTLEAKS_CONFIG_TOML"
        );
        environment.inline = None;
        assert_eq!(
            select_config_source(&invocation, environment, Path::new("absent"))
                .unwrap()
                .category(),
            "GITLEAKS_CONFIG"
        );
        environment.legacy_path = None;
        assert_eq!(
            select_config_source(&invocation, environment, Path::new("absent"))
                .unwrap()
                .category(),
            "GITLEAKS_CONFIG_TOML"
        );
    }
}
