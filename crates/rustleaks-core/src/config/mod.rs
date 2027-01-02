//! Raw and compiled Rustleaks configuration in the Gitleaks TOML format.
//!
//! Parsing compares keys without ASCII case and reads values weakly typed,
//! but rejects a key that the format does not have. User supplied patterns
//! are retained as strings in [`RawConfig`]; the private matching backend is
//! introduced when the configuration is compiled. Loading also rejects
//! values that would turn detection off without a sign, such as an empty
//! keyword; see [`ConfigError`].
//!
//! Load a configuration with one custom rule and scan with a cancellation
//! flag and a budget:
//!
//! ```
//! use std::sync::atomic::AtomicBool;
//! use rustleaks_core::config::ConfigLoader;
//! use rustleaks_core::model::{Fragment, ScanOptions};
//! use rustleaks_core::{Engine, ScanBudget, ScanControl};
//!
//! let config = ConfigLoader::new().load_toml(r#"
//!     [[rules]]
//!     id = "example-token"
//!     regex = '''token=([A-Z0-9]{4})'''
//! "#)?;
//! let engine = Engine::new(config)?;
//! let cancelled = AtomicBool::new(false);
//! let control = ScanControl::cancellable(&cancelled).with_budget(
//!     ScanBudget::unlimited()
//!         .max_work_units(32)
//!         .max_finding_records(4),
//! );
//! let outcome = engine.scan_fragment_controlled(
//!     &Fragment::new(b"token=AB12"),
//!     &ScanOptions::default(),
//!     &control,
//! );
//!
//! assert!(outcome.is_complete());
//! assert_eq!(outcome.findings().len(), 1);
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

mod checks;
mod compiled;
mod loader;
mod raw;
mod warning;

pub use compiled::{CompiledAllowlist, CompiledConfig, CompiledRule, RuleSelectionError};
pub use loader::{
    ConfigError, ConfigLoader, ConfigOrigin, ConfigResolver, FileSystemResolver,
    MAX_CONFIG_FILE_BYTES, NoIoResolver, ResolvedConfig, ResolverError, TomlError, VirtualResolver,
};
pub use raw::{
    AllowlistSpec, Condition, ConfigExtension, RawConfig, RawGlobalAllowlist, RegexTarget,
    RequiredRuleSpec, RuleSpec,
};
pub use warning::{ConfigWarning, ConfigWarningKind};

/// The rules in `gitleaks.toml`. They started from the Gitleaks default
/// configuration; see `NOTICE` for attribution.
///
/// [`ConfigLoader::load_default`] gives these rules plus the rules of the
/// three Rustleaks rule files. Use [`ConfigLoader::with_default_config`]
/// with this text for these rules alone.
pub const GITLEAKS_RULES: &str = include_str!("../../default/gitleaks.toml");

/// The old name of [`GITLEAKS_RULES`].
#[deprecated(since = "0.5.0", note = "use `GITLEAKS_RULES`")]
pub const DEFAULT_CONFIG: &str = GITLEAKS_RULES;

/// Byte view of [`GITLEAKS_RULES`].
#[deprecated(since = "0.5.0", note = "use `GITLEAKS_RULES.as_bytes()`")]
pub const DEFAULT_CONFIG_BYTES: &[u8] = GITLEAKS_RULES.as_bytes();

/// SHA-256 of `gitleaks.toml`, in lowercase hex. To notice changed
/// built-in rules, use [`BUILTIN_RULES_SHA256`], which covers every
/// built-in rule file.
#[deprecated(since = "0.5.0", note = "use `BUILTIN_RULES_SHA256`")]
pub const DEFAULT_CONFIG_SHA256: &str = GITLEAKS_RULES_SHA256;

// The constants below are for the Rustleaks tests and evaluation tools and
// are not part of the supported API. The loader rejects the text of the
// Rustleaks rule files, which use fields that only built-in rule files have.

/// SHA-256 of [`GITLEAKS_RULES`], in lowercase hex.
#[doc(hidden)]
pub const GITLEAKS_RULES_SHA256: &str =
    "bddd39eb98e249056b1700f71a30022904abfe62a40325fbf9b08776ef6b199b";

/// The `rustleaks-extra-v1` rule file. [`ConfigLoader`] adds its rules to
/// the default.
#[doc(hidden)]
pub const EXTRA_RULES_V1: &str = include_str!("../../default/rustleaks-extra-v1.toml");

/// The `rustleaks-providers-v1` rule file, adapted from MIT Betterleaks and
/// Apache-2.0 Veles sources. [`ConfigLoader`] adds its rules to the default,
/// after the rules of [`EXTRA_RULES_V1`].
#[doc(hidden)]
pub const PROVIDER_RULES_V1: &str = include_str!("../../default/rustleaks-providers-v1.toml");

/// The `rustleaks-connections-v1` rule file of ASCII connection credentials,
/// adapted from Apache-2.0 Kingfisher and Veles and MIT Betterleaks sources.
/// [`ConfigLoader`] adds its rules to the default, after the rules of
/// [`PROVIDER_RULES_V1`].
#[doc(hidden)]
pub const CONNECTION_RULES_V1: &str = include_str!("../../default/rustleaks-connections-v1.toml");

/// SHA-256 of the built-in rules, in lowercase hex.
///
/// The input is the text of `gitleaks.toml` and of the three Rustleaks
/// rule files, `rustleaks-extra-v1.toml`, `rustleaks-providers-v1.toml` and
/// `rustleaks-connections-v1.toml`, in that order, each followed by a zero
/// byte, which TOML text cannot hold. The value changes
/// whenever the text of a built-in rule changes, including its regex,
/// entropy, keywords and allowlists, so a program that uses the built-in
/// rules can compare it with a value that it recorded to notice such a
/// change in a new version. It does not change when only the engine
/// changes; the changelog lists those changes.
pub const BUILTIN_RULES_SHA256: &str =
    "24b0e490839cc3a96faf919f8c81d91ebb58ff767ef1dceef209dac224beb810";
