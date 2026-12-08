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
//! let engine = Engine::builder(config).build()?;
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
/// built-in rule files [`EXTRA_RULES_V1`], [`PROVIDER_RULES_V1`] and
/// [`CONNECTION_RULES_V1`]. Use [`ConfigLoader::with_default_config`] with
/// this text for these rules alone.
pub const DEFAULT_CONFIG: &str = include_str!("../../default/gitleaks.toml");

/// Byte view of [`DEFAULT_CONFIG`].
pub const DEFAULT_CONFIG_BYTES: &[u8] = DEFAULT_CONFIG.as_bytes();

/// SHA-256 of [`DEFAULT_CONFIG_BYTES`].
pub const DEFAULT_CONFIG_SHA256: &str =
    "94fcae73500817854a8e523a3d29e85e5cba5572c88a6d85d036597cf50a239b";

/// The `rustleaks-extra-v1` rule file. Not part of [`DEFAULT_CONFIG`];
/// [`ConfigLoader`] adds its rules to the default.
pub const EXTRA_RULES_V1: &str = include_str!("../../default/rustleaks-extra-v1.toml");

/// The `rustleaks-providers-v1` rule file, adapted from MIT Betterleaks and
/// Apache-2.0 Veles sources. Not part of [`DEFAULT_CONFIG`]; [`ConfigLoader`]
/// adds its rules to the default, after the rules of [`EXTRA_RULES_V1`].
pub const PROVIDER_RULES_V1: &str = include_str!("../../default/rustleaks-providers-v1.toml");

/// The `rustleaks-connections-v1` rule file of ASCII connection credentials,
/// adapted from Apache-2.0 Kingfisher and Veles and MIT Betterleaks sources.
/// Not part of [`DEFAULT_CONFIG`]; [`ConfigLoader`] adds its rules to the
/// default, after the rules of [`PROVIDER_RULES_V1`].
pub const CONNECTION_RULES_V1: &str = include_str!("../../default/rustleaks-connections-v1.toml");

/// SHA-256 of the built-in rules, in lowercase hex.
///
/// The input is the text of [`DEFAULT_CONFIG`], [`EXTRA_RULES_V1`],
/// [`PROVIDER_RULES_V1`] and [`CONNECTION_RULES_V1`], in that order, each
/// followed by a zero byte, which TOML text cannot hold. The value changes
/// whenever the text of a built-in rule changes, including its regex,
/// entropy, keywords and allowlists, so a program that uses the built-in
/// rules can compare it with a value that it recorded to notice such a
/// change in a new version. It does not change when only the engine
/// changes; the changelog lists those changes.
pub const BUILTIN_RULES_SHA256: &str =
    "0871cbcacf034f5c3fd890480fad8f04d40097319d6275d0f3252c7584bc1edc";
