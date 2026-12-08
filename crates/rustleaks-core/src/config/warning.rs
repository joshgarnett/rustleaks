use std::fmt;
use std::sync::Arc;

use super::loader::{ConfigOrigin, shown};

/// A setting that a configuration has but that has no effect, because of
/// how `[extend]` merges a base.
///
/// The loader records such settings on the compiled configuration; see
/// [`super::CompiledConfig::warnings`]. It logs nothing. A warning does not
/// change what the configuration means.
///
/// `Display` gives a message that names the rule ID and the setting, and
/// says how to get the effect. It does not name the configuration; see
/// [`Self::origin`]. A warning holds a rule ID and an origin, never a
/// pattern or another value of the configuration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConfigWarning {
    kind: ConfigWarningKind,
    rule_id: String,
    origin: Option<Arc<ConfigOrigin>>,
}

/// The setting that a [`ConfigWarning`] is about.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ConfigWarningKind {
    /// An `[extend] disabledRules` ID that names no rule of the base, so it
    /// turns nothing off.
    MissingDisabledRuleId,
    /// An `[extend] disabledRules` ID in a configuration that has no base,
    /// because its `[extend]` sets neither `useDefault` nor `path`.
    DisabledRuleIdWithoutBase,
    /// `skipReport = true` on a rule with the ID of a base rule that
    /// reports. The merged rule keeps the `skipReport` of the base rule.
    IgnoredSkipReport,
    /// `[[rules.required]]` on a rule with the ID of a base rule, when it
    /// differs from the list of the merged rule. The merged rule keeps the
    /// `[[rules.required]]` of the base rule.
    IgnoredRequired,
    /// A `targetRules` ID of an `[[allowlists]]` entry of a base that names
    /// no rule of that base. The allowlist does not apply to it.
    MissingTargetRuleId,
    /// A `targetRules` ID of an `[[allowlists]]` entry of a base that names
    /// a rule that a configuration extending the base, at any level, turns
    /// off with `disabledRules`. The allowlist does not apply to it, also
    /// when the rule stays because another rule needs it.
    DisabledTargetRuleId,
}

impl ConfigWarning {
    pub(super) fn new(
        kind: ConfigWarningKind,
        rule_id: impl Into<String>,
        origin: Option<&Arc<ConfigOrigin>>,
    ) -> Self {
        Self {
            kind,
            rule_id: rule_id.into(),
            origin: origin.cloned(),
        }
    }

    /// Returns the setting that has no effect.
    #[must_use]
    pub fn kind(&self) -> ConfigWarningKind {
        self.kind
    }

    /// Returns the rule ID: the `disabledRules` or `targetRules` ID, or the
    /// ID of the rule with `skipReport` or `[[rules.required]]`.
    #[must_use]
    pub fn rule_id(&self) -> &str {
        &self.rule_id
    }

    /// Returns the origin of the configuration file that has the setting.
    /// It is `None` for a top-level configuration loaded without an origin.
    #[must_use]
    pub fn origin(&self) -> Option<&ConfigOrigin> {
        self.origin.as_deref()
    }
}

impl fmt::Display for ConfigWarning {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let id = shown(&self.rule_id);
        match self.kind {
            ConfigWarningKind::MissingDisabledRuleId => write!(
                formatter,
                "[extend] disabledRules ID '{id}' names no rule of the base config, so it turns \
                 nothing off"
            ),
            ConfigWarningKind::DisabledRuleIdWithoutBase => write!(
                formatter,
                "[extend] disabledRules ID '{id}' turns nothing off, because the config has no \
                 base; set useDefault = true or path in [extend]"
            ),
            ConfigWarningKind::IgnoredSkipReport => write!(
                formatter,
                "{id}: |skipReport| is ignored, because '{id}' overrides a rule of a base \
                 config; to change it, list '{id}' in [extend] disabledRules and define the rule \
                 again in full"
            ),
            ConfigWarningKind::IgnoredRequired => write!(
                formatter,
                "{id}: [[rules.required]] is ignored, because '{id}' overrides a rule of a base \
                 config; to change it, list '{id}' in [extend] disabledRules and define the rule \
                 again in full"
            ),
            ConfigWarningKind::MissingTargetRuleId => write!(
                formatter,
                "[[allowlists]] target rule ID '{id}' does not exist in this extended config, so \
                 the allowlist does not apply to it"
            ),
            ConfigWarningKind::DisabledTargetRuleId => write!(
                formatter,
                "[[allowlists]] target rule ID '{id}' of this extended config is turned off by \
                 [extend] disabledRules of a config that extends it, so the allowlist does not \
                 apply to it"
            ),
        }
    }
}

/// The warnings of one `[extend]` level, or of a whole configuration: at
/// most [`super::CompiledConfig::MAX_WARNINGS`], and the number left out.
#[derive(Default)]
pub(super) struct WarningList {
    pub(super) kept: Vec<ConfigWarning>,
    pub(super) omitted: usize,
}

impl WarningList {
    /// Keeps `warning` while there is room, and counts it otherwise.
    pub(super) fn push(&mut self, warning: impl FnOnce() -> ConfigWarning) {
        if self.is_full() {
            self.omit(1);
        } else {
            self.kept.push(warning());
        }
    }

    /// Whether no more warnings are kept.
    pub(super) fn is_full(&self) -> bool {
        self.kept.len() >= super::CompiledConfig::MAX_WARNINGS
    }

    /// Counts `count` warnings that are left out.
    pub(super) fn omit(&mut self, count: usize) {
        self.omitted = self.omitted.saturating_add(count);
    }

    /// Adds the warnings of `other` after these.
    pub(super) fn append(&mut self, other: Self) {
        let room = super::CompiledConfig::MAX_WARNINGS.saturating_sub(self.kept.len());
        let left_out = other.kept.len().saturating_sub(room);
        self.kept.extend(other.kept.into_iter().take(room));
        self.omitted = self
            .omitted
            .saturating_add(other.omitted)
            .saturating_add(left_out);
    }
}
