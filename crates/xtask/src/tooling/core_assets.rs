//! Generate and check the derived assets of `rustleaks-core`: the tokenizer
//! table and the SHA-256 identity of each Rustleaks rule file.
//!
//! The rule files and their provenance records are edited in place. This
//! module also checks what review of those edits relies on: each rule file
//! holds only a title, rules and overlaps, every rule has exactly one
//! provenance record, and the license files next to the rule files match the
//! hashes that the provenance records.

use std::collections::BTreeMap;
use std::path::Path;

const DIRECTORY: &str = "crates/rustleaks-core/default";
const RULE_FILES: [&str; 3] = [
    "rustleaks-extra-v1",
    "rustleaks-providers-v1",
    "rustleaks-connections-v1",
];
/// The usage of the generator target that runs [`generate`].
const COMMAND: &str = "cargo xtask generate core-assets";

pub(crate) fn generate(root: &Path, check: bool) -> Result<(), String> {
    super::tokenizer_assets::generate(root, check)?;
    validate_rule_file(
        root,
        "rustleaks-providers-v1",
        "Rustleaks provider rules v1",
        &[
            ("/source", "LICENSE.betterleaks"),
            ("/additional_sources/0", "LICENSE.veles"),
            (
                "/additional_coverage_selection/additional_source",
                "LICENSE.veles",
            ),
        ],
    )?;
    validate_rule_file(
        root,
        "rustleaks-connections-v1",
        "Rustleaks connection rules v1",
        &[
            ("/source", "LICENSE.kingfisher"),
            ("/database_uri_source", "LICENSE.betterleaks"),
            (
                "/additional_coverage_selection/additional_source",
                "LICENSE.veles",
            ),
        ],
    )?;
    for name in RULE_FILES {
        let rules = root.join(DIRECTORY).join(format!("{name}.toml"));
        let identity = root.join(DIRECTORY).join(format!("{name}.sha256"));
        let digest = super::sha256_file(&rules)?;
        if check {
            let retained = std::fs::read_to_string(&identity)
                .map_err(|error| format!("cannot read rule file identity: {error}"))?;
            if retained != digest {
                return Err(format!("{name} identity is stale; run {COMMAND}"));
            }
        } else {
            std::fs::write(identity, digest)
                .map_err(|error| format!("cannot write rule file identity: {error}"))?;
        }
    }
    Ok(())
}

/// Checks that a rule file holds only a title, a rule list and an optional
/// `overlaps` list, that each of its rules has exactly one provenance
/// record, and that each `(provenance object, license file)` pair records
/// the license file's SHA-256. The object is a JSON pointer into the
/// provenance file. The native loader checks each `overlaps` entry.
fn validate_rule_file(
    root: &Path,
    name: &str,
    title: &str,
    licenses: &[(&str, &str)],
) -> Result<(), String> {
    let directory = root.join(DIRECTORY);
    let source = std::fs::read_to_string(directory.join(format!("{name}.toml")))
        .map_err(|error| format!("cannot read {name}: {error}"))?;
    let config: toml::Value =
        toml::from_str(&source).map_err(|error| format!("invalid {name}: {error}"))?;
    let config = config
        .as_table()
        .ok_or_else(|| format!("{name} must be a table"))?;
    let overlaps = config.get("overlaps");
    if config.len() != 2 + usize::from(overlaps.is_some())
        || config.get("title").and_then(toml::Value::as_str) != Some(title)
        || !config.get("rules").is_some_and(toml::Value::is_array)
        || overlaps.is_some_and(|overlaps| !overlaps.is_array())
    {
        return Err(format!("{name} contains an unreviewed configuration field"));
    }
    let provenance = std::fs::read_to_string(directory.join(format!("{name}.provenance.json")))
        .map_err(|error| format!("cannot read {name} provenance: {error}"))?;
    let provenance: serde_json::Value = serde_json::from_str(&provenance)
        .map_err(|error| format!("invalid {name} provenance: {error}"))?;
    validate_provenance_records(name, &config["rules"], &provenance)?;
    for (pointer, license) in licenses {
        let object = provenance
            .pointer(pointer)
            .ok_or_else(|| format!("{name} provenance has no {pointer}"))?;
        if object["license_sha256"] != super::sha256_file(&directory.join(license))? {
            return Err(format!("{name} {pointer} license differs from {license}"));
        }
    }
    Ok(())
}

/// Checks that every rule ID has exactly one provenance record and that
/// every record names a rule of the file.
fn validate_provenance_records(
    name: &str,
    rules: &toml::Value,
    provenance: &serde_json::Value,
) -> Result<(), String> {
    let mut records = BTreeMap::<&str, usize>::new();
    for record in provenance["rules"]
        .as_array()
        .ok_or_else(|| format!("{name} provenance has no rule records"))?
    {
        let id = record["id"]
            .as_str()
            .ok_or_else(|| format!("{name} provenance has a record without an ID"))?;
        *records.entry(id).or_default() += 1;
    }
    let mut ids = BTreeMap::<&str, usize>::new();
    for rule in rules.as_array().into_iter().flatten() {
        let id = rule
            .get("id")
            .and_then(toml::Value::as_str)
            .ok_or_else(|| format!("{name} has a rule without an ID"))?;
        *ids.entry(id).or_default() += 1;
    }
    for (id, count) in &ids {
        match records.get(id) {
            Some(1) if *count == 1 => {}
            Some(1) => return Err(format!("{name} repeats rule {id}")),
            Some(_) => return Err(format!("{name} provenance repeats the record of {id}")),
            None => return Err(format!("{name} rule {id} has no provenance record")),
        }
    }
    if let Some(id) = records.keys().find(|id| !ids.contains_key(*id)) {
        return Err(format!(
            "{name} provenance has a record of {id}, which is not a rule of the file"
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rule_files_reject_extra_fields_and_changed_licenses() {
        let root = crate::workspace_root().unwrap();
        let licenses = [("/source", "LICENSE.betterleaks")];
        let title = "Rustleaks provider rules v1";
        validate_rule_file(&root, "rustleaks-providers-v1", title, &licenses).unwrap();
        assert!(validate_rule_file(&root, "rustleaks-providers-v1", "other", &licenses).is_err());
        let wrong = [("/source", "LICENSE.kingfisher")];
        assert!(validate_rule_file(&root, "rustleaks-providers-v1", title, &wrong).is_err());
        let missing = [("/missing", "LICENSE.betterleaks")];
        assert!(validate_rule_file(&root, "rustleaks-providers-v1", title, &missing).is_err());
    }

    #[test]
    fn every_rule_has_exactly_one_provenance_record() {
        let rules: toml::Value =
            toml::from_str("[[rules]]\nid = \"one\"\n[[rules]]\nid = \"two\"\n").unwrap();
        let rules = &rules["rules"];
        let records = |ids: &[&str]| serde_json::json!({"rules": ids.iter().map(|id| serde_json::json!({"id": id})).collect::<Vec<_>>()});
        validate_provenance_records("example", rules, &records(&["two", "one"])).unwrap();
        for ids in [
            &["one"][..],
            &["one", "two", "two"][..],
            &["one", "two", "three"][..],
        ] {
            assert!(
                validate_provenance_records("example", rules, &records(ids)).is_err(),
                "accepted records {ids:?}"
            );
        }
        let repeated: toml::Value =
            toml::from_str("[[rules]]\nid = \"one\"\n[[rules]]\nid = \"one\"\n").unwrap();
        assert!(
            validate_provenance_records("example", &repeated["rules"], &records(&["one"])).is_err()
        );
        assert!(validate_provenance_records("example", rules, &serde_json::json!({})).is_err());
    }
}
