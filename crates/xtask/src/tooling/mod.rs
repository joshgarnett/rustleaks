//! Repository generators and shared helpers.

mod archive_fuzz_seeds;
mod artifacts;
#[cfg(test)]
mod cli_corpus;
mod fuzz_seeds;
mod generate;
mod native_assets;
mod native_coverage_assets;
pub(crate) mod private;
mod support;
mod tokenizer_assets;
mod vet_inventory;

pub(crate) use archive_fuzz_seeds::generate_archive_fuzz_seeds;
pub(crate) use fuzz_seeds::generate_regex_fuzz_seeds;
pub(crate) use generate::{GENERATE_TARGETS, run as run_generate};
pub(crate) use native_assets::generate as generate_rule_file_identity;
#[cfg(test)]
pub(crate) use support::WORKFLOWS;
pub(crate) use support::{
    ScopedTempDir, absolute_path, command_output, command_status_with_timeout, deterministic_gzip,
    file_url, first_difference, hex_lower, is_inside, le_u16, le_u32, le_u64, read_bounded,
    read_toml, sha256_bytes, sha256_file, slash_path, terminate_process_tree, wait_with_deadline,
    workflow_files,
};
pub(crate) use vet_inventory::{check_vet_inventory, write_vet_inventory};
