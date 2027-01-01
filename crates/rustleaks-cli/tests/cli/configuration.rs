//! Configuration selection, version, ignore and baseline tests.

use super::*;

#[test]
fn config_equals_shorthand_and_report_format_letter_case_work() {
    let fixture = Fixture::new();
    fixture.write("config.toml", no_match_config());
    let shorthand = output(&fixture.0, &["stdin", "--no-banner", "-c=config.toml"]);
    assert_eq!(shorthand.status.code(), Some(0));

    // `--report-format` ignores letter case and surrounding spaces, also
    // together with `--report-template`.
    fixture.write(
        "template.tmpl",
        "report{{ range . }} {{ .RuleID }}{{ end }}\n",
    );
    for format in ["TEMPLATE", " Template "] {
        let result = output(
            &fixture.0,
            &[
                "stdin",
                "--no-banner",
                "-c=config.toml",
                "-r",
                "-",
                "-f",
                format,
                "--report-template",
                "template.tmpl",
            ],
        );
        assert_eq!(
            result.status.code(),
            Some(0),
            "{format}: {}",
            String::from_utf8_lossy(&result.stderr)
        );
        assert_eq!(result.stdout, b"report\n", "{format}");
    }
}

#[test]
fn explicit_config_wins_and_inline_errors_do_not_disclose_contents() {
    let fixture = Fixture::new();
    fixture.write("explicit.toml", no_match_config());
    fixture.write("environment.toml", matching_config());
    fixture.write("secret.txt", b"token=AB12\n");
    let result = command(&fixture.0)
        .args(["dir", "secret.txt", "--no-banner", "-c", "explicit.toml"])
        .env("GITLEAKS_CONFIG", "environment.toml")
        .env("GITLEAKS_CONFIG_TOML", matching_config())
        .output()
        .unwrap();
    assert_eq!(
        result.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );

    let marker = "SECRET_MARKER_DO_NOT_PRINT";
    let invalid = command(&fixture.0)
        .args(["stdin", "--no-banner"])
        .env("GITLEAKS_CONFIG_TOML", format!("invalid=[{marker}"))
        .output()
        .unwrap();
    assert_eq!(invalid.status.code(), Some(1));
    assert!(!String::from_utf8_lossy(&invalid.stderr).contains(marker));
}

#[test]
fn inline_config_errors_show_the_message_but_not_parse_text() {
    let fixture = Fixture::new();
    for name in ["RUSTLEAKS_CONFIG_TOML", "GITLEAKS_CONFIG_TOML"] {
        let result = command(&fixture.0)
            .args(["stdin", "--no-banner"])
            .env(name, "[[rule]]\nid = 'x'\nregex = 'x'\n")
            .output()
            .unwrap();
        assert_eq!(result.status.code(), Some(1), "{name}");
        let stderr = String::from_utf8_lossy(&result.stderr);
        assert!(
            stderr.contains(&format!(
                "could not load config from {name}: config has unknown key 'rule' \
                 (did you mean 'rules'?)"
            )),
            "{name}: {stderr}"
        );
    }
    // A parse error shows its kind and position only.
    let marker = "SECRET_MARKER_DO_NOT_PRINT";
    let result = command(&fixture.0)
        .args(["stdin", "--no-banner"])
        .env(
            "RUSTLEAKS_CONFIG_TOML",
            format!("title = 'x'\ninvalid=[{marker}\n"),
        )
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&result.stderr);
    assert!(!stderr.contains(marker), "{stderr}");
    assert!(
        stderr.contains("could not load config from RUSTLEAKS_CONFIG_TOML: parse error at line 2"),
        "{stderr}"
    );
}

#[test]
fn errors_of_an_extended_file_do_not_echo_its_keys_patterns_or_values() {
    let marker = "SECRET_MARKER_DO_NOT_PRINT";
    let fixture = Fixture::new();
    let rule = "[[rules]]\nid = 'base-rule'\nregex = 'x'\n";
    let cases = [
        (
            format!("{marker} = 'value here'\n{rule}"),
            "extended config error: config has an unknown key",
        ),
        (
            format!("{rule}[[allowlists]]\nregexes = ['''({marker}|)''']\n"),
            "extended config error: [[allowlists]] has a regex pattern that matches everything",
        ),
        (
            format!("{rule}entropy = 7654321\n"),
            "extended config error: base-rule: |entropy| is above the highest entropy any \
             secret can reach",
        ),
        (
            "[[rules]]\nid = 'base-rule'\nregex = 'x'\n[[rules.required]]\nid = 'helper'\n\
             withinLines = -7654321\n[[rules]]\nid = 'helper'\nregex = 'y'\n\
             skipReport = true\n"
                .to_owned(),
            "extended config error: base-rule: [[rules.required]] rule ID 'helper' has a \
             negative |withinLines|",
        ),
    ];
    for (base, expected) in cases {
        fixture.write("private.toml", &base);
        fixture.write("extends.toml", "[extend]\npath = 'private.toml'\n");
        let result = output(
            &fixture.0,
            &["stdin", "--no-banner", "--config", "extends.toml"],
        );
        assert_eq!(result.status.code(), Some(1), "{base}");
        let stderr = String::from_utf8_lossy(&result.stderr);
        assert!(stderr.contains(expected), "{base}: {stderr}");
        for text in [marker, "value here", "7654321"] {
            assert!(!stderr.contains(text), "{base}: {stderr}");
        }
    }
    // The same errors in the file named with --config keep their detail.
    fixture.write("direct.toml", format!("{marker} = 'value here'\n{rule}"));
    let result = output(
        &fixture.0,
        &["stdin", "--no-banner", "--config", "direct.toml"],
    );
    let stderr = String::from_utf8_lossy(&result.stderr);
    assert!(
        stderr.contains(&format!("config has unknown key '{marker}'")),
        "{stderr}"
    );
}

#[test]
fn config_file_errors_show_position_but_not_file_text() {
    let marker = "SECRET_MARKER_DO_NOT_PRINT";
    let fixture = Fixture::new();
    fixture.write("broken.toml", format!("title = 'x'\ninvalid=[{marker}\n"));
    fixture.write("other.txt", format!("first line\n{marker}=value here\n"));
    fixture.write("extends.toml", "[extend]\npath = 'other.txt'\n");
    fixture.write("nested.toml", "[extend]\npath = 'extends.toml'\n");
    fixture.write("decode.toml", format!("title = ['{marker}']\n"));

    // A parse error shows the line and column that core gives, also for a
    // file read through `[extend]`. A decode error has no position.
    let cases = [
        ("broken.toml", "parse error at ", "at line 2, column "),
        (
            "extends.toml",
            "extended config error: parse error at ",
            "at line 1, column ",
        ),
        (
            "nested.toml",
            "extended config error: extended config error: parse error at ",
            "at line 1, column ",
        ),
        ("decode.toml", "decode error at ", "decode.toml"),
    ];
    for (config, kind, position) in cases {
        let result = output(
            &fixture.0,
            &["stdin", "--no-banner", "--redact", "--config", config],
        );
        assert_eq!(result.status.code(), Some(1), "{config}");
        let stderr = String::from_utf8_lossy(&result.stderr);
        assert!(!stderr.contains(marker), "{config}: {stderr}");
        assert!(!stderr.contains("value here"), "{config}: {stderr}");
        assert!(
            stderr.contains("could not compile config"),
            "{config}: {stderr}"
        );
        assert!(stderr.contains(kind), "{config}: {stderr}");
        assert!(stderr.contains(position), "{config}: {stderr}");
        if config == "decode.toml" {
            assert!(!stderr.contains(" column "), "{config}: {stderr}");
        }
    }
}

#[test]
fn a_non_finite_entropy_fails_to_load_and_names_the_rule() {
    let fixture = Fixture::new();
    let config = "[[rules]]\nid = 'probe'\nregex = 'x'\nentropy = inf\n";
    fixture.write("inf.toml", config);
    let result = output(
        &fixture.0,
        &["stdin", "--no-banner", "--config", "inf.toml"],
    );
    assert_eq!(result.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&result.stderr);
    assert!(stderr.contains("could not compile config"), "{stderr}");
    assert!(
        stderr.contains("probe: |entropy| must be a finite number"),
        "{stderr}"
    );
    // An inline configuration gives the same message.
    let inline = command(&fixture.0)
        .args(["stdin", "--no-banner"])
        .env("GITLEAKS_CONFIG_TOML", config)
        .output()
        .unwrap();
    assert_eq!(inline.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&inline.stderr).contains(
            "could not load config from GITLEAKS_CONFIG_TOML: probe: |entropy| must be a \
             finite number"
        ),
        "{}",
        String::from_utf8_lossy(&inline.stderr)
    );
}

#[cfg(unix)]
#[test]
fn a_linked_source_local_config_does_not_print_the_linked_file() {
    let marker = "SECRET_MARKER_DO_NOT_PRINT";
    let fixture = Fixture::new();
    fixture.write("outside/private.txt", format!("{marker}=value here\n"));
    fixture.write("scan/readme.txt", "nothing here\n");
    std::os::unix::fs::symlink(
        fixture.0.join("outside/private.txt"),
        fixture.0.join("scan/.rustleaks.toml"),
    )
    .unwrap();
    let result = output(&fixture.0, &["dir", "scan", "--no-banner", "--redact"]);
    assert_eq!(result.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&result.stderr);
    assert!(!stderr.contains(marker), "{stderr}");
    assert!(stderr.contains("parse error at "), "{stderr}");
}

#[test]
fn rustleaks_config_names_precede_legacy_names() {
    let fixture = Fixture::new();
    fixture.write("native.toml", no_match_config());
    fixture.write("legacy.toml", matching_config());
    fixture.write("secret.txt", b"token=AB12\n");

    let environment = command(&fixture.0)
        .args(["dir", "secret.txt", "--no-banner"])
        .env("RUSTLEAKS_CONFIG", "native.toml")
        .env("GITLEAKS_CONFIG", "legacy.toml")
        .output()
        .unwrap();
    assert_eq!(environment.status.code(), Some(0));

    fixture.write(
        ".rustleaks.toml",
        "title='native'\n[[rules]]\nid='never'\nregex='''Z{1000}'''\n",
    );
    fixture.write(".gitleaks.toml", matching_config());
    let local = output(&fixture.0, &["dir", ".", "--no-banner"]);
    assert_eq!(local.status.code(), Some(0));

    let legacy_only = command(&fixture.0)
        .args(["dir", "secret.txt", "--no-banner"])
        .env("GITLEAKS_CONFIG", "legacy.toml")
        .output()
        .unwrap();
    assert_eq!(legacy_only.status.code(), Some(1));
}

#[test]
fn a_newer_min_version_warns_against_the_supported_gitleaks_version() {
    // Rustleaks reads configurations written for Gitleaks 8.30.0 and earlier,
    // so `minVersion` is compared with 8.30.0.
    let fixture = Fixture::new();
    let result = command(&fixture.0)
        .args(["stdin", "--no-banner"])
        .env("RUSTLEAKS_CONFIG_TOML", "minVersion = 'v99.0.0'\n")
        .output()
        .unwrap();
    assert_eq!(result.status.code(), Some(0));
    let stderr = String::from_utf8_lossy(&result.stderr);
    assert!(
        stderr.contains(" is newer than Gitleaks 8.30.0, the newest configuration version"),
        "{stderr}"
    );
}

#[test]
fn a_source_local_config_without_rules_warns_once() {
    // A legacy `.gitleaks.toml` with only an allowlist and no `[extend]`
    // loads, but has no rules, so the scan finds nothing.
    let fixture = Fixture::new();
    fixture.write(
        ".gitleaks.toml",
        "title = 'allowlist only'\n[allowlist]\npaths = ['vendor/']\n",
    );
    let result = output(&fixture.0, &["dir", ".", "--no-banner"]);
    let stderr = String::from_utf8_lossy(&result.stderr);
    assert_eq!(result.status.code(), Some(0), "{stderr}");
    let warnings = stderr
        .lines()
        .filter(|line| line.contains("config has no rules"))
        .collect::<Vec<_>>();
    assert_eq!(warnings.len(), 1, "{stderr}");
    assert!(warnings[0].contains("warn"), "{stderr}");
    assert!(
        warnings[0].contains(
            "config has no rules and does not extend the built-in rules, so the scan will \
             find nothing; to scan with the built-in rules, set useDefault = true in \
             [extend]; config path="
        ),
        "{stderr}"
    );
    assert!(warnings[0].ends_with(".gitleaks.toml"), "{stderr}");

    // With `[extend] useDefault = true`, the built-in rules apply.
    fixture.write(
        ".gitleaks.toml",
        "[extend]\nuseDefault = true\n[allowlist]\npaths = ['vendor/']\n",
    );
    let result = output(&fixture.0, &["dir", ".", "--no-banner"]);
    let stderr = String::from_utf8_lossy(&result.stderr);
    assert!(!stderr.contains("config has no rules"), "{stderr}");
}

#[test]
fn minimum_version_warning_is_one_warn_line_on_standard_error() {
    let fixture = Fixture::new();
    let default = output(&fixture.0, &["dir", ".", "--no-banner"]);
    let stderr = String::from_utf8_lossy(&default.stderr);
    assert_eq!(default.status.code(), Some(0), "{stderr}");
    assert!(default.stdout.is_empty());
    assert!(!stderr.contains("config minVersion"), "{stderr}");

    // The unit test in src/config.rs covers each version case.
    for (min_version, expected) in [
        ("v8.30.0", None),
        (
            "v99.0.0",
            Some(
                "config minVersion v99.0.0 is newer than Gitleaks 8.30.0, the newest configuration version that Rustleaks supports, so some settings may not be supported; config path=RUSTLEAKS_CONFIG_TOML",
            ),
        ),
    ] {
        let result = command(&fixture.0)
            .args(["dir", ".", "--no-banner"])
            .env(
                "RUSTLEAKS_CONFIG_TOML",
                format!("minVersion = '{min_version}'\n"),
            )
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&result.stderr);
        assert_eq!(result.status.code(), Some(0), "{min_version}: {stderr}");
        assert!(result.stdout.is_empty());
        match expected {
            None => assert!(!stderr.contains("config minVersion"), "{stderr}"),
            Some(message) => {
                let warnings = stderr
                    .lines()
                    .filter(|line| line.contains("config minVersion"))
                    .collect::<Vec<_>>();
                assert_eq!(warnings.len(), 1, "{stderr}");
                assert!(warnings[0].contains("warn"), "{stderr}");
                assert!(warnings[0].ends_with(message), "{stderr}");
            }
        }
    }
}

/// A value for the `demo-token` rule of the `[extend]` tests.
fn demo_value(skip: usize) -> String {
    let body = "q7m2z9v4l1c8r5s0n6b3x"
        .chars()
        .cycle()
        .skip(skip)
        .take(24)
        .collect::<String>();
    format!("demo_{body}")
}

const DEMO_BASE: &str = "[[rules]]\nid = 'demo-token'\nregex = '''demo_[a-z0-9]{24}'''\n\
                         keywords = ['demo_']\n\
                         [[rules]]\nid = 'demo-host'\nregex = '''host=[a-z]+\\.example'''\n\
                         keywords = ['host=']\n";

/// Runs a `dir` scan of `target` with the configuration `config` and a JSON
/// report on stdout. Returns the exit code, the (rule, file) of each
/// finding, sorted, and the `warn` lines of stderr.
fn scan_with_config(
    fixture: &Fixture,
    target: &str,
    config: &str,
) -> (Option<i32>, Vec<(String, String)>, Vec<String>) {
    let result = output(
        &fixture.0,
        &[
            "dir",
            target,
            "--no-banner",
            "--redact",
            "-c",
            config,
            "-r",
            "-",
            "-f",
            "json",
        ],
    );
    let mut findings = report_rows(&result)
        .into_iter()
        .map(|(rule, file, ..)| (rule, file))
        .collect::<Vec<_>>();
    findings.sort();
    let warnings = String::from_utf8_lossy(&result.stderr)
        .lines()
        .filter(|line| line.starts_with("warn ") && !line.contains("leaks found"))
        .map(str::to_owned)
        .collect();
    (result.status.code(), findings, warnings)
}

fn pair(rule: &str, file: &str) -> (String, String) {
    (rule.to_owned(), file.to_owned())
}

#[test]
fn settings_that_extend_ignores_are_logged_and_findings_stay_the_same() {
    let fixture = Fixture::new();
    let token = format!(
        "ghp_{}",
        "Q7m2Z9v4L1c8R5s0N6b3X"
            .chars()
            .cycle()
            .take(36)
            .collect::<String>()
    );
    fixture.write("src/app.txt", format!("{token}\n"));
    fixture.write("scan/a.txt", format!("{}\n", demo_value(0)));
    fixture.write("base.toml", DEMO_BASE);
    fixture.write(
        "unknown.toml",
        "[extend]\nuseDefault = true\ndisabledRules = ['github-pats']\n",
    );
    fixture.write(
        "skip.toml",
        "[extend]\npath = 'base.toml'\n[[rules]]\nid = 'demo-token'\nskipReport = true\n",
    );
    fixture.write(
        "required.toml",
        "[extend]\npath = 'base.toml'\n[[rules]]\nid = 'demo-token'\n\
         [[rules.required]]\nid = 'demo-host'\nwithinLines = 0\n[[rules]]\nid = 'demo-host'\n",
    );

    // Each scan reports what it reports without the ignored setting, exits
    // with 1 and logs one warning that names the ID, the setting and the
    // configuration file.
    for (config, target, finding, warning) in [
        (
            "unknown.toml",
            "src",
            pair("github-pat", "src/app.txt"),
            "warn [extend] disabledRules ID 'github-pats' names no rule of the base config, so \
             it turns nothing off; config path=",
        ),
        (
            "skip.toml",
            "scan",
            pair("demo-token", "scan/a.txt"),
            "warn demo-token: |skipReport| is ignored, because 'demo-token' overrides a rule of \
             a base config; to change it, list 'demo-token' in [extend] disabledRules and define \
             the rule again in full; config path=",
        ),
        (
            "required.toml",
            "scan",
            pair("demo-token", "scan/a.txt"),
            "warn demo-token: [[rules.required]] is ignored, because 'demo-token' overrides a \
             rule of a base config; to change it, list 'demo-token' in [extend] disabledRules \
             and define the rule again in full; config path=",
        ),
    ] {
        let (code, findings, warnings) = scan_with_config(&fixture, target, config);
        assert_eq!(code, Some(1), "{config}");
        assert_eq!(findings, [finding], "{config}");
        assert_eq!(warnings.len(), 1, "{config}: {warnings:?}");
        assert!(warnings[0].starts_with(warning), "{config}: {warnings:?}");
        assert!(
            warnings[0].ends_with(&format!("{}{config}", std::path::MAIN_SEPARATOR)),
            "{config}: {warnings:?}"
        );
    }

    // The settings that apply give no warning.
    fixture.write(
        "known.toml",
        "[extend]\nuseDefault = true\ndisabledRules = ['github-pat']\n",
    );
    let (code, findings, warnings) = scan_with_config(&fixture, "src", "known.toml");
    assert_eq!(code, Some(0));
    assert!(findings.is_empty(), "{findings:?}");
    assert!(warnings.is_empty(), "{warnings:?}");
}

#[test]
fn many_ignored_settings_log_100_warnings_and_rule_selection_still_works() {
    let fixture = Fixture::new();
    fixture.write("scan/a.txt", format!("{}\n", demo_value(0)));
    fixture.write("base.toml", DEMO_BASE);
    let ids = (0..120)
        .map(|index| format!("'unknown-{index}'"))
        .collect::<Vec<_>>()
        .join(", ");
    fixture.write(
        "many.toml",
        format!("[extend]\npath = 'base.toml'\ndisabledRules = [{ids}]\n"),
    );
    let result = output(
        &fixture.0,
        &[
            "dir",
            "scan",
            "--no-banner",
            "--redact",
            "-c",
            "many.toml",
            "--enable-rule",
            "demo-token",
            "-r",
            "-",
            "-f",
            "json",
        ],
    );
    let stderr = String::from_utf8_lossy(&result.stderr);
    assert_eq!(result.status.code(), Some(1), "{stderr}");
    let findings = report_rows(&result)
        .into_iter()
        .map(|(rule, file, ..)| (rule, file))
        .collect::<Vec<_>>();
    assert_eq!(findings, [pair("demo-token", "scan/a.txt")]);
    let ignored = stderr
        .lines()
        .filter(|line| line.starts_with("warn [extend] disabledRules ID 'unknown-"))
        .count();
    assert_eq!(ignored, 100, "{stderr}");
    assert_eq!(
        stderr
            .lines()
            .filter(|line| *line == "warn 20 more config warnings are not shown")
            .count(),
        1,
        "{stderr}"
    );
}

#[test]
fn a_target_rules_allowlist_of_a_base_hides_findings_through_extend() {
    let fixture = Fixture::new();
    fixture.write("scan/fixtures/a.txt", format!("{}\n", demo_value(0)));
    fixture.write("scan/src/b.txt", format!("{}\n", demo_value(3)));
    fixture.write(
        "base.toml",
        "[[rules]]\nid = 'demo-token'\nregex = '''demo_[a-z0-9]{24}'''\nkeywords = ['demo_']\n\
         [[allowlists]]\ndescription = 'Test fixtures'\ntargetRules = ['demo-token']\n\
         paths = ['''(^|/)fixtures/''']\n",
    );
    fixture.write("top.toml", "[extend]\npath = 'base.toml'\n");
    fixture.write("deeper.toml", "[extend]\npath = 'top.toml'\n");
    // The base on its own and through one or two levels of `[extend]`.
    for config in ["base.toml", "top.toml", "deeper.toml"] {
        let (code, findings, warnings) = scan_with_config(&fixture, "scan", config);
        assert_eq!(code, Some(1), "{config}");
        assert_eq!(findings, [pair("demo-token", "scan/src/b.txt")], "{config}");
        assert!(warnings.is_empty(), "{config}: {warnings:?}");
    }

    // An extending file that turns the rule off and defines it again: the
    // base allowlist does not apply to the new rule, and the CLI says so.
    fixture.write(
        "replaced.toml",
        "[extend]\npath = 'base.toml'\ndisabledRules = ['demo-token']\n\
         [[rules]]\nid = 'demo-token'\nregex = '''demo_[a-z0-9]{24}'''\nkeywords = ['demo_']\n",
    );
    let (code, findings, warnings) = scan_with_config(&fixture, "scan", "replaced.toml");
    assert_eq!(code, Some(1));
    assert_eq!(
        findings,
        [
            pair("demo-token", "scan/fixtures/a.txt"),
            pair("demo-token", "scan/src/b.txt"),
        ]
    );
    assert_eq!(warnings.len(), 1, "{warnings:?}");
    assert!(
        warnings[0].starts_with(
            "warn [[allowlists]] target rule ID 'demo-token' of this extended config is turned \
             off by [extend] disabledRules of a config that extends it, so the allowlist does \
             not apply to it; config path="
        ),
        "{warnings:?}"
    );
    assert!(
        warnings[0].ends_with(&format!("{}base.toml", std::path::MAIN_SEPARATOR)),
        "{warnings:?}"
    );
}

#[test]
fn source_local_config_and_enabled_rule_projection_are_applied_before_scan() {
    let fixture = Fixture::new();
    fixture.write(".rustleaks.toml", two_rule_config());
    fixture.write("secrets.txt", b"alpha=AB12\nbeta=CD34\n");
    let selected = output(
        &fixture.0,
        &[
            "dir",
            ".",
            "--no-banner",
            "--enable-rule",
            "alpha",
            "-r",
            "-",
            "-f",
            "json",
        ],
    );
    assert_eq!(selected.status.code(), Some(1));
    assert!(
        selected
            .stdout
            .windows(b"alpha".len())
            .any(|v| v == b"alpha")
    );
    assert!(
        !selected
            .stdout
            .windows(b"beta=CD34".len())
            .any(|v| v == b"beta=CD34")
    );
    assert!(
        String::from_utf8_lossy(&selected.stderr).contains("info overriding enabled rules: alpha")
    );

    let suppressed = output(
        &fixture.0,
        &[
            "dir",
            ".",
            "--no-banner",
            "--log-level",
            "warn",
            "--enable-rule",
            "beta,alpha",
        ],
    );
    assert!(!String::from_utf8_lossy(&suppressed.stderr).contains("overriding enabled rules"));

    let invalid = output(
        &fixture.0,
        &[
            "dir",
            ".",
            "--no-banner",
            "--enable-rule",
            "absent",
            "-r",
            "must-not-exist.json",
        ],
    );
    assert_eq!(invalid.status.code(), Some(1));
    assert!(!fixture.0.join("must-not-exist.json").exists());
}

#[test]
fn selected_composite_keeps_its_required_rule_and_reports() {
    let fixture = Fixture::new();
    fixture.write(
        "composite.toml",
        "[[rules]]\nid='primary-rule'\ndescription='primary'\nregex='''password\\s*=\\s*\"([^\"]+)\"'''\n[[rules.required]]\nid='username-rule'\n[[rules]]\nid='username-rule'\ndescription='username'\nregex='''username\\s*=\\s*\"([^\"]+)\"'''\nskipReport=true\n",
    );
    fixture.write("secret.txt", b"username=\"alice\" password=\"AB12\"\n");
    let result = output(
        &fixture.0,
        &[
            "dir",
            "secret.txt",
            "--no-banner",
            "-c",
            "composite.toml",
            "--enable-rule",
            "primary-rule",
            "-r",
            "report.json",
        ],
    );
    // `username-rule` stays for `primary-rule` and reports nothing itself.
    assert_eq!(
        result.status.code(),
        Some(1),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let report = fs::read_to_string(fixture.0.join("report.json")).unwrap();
    assert_eq!(report.matches("\"RuleID\"").count(), 1, "{report}");
    assert!(report.contains("\"RuleID\": \"primary-rule\""), "{report}");
    assert!(!String::from_utf8_lossy(&result.stderr).contains("requires rule"));
}

#[test]
fn setup_diagnostic_cases_are_fatal_without_report_side_effects() {
    let fixture = Fixture::new();
    fixture.write("never.toml", no_match_config());
    fixture.write("two.toml", two_rule_config());
    fixture.write("secret.txt", b"alpha=AB12\n");
    fixture.write("template.tmpl", "{{ range . }}{{ .RuleID }}{{ end }}");

    let cases: [(&str, &[&str], Option<&str>); 7] = [
        (
            "missing source during config selection",
            &["dir", "missing", "--no-banner", "-r", "missing-source.json"],
            Some("missing-source.json"),
        ),
        (
            "missing enabled rule",
            &[
                "dir",
                "secret.txt",
                "--no-banner",
                "-c",
                "two.toml",
                "--enable-rule",
                "absent",
                "-r",
                "missing-rule.json",
            ],
            Some("missing-rule.json"),
        ),
        (
            "stdout report without format",
            &["stdin", "--no-banner", "-c", "never.toml", "-r", "-"],
            None,
        ),
        (
            "unknown inferred extension",
            &[
                "stdin",
                "--no-banner",
                "-c",
                "never.toml",
                "-r",
                "report.xml",
            ],
            Some("report.xml"),
        ),
        (
            "missing inferred extension",
            &["stdin", "--no-banner", "-c", "never.toml", "-r", "report"],
            Some("report"),
        ),
        (
            "missing template",
            &[
                "stdin",
                "--no-banner",
                "-c",
                "never.toml",
                "-r",
                "report.tmpl",
                "-f",
                "template",
                "--report-template",
                "missing.tmpl",
            ],
            Some("report.tmpl"),
        ),
        (
            "template with another format",
            &[
                "stdin",
                "--no-banner",
                "-c",
                "never.toml",
                "-r",
                "report.json",
                "-f",
                "json",
                "--report-template",
                "template.tmpl",
            ],
            Some("report.json"),
        ),
    ];

    for (name, arguments, report) in cases {
        let result = output(&fixture.0, arguments);
        assert_eq!(result.status.code(), Some(1), "{name}");
        assert!(result.stdout.is_empty(), "{name}");
        let stderr = String::from_utf8_lossy(&result.stderr);
        assert!(
            stderr.lines().any(|line| line.starts_with("fatal ")),
            "{name}: {stderr}"
        );
        assert!(
            stderr.lines().all(|line| !line.starts_with("error ")),
            "{name}: {stderr}"
        );
        if let Some(report) = report {
            assert!(!fixture.0.join(report).exists(), "{name}");
        }
    }
}

#[test]
fn oversized_source_local_config_is_fatal_before_the_scan() {
    let fixture = Fixture::new();
    let mut config = matching_config().as_bytes().to_vec();
    config.push(b'\n');
    config.resize(16 * 1024 * 1024 + 1, b'#');
    fixture.write("repo/.gitleaks.toml", config);
    fixture.write("repo/secret.txt", b"token=AB12\n");
    let result = output(
        &fixture.0,
        &["dir", "repo", "--no-banner", "-r", "report.json"],
    );
    assert_eq!(result.status.code(), Some(1));
    assert!(result.stdout.is_empty());
    let stderr = String::from_utf8_lossy(&result.stderr);
    assert!(
        stderr.lines().any(|line| line.starts_with("fatal ")
            && line.contains("configuration file is larger than the 16 MiB limit")),
        "{stderr}"
    );
    assert!(!fixture.0.join("report.json").exists());
}

#[test]
fn baseline_is_nonfatal_and_excludes_its_own_report_file() {
    let fixture = Fixture::new();
    fixture.write("config.toml", matching_config());
    fixture.write("secret.txt", b"token=AB12\n");
    let first = output(
        &fixture.0,
        &[
            "dir",
            ".",
            "--no-banner",
            "-c",
            "config.toml",
            "-r",
            "baseline.json",
        ],
    );
    assert_eq!(first.status.code(), Some(1));
    let second = output(
        &fixture.0,
        &[
            "dir",
            ".",
            "--no-banner",
            "-c",
            "config.toml",
            "--baseline-path",
            "baseline.json",
        ],
    );
    assert_eq!(
        second.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&second.stderr)
    );
    assert!(String::from_utf8_lossy(&second.stderr).contains("no leaks found"));

    let missing = output(
        &fixture.0,
        &[
            "dir",
            "secret.txt",
            "--no-banner",
            "-c",
            "config.toml",
            "--baseline-path",
            "missing.json",
        ],
    );
    assert_eq!(missing.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&missing.stderr).contains("could not load baseline"));
}

#[test]
fn regular_ignore_file_does_not_make_its_child_probe_fatal() {
    let fixture = Fixture::new();
    fixture.write("config.toml", matching_config());
    fixture.write("ignore.txt", b"# no entries\n");
    fixture.write("secret.txt", b"token=AB12\n");
    let result = output(
        &fixture.0,
        &[
            "dir",
            "secret.txt",
            "--no-banner",
            "-c",
            "config.toml",
            "-i",
            "ignore.txt",
        ],
    );
    assert_eq!(
        result.status.code(),
        Some(1),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert!(String::from_utf8_lossy(&result.stderr).contains("leaks found: 1"));
}

#[test]
fn stdin_source_local_ignore_is_unioned_with_a_custom_ignore_path() {
    let fixture = Fixture::new();
    fixture.write("config.toml", matching_config());
    fixture.write("custom.ignore", b"# intentionally empty\n");
    fixture.write(".rustleaksignore", b":fixture-token:1\n");
    let result = output_with_stdin(
        command(&fixture.0).args([
            "stdin",
            "--no-banner",
            "-c",
            "config.toml",
            "--rustleaks-ignore-path",
            "custom.ignore",
        ]),
        b"token=AB12\n",
    );
    assert_eq!(result.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&result.stderr).contains("no leaks found"));
}

#[test]
fn invalid_ignore_entries_are_warned_once_in_plain_text() {
    let fixture = Fixture::new();
    fixture.write("config.toml", matching_config());
    fixture.write("kept.txt", b"token=AB12\n");
    fixture.write("ignored.txt", b"token=CD34\n");
    // Line 2 has two fields. Line 3 is a valid global entry and must still
    // apply after the invalid line.
    fixture.write(
        ".rustleaksignore",
        b"# synthetic ignore file\na:b\nignored.txt:fixture-token:1\n",
    );
    fixture.write("extra.ignore", b"x\n");
    let warning = |fields: &str, file: &Path, line: u32| {
        format!(
            "warn ignore file entry has {fields}, expected 3 or 4 file={} line={line}",
            file.display()
        )
    };
    let source_warning = warning("2 fields", Path::new(".rustleaksignore"), 2);
    // A path that differs in text but names the same file.
    let fixture_name = fixture.0.file_name().unwrap().to_str().unwrap();
    let parent_path = Path::new("..").join(fixture_name).join(".rustleaksignore");
    let parent_path_text = parent_path.to_str().unwrap();
    let cases = vec![
        // The default ignore path "." and the scanned folder "." name the
        // same file, so it is read and reported once.
        (Vec::new(), vec![source_warning.clone()]),
        (
            vec!["-i", "extra.ignore"],
            vec![
                warning("1 field", Path::new("extra.ignore"), 1),
                source_warning.clone(),
            ],
        ),
        (
            vec!["-i", parent_path_text],
            vec![warning("2 fields", &parent_path, 2)],
        ),
    ];
    // A symlink is a second name for the same file.
    #[cfg(unix)]
    let cases = {
        let mut cases = cases;
        std::os::unix::fs::symlink(".rustleaksignore", fixture.0.join("link.ignore")).unwrap();
        cases.push((
            vec!["-i", "link.ignore"],
            vec![warning("2 fields", Path::new("link.ignore"), 2)],
        ));
        cases
    };

    for (arguments, expected) in cases {
        let mut all = vec!["dir", ".", "--no-banner", "-c", "config.toml"];
        all.extend_from_slice(&arguments);
        let result = output(&fixture.0, &all);
        let stderr = String::from_utf8_lossy(&result.stderr);
        assert_eq!(result.status.code(), Some(1), "{arguments:?}: {stderr}");
        let warnings = stderr
            .lines()
            .filter(|line| line.contains("ignore file"))
            .collect::<Vec<_>>();
        assert_eq!(warnings, expected, "{arguments:?}: {stderr}");
        assert!(
            !stderr.contains("InvalidFieldCount") && !stderr.contains("ByteText"),
            "{stderr}"
        );
        assert!(stderr.contains("leaks found: 1"), "{arguments:?}: {stderr}");
    }
}

/// `--disable-rule` removes rules from the configuration that the scan
/// uses, after `--enable-rule`, and refuses an unknown rule ID.
#[test]
fn disable_rule_removes_rules_for_one_scan() {
    let fixture = Fixture::new();
    fixture.write("config.toml", two_rule_config());
    fixture.write("input/a.txt", "alpha=AB12 beta=CD34\n");
    let rules = |extra: &[&str]| {
        let mut arguments = vec!["dir", "input"];
        arguments.extend_from_slice(extra);
        let result = json_scan(&fixture.0, &arguments);
        let mut rules = report_rows(&result)
            .into_iter()
            .map(|(rule, ..)| rule)
            .collect::<Vec<_>>();
        rules.sort();
        (result.status.code(), rules)
    };
    let (code, all) = rules(&[]);
    assert_eq!(code, Some(1));
    assert_eq!(all.len(), 2, "{all:?}");
    let (first, second) = (all[0].as_str(), all[1].as_str());
    assert_eq!(
        rules(&["--disable-rule", first]),
        (Some(1), vec![second.to_owned()])
    );
    assert_eq!(
        rules(&[
            &format!("--disable-rule={first}"),
            "--enable-rule",
            &format!("{first},{second}")
        ]),
        (Some(1), vec![second.to_owned()])
    );
    // A rule that --enable-rule did not select may still be removed.
    assert_eq!(
        rules(&["--enable-rule", second, "--disable-rule", first]),
        (Some(1), vec![second.to_owned()])
    );
    let both = format!("{first},{second}");
    for (extra, message) in [
        (
            ["--disable-rule", "no-such-rule"],
            "--disable-rule: rule no-such-rule not found in rules",
        ),
        (
            ["--disable-rule", both.as_str()],
            "--disable-rule removes every rule",
        ),
    ] {
        let arguments = [
            &["dir", "input"][..],
            &extra,
            &["--no-banner", "-c", "config.toml"],
        ]
        .concat();
        let result = output(&fixture.0, &arguments);
        assert_eq!(result.status.code(), Some(1), "{extra:?}");
        let stderr = String::from_utf8_lossy(&result.stderr);
        assert!(stderr.contains(message), "{stderr}");
    }
}

/// A rule that `[extend] disabledRules` turned off but another rule needs is
/// not reported, so --disable-rule neither needs nor accepts it.
#[test]
fn disable_rule_leaves_helper_rules_of_an_extended_config() {
    let fixture = Fixture::new();
    fixture.write(
        "base.toml",
        "title='base'\n[[rules]]\nid='alpha'\nregex='''alpha=([A-Z0-9]{4})'''\nsecretGroup=1\n\
         [[rules.required]]\nid='beta'\nwithinLines=1\n\
         [[rules]]\nid='beta'\nregex='''beta=([A-Z0-9]{4})'''\nsecretGroup=1\n\
         [[rules]]\nid='gamma'\nregex='''gamma=([A-Z0-9]{4})'''\nsecretGroup=1\n",
    );
    fixture.write(
        "config.toml",
        "[extend]\npath = 'base.toml'\ndisabledRules = ['beta']\n",
    );
    fixture.write("input/a.txt", "alpha=AB12 beta=CD34 gamma=EF56\n");
    let scan = |extra: &[&str]| {
        let mut arguments = vec!["dir", "input"];
        arguments.extend_from_slice(extra);
        json_scan(&fixture.0, &arguments)
    };
    let result = scan(&["--disable-rule", "gamma"]);
    let rules = report_rows(&result)
        .into_iter()
        .map(|(rule, ..)| rule)
        .collect::<Vec<_>>();
    assert_eq!(
        (result.status.code(), rules),
        (Some(1), vec!["alpha".to_owned()])
    );
    let result = scan(&["--disable-rule", "beta"]);
    let stderr = String::from_utf8_lossy(&result.stderr);
    assert!(
        stderr.contains("--disable-rule: rule beta not found in rules"),
        "{stderr}"
    );
}
