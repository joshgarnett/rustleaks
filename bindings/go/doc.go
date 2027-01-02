// Package rustleaks scans bytes and text for secrets in process with the
// Rustleaks engine, the same engine and built-in rules as the rustleaks
// command. The engine is a Rust library that the package calls through a
// small C ABI.
//
// The package scans what you pass to it. It does not read files, archives or
// Git history, and it has no baselines, ignore files or fingerprints.
//
// # Quick start
//
// Build an [Engine] once with [New] and reuse it, because New prepares rule
// matchers and indexes. [Engine.ScanString] and [Engine.ScanBytes] return a
// [Result] with the findings of one input, nil when there are none, and
// what the scan used:
//
//	engine, err := rustleaks.New()
//	if err != nil {
//		return err
//	}
//	defer engine.Close()
//	result, err := engine.ScanString(ctx, input, rustleaks.WithPath("config/app.env"))
//
// # Requirements
//
// The package needs Go 1.27 or later. On Linux and macOS it links the Rust
// static library with cgo, so it needs a C compiler and CGO_ENABLED=1. A
// build without cgo fails with the undefined name
// rustleaks_needs_cgo_on_linux_and_macos_set_CGO_ENABLED_1. On Linux with
// musl, such as Alpine Linux, build with -tags musl. On Windows the package
// loads the Rust DLL with the syscall package and needs neither cgo nor a C
// compiler; see [SetLibraryPath].
//
// # Options and defaults
//
// [New] takes engine options: [WithConfig] and [WithRules] choose the rules,
// [WithIgnoreFile] and [WithBaseline] leave out the findings that ignore
// files and a baseline cover, [WithWorkers] sets how many scans run at
// once, and [WithMaxInputBytes] sets the largest input. A scan takes
// [WithPath]. The detection options
// [WithDecodeDepth], [WithBase64Mode], [WithAllowComments], [WithRedaction]
// and [WithBudget] work in both places: on New they set the engine default,
// and on a scan they change that scan only. A bad option value makes New or
// the scan return an error that wraps [ErrInvalidOption] before the library
// runs.
//
// Three defaults differ from the rustleaks command:
//
//   - The decode depth is 0. The command decodes 5 levels; use
//     WithDecodeDepth(5) to match it.
//   - An input longer than 10,000,000 bytes fails with an
//     [*InputTooLargeError]. The command has no such limit.
//   - A scan stops with an [*IncompleteError] after 100,000 finding records
//     ([BudgetFindingRecords]). The command sets no such limit.
//
// Allow comments (rustleaks:allow and gitleaks:allow) hide findings by
// default, as in the command. Anyone who can write the scanned content can
// add one, so use WithAllowComments(false) for content that other people
// write.
//
// # Errors
//
// New returns a [*ConfigError] when the configuration or the rule selection
// fails, and a [*LibraryError] when the native library cannot be loaded or
// cannot build the engine. A scan checks its options and context first,
// then the input size, then whether the engine is closed, and then whether
// the context is done. It returns an [*InputTooLargeError] for an input over
// the limit, [ErrClosed] after [Engine.Close], and an [*IncompleteError] when
// its context, deadline or a budget stops it. A nil context is an error. A
// scan that returns an error returns a zero [Result], because partial
// findings are not a full result. Error messages never include the scanned
// input.
//
// # Concurrency
//
// An Engine is safe for concurrent use. Up to [Engine.Workers] scans run at
// once, and other callers wait for a free worker until their context ends.
// Close frees the engine after the running scans return.
//
// # Secrets in findings
//
// A [Finding] holds the secret in its Secret, Match and Line fields. Its
// String, GoString, Format, LogValue and MarshalJSON methods leave those
// fields out, so fmt, log/slog and encoding/json do not write the secret.
// [WithRedaction] masks the secret in the findings, and [RedactText] masks
// the secrets of the findings in a copy of the scanned input, for text that
// you log or store. The package does not erase inputs or findings from
// memory.
//
// Lines count from 1. Columns count bytes, from 1 on the first line of the
// input and from 2 on each later line, as the rustleaks command reports
// them. To change the scanned bytes, use the byte offsets in
// [Finding.SecretRange] and [Finding.MatchRange].
//
// The [user guide] covers installation, troubleshooting and each option in
// more detail.
//
// [user guide]: https://github.com/joshgarnett/rustleaks/blob/main/bindings/go/README.md
package rustleaks
