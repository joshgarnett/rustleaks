package rustleaks

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unsafe"
)

// markerConfig has one synthetic rule. The secret is the four letters after
// "MARK-".
const markerConfig = `
[[rules]]
id = "synthetic-marker"
description = "A synthetic marker"
regex = '''MARK-([A-Z]{4})'''
secretGroup = 1
keywords = ["mark-"]
tags = ["synthetic"]
`

// awsKey returns a synthetic AWS access key ID. It is built at run time so
// that this file holds no complete key.
func awsKey() string { return "AKIA" + "LALEMEL33243OLIB" }

func newEngine(t testing.TB, opts ...Option) *Engine {
	t.Helper()
	e, err := New(opts...)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := e.Close(); err != nil {
			t.Error(err)
		}
	})
	return e
}

func markerEngine(t testing.TB, opts ...Option) *Engine {
	t.Helper()
	return newEngine(t, append([]Option{WithConfig([]byte(markerConfig))}, opts...)...)
}

// findingsOf returns the findings and the error of a scan.
func findingsOf(r Result, err error) ([]Finding, error) { return r.Findings, err }

func setHook[F any](t *testing.T, target *F, hook F) {
	t.Helper()
	*target = hook
	t.Cleanup(func() {
		var zero F
		*target = zero
	})
}

func TestBuiltInRulesByDefault(t *testing.T) {
	e := newEngine(t)
	rules := e.Rules()
	ids := make([]string, len(rules))
	for i, rule := range rules {
		ids[i] = rule.ID
	}
	for _, id := range []string{"aws-access-token", "pkcs12-file", "generic-api-key"} {
		if !slices.Contains(ids, id) {
			t.Errorf("Rules() has no %s", id)
		}
	}
	if w := e.Workers(); w < 1 || w > 12 {
		t.Errorf("Workers() = %d, want 1 to 12 by default", w)
	}
	findings, err := findingsOf(e.ScanString(context.Background(), "string AWSToken = \""+awsKey()+"\";"))
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 1 || findings[0].RuleID != "aws-access-token" {
		t.Fatalf("findings %v, want one aws-access-token", findings)
	}
	if f := findings[0]; f.StartLine != 1 || f.StartColumn != 20 || f.EndColumn != 39 {
		t.Errorf("position %v, want line 1 columns 20 to 39", f)
	}
}

func TestBuiltinRulesSHA256(t *testing.T) {
	got, err := BuiltinRulesSHA256()
	if err != nil {
		t.Fatal(err)
	}
	// The digest as rustleaks-core defines it: the text of each built-in
	// rule file in load order, each followed by a zero byte.
	h := sha256.New()
	for _, name := range []string{"gitleaks.toml", "rustleaks-extra-v1.toml", "rustleaks-providers-v1.toml", "rustleaks-connections-v1.toml"} {
		h.Write([]byte(readRepoFile(t, "crates/rustleaks-core/default/"+name)))
		h.Write([]byte{0})
	}
	if want := hex.EncodeToString(h.Sum(nil)); got != want {
		t.Errorf("BuiltinRulesSHA256() = %q, want %q", got, want)
	}
}

func TestRulesListsConfigRulesAndIsACopy(t *testing.T) {
	e := markerEngine(t)
	rules := e.Rules()
	want := Rule{ID: "synthetic-marker", Description: "A synthetic marker", Tags: []string{"synthetic"}, Keywords: []string{"mark-"}}
	if len(rules) != 1 || rules[0].ID != want.ID || rules[0].Description != want.Description ||
		!slices.Equal(rules[0].Tags, want.Tags) || !slices.Equal(rules[0].Keywords, want.Keywords) {
		t.Fatalf("Rules() = %#v, want %#v", rules, want)
	}
	rules[0].ID = "changed"
	rules[0].Tags[0] = "changed"
	if again := e.Rules(); again[0].ID != want.ID || again[0].Tags[0] != "synthetic" {
		t.Fatalf("changing the result of Rules changed the engine: %#v", again)
	}
}

func TestFindingFields(t *testing.T) {
	e := markerEngine(t)
	findings, err := findingsOf(e.ScanString(context.Background(), "a MARK-ABCD b MARK-EFGH\n", WithPath("config/app.env")))
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 2 {
		t.Fatalf("got %d findings, want 2", len(findings))
	}
	f := findings[0]
	if f.Description != "A synthetic marker" || !slices.Equal(f.Tags, []string{"synthetic"}) {
		t.Errorf("description %q, tags %q", f.Description, f.Tags)
	}
	if f.MatchRange != (Range{Start: 2, End: 11, OK: true}) || f.SecretRange != (Range{Start: 7, End: 11, OK: true}) {
		t.Errorf("match range %v, secret range %v", f.MatchRange, f.SecretRange)
	}
	if f.Entropy != 2 {
		t.Errorf("entropy %v, want 2 for four different letters", f.Entropy)
	}
	if f.Path != "config/app.env" {
		t.Errorf("path %q", f.Path)
	}
	// Both findings are on one line, so they share one string.
	if findings[0].Line != "a MARK-ABCD b MARK-EFGH" || unsafe.StringData(findings[0].Line) != unsafe.StringData(findings[1].Line) {
		t.Errorf("lines %q and %q are not one shared string", findings[0].Line, findings[1].Line)
	}
	// A long line, which the library shares between findings, is also one
	// string.
	long := strings.Repeat("z", 5000)
	findings, err = findingsOf(e.ScanString(context.Background(), "x\n"+long+" MARK-ABCD MARK-EFGH "+long+"\ny\n"))
	if err != nil || len(findings) != 2 {
		t.Fatalf("long line: %v, %v", findings, err)
	}
	if len(findings[0].Line) < 10000 || unsafe.StringData(findings[0].Line) != unsafe.StringData(findings[1].Line) {
		t.Error("findings on one long line do not share one string")
	}
	// Rule IDs reuse the strings read with the rules.
	if unsafe.StringData(findings[0].RuleID) != unsafe.StringData(e.rules[0].ID) {
		t.Error("the rule ID is not the engine's rule ID string")
	}
}

// blockConfig has a rule whose match can span lines.
const blockConfig = `
[[rules]]
id = "block"
regex = '''(?s)BEGIN.*?END'''
keywords = ["begin"]
`

func TestFingerprintAndLastPosition(t *testing.T) {
	e := markerEngine(t)
	findings, err := findingsOf(e.ScanString(context.Background(), "x\nMARK-ABCD", WithPath("dir/app.env")))
	if err != nil || len(findings) != 1 {
		t.Fatalf("got %v, %v", findings, err)
	}
	f := findings[0]
	if f.Fingerprint != "dir/app.env:synthetic-marker:2" {
		t.Errorf("fingerprint %q", f.Fingerprint)
	}
	if f.LastLine != 2 || f.LastColumn != 10 {
		t.Errorf("last line and column %d:%d, want 2:10", f.LastLine, f.LastColumn)
	}
	findings, err = findingsOf(e.ScanString(context.Background(), "MARK-ABCD"))
	if err != nil || len(findings) != 1 || findings[0].Fingerprint != ":synthetic-marker:1" {
		t.Errorf("without a path: %v, %v", findings, err)
	}

	// A match over the last line break keeps the start line and end
	// column 0 in the report fields, and the last fields give its end.
	block := newEngine(t, WithConfig([]byte(blockConfig)))
	findings, err = findingsOf(block.ScanString(context.Background(), "BEGIN\nEND"))
	if err != nil || len(findings) != 1 {
		t.Fatalf("block: %v, %v", findings, err)
	}
	got := [4]int{findings[0].EndLine, findings[0].EndColumn, findings[0].LastLine, findings[0].LastColumn}
	if got != [4]int{1, 0, 2, 4} {
		t.Errorf("end and last %v, want [1 0 2 4]", got)
	}
}

// baselineEntry is a report entry for the markerConfig finding of
// filterInput on line.
func baselineEntry(line int, secret string) string {
	column := 2
	if line == 1 {
		column = 1
	}
	return fmt.Sprintf(`{"RuleID":"synthetic-marker","Description":"A synthetic marker","StartLine":%d,"EndLine":%d,`+
		`"StartColumn":%d,"EndColumn":%d,"Match":"MARK-%s","Secret":"%s","File":"app/.env","Commit":"","Entropy":2,`+
		`"Author":"","Email":"","Date":"","Message":""}`, line, line, column, column+8, secret, secret)
}

// filterInput has three markerConfig findings, on lines 1, 2 and 3.
const filterInput = "MARK-ABCD\nMARK-EFGH\nMARK-IJKL\n"

// keptLines returns the start lines of the findings that a scan of
// filterInput keeps.
func keptLines(t *testing.T, e *Engine, opts ...ScanOption) []int {
	t.Helper()
	findings, err := findingsOf(e.ScanString(context.Background(), filterInput, append([]ScanOption{WithPath("app/.env")}, opts...)...))
	if err != nil {
		t.Fatal(err)
	}
	var lines []int
	for _, f := range findings {
		lines = append(lines, f.StartLine)
	}
	return lines
}

func TestIgnoreFilesAndBaseline(t *testing.T) {
	ignored := markerEngine(t,
		WithIgnoreFile([]byte("# old\napp/.env:synthetic-marker:1\n")),
		WithIgnoreFile([]byte("app/.env:synthetic-marker:3")))
	if got := keptLines(t, ignored); !slices.Equal(got, []int{2}) {
		t.Errorf("ignore files kept lines %v, want [2]", got)
	}
	// The bytes are copied when the option is made.
	contents := []byte("app/.env:synthetic-marker:2")
	option := WithIgnoreFile(contents)
	copy(contents, "xxx")
	if got := keptLines(t, markerEngine(t, option)); !slices.Equal(got, []int{1, 3}) {
		t.Errorf("copied ignore file kept lines %v, want [1 3]", got)
	}

	report := []byte("[" + baselineEntry(1, "ABCD") + "," + baselineEntry(2, "WXYZ") + "]")
	baseline := markerEngine(t, WithBaseline(report))
	if got := keptLines(t, baseline); !slices.Equal(got, []int{2, 3}) {
		t.Errorf("baseline kept lines %v, want [2 3]", got)
	}
	// With redaction the match and the secret are not compared.
	if got := keptLines(t, baseline, WithRedaction(50)); !slices.Equal(got, []int{3}) {
		t.Errorf("redacted scan kept lines %v, want [3]", got)
	}
	redacted := markerEngine(t, WithBaseline(report), WithRedaction(100))
	if got := keptLines(t, redacted); !slices.Equal(got, []int{3}) {
		t.Errorf("redacted engine kept lines %v, want [3]", got)
	}
	if got := keptLines(t, redacted, WithRedaction(0)); !slices.Equal(got, []int{2, 3}) {
		t.Errorf("unredacted scan kept lines %v, want [2 3]", got)
	}
	// A later baseline replaces an earlier one.
	replaced := markerEngine(t, WithBaseline(report), WithBaseline([]byte("null")))
	if got := keptLines(t, replaced); !slices.Equal(got, []int{1, 2, 3}) {
		t.Errorf("replaced baseline kept lines %v, want [1 2 3]", got)
	}

	_, err := New(WithConfig([]byte(markerConfig)), WithBaseline([]byte(`[{"Secret": "SYNTHETICVALUE"`)))
	var config *ConfigError
	if !errors.As(err, &config) || config.Kind != ConfigLoad {
		t.Fatalf("a bad baseline gives %v, want a ConfigError of kind ConfigLoad", err)
	}
	if !strings.HasPrefix(config.Message, "the baseline is not a JSON report: the error is at line 1 column ") {
		t.Errorf("message %q", config.Message)
	}
	if strings.Contains(err.Error(), "SYNTHETIC") {
		t.Error("the error quotes the baseline")
	}
}

func TestEmptyAndNilInput(t *testing.T) {
	e := markerEngine(t)
	for _, input := range [][]byte{nil, {}} {
		findings, err := findingsOf(e.ScanBytes(context.Background(), input))
		if err != nil || findings != nil {
			t.Fatalf("ScanBytes(%v) = %v, %v", input, findings, err)
		}
	}
	if findings, err := findingsOf(e.ScanString(context.Background(), "")); err != nil || findings != nil {
		t.Fatalf("ScanString(\"\") = %v, %v", findings, err)
	}
}

func TestScanOptionsOverrideTheEngine(t *testing.T) {
	ctx := context.Background()
	e := markerEngine(t)
	// "id: MARK-ABCD okay" in base64.
	encoded := "aWQ6IE1BUkstQUJDRCBva2F5\n"
	if findings, _ := findingsOf(e.ScanString(ctx, encoded)); len(findings) != 0 {
		t.Fatalf("decoded without WithDecodeDepth: %v", findings)
	}
	findings, err := findingsOf(e.ScanString(ctx, encoded, WithDecodeDepth(1)))
	if err != nil || len(findings) != 1 || findings[0].Secret != "ABCD" {
		t.Fatalf("WithDecodeDepth(1): %v, %v", findings, err)
	}
	if !slices.ContainsFunc(findings[0].Tags, func(tag string) bool { return strings.HasPrefix(tag, "decoded:") }) {
		t.Errorf("tags %q have no decoded: tag", findings[0].Tags)
	}
	if findings[0].SecretRange.OK || findings[0].MatchRange.OK {
		t.Errorf("decoded text has exact ranges %v %v", findings[0].SecretRange, findings[0].MatchRange)
	}
	again, _ := findingsOf(e.ScanString(ctx, encoded))
	if len(again) != 0 {
		t.Fatal("a scan option changed the engine")
	}

	allowed := "MARK-ABCD # rustleaks:allow\n"
	if findings, _ := findingsOf(e.ScanString(ctx, allowed)); len(findings) != 0 {
		t.Fatalf("allow comment not honored by default: %v", findings)
	}
	if findings, _ := findingsOf(e.ScanString(ctx, allowed, WithAllowComments(false))); len(findings) != 1 {
		t.Fatalf("WithAllowComments(false) on the scan: %v", findings)
	}
	strict := markerEngine(t, WithAllowComments(false))
	if findings, _ := findingsOf(strict.ScanString(ctx, allowed)); len(findings) != 1 {
		t.Fatalf("WithAllowComments(false) on the engine: %v", findings)
	}
	if findings, _ := findingsOf(strict.ScanString(ctx, allowed, WithAllowComments(true))); len(findings) != 0 {
		t.Fatalf("WithAllowComments(true) on the scan: %v", findings)
	}
}

func TestRedaction(t *testing.T) {
	ctx := context.Background()
	e := markerEngine(t)
	input := "x MARK-ABCD y\n"
	// The secret keeps its first (100 - percent) percent of bytes, rounded
	// half to even, followed by "...", and 100 replaces it with REDACTED.
	for percent, secret := range map[int]string{0: "ABCD", 25: "ABC...", 50: "AB...", 75: "A...", 100: "REDACTED"} {
		findings, err := findingsOf(e.ScanString(ctx, input, WithRedaction(percent)))
		if err != nil || len(findings) != 1 {
			t.Fatal(findings, err)
		}
		f := findings[0]
		if f.Secret != secret || f.Match != "MARK-"+secret || f.Line != "x MARK-"+secret+" y" {
			t.Errorf("percent %d: %q %q %q", percent, f.Secret, f.Match, f.Line)
		}
	}
	// The line of a finding in decoded text holds the secret in encoded
	// form, so it is replaced as a whole.
	findings, err := findingsOf(e.ScanString(ctx, "aWQ6IE1BUkstQUJDRCBva2F5\n", WithDecodeDepth(1), WithRedaction(100)))
	if err != nil || len(findings) != 1 {
		t.Fatal(findings, err)
	}
	if f := findings[0]; f.Secret != "REDACTED" || f.Line != "REDACTED" {
		t.Errorf("decoded finding: secret %q, line %q", f.Secret, f.Line)
	}
}

func TestResultHasTheUsage(t *testing.T) {
	e := markerEngine(t)
	result, err := e.ScanString(context.Background(), "MARK-ABCD MARK-EFGH\n")
	if err != nil || len(result.Findings) != 2 {
		t.Fatal(result, err)
	}
	// Each candidate finding is one record, and a scan does work.
	if result.Usage.FindingRecords != 2 || result.Usage.WorkUnits == 0 {
		t.Errorf("usage %+v", result.Usage)
	}
	// A scan with no findings still reports what it used.
	result, err = e.ScanString(context.Background(), "mark- but no marker\n")
	if err != nil || result.Findings != nil || result.Usage.WorkUnits == 0 || result.Usage.FindingRecords != 0 {
		t.Errorf("no findings: %+v, %v", result, err)
	}
	// A scan that returns an error returns a zero Result.
	result, err = e.ScanString(context.Background(), "MARK-ABCD\n", WithBudget(BudgetWorkUnits, 0))
	if err == nil || result.Findings != nil || result.Usage != (Usage{}) {
		t.Errorf("stopped scan: %+v, %v", result, err)
	}
}

func TestBudgetStopsTheScan(t *testing.T) {
	e := markerEngine(t)
	_, err := e.ScanString(context.Background(), "MARK-ABCD\n", WithBudget(BudgetWorkUnits, 0))
	var incomplete *IncompleteError
	if !errors.As(err, &incomplete) {
		t.Fatalf("error %v, want *IncompleteError", err)
	}
	if incomplete.Termination != TerminationBudget || incomplete.Budget != BudgetWorkUnits || incomplete.Limit != 0 || incomplete.Requested == 0 {
		t.Errorf("incomplete %+v", *incomplete)
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		t.Error("a budget error wraps a context error")
	}
	if findings, err := findingsOf(e.ScanString(context.Background(), "MARK-ABCD\n", WithBudget(BudgetWorkUnits, Unlimited))); err != nil || len(findings) != 1 {
		t.Fatalf("Unlimited budget: %v, %v", findings, err)
	}
}

func TestInputLimit(t *testing.T) {
	ctx := context.Background()
	e := markerEngine(t)
	// The library's default limit is 10,000,000 bytes, inclusive.
	at := []byte(strings.Repeat("x", 9_999_990) + "MARK-ABCD\n")
	if findings, err := findingsOf(e.ScanBytes(ctx, at)); err != nil || len(findings) != 1 {
		t.Fatalf("input at the default limit: %d findings, %v", len(findings), err)
	}
	// The package reads the limit from the library and rejects a longer
	// input before it waits for a worker or calls the library.
	if e.MaxInputBytes() != 10_000_000 {
		t.Errorf("the engine reports an input limit of %d", e.MaxInputBytes())
	}
	called := false
	setHook(t, &testHookBeforeNativeScan, func() { called = true })
	over := append(at, '\n')
	if _, err := e.ScanBytes(ctx, over); !errors.Is(err, ErrInputTooLarge) || called {
		t.Fatalf("input over the default limit: %v, native call %t", err, called)
	}
	small := markerEngine(t, WithMaxInputBytes(4))
	_, err := small.ScanString(ctx, "12345")
	var tooLarge *InputTooLargeError
	if !errors.As(err, &tooLarge) || *tooLarge != (InputTooLargeError{Size: 5, Limit: 4}) || called {
		t.Fatalf("input over a set limit: %v, native call %t", err, called)
	}
	if !errors.Is(err, ErrInputTooLarge) || err.Error() != "rustleaks: input is larger than the input limit: input is 5 bytes, more than the limit of 4 bytes" {
		t.Errorf("error %q", err)
	}
	if small.MaxInputBytes() != 4 {
		t.Errorf("MaxInputBytes() = %d, want 4", small.MaxInputBytes())
	}
	if findings, err := findingsOf(small.ScanString(ctx, "1234")); err != nil || findings != nil || !called {
		t.Fatalf("input at a set limit: %v, %v, native call %t", findings, err, called)
	}
	unlimited := markerEngine(t, WithMaxInputBytes(Unlimited))
	if unlimited.MaxInputBytes() != Unlimited {
		t.Errorf("Unlimited engine reports an input limit of %d", unlimited.MaxInputBytes())
	}
	var none *Engine
	if none.MaxInputBytes() != 0 {
		t.Error("a nil engine has an input limit")
	}
	if findings, err := findingsOf(unlimited.ScanBytes(ctx, over)); err != nil || len(findings) != 1 {
		t.Fatalf("Unlimited input: %d findings, %v", len(findings), err)
	}
}

func TestPathLimit(t *testing.T) {
	ctx := context.Background()
	e := markerEngine(t)
	at := strings.Repeat("p", 32768)
	findings, err := findingsOf(e.ScanString(ctx, "MARK-ABCD\n", WithPath(at)))
	if err != nil || len(findings) != 1 || findings[0].Path != at {
		t.Fatalf("path at the limit: %d findings, %v", len(findings), err)
	}
	called := false
	setHook(t, &testHookBeforeNativeScan, func() { called = true })
	_, err = e.ScanString(ctx, "MARK-ABCD\n", WithPath(at+"p"))
	if err == nil || !strings.Contains(err.Error(), "32769 bytes, more than the limit of 32768 bytes") || called {
		t.Fatalf("path over the limit: %v, native call %t", err, called)
	}
}

// TestLibraryInputLimitCheck calls the library with an input over the limit
// directly, past the package's own check, to cover the library's error.
func TestLibraryInputLimitCheck(t *testing.T) {
	e := markerEngine(t, WithMaxInputBytes(4))
	e.maxInput = Unlimited
	_, err := e.ScanString(context.Background(), "12345")
	var tooLarge *InputTooLargeError
	// The error reports the engine's own limit, which this test replaced
	// with Unlimited to reach the library.
	if !errors.As(err, &tooLarge) || *tooLarge != (InputTooLargeError{Size: 5, Limit: Unlimited}) || !errors.Is(err, ErrInputTooLarge) {
		t.Fatalf("library input check: %v", err)
	}
}

// TestCheckOrder gives each scan several faults at once. The scan reports
// the first in this order: options, input size, closed engine, cancelled
// context, passed deadline, and only then does it wait for a worker.
func TestCheckOrder(t *testing.T) {
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	// A context that was cancelled before its deadline passed.
	both, cancelBoth := context.WithDeadline(cancelled, time.Now().Add(-time.Second))
	defer cancelBoth()
	expired, cancelExpired := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancelExpired()

	closed, err := New(WithConfig([]byte(markerConfig)), WithMaxInputBytes(4))
	if err != nil {
		t.Fatal(err)
	}
	if err := closed.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := closed.ScanString(both, "12345", WithDecodeDepth(-1)); err == nil || !strings.Contains(err.Error(), "WithDecodeDepth") {
		t.Errorf("bad option first: %v", err)
	}
	if _, err := closed.ScanString(both, "12345"); !errors.Is(err, ErrInputTooLarge) {
		t.Errorf("input size second: %v", err)
	}
	if _, err := closed.ScanString(both, "1234"); !errors.Is(err, ErrClosed) {
		t.Errorf("closed engine third: %v", err)
	}

	// One worker, held by a running scan, so a scan that gets past the
	// context checks would wait.
	e := markerEngine(t, WithWorkers(1))
	release := holdWorker(t, e)
	checkStopped(t, findingsErr(e.ScanString(both, "MARK-ABCD\n")), TerminationCancelled, context.Canceled)
	checkStopped(t, findingsErr(e.ScanString(expired, "MARK-ABCD\n")), TerminationDeadline, context.DeadlineExceeded)
	release()

	// With a free worker, a done context still stops the scan before the
	// native call.
	free := markerEngine(t, WithWorkers(2))
	native := false
	setHook(t, &testHookBeforeNativeScan, func() { native = true })
	checkStopped(t, findingsErr(free.ScanString(both, "MARK-ABCD\n")), TerminationCancelled, context.Canceled)
	checkStopped(t, findingsErr(free.ScanString(expired, "MARK-ABCD\n")), TerminationDeadline, context.DeadlineExceeded)
	if native {
		t.Error("a scan with a done context reached the native call")
	}
}

func findingsErr(_ Result, err error) error { return err }

func TestTooManyRuleIDs(t *testing.T) {
	ids := make([]string, 4097)
	for i := range ids {
		ids[i] = "synthetic-marker"
	}
	_, err := New(WithConfig([]byte(markerConfig)), WithRules(ids...))
	var configErr *ConfigError
	if !errors.As(err, &configErr) || configErr.Kind != ConfigRuleSelection {
		t.Fatalf("4,097 rule IDs: %v", err)
	}
	if !strings.Contains(configErr.Message, "4096") {
		t.Errorf("4,097 rule IDs: message %q", configErr.Message)
	}
	if e := newEngine(t, WithConfig([]byte(markerConfig)), WithRules(ids[1:]...)); len(e.Rules()) != 1 {
		t.Errorf("4,096 rule IDs: rules %v", e.Rules())
	}
}

func TestBadArgumentsFailBeforeTheLibrary(t *testing.T) {
	for name, opt := range map[string]Option{
		"WithRules()":          WithRules(),
		"WithRules(invalid)":   WithRules("\xff"),
		"WithWorkers(-1)":      WithWorkers(-1),
		"WithWorkers(257)":     WithWorkers(257),
		"WithDecodeDepth(-1)":  WithDecodeDepth(-1),
		"WithRedaction(-1)":    WithRedaction(-1),
		"WithRedaction(101)":   WithRedaction(101),
		"WithBase64Mode(2)":    WithBase64Mode(2),
		"WithBudget(0, 1)":     WithBudget(0, 1),
		"WithBudget(7, 1)":     WithBudget(7, 1),
		"WithBudget(-1, 1)":    WithBudget(-1, 1),
		"WithDecodeDepth(-10)": WithDecodeDepth(-10),
	} {
		e, err := New(opt)
		if err == nil {
			e.Close()
			t.Errorf("New(%s) succeeded", name)
		} else if !errors.Is(err, ErrInvalidOption) {
			t.Errorf("New(%s): %v, want ErrInvalidOption", name, err)
		}
	}
	e := markerEngine(t)
	called := false
	setHook(t, &testHookBeforeNativeScan, func() { called = true })
	for name, opt := range map[string]ScanOption{
		"WithDecodeDepth(-1)": WithDecodeDepth(-1),
		"WithRedaction(200)":  WithRedaction(200),
		"WithBudget(9, 0)":    WithBudget(9, 0),
	} {
		if _, err := e.ScanString(context.Background(), "MARK-ABCD", opt); !errors.Is(err, ErrInvalidOption) {
			t.Errorf("scan with %s: %v, want ErrInvalidOption", name, err)
		}
	}
	// The error keeps the message that names the option, and every bad
	// option is in it.
	_, err := New(WithDecodeDepth(-1), WithRedaction(101))
	if want := "rustleaks: WithDecodeDepth: -1 is negative\nrustleaks: WithRedaction: 101 is not between 0 and 100"; err == nil || err.Error() != want {
		t.Errorf("two bad options: %v, want %q", err, want)
	}
	var nilContext context.Context
	if _, err := e.ScanString(nilContext, "MARK-ABCD"); err == nil || errors.Is(err, ErrInvalidOption) {
		t.Errorf("scan with a nil context: %v", err)
	}
	if called {
		t.Error("a bad argument reached the library")
	}
	// Nil options are skipped.
	if findings, err := findingsOf(e.ScanString(context.Background(), "MARK-ABCD", nil)); err != nil || len(findings) != 1 {
		t.Errorf("nil scan option: %v, %v", findings, err)
	}
}

func TestWorkersOption(t *testing.T) {
	for _, n := range []int{1, 3} {
		if got := markerEngine(t, WithWorkers(n)).Workers(); got != n {
			t.Errorf("WithWorkers(%d): Workers() = %d", n, got)
		}
	}
}

func TestConcurrentScans(t *testing.T) {
	e := markerEngine(t, WithWorkers(2))
	ctx := context.Background()
	var wg sync.WaitGroup
	errs := make(chan error, 64)
	for g := range 16 {
		wg.Go(func() {
			for i := range 20 {
				input := strings.Repeat("x\n", g+i) + "MARK-ABCD\n"
				findings, err := findingsOf(e.ScanBytes(ctx, []byte(input), WithPath("file")))
				if err != nil {
					errs <- err
					return
				}
				if len(findings) != 1 || findings[0].StartLine != g+i+1 || findings[0].Path != "file" {
					errs <- fmt.Errorf("goroutine %d scan %d: findings %v", g, i, findings)
					return
				}
			}
		})
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
}

func TestCloseWaitsForRunningScansAndStopsNewOnes(t *testing.T) {
	e, err := New(WithConfig([]byte(markerConfig)), WithWorkers(1))
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	started := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	var released atomic.Bool
	setHook(t, &testHookBeforeNativeScan, func() {
		once.Do(func() {
			close(started)
			<-release
			released.Store(true)
		})
	})

	running := make(chan error, 1)
	go func() {
		findings, err := findingsOf(e.ScanString(ctx, "MARK-ABCD\n"))
		if err == nil && len(findings) != 1 {
			err = errors.New("the running scan lost its finding")
		}
		running <- err
	}()
	<-started

	// This scan is counted as active before Close starts, so it waits for
	// the only worker and Close wakes it.
	counted := make(chan struct{})
	setHook(t, &testHookBeforeSlotWait, func() { close(counted) })
	waiting := make(chan error, 1)
	go func() {
		_, err := e.ScanString(ctx, "MARK-ABCD\n")
		waiting <- err
	}()
	<-counted
	testHookBeforeSlotWait = nil

	// Close cannot return before the running scan is released, so each
	// Close records whether the release came first.
	closed := make(chan error, 3)
	for range 3 {
		go func() {
			err := e.Close()
			if err == nil && !released.Load() {
				err = errors.New("Close returned while a scan was running")
			}
			closed <- err
		}()
	}
	if err := <-waiting; !errors.Is(err, ErrClosed) {
		t.Fatalf("waiting scan: %v, want ErrClosed", err)
	}
	if _, err := e.ScanString(ctx, "MARK-ABCD\n"); !errors.Is(err, ErrClosed) {
		t.Fatalf("scan after Close: %v, want ErrClosed", err)
	}
	close(release)
	if err := <-running; err != nil {
		t.Fatalf("running scan: %v", err)
	}
	for range 3 {
		if err := <-closed; err != nil {
			t.Fatal(err)
		}
	}
	if err := e.Close(); err != nil {
		t.Fatal(err)
	}
	if rules := e.Rules(); len(rules) != 1 {
		t.Errorf("Rules after Close: %v", rules)
	}
}

func TestNilEngine(t *testing.T) {
	var e *Engine
	if err := e.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := e.ScanString(context.Background(), "x"); !errors.Is(err, ErrClosed) {
		t.Fatalf("scan on a nil engine: %v", err)
	}
	if e.Rules() != nil || e.Workers() != 0 {
		t.Fatal("nil engine has rules or workers")
	}
}

func TestCancelBeforeScan(t *testing.T) {
	e := markerEngine(t)
	called := false
	setHook(t, &testHookBeforeNativeScan, func() { called = true })
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := e.ScanString(ctx, "MARK-ABCD\n")
	checkStopped(t, err, TerminationCancelled, context.Canceled)
	if called {
		t.Error("a cancelled scan reached the library")
	}
}

// TestCancelInsideTheLibrary sets the cancel flag right before the native
// call, so the library itself must report the cancelled scan.
func TestCancelInsideTheLibrary(t *testing.T) {
	e := markerEngine(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var handle unsafe.Pointer
	setHook(t, &testHookNativeArgs, func(_ *scanArgs, c unsafe.Pointer) {
		handle = c
		cancel()
		if status := callCancelSet(c); status != statusOK {
			t.Errorf("rustleaks_cancel_set: status %d", status)
		}
	})
	_, err := e.ScanString(ctx, "MARK-ABCD\n")
	if handle == nil {
		t.Fatal("a cancellable context got no cancel handle")
	}
	checkStopped(t, err, TerminationCancelled, context.Canceled)
}

// TestDeadlineInsideTheLibrary gives the library a deadline that has
// already passed, so the library itself must report it.
func TestDeadlineInsideTheLibrary(t *testing.T) {
	e := markerEngine(t)
	var handle unsafe.Pointer
	setHook(t, &testHookNativeArgs, func(args *scanArgs, c unsafe.Pointer) {
		handle = c
		args.overrides |= scanSetDeadline
		args.deadlineNS = 0
	})
	_, err := e.ScanString(context.Background(), "MARK-ABCD\n")
	if handle != nil {
		t.Error("a context that cannot end got a cancel handle")
	}
	checkStopped(t, err, TerminationDeadline, context.DeadlineExceeded)
}

func TestDeadline(t *testing.T) {
	e := markerEngine(t)
	called := false
	setHook(t, &testHookBeforeNativeScan, func() { called = true })
	expired, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancel()
	_, err := e.ScanString(expired, "MARK-ABCD\n")
	checkStopped(t, err, TerminationDeadline, context.DeadlineExceeded)
	if called {
		t.Error("a scan past its deadline reached the library")
	}

	// A deadline far away passes through to the library and does not stop
	// a short scan.
	ctx, cancel := context.WithTimeout(context.Background(), time.Hour)
	defer cancel()
	var deadline uint64
	setHook(t, &testHookNativeArgs, func(args *scanArgs, _ unsafe.Pointer) {
		if args.overrides&scanSetDeadline != 0 {
			deadline = args.deadlineNS
		}
	})
	findings, err := findingsOf(e.ScanString(ctx, "MARK-ABCD\n"))
	if err != nil || len(findings) != 1 {
		t.Fatalf("scan with a far deadline: %v, %v", findings, err)
	}
	if deadline == 0 || deadline > uint64(time.Hour) {
		t.Errorf("deadline_ns = %d, want up to one hour", deadline)
	}
}

func TestWaitForWorkerHonorsTheContext(t *testing.T) {
	e := markerEngine(t, WithWorkers(1))
	release := holdWorker(t, e)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	_, err := e.ScanString(ctx, "MARK-ABCD\n")
	incomplete := checkStopped(t, err, TerminationDeadline, context.DeadlineExceeded)
	if incomplete != nil && incomplete.Usage != (Usage{}) {
		t.Errorf("a scan that never started has usage %+v", incomplete.Usage)
	}
	release()
}

// holdWorker starts a scan that holds a worker of e from its native call
// until release is called. release then waits for that scan to return.
func holdWorker(t *testing.T, e *Engine) (release func()) {
	t.Helper()
	started := make(chan struct{})
	unblock := make(chan struct{})
	var once sync.Once
	setHook(t, &testHookBeforeNativeScan, func() {
		once.Do(func() {
			close(started)
			<-unblock
		})
	})
	done := make(chan error, 1)
	go func() {
		_, err := e.ScanString(context.Background(), "MARK-ABCD\n")
		done <- err
	}()
	<-started
	return func() {
		t.Helper()
		close(unblock)
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
}

func checkStopped(t *testing.T, err error, want Termination, cause error) *IncompleteError {
	t.Helper()
	var incomplete *IncompleteError
	if !errors.As(err, &incomplete) {
		t.Fatalf("error %v, want *IncompleteError", err)
	}
	if incomplete.Termination != want {
		t.Errorf("termination %v, want %v", incomplete.Termination, want)
	}
	if !errors.Is(err, cause) {
		t.Errorf("errors.Is(%v, %v) is false", err, cause)
	}
	return incomplete
}

func TestGarbageCollectionAroundCalls(t *testing.T) {
	e := markerEngine(t, WithWorkers(4))
	setHook(t, &testHookBeforeNativeScan, runtime.GC)
	stop := make(chan struct{})
	collector := make(chan struct{})
	go func() {
		defer close(collector)
		for {
			select {
			case <-stop:
				return
			default:
				runtime.GC()
			}
		}
	}()
	var wg sync.WaitGroup
	for g := range 4 {
		wg.Go(func() {
			for i := range 25 {
				input := []byte(strings.Repeat("y", g*100+i) + " MARK-ABCD MARK-EFGH\n")
				path := strings.Repeat("p", i+1)
				findings, err := findingsOf(e.ScanBytes(context.Background(), input, WithPath(path)))
				runtime.GC()
				if err != nil || len(findings) != 2 || findings[1].Secret != "EFGH" || findings[1].Path != path {
					t.Errorf("scan %d/%d: %v, %v", g, i, findings, err)
					return
				}
			}
		})
	}
	wg.Wait()
	close(stop)
	<-collector
}

func TestLeakedEngineIsFreed(t *testing.T) {
	freed := make(chan struct{}, 1)
	setHook(t, &testHookLeakFreed, func() {
		select {
		case freed <- struct{}{}:
		default:
		}
	})
	func() {
		e, err := New(WithConfig([]byte(markerConfig)))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := e.ScanString(context.Background(), "MARK-ABCD"); err != nil {
			t.Fatal(err)
		}
	}()
	deadline := time.After(10 * time.Second)
	for {
		runtime.GC()
		select {
		case <-freed:
			return
		case <-deadline:
			t.Fatal("the cleanup did not free a leaked engine")
		case <-time.After(10 * time.Millisecond):
		}
	}
}
