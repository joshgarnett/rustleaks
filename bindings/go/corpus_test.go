package rustleaks

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

// The shared binding cases in testdata/bindings. See its README for the
// format. The expected values are fixed; a failure is a bug in this package
// or the library.

type corpus struct {
	Cases []corpusCase `json:"cases"`
}

type corpusCase struct {
	Name   string       `json:"name"`
	Engine corpusEngine `json:"engine"`
	Scan   struct {
		Input segments `json:"input"`
		Path  *string  `json:"path"`
	} `json:"scan"`
	Expect struct {
		Error    *string           `json:"error"`
		Findings []expectedFinding `json:"findings"`
		Redacted []struct {
			Percent int `json:"percent"`
			// Text is nil when RedactText must reject the percent.
			Text *segments `json:"text"`
		} `json:"redacted"`
	} `json:"expect"`
}

type corpusEngine struct {
	Config            *string    `json:"config"`
	Rules             *[]string  `json:"rules"`
	AllowComments     *bool      `json:"allow_comments"`
	DecodeDepth       *int       `json:"decode_depth"`
	MaxInputBytes     *uint64    `json:"max_input_bytes"`
	MaxFindingRecords *uint64    `json:"max_finding_records"`
	Redaction         *int       `json:"redaction"`
	IgnoreFiles       []segments `json:"ignore_files"`
	Baseline          *segments  `json:"baseline"`
}

type expectedFinding struct {
	RuleID      string    `json:"rule_id"`
	Secret      segments  `json:"secret"`
	Match       segments  `json:"match"`
	Line        *segments `json:"line"`
	StartLine   int       `json:"start_line"`
	EndLine     int       `json:"end_line"`
	StartColumn int       `json:"start_column"`
	EndColumn   int       `json:"end_column"`
	LastLine    *int      `json:"last_line"`
	LastColumn  *int      `json:"last_column"`
	Fingerprint string    `json:"fingerprint"`
	SecretRange *[2]int   `json:"secret_range"`
	// Required is absent for a finding without required findings.
	Required []expectedRequired `json:"required"`
}

type expectedRequired struct {
	RuleID      string    `json:"rule_id"`
	Secret      segments  `json:"secret"`
	Match       segments  `json:"match"`
	Line        *segments `json:"line"`
	StartLine   int       `json:"start_line"`
	EndLine     int       `json:"end_line"`
	StartColumn int       `json:"start_column"`
	EndColumn   int       `json:"end_column"`
	LastLine    *int      `json:"last_line"`
	LastColumn  *int      `json:"last_column"`
	SecretRange *[2]int   `json:"secret_range"`
}

// expectedLast returns the expected last line and column: the case's
// values, or the end line and column when the case leaves them out.
func expectedLast(lastLine, lastColumn *int, endLine, endColumn int) [2]int {
	last := [2]int{endLine, endColumn}
	if lastLine != nil {
		last[0] = *lastLine
	}
	if lastColumn != nil {
		last[1] = *lastColumn
	}
	return last
}

// segments is a list of JSON strings and {"hex": "..."} objects, joined.
type segments []byte

func (s *segments) UnmarshalJSON(data []byte) error {
	var parts []json.RawMessage
	if err := json.Unmarshal(data, &parts); err != nil {
		return err
	}
	var out []byte
	for _, part := range parts {
		var text string
		if err := json.Unmarshal(part, &text); err == nil {
			out = append(out, text...)
			continue
		}
		var object struct {
			Hex *string `json:"hex"`
		}
		if err := json.Unmarshal(part, &object); err != nil || object.Hex == nil {
			return fmt.Errorf("segment %s is neither a string nor a hex object", part)
		}
		decoded, err := hex.DecodeString(*object.Hex)
		if err != nil {
			return err
		}
		out = append(out, decoded...)
	}
	*s = out
	return nil
}

func loadCorpus(t *testing.T) (corpus, string) {
	t.Helper()
	path := repoFile(t, "testdata/bindings/cases.json")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var cases corpus
	if err := json.Unmarshal(data, &cases); err != nil {
		t.Fatal(err)
	}
	if len(cases.Cases) == 0 {
		t.Fatal("the corpus has no cases")
	}
	return cases, filepath.Dir(path)
}

func (c corpusEngine) options(t *testing.T, dir string) []Option {
	t.Helper()
	var opts []Option
	if c.Config != nil {
		config, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(*c.Config)))
		if err != nil {
			t.Fatal(err)
		}
		opts = append(opts, WithConfig(config))
	}
	if c.Rules != nil {
		opts = append(opts, WithRules(*c.Rules...))
	}
	if c.AllowComments != nil {
		opts = append(opts, WithAllowComments(*c.AllowComments))
	}
	if c.DecodeDepth != nil {
		opts = append(opts, WithDecodeDepth(*c.DecodeDepth))
	}
	if c.MaxInputBytes != nil {
		opts = append(opts, WithMaxInputBytes(*c.MaxInputBytes))
	}
	if c.Redaction != nil {
		opts = append(opts, WithRedaction(*c.Redaction))
	}
	if c.MaxFindingRecords != nil {
		opts = append(opts, WithBudget(BudgetFindingRecords, *c.MaxFindingRecords))
	}
	for _, file := range c.IgnoreFiles {
		opts = append(opts, WithIgnoreFile(file))
	}
	if c.Baseline != nil {
		opts = append(opts, WithBaseline(*c.Baseline))
	}
	return opts
}

func TestCorpus(t *testing.T) {
	cases, dir := loadCorpus(t)
	type built struct {
		engine *Engine
		err    error
	}
	engines := map[string]built{}
	t.Cleanup(func() {
		for _, b := range engines {
			if b.engine != nil {
				b.engine.Close()
			}
		}
	})
	names := map[string]bool{}
	for _, tc := range cases.Cases {
		if names[tc.Name] {
			t.Fatalf("case name %q is not unique", tc.Name)
		}
		names[tc.Name] = true
		t.Run(tc.Name, func(t *testing.T) {
			key, err := json.Marshal(tc.Engine)
			if err != nil {
				t.Fatal(err)
			}
			b, ok := engines[string(key)]
			if !ok {
				b.engine, b.err = New(tc.Engine.options(t, dir)...)
				engines[string(key)] = b
			}
			var opts []ScanOption
			path := ""
			if tc.Scan.Path != nil {
				path = *tc.Scan.Path
				opts = append(opts, WithPath(path))
			}
			want := ""
			if tc.Expect.Error != nil {
				want = *tc.Expect.Error
			}
			if b.err != nil {
				checkCorpusError(t, "New", b.err, want)
				return
			}
			input := []byte(tc.Scan.Input)
			fromBytes, errBytes := findingsOf(b.engine.ScanBytes(context.Background(), input, opts...))
			fromString, errString := findingsOf(b.engine.ScanString(context.Background(), string(input), opts...))
			for _, result := range []struct {
				method   string
				findings []Finding
				err      error
			}{{"ScanBytes", fromBytes, errBytes}, {"ScanString", fromString, errString}} {
				if want != "" {
					checkCorpusError(t, result.method, result.err, want)
					if result.findings != nil {
						t.Errorf("%s returned %d findings with its error", result.method, len(result.findings))
					}
					continue
				}
				if result.err != nil {
					t.Fatalf("%s: %v", result.method, result.err)
				}
				checkCorpusFindings(t, result.method, result.findings, tc.Expect.Findings, path)
				for _, want := range tc.Expect.Redacted {
					got, err := RedactText(input, result.findings, want.Percent)
					switch {
					case want.Text == nil:
						if err == nil {
							t.Errorf("%s: RedactText accepts percent %d", result.method, want.Percent)
						}
					case err != nil:
						t.Errorf("%s: RedactText at %d: %v", result.method, want.Percent, err)
					case !bytes.Equal(got, *want.Text):
						// The message leaves the texts out, since they can hold secrets.
						t.Errorf("%s: RedactText at %d differs from the case", result.method, want.Percent)
					}
				}
			}
		})
	}
}

func checkCorpusError(t *testing.T, method string, err error, want string) {
	t.Helper()
	if want == "" {
		t.Fatalf("%s: unexpected error: %v", method, err)
	}
	if err == nil {
		t.Fatalf("%s: no error, want %s", method, want)
	}
	var config *ConfigError
	var incomplete *IncompleteError
	switch want {
	case "config":
		if !errors.As(err, &config) || config.Kind != ConfigLoad {
			t.Fatalf("%s: error %v, want a config error", method, err)
		}
	case "rule_selection":
		if !errors.As(err, &config) || config.Kind != ConfigRuleSelection {
			t.Fatalf("%s: error %v, want a rule selection error", method, err)
		}
	case "input_too_large":
		if !errors.Is(err, ErrInputTooLarge) {
			t.Fatalf("%s: error %v, want ErrInputTooLarge", method, err)
		}
	case "budget_exceeded":
		if !errors.As(err, &incomplete) || incomplete.Termination != TerminationBudget {
			t.Fatalf("%s: error %v, want a budget IncompleteError", method, err)
		}
	default:
		t.Fatalf("unknown expected error %q", want)
	}
}

func checkCorpusFindings(t *testing.T, method string, got []Finding, want []expectedFinding, path string) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("%s: %d findings %v, want %d", method, len(got), got, len(want))
	}
	for i, w := range want {
		g := got[i]
		check := func(field string, gotValue, wantValue any) {
			t.Helper()
			if gotValue != wantValue {
				t.Errorf("%s: finding %d %s = %#v, want %#v", method, i, field, gotValue, wantValue)
			}
		}
		check("RuleID", g.RuleID, w.RuleID)
		if !bytes.Equal([]byte(g.Secret), w.Secret) {
			t.Errorf("%s: finding %d Secret = %q, want %q", method, i, g.Secret, w.Secret)
		}
		if !bytes.Equal([]byte(g.Match), w.Match) {
			t.Errorf("%s: finding %d Match = %q, want %q", method, i, g.Match, w.Match)
		}
		if w.Line != nil && !bytes.Equal([]byte(g.Line), *w.Line) {
			t.Errorf("%s: finding %d Line = %q, want %q", method, i, g.Line, *w.Line)
		}
		check("StartLine", g.StartLine, w.StartLine)
		check("EndLine", g.EndLine, w.EndLine)
		check("StartColumn", g.StartColumn, w.StartColumn)
		check("EndColumn", g.EndColumn, w.EndColumn)
		check("LastLine and LastColumn", [2]int{g.LastLine, g.LastColumn}, expectedLast(w.LastLine, w.LastColumn, w.EndLine, w.EndColumn))
		check("Fingerprint", g.Fingerprint, w.Fingerprint)
		if w.SecretRange == nil {
			check("SecretRange", g.SecretRange, Range{})
		} else {
			check("SecretRange", g.SecretRange, Range{Start: w.SecretRange[0], End: w.SecretRange[1], OK: true})
		}
		check("Path", g.Path, path)
		checkCorpusRequired(t, fmt.Sprintf("%s: finding %d", method, i), g.Required, w.Required)
	}
}

// checkCorpusRequired compares required findings. The messages leave the
// secrets and matches out, since they are real secrets of the scanned text.
func checkCorpusRequired(t *testing.T, context string, got []RequiredFinding, want []expectedRequired) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("%s: %d required findings, want %d", context, len(got), len(want))
	}
	for i, w := range want {
		g := got[i]
		if g.RuleID != w.RuleID {
			t.Errorf("%s: required %d RuleID = %q, want %q", context, i, g.RuleID, w.RuleID)
		}
		if !bytes.Equal([]byte(g.Secret), w.Secret) {
			t.Errorf("%s: required %d Secret differs from the case", context, i)
		}
		if !bytes.Equal([]byte(g.Match), w.Match) {
			t.Errorf("%s: required %d Match differs from the case", context, i)
		}
		if w.Line != nil && !bytes.Equal([]byte(g.Line), *w.Line) {
			t.Errorf("%s: required %d Line differs from the case", context, i)
		}
		gotPosition := [4]int{g.StartLine, g.EndLine, g.StartColumn, g.EndColumn}
		wantPosition := [4]int{w.StartLine, w.EndLine, w.StartColumn, w.EndColumn}
		if gotPosition != wantPosition {
			t.Errorf("%s: required %d position %v, want %v", context, i, gotPosition, wantPosition)
		}
		gotLast := [2]int{g.LastLine, g.LastColumn}
		if wantLast := expectedLast(w.LastLine, w.LastColumn, w.EndLine, w.EndColumn); gotLast != wantLast {
			t.Errorf("%s: required %d last line and column %v, want %v", context, i, gotLast, wantLast)
		}
		wantRange := Range{}
		if w.SecretRange != nil {
			wantRange = Range{Start: w.SecretRange[0], End: w.SecretRange[1], OK: true}
		}
		if g.SecretRange != wantRange {
			t.Errorf("%s: required %d SecretRange = %+v, want %+v", context, i, g.SecretRange, wantRange)
		}
	}
}
