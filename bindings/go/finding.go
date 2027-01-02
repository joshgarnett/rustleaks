package rustleaks

import (
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"strconv"
	"strings"
)

// Rule describes one rule of an engine. [Engine.Rules] lists them.
type Rule struct {
	// ID names the rule in findings ([Finding.RuleID]) and in [WithRules].
	ID string
	// Description says what the rule finds.
	Description string
	// Tags are the rule's tags from the configuration.
	Tags []string
	// Keywords are the words that make the rule run: it runs only when one
	// of them appears in the input, ignoring case. A rule without keywords
	// runs on every input.
	Keywords []string
}

// Range is a span of bytes in the input passed to the scan, from Start up
// to but not including End, so input[r.Start:r.End] is the span when OK is
// true. OK is false when no exact span exists, for example for a secret
// found in decoded text or by a rule that matches only a path; then Start
// and End are 0 and must not be used.
type Range struct {
	// Start is the byte offset of the first byte.
	Start int
	// End is the byte offset just past the last byte.
	End int
	// OK reports whether Start and End give an exact span.
	OK bool
}

// Finding is one secret that a scan found.
//
// Secret, Match and Line hold the secret. The String, GoString, Format,
// LogValue and MarshalJSON methods leave them out, so fmt, log/slog and
// encoding/json do not write them for a Finding, a *Finding, or findings in
// slices, maps and exported struct fields. fmt cannot call these methods
// for a Finding in an unexported struct field, and prints its fields,
// including the secret. To store or send the secret, copy it into a type of
// your own. Use [WithRedaction] to mask the secret in the findings that a
// scan returns.
type Finding struct {
	// RuleID and Description name the rule that matched.
	RuleID      string
	Description string
	// Tags are the rule tags and, for decoded text, decoding tags such as
	// decoded:base64.
	Tags []string
	// Secret is the secret.
	Secret string
	// Match is the full text that the rule matched.
	Match string
	// Line is the source line that holds the match. On every line after
	// the first, it starts with the line break that ends the line before
	// it. With [WithRedaction], every secret that the scan reports on the
	// line is masked. Findings of one scan with equal lines shorter than
	// 4,096 bytes share one string, and findings on one longer line usually
	// do too, also with redaction.
	Line string
	// StartLine, EndLine, StartColumn and EndColumn give the position of
	// the match with the same values as the rustleaks command reports.
	// Lines count from 1. Columns count bytes, from 1 on the first line of
	// the input and from 2 on every later line. A finding of a rule that
	// matches only a path has 0 for all four.
	StartLine   int
	EndLine     int
	StartColumn int
	EndColumn   int
	// SecretRange and MatchRange are the byte offsets of the secret and
	// the match in the input. Use them, not lines and columns, to change
	// the scanned bytes, and only when their OK field is true.
	SecretRange Range
	MatchRange  Range
	// Entropy is the Shannon entropy of the secret.
	Entropy float64
	// Path is the path given with [WithPath].
	Path string
}

// String returns the rule ID, path and position. It never includes Secret,
// Match or Line.
func (f Finding) String() string {
	var b strings.Builder
	b.WriteString("{RuleID:")
	b.WriteString(f.RuleID)
	b.WriteString(" Path:")
	b.WriteString(f.Path)
	f.writePosition(&b, " ", ":")
	b.WriteString("}")
	return b.String()
}

// GoString returns a Go-syntax view of the rule ID, path and position. It
// never includes Secret, Match or Line.
func (f Finding) GoString() string {
	var b strings.Builder
	b.WriteString("rustleaks.Finding{RuleID:")
	b.WriteString(strconv.Quote(f.RuleID))
	b.WriteString(", Path:")
	b.WriteString(strconv.Quote(f.Path))
	f.writePosition(&b, ", ", ":")
	b.WriteString("}")
	return b.String()
}

func (f Finding) writePosition(b *strings.Builder, sep, colon string) {
	for _, field := range []struct {
		name  string
		value int
	}{
		{"StartLine", f.StartLine},
		{"EndLine", f.EndLine},
		{"StartColumn", f.StartColumn},
		{"EndColumn", f.EndColumn},
	} {
		b.WriteString(sep)
		b.WriteString(field.name)
		b.WriteString(colon)
		b.WriteString(strconv.Itoa(field.value))
	}
}

// Format implements fmt.Formatter so that every verb prints the String or
// GoString form, never the secret.
func (f Finding) Format(s fmt.State, verb rune) {
	switch {
	case verb == 'v' && s.Flag('#'):
		_, _ = io.WriteString(s, f.GoString())
	case verb == 'v' || verb == 's':
		_, _ = io.WriteString(s, f.String())
	case verb == 'q':
		_, _ = io.WriteString(s, strconv.Quote(f.String()))
	default:
		_, _ = fmt.Fprintf(s, "%%!%c(rustleaks.Finding=%s)", verb, f.String())
	}
}

// LogValue implements slog.LogValuer. It logs the rule ID, path and
// position, never the secret.
func (f Finding) LogValue() slog.Value {
	return slog.GroupValue(
		slog.String("rule_id", f.RuleID),
		slog.String("path", f.Path),
		slog.Int("start_line", f.StartLine),
		slog.Int("end_line", f.EndLine),
		slog.Int("start_column", f.StartColumn),
		slog.Int("end_column", f.EndColumn),
	)
}

// findingJSON is the JSON form of a Finding: every field but Secret, Match
// and Line.
type findingJSON struct {
	RuleID      string
	Description string
	Tags        []string
	StartLine   int
	EndLine     int
	StartColumn int
	EndColumn   int
	SecretRange Range
	MatchRange  Range
	Entropy     float64
	Path        string
}

// MarshalJSON implements json.Marshaler. It writes every field except
// Secret, Match and Line, under the Go field names, so encoding/json and
// the log/slog JSON handler never write the secret.
func (f Finding) MarshalJSON() ([]byte, error) {
	return json.Marshal(findingJSON{
		RuleID:      f.RuleID,
		Description: f.Description,
		Tags:        f.Tags,
		StartLine:   f.StartLine,
		EndLine:     f.EndLine,
		StartColumn: f.StartColumn,
		EndColumn:   f.EndColumn,
		SecretRange: f.SecretRange,
		MatchRange:  f.MatchRange,
		Entropy:     f.Entropy,
		Path:        f.Path,
	})
}
