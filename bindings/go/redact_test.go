package rustleaks

import (
	"bytes"
	"errors"
	"testing"
)

// exact is a finding with an exact secret range on line 1.
func exact(start, end int) Finding {
	return Finding{StartLine: 1, EndLine: 1, StartColumn: start + 1, EndColumn: end, SecretRange: Range{Start: start, End: end, OK: true}}
}

// located is a finding without an exact secret range, as in decoded text,
// at the given lines and columns.
func located(startLine, startColumn, endLine, endColumn int) Finding {
	return Finding{StartLine: startLine, StartColumn: startColumn, EndLine: endLine, EndColumn: endColumn}
}

// withRequired returns f with the position and range of each of required
// as a required finding.
func withRequired(f Finding, required ...Finding) Finding {
	for _, r := range required {
		f.Required = append(f.Required, RequiredFinding{
			StartLine: r.StartLine, EndLine: r.EndLine, StartColumn: r.StartColumn, EndColumn: r.EndColumn,
			SecretRange: r.SecretRange,
		})
	}
	return f
}

func TestRedactText(t *testing.T) {
	for _, tc := range []struct {
		name     string
		input    string
		findings []Finding
		percent  int
		want     string
	}{
		{"no findings", "abc\n", nil, 100, "abc\n"},
		{"one range", "key ABCDEF end", []Finding{exact(4, 10)}, 100, "key REDACTED end"},
		{"percent 1 keeps most of the range", "key ABCDEF end", []Finding{exact(4, 10)}, 1, "key ABCDEF... end"},
		{"half of an even length", "ABCDEF", []Finding{exact(0, 6)}, 50, "ABC..."},
		{"2.5 rounds to 2", "ABCDE", []Finding{exact(0, 5)}, 50, "AB..."},
		{"3.5 rounds to 4", "ABCDEFG", []Finding{exact(0, 7)}, 50, "ABCD..."},
		{"touching ranges merge", "aaBBCCdd", []Finding{exact(4, 6), exact(2, 4)}, 100, "aaREDACTEDdd"},
		{"a short secret before a long one", "k=AAAA123456" + "BBBB12345678901234567890123456\n", []Finding{exact(12, 42), exact(2, 12)}, 50, "k=AAAA1...\n"},
		{"partly overlapping secrets", "xFRONT123456BACKx", []Finding{exact(1, 12), exact(6, 16)}, 50, "xFRONT...x"},
		{"secrets with the same start", "aaBBCCdd", []Finding{exact(2, 6), exact(2, 4)}, 50, "aa...dd"},
		{"apart ranges stay apart", "aBcDe", []Finding{exact(1, 2), exact(3, 4)}, 100, "aREDACTEDcREDACTEDe"},
		{"an empty range is dropped", "abcd", []Finding{exact(2, 2)}, 100, "abcd"},
		{"a range past the end is cut", "abcd", []Finding{exact(2, 40)}, 100, "abREDACTED"},
		{"a range outside the input is dropped", "abcd", []Finding{exact(10, 20)}, 100, "abcd"},
		{"a range widens to whole characters", "v=Séééééx", []Finding{exact(4, 12)}, 100, "v=SREDACTEDx"},
		{"the kept start ends at a whole character", "v=Séééééx", []Finding{exact(2, 13)}, 50, "v=Séé...x"},
		{"a location on the first line", "v=ENCODED end", []Finding{located(1, 3, 1, 9)}, 50, "v=REDACTED end"},
		{"a location on a later line", "first\nv=ENCODED end\r\n", []Finding{located(2, 4, 2, 10)}, 50, "first\nv=REDACTED end\r\n"},
		{"an end column of 0 runs to the end", "first\nv=ENCODED", []Finding{located(2, 4, 2, 0)}, 100, "first\nv=REDACTED"},
		{"a location over two lines", "ab\ncd\nef", []Finding{located(1, 2, 2, 2)}, 100, "aREDACTEDd\nef"},
		{"a location and a range in it", "v=ENCODED end", []Finding{located(1, 3, 1, 9), exact(4, 6)}, 50, "v=REDACTED end"},
		{"a location outside the line masks the line", "one\ntwo\nthree\n", []Finding{located(2, 40, 2, 50)}, 50, "one\nREDACTED\nthree\n"},
		{"whole lines through the end line", "one\ntwo\nthree\n", []Finding{located(1, 0, 2, 0)}, 100, "REDACTED\nthree\n"},
		{"whole lines keep a carriage return", "one\r\ntwo", []Finding{located(1, 0, 1, 0)}, 100, "REDACTED\r\ntwo"},
		{"whole lines of an end line before the start line", "one\ntwo\n", []Finding{located(2, 0, 1, 0)}, 100, "one\nREDACTED\n"},
		{"a line past the input", "one\n", []Finding{located(3, 1, 3, 2)}, 100, "one\n"},
		{"an empty line", "one\n\ntwo", []Finding{located(2, 0, 2, 0)}, 100, "one\n\ntwo"},
		{"a path-only finding", "one\n", []Finding{{}}, 100, "one\n"},
		{"a required range", "key ABCDEF aux GHIJ end", []Finding{withRequired(exact(4, 10), exact(15, 19))}, 100, "key REDACTED aux REDACTED end"},
		{"a required range below 100", "key ABCDEF aux GHIJ end", []Finding{withRequired(exact(4, 10), exact(15, 19))}, 50, "key ABC... aux GH... end"},
		{"a required range inside the finding's range", "key ABCDEF end", []Finding{withRequired(exact(4, 10), exact(6, 8))}, 50, "key AB... end"},
		{"a required location without a range", "v=ENCODED aux=WXYZ end", []Finding{withRequired(exact(14, 18), located(1, 3, 1, 9))}, 50, "v=REDACTED aux=WX... end"},
		{"a required path-only finding", "one\n", []Finding{withRequired(Finding{}, Finding{})}, 100, "one\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			input := []byte(tc.input)
			got, err := RedactText(input, tc.findings, tc.percent)
			if err != nil {
				t.Fatalf("RedactText: %v", err)
			}
			if string(got) != tc.want {
				t.Errorf("RedactText = %q, want %q", got, tc.want)
			}
			if string(input) != tc.input {
				t.Errorf("RedactText changed its input to %q", input)
			}
		})
	}
}

func TestRedactTextReturnsACopy(t *testing.T) {
	input := []byte("abc")
	got, err := RedactText(input, nil, 100)
	if err != nil {
		t.Fatal(err)
	}
	got[0] = 'x'
	if !bytes.Equal(input, []byte("abc")) {
		t.Errorf("the result shares memory with the input: %q", input)
	}
}

func TestRedactTextRejectsABadPercent(t *testing.T) {
	for _, percent := range []int{-1, 0, 101} {
		got, err := RedactText([]byte("abc"), nil, percent)
		if got != nil || !errors.Is(err, ErrInvalidOption) {
			t.Errorf("RedactText(%d) = %q, %v, want nil and ErrInvalidOption", percent, got, err)
		}
	}
}
