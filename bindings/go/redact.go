package rustleaks

import (
	"bytes"
	"fmt"
	"math"
	"slices"
)

// RedactText returns a copy of input with the secret of each finding and of
// each of its [Finding.Required] findings masked, for text that you log or
// store after a scan. Pass the input and the findings of one scan. Each
// secret is masked where it is, not by its value, and a required finding is
// masked by the same rules as a finding:
//
//   - A finding whose [Finding.SecretRange] is exact is masked in that range.
//   - A finding without an exact range, such as one in decoded text, is
//     masked in the span that StartLine, StartColumn, EndLine and EndColumn
//     give, which for decoded text is the encoded value. When that span is
//     not in the input, its whole lines are masked, from StartLine through
//     EndLine, without the line break at the end.
//   - A finding of a rule that matches only a path, at line 0, masks
//     nothing.
//
// Ranges are cut to the input and widened to whole UTF-8 characters. Ranges
// that overlap or touch are merged, and each merged range is replaced once.
// At 100 it becomes REDACTED. Below 100 it becomes the start of its first
// secret and "...": at most that secret's length times (100 - percent)
// percent, rounded half to even, cut back to a whole character and to the
// start of the next secret in the range, so no part of a later secret is
// shown. A merged range with a finding that has no exact range becomes
// REDACTED at any percent. Use 100 to hide every secret completely.
//
// The match of a finding can hold more of a credential than its secret;
// RedactText masks the secret, as [WithRedaction] does. RedactText returns
// an error that wraps [ErrInvalidOption] if percent is not from 1 to 100.
func RedactText(input []byte, findings []Finding, percent int) ([]byte, error) {
	if percent < 1 || percent > 100 {
		return nil, &optionError{fmt.Sprintf("rustleaks: RedactText: percent %d is not from 1 to 100", percent)}
	}
	type span struct {
		start, end, keep int
		exact            bool
	}
	size := len(input)
	newlines := []int{}
	for offset := 0; ; {
		index := bytes.IndexByte(input[offset:], '\n')
		if index < 0 {
			break
		}
		newlines = append(newlines, offset+index)
		offset += index + 1
	}
	// lineStart returns where line starts, counted as columns are: 0 for
	// line 1, else the line break before it.
	lineStart := func(line int) (int, bool) {
		switch {
		case line < 1 || line-2 >= len(newlines):
			return 0, false
		case line == 1:
			return 0, true
		default:
			return newlines[line-2], true
		}
	}
	continuation := func(b byte) bool { return b&0xC0 == 0x80 }
	wholeCharacters := func(start, end int) (int, int) {
		for i := 0; i < 3 && start > 0 && continuation(input[start]); i++ {
			start--
		}
		for i := 0; i < 3 && end < size && continuation(input[end]); i++ {
			end++
		}
		return start, end
	}
	locationSpan := func(f position) (int, int, bool) {
		base, ok := lineStart(f.StartLine)
		if !ok || f.StartColumn < 1 {
			return 0, 0, false
		}
		start, end := base+f.StartColumn-1, size
		if f.EndColumn != 0 {
			// An end column of 0 means that the span crosses the last line
			// break, so it runs to the end of the input.
			base, ok := lineStart(f.EndLine)
			if !ok {
				return 0, 0, false
			}
			end = min(base+f.EndColumn, size)
		}
		if start >= end {
			return 0, 0, false
		}
		start, end = wholeCharacters(start, end)
		return start, end, true
	}
	wholeLines := func(f position) (int, int, bool) {
		if f.StartLine < 1 || f.StartLine-2 >= len(newlines) {
			return 0, 0, false
		}
		start := 0
		if f.StartLine > 1 {
			start = newlines[f.StartLine-2] + 1
		}
		end := size
		if last := max(f.EndLine, f.StartLine) - 1; last < len(newlines) {
			end = newlines[last]
			if end > start && input[end-1] == '\r' {
				end--
			}
		}
		return start, end, start < end
	}
	positions := make([]position, 0, len(findings))
	for _, f := range findings {
		positions = append(positions, position{f.SecretRange, f.StartLine, f.EndLine, f.StartColumn, f.EndColumn})
		for _, r := range f.Required {
			positions = append(positions, position{r.SecretRange, r.StartLine, r.EndLine, r.StartColumn, r.EndColumn})
		}
	}
	spans := make([]span, 0, len(positions))
	for _, f := range positions {
		if r := f.SecretRange; r.OK {
			start, end := min(max(r.Start, 0), size), min(max(r.End, 0), size)
			if start >= end {
				continue
			}
			start, end = wholeCharacters(start, end)
			keep := 0
			if percent < 100 {
				keep = retainedLength(end-start, percent)
				for keep > 0 && keep < end-start && continuation(input[start+keep]) {
					keep--
				}
			}
			spans = append(spans, span{start, end, keep, true})
			continue
		}
		if f.StartLine == 0 && f.StartColumn == 0 {
			continue
		}
		if start, end, ok := locationSpan(f); ok {
			spans = append(spans, span{start: start, end: end})
		} else if start, end, ok := wholeLines(f); ok {
			spans = append(spans, span{start: start, end: end})
		}
	}
	slices.SortFunc(spans, func(a, b span) int {
		if a.start != b.start {
			return a.start - b.start
		}
		return a.end - b.end
	})
	out := make([]byte, 0, size)
	offset := 0
	for i := 0; i < len(spans); {
		first := spans[i]
		end, shown, full := first.end, first.start+first.keep, percent == 100 || !first.exact
		for i++; i < len(spans) && spans[i].start <= end; i++ {
			// Nothing of a later secret is shown.
			shown = min(shown, spans[i].start)
			end = max(end, spans[i].end)
			full = full || !spans[i].exact
		}
		out = append(out, input[offset:first.start]...)
		if full {
			out = append(out, "REDACTED"...)
		} else {
			out = append(out, input[first.start:shown]...)
			out = append(out, "..."...)
		}
		offset = end
	}
	return append(out, input[offset:]...), nil
}

// position is the secret range and location of a finding or of one of its
// required findings.
type position struct {
	SecretRange                                Range
	StartLine, EndLine, StartColumn, EndColumn int
}

// retainedLength is how many bytes of a secret of n bytes the redaction
// percent keeps: n times (100 - percent) / 100, rounded half to even.
func retainedLength(n, percent int) int {
	return int(math.RoundToEven(float64(n) * float64(100-percent) / 100))
}
