package rustleaks

import (
	"bytes"
	"fmt"
	"math"
	"slices"
)

// RedactText returns a copy of input with the secret of each finding masked,
// for text that you log or store after a scan. Pass the input and the
// findings of one scan.
//
// For a finding whose [Finding.SecretRange] is exact, RedactText masks that
// range. A finding without an exact range, such as one in decoded text, has
// its whole lines masked, from StartLine through EndLine, without the line
// break at the end, because its secret is not in the input as written. A
// finding of a rule that matches only a path has no lines and masks nothing.
// Ranges outside the input are cut to it. Ranges that overlap or touch are
// merged, and each merged range is replaced as [WithRedaction] replaces a
// secret: at 100 with REDACTED, below 100 with its first bytes and "...".
// For example, 50 keeps the first half. A range of bytes in UTF-8 text can
// end inside a character, so a partial mask can split one.
//
// The match of a finding can hold more of a credential than its secret;
// RedactText masks the secret, as WithRedaction does. RedactText panics if
// percent is not between 0 and 100.
func RedactText(input []byte, findings []Finding, percent int) []byte {
	if percent < 0 || percent > 100 {
		panic(fmt.Sprintf("rustleaks: RedactText: %d is not between 0 and 100", percent))
	}
	type span struct{ start, end int }
	clamp := func(offset int) int { return min(max(offset, 0), len(input)) }
	var newlines []int
	// lines returns the span of lines start through end, counted from 1,
	// without the last line break.
	lines := func(start, end int) (span, bool) {
		if start < 1 {
			return span{}, false
		}
		if newlines == nil {
			newlines = []int{}
			for offset, rest := 0, input; ; {
				index := bytes.IndexByte(rest, '\n')
				if index < 0 {
					break
				}
				newlines = append(newlines, offset+index)
				offset += index + 1
				rest = rest[index+1:]
			}
		}
		first, last := start-1, max(end, start)-1
		from := 0
		if first > 0 {
			if first-1 >= len(newlines) {
				return span{}, false
			}
			from = newlines[first-1] + 1
		}
		to := len(input)
		if last < len(newlines) {
			to = newlines[last]
		}
		return span{from, to}, from < to
	}
	spans := make([]span, 0, len(findings))
	for _, f := range findings {
		if r := f.SecretRange; r.OK {
			spans = append(spans, span{clamp(r.Start), clamp(r.End)})
		} else if s, ok := lines(f.StartLine, f.EndLine); ok {
			spans = append(spans, s)
		}
	}
	spans = slices.DeleteFunc(spans, func(s span) bool { return s.start >= s.end })
	slices.SortFunc(spans, func(a, b span) int {
		if a.start != b.start {
			return a.start - b.start
		}
		return a.end - b.end
	})
	out := make([]byte, 0, len(input))
	offset := 0
	for i := 0; i < len(spans); {
		merged := spans[i]
		for i++; i < len(spans) && spans[i].start <= merged.end; i++ {
			merged.end = max(merged.end, spans[i].end)
		}
		out = append(out, input[offset:merged.start]...)
		if percent == 100 {
			out = append(out, "REDACTED"...)
		} else {
			secret := input[merged.start:merged.end]
			retained := int(math.RoundToEven(float64(len(secret)) * float64(100-percent) / 100))
			out = append(out, secret[:retained]...)
			out = append(out, "..."...)
		}
		offset = merged.end
	}
	return append(out, input[offset:]...)
}
