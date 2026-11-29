package rustleaks

import (
	"os"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"unsafe"
)

// These tests compare abi.go and the kind values that the package passes
// to the library or casts from it with rustleaks.h. They read the header
// as text, so they run on every system, Windows too, where the package
// builds without cgo.

// headerConstants maps each define of rustleaks.h, without the RUSTLEAKS_
// prefix, to the Go value for it.
var headerConstants = map[string]uint64{
	"ABI_VERSION":                        abiVersion,
	"OK":                                 statusOK,
	"ERROR_INVALID_ARGUMENT":             errorInvalidArgument,
	"ERROR_ABI_MISMATCH":                 errorABIMismatch,
	"ERROR_CONFIG":                       errorConfig,
	"ERROR_RULE_SELECTION":               errorRuleSelection,
	"ERROR_ENGINE":                       errorEngine,
	"ERROR_INPUT_TOO_LARGE":              errorInputTooLarge,
	"ERROR_CLOSED":                       errorClosed,
	"ERROR_PANIC":                        errorPanic,
	"UNLIMITED":                          Unlimited,
	"OPTION_DECODE_DEPTH":                optionDecodeDepth,
	"OPTION_BASE64_MODE":                 optionBase64Mode,
	"OPTION_REDACTION_PERCENT":           optionRedactionPercent,
	"OPTION_MAX_INPUT_BYTES":             optionMaxInputBytes,
	"OPTION_MAX_DECODED_BYTES":           optionMaxDecodedBytes,
	"OPTION_MAX_WORK_UNITS":              optionMaxWorkUnits,
	"OPTION_MAX_FINDING_RECORDS":         optionMaxFindingRecords,
	"OPTION_MAX_FINDING_PAYLOAD_BYTES":   optionMaxFindingPayloadBytes,
	"OPTION_MAX_COLLECTED_SPANS":         optionMaxCollectedSpans,
	"OPTION_MAX_NORMALIZATION_BYTES":     optionMaxNormalizationBytes,
	"OPTION_WORKERS":                     optionWorkers,
	"MAX_WORKERS":                        maxWorkers,
	"MAX_PATH_BYTES":                     maxPathBytes,
	"OPTION_ALLOW_COMMENTS":              optionAllowComments,
	"BASE64_COMPATIBLE":                  uint64(Base64Compatible),
	"BASE64_EXTENDED":                    uint64(Base64Extended),
	"SCAN_SET_DECODE_DEPTH":              scanSetDecodeDepth,
	"SCAN_SET_BASE64_MODE":               scanSetBase64Mode,
	"SCAN_SET_REDACTION_PERCENT":         scanSetRedactionPercent,
	"SCAN_SET_ALLOW_COMMENTS":            scanSetAllowComments,
	"SCAN_SET_MAX_DECODED_BYTES":         scanSetMaxDecodedBytes,
	"SCAN_SET_MAX_WORK_UNITS":            scanSetMaxWorkUnits,
	"SCAN_SET_MAX_FINDING_RECORDS":       scanSetMaxFindingRecords,
	"SCAN_SET_MAX_FINDING_PAYLOAD_BYTES": scanSetMaxFindingPayloadBytes,
	"SCAN_SET_MAX_COLLECTED_SPANS":       scanSetMaxCollectedSpans,
	"SCAN_SET_MAX_NORMALIZATION_BYTES":   scanSetMaxNormalizationBytes,
	"SCAN_SET_DEADLINE":                  scanSetDeadline,
	"SCAN_SET_ALL":                       scanSetDeadline<<1 - 1,
	"TERMINATION_COMPLETE":               terminationComplete,
	"TERMINATION_CANCELLED":              terminationCancelled,
	"TERMINATION_DEADLINE":               terminationDeadline,
	"TERMINATION_BUDGET":                 terminationBudget,
	"BUDGET_DECODED_BYTES":               uint64(BudgetDecodedBytes),
	"BUDGET_WORK_UNITS":                  uint64(BudgetWorkUnits),
	"BUDGET_FINDING_RECORDS":             uint64(BudgetFindingRecords),
	"BUDGET_FINDING_PAYLOAD_BYTES":       uint64(BudgetFindingPayloadBytes),
	"BUDGET_COLLECTED_SPANS":             uint64(BudgetCollectedSpans),
	"BUDGET_NORMALIZATION_BYTES":         uint64(BudgetNormalizationBytes),
}

// unusedDefines are the defines that the package has no use for. An
// unknown termination is TerminationOther, and a budget of none is never
// read.
var unusedDefines = []string{
	"OPTION_SCAN_ON_CALLER_THREAD",
	"TERMINATION_OTHER",
	"BUDGET_NONE",
}

func headerText(t *testing.T) string {
	t.Helper()
	data, err := os.ReadFile(repoFile(t, "bindings/go/rustleaks.h"))
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestABIConstantsMatchTheHeader(t *testing.T) {
	defines := regexp.MustCompile(`(?m)^#define RUSTLEAKS_(\w+) (\S+)`).FindAllStringSubmatch(headerText(t), -1)
	if len(defines) < 40 {
		t.Fatalf("the header has only %d defines", len(defines))
	}
	seen := map[string]bool{}
	for _, define := range defines {
		name, text := define[1], define[2]
		seen[name] = true
		if slices.Contains(unusedDefines, name) {
			continue
		}
		want, ok := headerConstants[name]
		if !ok {
			t.Errorf("RUSTLEAKS_%s has no Go value; add one to abi.go and headerConstants, or to unusedDefines", name)
			continue
		}
		value, err := strconv.ParseUint(text, 10, 64)
		if text == "UINT64_MAX" {
			value, err = Unlimited, nil
		}
		if err != nil {
			t.Errorf("RUSTLEAKS_%s: cannot read %q", name, text)
		} else if value != want {
			t.Errorf("RUSTLEAKS_%s is %d in the header and %d in Go", name, value, want)
		}
	}
	for name := range headerConstants {
		if !seen[name] {
			t.Errorf("RUSTLEAKS_%s is not in the header", name)
		}
	}
	for _, name := range unusedDefines {
		if !seen[name] {
			t.Errorf("RUSTLEAKS_%s is not in the header", name)
		}
	}
}

// cField is a struct field of the header with its C type.
type cField struct {
	name, cType string
}

// headerStructs returns the fields of each struct of the header.
func headerStructs(t *testing.T) map[string][]cField {
	t.Helper()
	text := regexp.MustCompile(`(?s)/\*.*?\*/`).ReplaceAllString(headerText(t), "")
	structs := map[string][]cField{}
	for _, match := range regexp.MustCompile(`(?s)typedef struct (\w+) \{(.*?)\} (\w+);`).FindAllStringSubmatch(text, -1) {
		if match[1] != match[3] {
			t.Fatalf("struct %s has the typedef name %s", match[1], match[3])
		}
		var fields []cField
		for _, line := range strings.Split(match[2], ";") {
			words := strings.Fields(strings.ReplaceAll(line, "*", " * "))
			if len(words) == 0 {
				continue
			}
			fields = append(fields, cField{name: words[len(words)-1], cType: strings.Join(words[:len(words)-1], " ")})
		}
		structs[match[1]] = fields
	}
	return structs
}

// cLayout is the size, alignment and Go kind of a C field type, on the
// 64-bit systems that the package supports.
func cLayout(t *testing.T, cType string) (size, align uintptr, kind reflect.Kind) {
	t.Helper()
	word := unsafe.Sizeof(uintptr(0))
	switch {
	case strings.HasSuffix(cType, "*"):
		return word, word, reflect.UnsafePointer
	case cType == "size_t":
		return word, word, reflect.Uintptr
	case cType == "uint64_t":
		return 8, unsafe.Alignof(uint64(0)), reflect.Uint64
	case cType == "double":
		return 8, unsafe.Alignof(float64(0)), reflect.Float64
	case cType == "int32_t":
		return 4, 4, reflect.Int32
	case cType == "uint8_t":
		return 1, 1, reflect.Uint8
	case cType == "rustleaks_bytes":
		return 2 * word, word, reflect.Struct
	}
	t.Fatalf("unknown C field type %q", cType)
	return 0, 0, reflect.Invalid
}

// goName is a C or Go field name in one spelling: lower case without
// underscores, so deadline_ns and deadlineNS are both deadlinens.
func goName(name string) string {
	return strings.ToLower(strings.ReplaceAll(name, "_", ""))
}

func TestABIStructsMatchTheHeader(t *testing.T) {
	mirrors := map[string]reflect.Type{
		"rustleaks_bytes":        reflect.TypeFor[nativeBytes](),
		"rustleaks_scan_args":    reflect.TypeFor[scanArgs](),
		"rustleaks_rule_view":    reflect.TypeFor[ruleView](),
		"rustleaks_finding_view": reflect.TypeFor[findingView](),
		"rustleaks_status_view":  reflect.TypeFor[statusView](),
	}
	structs := headerStructs(t)
	if len(structs) != len(mirrors) {
		t.Errorf("the header has %d structs and abi.go %d", len(structs), len(mirrors))
	}
	for name, fields := range structs {
		mirror, ok := mirrors[name]
		if !ok {
			t.Errorf("struct %s has no Go type", name)
			continue
		}
		if mirror.NumField() != len(fields) {
			t.Errorf("%s has %d fields and %s %d", name, len(fields), mirror.Name(), mirror.NumField())
			continue
		}
		var offset, align uintptr = 0, 1
		for i, field := range fields {
			size, fieldAlign, kind := cLayout(t, strings.TrimPrefix(field.cType, "const "))
			offset = (offset + fieldAlign - 1) / fieldAlign * fieldAlign
			align = max(align, fieldAlign)
			got := mirror.Field(i)
			switch {
			case goName(got.Name) != goName(field.name):
				t.Errorf("%s field %d is %s in C and %s in Go", name, i, field.name, got.Name)
			case got.Type.Kind() != kind || got.Type.Size() != size,
				kind == reflect.Struct && got.Type != mirrors["rustleaks_bytes"]:
				t.Errorf("%s.%s is %s in C and %s in Go", name, field.name, field.cType, got.Type)
			case got.Offset != offset:
				t.Errorf("%s.%s is at %d in C and %d in Go", name, field.name, offset, got.Offset)
			}
			offset += size
		}
		if size := (offset + align - 1) / align * align; mirror.Size() != size {
			t.Errorf("%s is %d bytes in C and %d in Go", name, size, mirror.Size())
		}
	}
}
