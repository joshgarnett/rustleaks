package rustleaks

import (
	"os"
	"regexp"
	"slices"
	"strconv"
	"testing"
)

// This test compares the constants of abi.go, and the kind values that the
// package passes to the library or casts from it, with rustleaks.h. It
// reads the header as text, so it runs on every system, Windows too, where
// the package builds without cgo. It also finds a define that the package
// does not know.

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
