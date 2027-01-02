//go:build cgo && !windows

package rustleaks

/*
#include "rustleaks.h"
*/
import "C"

import "unsafe"

// On Linux and macOS cgo links the Rust static library into the program, so
// there is nothing to load.
func loadNativeLibrary() error { return nil }

// libraryPathUsed reports whether SetLibraryPath and RUSTLEAKS_LIBRARY_PATH
// choose the library on this system.
const libraryPathUsed = false

// abi.go must match the C compiler's view of rustleaks.h: every struct
// size, the offset and size of every field, and every constant. Each line
// below declares an array whose length is the Go value minus the C value,
// so it compiles only when that length is 0: a negative length does not
// compile, and a positive one does not fit [0]struct{}. A field size check
// catches a wrong field type that alignment padding hides, such as a last
// field that grew from one byte to four. abiFieldTypes below checks the
// field types themselves. TestABIStructFieldsHaveChecks fails when a Go
// field, such as one added in tail padding, has no offset, size or type
// check.
var (
	_ [0]struct{} = [unsafe.Sizeof(nativeBytes{}) - unsafe.Sizeof(C.rustleaks_bytes{})]struct{}{}
	_ [0]struct{} = [unsafe.Offsetof(nativeBytes{}.ptr) - unsafe.Offsetof(C.rustleaks_bytes{}.ptr)]struct{}{}
	_ [0]struct{} = [unsafe.Sizeof(nativeBytes{}.ptr) - unsafe.Sizeof(C.rustleaks_bytes{}.ptr)]struct{}{}
	_ [0]struct{} = [unsafe.Offsetof(nativeBytes{}.len) - unsafe.Offsetof(C.rustleaks_bytes{}.len)]struct{}{}
	_ [0]struct{} = [unsafe.Sizeof(nativeBytes{}.len) - unsafe.Sizeof(C.rustleaks_bytes{}.len)]struct{}{}

	_ [0]struct{} = [unsafe.Sizeof(scanArgs{}) - unsafe.Sizeof(C.rustleaks_scan_args{})]struct{}{}
	_ [0]struct{} = [unsafe.Offsetof(scanArgs{}.path) - unsafe.Offsetof(C.rustleaks_scan_args{}.path)]struct{}{}
	_ [0]struct{} = [unsafe.Sizeof(scanArgs{}.path) - unsafe.Sizeof(C.rustleaks_scan_args{}.path)]struct{}{}
	_ [0]struct{} = [unsafe.Offsetof(scanArgs{}.pathLen) - unsafe.Offsetof(C.rustleaks_scan_args{}.path_len)]struct{}{}
	_ [0]struct{} = [unsafe.Sizeof(scanArgs{}.pathLen) - unsafe.Sizeof(C.rustleaks_scan_args{}.path_len)]struct{}{}
	_ [0]struct{} = [unsafe.Offsetof(scanArgs{}.overrides) - unsafe.Offsetof(C.rustleaks_scan_args{}.overrides)]struct{}{}
	_ [0]struct{} = [unsafe.Sizeof(scanArgs{}.overrides) - unsafe.Sizeof(C.rustleaks_scan_args{}.overrides)]struct{}{}
	_ [0]struct{} = [unsafe.Offsetof(scanArgs{}.decodeDepth) - unsafe.Offsetof(C.rustleaks_scan_args{}.decode_depth)]struct{}{}
	_ [0]struct{} = [unsafe.Sizeof(scanArgs{}.decodeDepth) - unsafe.Sizeof(C.rustleaks_scan_args{}.decode_depth)]struct{}{}
	_ [0]struct{} = [unsafe.Offsetof(scanArgs{}.base64Mode) - unsafe.Offsetof(C.rustleaks_scan_args{}.base64_mode)]struct{}{}
	_ [0]struct{} = [unsafe.Sizeof(scanArgs{}.base64Mode) - unsafe.Sizeof(C.rustleaks_scan_args{}.base64_mode)]struct{}{}
	_ [0]struct{} = [unsafe.Offsetof(scanArgs{}.redactionPercent) - unsafe.Offsetof(C.rustleaks_scan_args{}.redaction_percent)]struct{}{}
	_ [0]struct{} = [unsafe.Sizeof(scanArgs{}.redactionPercent) - unsafe.Sizeof(C.rustleaks_scan_args{}.redaction_percent)]struct{}{}
	_ [0]struct{} = [unsafe.Offsetof(scanArgs{}.maxDecodedBytes) - unsafe.Offsetof(C.rustleaks_scan_args{}.max_decoded_bytes)]struct{}{}
	_ [0]struct{} = [unsafe.Sizeof(scanArgs{}.maxDecodedBytes) - unsafe.Sizeof(C.rustleaks_scan_args{}.max_decoded_bytes)]struct{}{}
	_ [0]struct{} = [unsafe.Offsetof(scanArgs{}.maxWorkUnits) - unsafe.Offsetof(C.rustleaks_scan_args{}.max_work_units)]struct{}{}
	_ [0]struct{} = [unsafe.Sizeof(scanArgs{}.maxWorkUnits) - unsafe.Sizeof(C.rustleaks_scan_args{}.max_work_units)]struct{}{}
	_ [0]struct{} = [unsafe.Offsetof(scanArgs{}.maxFindingRecords) - unsafe.Offsetof(C.rustleaks_scan_args{}.max_finding_records)]struct{}{}
	_ [0]struct{} = [unsafe.Sizeof(scanArgs{}.maxFindingRecords) - unsafe.Sizeof(C.rustleaks_scan_args{}.max_finding_records)]struct{}{}
	_ [0]struct{} = [unsafe.Offsetof(scanArgs{}.maxFindingPayloadBytes) - unsafe.Offsetof(C.rustleaks_scan_args{}.max_finding_payload_bytes)]struct{}{}
	_ [0]struct{} = [unsafe.Sizeof(scanArgs{}.maxFindingPayloadBytes) - unsafe.Sizeof(C.rustleaks_scan_args{}.max_finding_payload_bytes)]struct{}{}
	_ [0]struct{} = [unsafe.Offsetof(scanArgs{}.maxCollectedSpans) - unsafe.Offsetof(C.rustleaks_scan_args{}.max_collected_spans)]struct{}{}
	_ [0]struct{} = [unsafe.Sizeof(scanArgs{}.maxCollectedSpans) - unsafe.Sizeof(C.rustleaks_scan_args{}.max_collected_spans)]struct{}{}
	_ [0]struct{} = [unsafe.Offsetof(scanArgs{}.maxNormalizationBytes) - unsafe.Offsetof(C.rustleaks_scan_args{}.max_normalization_bytes)]struct{}{}
	_ [0]struct{} = [unsafe.Sizeof(scanArgs{}.maxNormalizationBytes) - unsafe.Sizeof(C.rustleaks_scan_args{}.max_normalization_bytes)]struct{}{}
	_ [0]struct{} = [unsafe.Offsetof(scanArgs{}.deadlineNS) - unsafe.Offsetof(C.rustleaks_scan_args{}.deadline_ns)]struct{}{}
	_ [0]struct{} = [unsafe.Sizeof(scanArgs{}.deadlineNS) - unsafe.Sizeof(C.rustleaks_scan_args{}.deadline_ns)]struct{}{}
	_ [0]struct{} = [unsafe.Offsetof(scanArgs{}.allowComments) - unsafe.Offsetof(C.rustleaks_scan_args{}.allow_comments)]struct{}{}
	_ [0]struct{} = [unsafe.Sizeof(scanArgs{}.allowComments) - unsafe.Sizeof(C.rustleaks_scan_args{}.allow_comments)]struct{}{}

	_ [0]struct{} = [unsafe.Sizeof(ruleView{}) - unsafe.Sizeof(C.rustleaks_rule_view{})]struct{}{}
	_ [0]struct{} = [unsafe.Offsetof(ruleView{}.id) - unsafe.Offsetof(C.rustleaks_rule_view{}.id)]struct{}{}
	_ [0]struct{} = [unsafe.Sizeof(ruleView{}.id) - unsafe.Sizeof(C.rustleaks_rule_view{}.id)]struct{}{}
	_ [0]struct{} = [unsafe.Offsetof(ruleView{}.description) - unsafe.Offsetof(C.rustleaks_rule_view{}.description)]struct{}{}
	_ [0]struct{} = [unsafe.Sizeof(ruleView{}.description) - unsafe.Sizeof(C.rustleaks_rule_view{}.description)]struct{}{}
	_ [0]struct{} = [unsafe.Offsetof(ruleView{}.tags) - unsafe.Offsetof(C.rustleaks_rule_view{}.tags)]struct{}{}
	_ [0]struct{} = [unsafe.Sizeof(ruleView{}.tags) - unsafe.Sizeof(C.rustleaks_rule_view{}.tags)]struct{}{}
	_ [0]struct{} = [unsafe.Offsetof(ruleView{}.tagCount) - unsafe.Offsetof(C.rustleaks_rule_view{}.tag_count)]struct{}{}
	_ [0]struct{} = [unsafe.Sizeof(ruleView{}.tagCount) - unsafe.Sizeof(C.rustleaks_rule_view{}.tag_count)]struct{}{}
	_ [0]struct{} = [unsafe.Offsetof(ruleView{}.keywords) - unsafe.Offsetof(C.rustleaks_rule_view{}.keywords)]struct{}{}
	_ [0]struct{} = [unsafe.Sizeof(ruleView{}.keywords) - unsafe.Sizeof(C.rustleaks_rule_view{}.keywords)]struct{}{}
	_ [0]struct{} = [unsafe.Offsetof(ruleView{}.keywordCount) - unsafe.Offsetof(C.rustleaks_rule_view{}.keyword_count)]struct{}{}
	_ [0]struct{} = [unsafe.Sizeof(ruleView{}.keywordCount) - unsafe.Sizeof(C.rustleaks_rule_view{}.keyword_count)]struct{}{}

	_ [0]struct{} = [unsafe.Sizeof(findingView{}) - unsafe.Sizeof(C.rustleaks_finding_view{})]struct{}{}
	_ [0]struct{} = [unsafe.Offsetof(findingView{}.ruleID) - unsafe.Offsetof(C.rustleaks_finding_view{}.rule_id)]struct{}{}
	_ [0]struct{} = [unsafe.Sizeof(findingView{}.ruleID) - unsafe.Sizeof(C.rustleaks_finding_view{}.rule_id)]struct{}{}
	_ [0]struct{} = [unsafe.Offsetof(findingView{}.description) - unsafe.Offsetof(C.rustleaks_finding_view{}.description)]struct{}{}
	_ [0]struct{} = [unsafe.Sizeof(findingView{}.description) - unsafe.Sizeof(C.rustleaks_finding_view{}.description)]struct{}{}
	_ [0]struct{} = [unsafe.Offsetof(findingView{}.tags) - unsafe.Offsetof(C.rustleaks_finding_view{}.tags)]struct{}{}
	_ [0]struct{} = [unsafe.Sizeof(findingView{}.tags) - unsafe.Sizeof(C.rustleaks_finding_view{}.tags)]struct{}{}
	_ [0]struct{} = [unsafe.Offsetof(findingView{}.tagCount) - unsafe.Offsetof(C.rustleaks_finding_view{}.tag_count)]struct{}{}
	_ [0]struct{} = [unsafe.Sizeof(findingView{}.tagCount) - unsafe.Sizeof(C.rustleaks_finding_view{}.tag_count)]struct{}{}
	_ [0]struct{} = [unsafe.Offsetof(findingView{}.secret) - unsafe.Offsetof(C.rustleaks_finding_view{}.secret)]struct{}{}
	_ [0]struct{} = [unsafe.Sizeof(findingView{}.secret) - unsafe.Sizeof(C.rustleaks_finding_view{}.secret)]struct{}{}
	_ [0]struct{} = [unsafe.Offsetof(findingView{}.matchText) - unsafe.Offsetof(C.rustleaks_finding_view{}.match_text)]struct{}{}
	_ [0]struct{} = [unsafe.Sizeof(findingView{}.matchText) - unsafe.Sizeof(C.rustleaks_finding_view{}.match_text)]struct{}{}
	_ [0]struct{} = [unsafe.Offsetof(findingView{}.line) - unsafe.Offsetof(C.rustleaks_finding_view{}.line)]struct{}{}
	_ [0]struct{} = [unsafe.Sizeof(findingView{}.line) - unsafe.Sizeof(C.rustleaks_finding_view{}.line)]struct{}{}
	_ [0]struct{} = [unsafe.Offsetof(findingView{}.path) - unsafe.Offsetof(C.rustleaks_finding_view{}.path)]struct{}{}
	_ [0]struct{} = [unsafe.Sizeof(findingView{}.path) - unsafe.Sizeof(C.rustleaks_finding_view{}.path)]struct{}{}
	_ [0]struct{} = [unsafe.Offsetof(findingView{}.fingerprint) - unsafe.Offsetof(C.rustleaks_finding_view{}.fingerprint)]struct{}{}
	_ [0]struct{} = [unsafe.Sizeof(findingView{}.fingerprint) - unsafe.Sizeof(C.rustleaks_finding_view{}.fingerprint)]struct{}{}
	_ [0]struct{} = [unsafe.Offsetof(findingView{}.startLine) - unsafe.Offsetof(C.rustleaks_finding_view{}.start_line)]struct{}{}
	_ [0]struct{} = [unsafe.Sizeof(findingView{}.startLine) - unsafe.Sizeof(C.rustleaks_finding_view{}.start_line)]struct{}{}
	_ [0]struct{} = [unsafe.Offsetof(findingView{}.endLine) - unsafe.Offsetof(C.rustleaks_finding_view{}.end_line)]struct{}{}
	_ [0]struct{} = [unsafe.Sizeof(findingView{}.endLine) - unsafe.Sizeof(C.rustleaks_finding_view{}.end_line)]struct{}{}
	_ [0]struct{} = [unsafe.Offsetof(findingView{}.startColumn) - unsafe.Offsetof(C.rustleaks_finding_view{}.start_column)]struct{}{}
	_ [0]struct{} = [unsafe.Sizeof(findingView{}.startColumn) - unsafe.Sizeof(C.rustleaks_finding_view{}.start_column)]struct{}{}
	_ [0]struct{} = [unsafe.Offsetof(findingView{}.endColumn) - unsafe.Offsetof(C.rustleaks_finding_view{}.end_column)]struct{}{}
	_ [0]struct{} = [unsafe.Sizeof(findingView{}.endColumn) - unsafe.Sizeof(C.rustleaks_finding_view{}.end_column)]struct{}{}
	_ [0]struct{} = [unsafe.Offsetof(findingView{}.lastLine) - unsafe.Offsetof(C.rustleaks_finding_view{}.last_line)]struct{}{}
	_ [0]struct{} = [unsafe.Sizeof(findingView{}.lastLine) - unsafe.Sizeof(C.rustleaks_finding_view{}.last_line)]struct{}{}
	_ [0]struct{} = [unsafe.Offsetof(findingView{}.lastColumn) - unsafe.Offsetof(C.rustleaks_finding_view{}.last_column)]struct{}{}
	_ [0]struct{} = [unsafe.Sizeof(findingView{}.lastColumn) - unsafe.Sizeof(C.rustleaks_finding_view{}.last_column)]struct{}{}
	_ [0]struct{} = [unsafe.Offsetof(findingView{}.secretStart) - unsafe.Offsetof(C.rustleaks_finding_view{}.secret_start)]struct{}{}
	_ [0]struct{} = [unsafe.Sizeof(findingView{}.secretStart) - unsafe.Sizeof(C.rustleaks_finding_view{}.secret_start)]struct{}{}
	_ [0]struct{} = [unsafe.Offsetof(findingView{}.secretEnd) - unsafe.Offsetof(C.rustleaks_finding_view{}.secret_end)]struct{}{}
	_ [0]struct{} = [unsafe.Sizeof(findingView{}.secretEnd) - unsafe.Sizeof(C.rustleaks_finding_view{}.secret_end)]struct{}{}
	_ [0]struct{} = [unsafe.Offsetof(findingView{}.matchStart) - unsafe.Offsetof(C.rustleaks_finding_view{}.match_start)]struct{}{}
	_ [0]struct{} = [unsafe.Sizeof(findingView{}.matchStart) - unsafe.Sizeof(C.rustleaks_finding_view{}.match_start)]struct{}{}
	_ [0]struct{} = [unsafe.Offsetof(findingView{}.matchEnd) - unsafe.Offsetof(C.rustleaks_finding_view{}.match_end)]struct{}{}
	_ [0]struct{} = [unsafe.Sizeof(findingView{}.matchEnd) - unsafe.Sizeof(C.rustleaks_finding_view{}.match_end)]struct{}{}
	_ [0]struct{} = [unsafe.Offsetof(findingView{}.entropy) - unsafe.Offsetof(C.rustleaks_finding_view{}.entropy)]struct{}{}
	_ [0]struct{} = [unsafe.Sizeof(findingView{}.entropy) - unsafe.Sizeof(C.rustleaks_finding_view{}.entropy)]struct{}{}
	_ [0]struct{} = [unsafe.Offsetof(findingView{}.requiredCount) - unsafe.Offsetof(C.rustleaks_finding_view{}.required_count)]struct{}{}
	_ [0]struct{} = [unsafe.Sizeof(findingView{}.requiredCount) - unsafe.Sizeof(C.rustleaks_finding_view{}.required_count)]struct{}{}
	_ [0]struct{} = [unsafe.Offsetof(findingView{}.secretRangeExact) - unsafe.Offsetof(C.rustleaks_finding_view{}.secret_range_exact)]struct{}{}
	_ [0]struct{} = [unsafe.Sizeof(findingView{}.secretRangeExact) - unsafe.Sizeof(C.rustleaks_finding_view{}.secret_range_exact)]struct{}{}
	_ [0]struct{} = [unsafe.Offsetof(findingView{}.matchRangeExact) - unsafe.Offsetof(C.rustleaks_finding_view{}.match_range_exact)]struct{}{}
	_ [0]struct{} = [unsafe.Sizeof(findingView{}.matchRangeExact) - unsafe.Sizeof(C.rustleaks_finding_view{}.match_range_exact)]struct{}{}

	_ [0]struct{} = [unsafe.Sizeof(requiredView{}) - unsafe.Sizeof(C.rustleaks_required_view{})]struct{}{}
	_ [0]struct{} = [unsafe.Offsetof(requiredView{}.ruleID) - unsafe.Offsetof(C.rustleaks_required_view{}.rule_id)]struct{}{}
	_ [0]struct{} = [unsafe.Sizeof(requiredView{}.ruleID) - unsafe.Sizeof(C.rustleaks_required_view{}.rule_id)]struct{}{}
	_ [0]struct{} = [unsafe.Offsetof(requiredView{}.secret) - unsafe.Offsetof(C.rustleaks_required_view{}.secret)]struct{}{}
	_ [0]struct{} = [unsafe.Sizeof(requiredView{}.secret) - unsafe.Sizeof(C.rustleaks_required_view{}.secret)]struct{}{}
	_ [0]struct{} = [unsafe.Offsetof(requiredView{}.matchText) - unsafe.Offsetof(C.rustleaks_required_view{}.match_text)]struct{}{}
	_ [0]struct{} = [unsafe.Sizeof(requiredView{}.matchText) - unsafe.Sizeof(C.rustleaks_required_view{}.match_text)]struct{}{}
	_ [0]struct{} = [unsafe.Offsetof(requiredView{}.line) - unsafe.Offsetof(C.rustleaks_required_view{}.line)]struct{}{}
	_ [0]struct{} = [unsafe.Sizeof(requiredView{}.line) - unsafe.Sizeof(C.rustleaks_required_view{}.line)]struct{}{}
	_ [0]struct{} = [unsafe.Offsetof(requiredView{}.startLine) - unsafe.Offsetof(C.rustleaks_required_view{}.start_line)]struct{}{}
	_ [0]struct{} = [unsafe.Sizeof(requiredView{}.startLine) - unsafe.Sizeof(C.rustleaks_required_view{}.start_line)]struct{}{}
	_ [0]struct{} = [unsafe.Offsetof(requiredView{}.endLine) - unsafe.Offsetof(C.rustleaks_required_view{}.end_line)]struct{}{}
	_ [0]struct{} = [unsafe.Sizeof(requiredView{}.endLine) - unsafe.Sizeof(C.rustleaks_required_view{}.end_line)]struct{}{}
	_ [0]struct{} = [unsafe.Offsetof(requiredView{}.startColumn) - unsafe.Offsetof(C.rustleaks_required_view{}.start_column)]struct{}{}
	_ [0]struct{} = [unsafe.Sizeof(requiredView{}.startColumn) - unsafe.Sizeof(C.rustleaks_required_view{}.start_column)]struct{}{}
	_ [0]struct{} = [unsafe.Offsetof(requiredView{}.endColumn) - unsafe.Offsetof(C.rustleaks_required_view{}.end_column)]struct{}{}
	_ [0]struct{} = [unsafe.Sizeof(requiredView{}.endColumn) - unsafe.Sizeof(C.rustleaks_required_view{}.end_column)]struct{}{}
	_ [0]struct{} = [unsafe.Offsetof(requiredView{}.lastLine) - unsafe.Offsetof(C.rustleaks_required_view{}.last_line)]struct{}{}
	_ [0]struct{} = [unsafe.Sizeof(requiredView{}.lastLine) - unsafe.Sizeof(C.rustleaks_required_view{}.last_line)]struct{}{}
	_ [0]struct{} = [unsafe.Offsetof(requiredView{}.lastColumn) - unsafe.Offsetof(C.rustleaks_required_view{}.last_column)]struct{}{}
	_ [0]struct{} = [unsafe.Sizeof(requiredView{}.lastColumn) - unsafe.Sizeof(C.rustleaks_required_view{}.last_column)]struct{}{}
	_ [0]struct{} = [unsafe.Offsetof(requiredView{}.secretStart) - unsafe.Offsetof(C.rustleaks_required_view{}.secret_start)]struct{}{}
	_ [0]struct{} = [unsafe.Sizeof(requiredView{}.secretStart) - unsafe.Sizeof(C.rustleaks_required_view{}.secret_start)]struct{}{}
	_ [0]struct{} = [unsafe.Offsetof(requiredView{}.secretEnd) - unsafe.Offsetof(C.rustleaks_required_view{}.secret_end)]struct{}{}
	_ [0]struct{} = [unsafe.Sizeof(requiredView{}.secretEnd) - unsafe.Sizeof(C.rustleaks_required_view{}.secret_end)]struct{}{}
	_ [0]struct{} = [unsafe.Offsetof(requiredView{}.matchStart) - unsafe.Offsetof(C.rustleaks_required_view{}.match_start)]struct{}{}
	_ [0]struct{} = [unsafe.Sizeof(requiredView{}.matchStart) - unsafe.Sizeof(C.rustleaks_required_view{}.match_start)]struct{}{}
	_ [0]struct{} = [unsafe.Offsetof(requiredView{}.matchEnd) - unsafe.Offsetof(C.rustleaks_required_view{}.match_end)]struct{}{}
	_ [0]struct{} = [unsafe.Sizeof(requiredView{}.matchEnd) - unsafe.Sizeof(C.rustleaks_required_view{}.match_end)]struct{}{}
	_ [0]struct{} = [unsafe.Offsetof(requiredView{}.secretRangeExact) - unsafe.Offsetof(C.rustleaks_required_view{}.secret_range_exact)]struct{}{}
	_ [0]struct{} = [unsafe.Sizeof(requiredView{}.secretRangeExact) - unsafe.Sizeof(C.rustleaks_required_view{}.secret_range_exact)]struct{}{}
	_ [0]struct{} = [unsafe.Offsetof(requiredView{}.matchRangeExact) - unsafe.Offsetof(C.rustleaks_required_view{}.match_range_exact)]struct{}{}
	_ [0]struct{} = [unsafe.Sizeof(requiredView{}.matchRangeExact) - unsafe.Sizeof(C.rustleaks_required_view{}.match_range_exact)]struct{}{}

	_ [0]struct{} = [unsafe.Sizeof(statusView{}) - unsafe.Sizeof(C.rustleaks_status_view{})]struct{}{}
	_ [0]struct{} = [unsafe.Offsetof(statusView{}.termination) - unsafe.Offsetof(C.rustleaks_status_view{}.termination)]struct{}{}
	_ [0]struct{} = [unsafe.Sizeof(statusView{}.termination) - unsafe.Sizeof(C.rustleaks_status_view{}.termination)]struct{}{}
	_ [0]struct{} = [unsafe.Offsetof(statusView{}.budget) - unsafe.Offsetof(C.rustleaks_status_view{}.budget)]struct{}{}
	_ [0]struct{} = [unsafe.Sizeof(statusView{}.budget) - unsafe.Sizeof(C.rustleaks_status_view{}.budget)]struct{}{}
	_ [0]struct{} = [unsafe.Offsetof(statusView{}.limit) - unsafe.Offsetof(C.rustleaks_status_view{}.limit)]struct{}{}
	_ [0]struct{} = [unsafe.Sizeof(statusView{}.limit) - unsafe.Sizeof(C.rustleaks_status_view{}.limit)]struct{}{}
	_ [0]struct{} = [unsafe.Offsetof(statusView{}.consumed) - unsafe.Offsetof(C.rustleaks_status_view{}.consumed)]struct{}{}
	_ [0]struct{} = [unsafe.Sizeof(statusView{}.consumed) - unsafe.Sizeof(C.rustleaks_status_view{}.consumed)]struct{}{}
	_ [0]struct{} = [unsafe.Offsetof(statusView{}.requested) - unsafe.Offsetof(C.rustleaks_status_view{}.requested)]struct{}{}
	_ [0]struct{} = [unsafe.Sizeof(statusView{}.requested) - unsafe.Sizeof(C.rustleaks_status_view{}.requested)]struct{}{}
	_ [0]struct{} = [unsafe.Offsetof(statusView{}.decodedBytes) - unsafe.Offsetof(C.rustleaks_status_view{}.decoded_bytes)]struct{}{}
	_ [0]struct{} = [unsafe.Sizeof(statusView{}.decodedBytes) - unsafe.Sizeof(C.rustleaks_status_view{}.decoded_bytes)]struct{}{}
	_ [0]struct{} = [unsafe.Offsetof(statusView{}.workUnits) - unsafe.Offsetof(C.rustleaks_status_view{}.work_units)]struct{}{}
	_ [0]struct{} = [unsafe.Sizeof(statusView{}.workUnits) - unsafe.Sizeof(C.rustleaks_status_view{}.work_units)]struct{}{}
	_ [0]struct{} = [unsafe.Offsetof(statusView{}.findingRecords) - unsafe.Offsetof(C.rustleaks_status_view{}.finding_records)]struct{}{}
	_ [0]struct{} = [unsafe.Sizeof(statusView{}.findingRecords) - unsafe.Sizeof(C.rustleaks_status_view{}.finding_records)]struct{}{}
	_ [0]struct{} = [unsafe.Offsetof(statusView{}.findingPayloadBytes) - unsafe.Offsetof(C.rustleaks_status_view{}.finding_payload_bytes)]struct{}{}
	_ [0]struct{} = [unsafe.Sizeof(statusView{}.findingPayloadBytes) - unsafe.Sizeof(C.rustleaks_status_view{}.finding_payload_bytes)]struct{}{}
	_ [0]struct{} = [unsafe.Offsetof(statusView{}.collectedSpans) - unsafe.Offsetof(C.rustleaks_status_view{}.collected_spans)]struct{}{}
	_ [0]struct{} = [unsafe.Sizeof(statusView{}.collectedSpans) - unsafe.Sizeof(C.rustleaks_status_view{}.collected_spans)]struct{}{}
	_ [0]struct{} = [unsafe.Offsetof(statusView{}.normalizationBytes) - unsafe.Offsetof(C.rustleaks_status_view{}.normalization_bytes)]struct{}{}
	_ [0]struct{} = [unsafe.Sizeof(statusView{}.normalizationBytes) - unsafe.Sizeof(C.rustleaks_status_view{}.normalization_bytes)]struct{}{}

	_ [0]struct{} = [abiVersion - C.RUSTLEAKS_ABI_VERSION]struct{}{}
	_ [0]struct{} = [statusOK - C.RUSTLEAKS_OK]struct{}{}
	_ [0]struct{} = [errorInvalidArgument - C.RUSTLEAKS_ERROR_INVALID_ARGUMENT]struct{}{}
	_ [0]struct{} = [errorABIMismatch - C.RUSTLEAKS_ERROR_ABI_MISMATCH]struct{}{}
	_ [0]struct{} = [errorConfig - C.RUSTLEAKS_ERROR_CONFIG]struct{}{}
	_ [0]struct{} = [errorRuleSelection - C.RUSTLEAKS_ERROR_RULE_SELECTION]struct{}{}
	_ [0]struct{} = [errorEngine - C.RUSTLEAKS_ERROR_ENGINE]struct{}{}
	_ [0]struct{} = [errorInputTooLarge - C.RUSTLEAKS_ERROR_INPUT_TOO_LARGE]struct{}{}
	_ [0]struct{} = [errorClosed - C.RUSTLEAKS_ERROR_CLOSED]struct{}{}
	_ [0]struct{} = [errorPanic - C.RUSTLEAKS_ERROR_PANIC]struct{}{}
	_ [0]struct{} = [Unlimited - C.RUSTLEAKS_UNLIMITED]struct{}{}
	_ [0]struct{} = [optionDecodeDepth - C.RUSTLEAKS_OPTION_DECODE_DEPTH]struct{}{}
	_ [0]struct{} = [optionBase64Mode - C.RUSTLEAKS_OPTION_BASE64_MODE]struct{}{}
	_ [0]struct{} = [optionRedactionPercent - C.RUSTLEAKS_OPTION_REDACTION_PERCENT]struct{}{}
	_ [0]struct{} = [optionMaxInputBytes - C.RUSTLEAKS_OPTION_MAX_INPUT_BYTES]struct{}{}
	_ [0]struct{} = [optionMaxDecodedBytes - C.RUSTLEAKS_OPTION_MAX_DECODED_BYTES]struct{}{}
	_ [0]struct{} = [optionMaxWorkUnits - C.RUSTLEAKS_OPTION_MAX_WORK_UNITS]struct{}{}
	_ [0]struct{} = [optionMaxFindingRecords - C.RUSTLEAKS_OPTION_MAX_FINDING_RECORDS]struct{}{}
	_ [0]struct{} = [optionMaxFindingPayloadBytes - C.RUSTLEAKS_OPTION_MAX_FINDING_PAYLOAD_BYTES]struct{}{}
	_ [0]struct{} = [optionMaxCollectedSpans - C.RUSTLEAKS_OPTION_MAX_COLLECTED_SPANS]struct{}{}
	_ [0]struct{} = [optionMaxNormalizationBytes - C.RUSTLEAKS_OPTION_MAX_NORMALIZATION_BYTES]struct{}{}
	_ [0]struct{} = [optionWorkers - C.RUSTLEAKS_OPTION_WORKERS]struct{}{}
	_ [0]struct{} = [maxWorkers - C.RUSTLEAKS_MAX_WORKERS]struct{}{}
	_ [0]struct{} = [maxPathBytes - C.RUSTLEAKS_MAX_PATH_BYTES]struct{}{}
	_ [0]struct{} = [optionAllowComments - C.RUSTLEAKS_OPTION_ALLOW_COMMENTS]struct{}{}
	_ [0]struct{} = [Base64Compatible - C.RUSTLEAKS_BASE64_COMPATIBLE]struct{}{}
	_ [0]struct{} = [Base64Extended - C.RUSTLEAKS_BASE64_EXTENDED]struct{}{}
	_ [0]struct{} = [scanSetDecodeDepth - C.RUSTLEAKS_SCAN_SET_DECODE_DEPTH]struct{}{}
	_ [0]struct{} = [scanSetBase64Mode - C.RUSTLEAKS_SCAN_SET_BASE64_MODE]struct{}{}
	_ [0]struct{} = [scanSetRedactionPercent - C.RUSTLEAKS_SCAN_SET_REDACTION_PERCENT]struct{}{}
	_ [0]struct{} = [scanSetAllowComments - C.RUSTLEAKS_SCAN_SET_ALLOW_COMMENTS]struct{}{}
	_ [0]struct{} = [scanSetMaxDecodedBytes - C.RUSTLEAKS_SCAN_SET_MAX_DECODED_BYTES]struct{}{}
	_ [0]struct{} = [scanSetMaxWorkUnits - C.RUSTLEAKS_SCAN_SET_MAX_WORK_UNITS]struct{}{}
	_ [0]struct{} = [scanSetMaxFindingRecords - C.RUSTLEAKS_SCAN_SET_MAX_FINDING_RECORDS]struct{}{}
	_ [0]struct{} = [scanSetMaxFindingPayloadBytes - C.RUSTLEAKS_SCAN_SET_MAX_FINDING_PAYLOAD_BYTES]struct{}{}
	_ [0]struct{} = [scanSetMaxCollectedSpans - C.RUSTLEAKS_SCAN_SET_MAX_COLLECTED_SPANS]struct{}{}
	_ [0]struct{} = [scanSetMaxNormalizationBytes - C.RUSTLEAKS_SCAN_SET_MAX_NORMALIZATION_BYTES]struct{}{}
	_ [0]struct{} = [scanSetDeadline - C.RUSTLEAKS_SCAN_SET_DEADLINE]struct{}{}
	_ [0]struct{} = [(scanSetDeadline<<1 - 1) - C.RUSTLEAKS_SCAN_SET_ALL]struct{}{}
	_ [0]struct{} = [terminationComplete - C.RUSTLEAKS_TERMINATION_COMPLETE]struct{}{}
	_ [0]struct{} = [terminationCancelled - C.RUSTLEAKS_TERMINATION_CANCELLED]struct{}{}
	_ [0]struct{} = [terminationDeadline - C.RUSTLEAKS_TERMINATION_DEADLINE]struct{}{}
	_ [0]struct{} = [terminationBudget - C.RUSTLEAKS_TERMINATION_BUDGET]struct{}{}
	_ [0]struct{} = [BudgetDecodedBytes - C.RUSTLEAKS_BUDGET_DECODED_BYTES]struct{}{}
	_ [0]struct{} = [BudgetWorkUnits - C.RUSTLEAKS_BUDGET_WORK_UNITS]struct{}{}
	_ [0]struct{} = [BudgetFindingRecords - C.RUSTLEAKS_BUDGET_FINDING_RECORDS]struct{}{}
	_ [0]struct{} = [BudgetFindingPayloadBytes - C.RUSTLEAKS_BUDGET_FINDING_PAYLOAD_BYTES]struct{}{}
	_ [0]struct{} = [BudgetCollectedSpans - C.RUSTLEAKS_BUDGET_COLLECTED_SPANS]struct{}{}
	_ [0]struct{} = [BudgetNormalizationBytes - C.RUSTLEAKS_BUDGET_NORMALIZATION_BYTES]struct{}{}
)

// sameTypes compiles only when its first argument has the type CType and
// its second the type GoType.
func sameTypes[CType, GoType any](CType, GoType) {}

// abiFieldTypes is never called. Each line names the C type of a field and
// the Go type of the Go field that mirrors it, and compiles only when the
// two fields have those types. It catches a type change that keeps the
// size, such as int32_t to uint32_t or double to uint64_t, which the size
// and offset checks above miss.
func abiFieldTypes(
	cBytes *C.rustleaks_bytes, goBytes *nativeBytes,
	cArgs *C.rustleaks_scan_args, goArgs *scanArgs,
	cRule *C.rustleaks_rule_view, goRule *ruleView,
	cFinding *C.rustleaks_finding_view, goFinding *findingView,
	cRequired *C.rustleaks_required_view, goRequired *requiredView,
	cStatus *C.rustleaks_status_view, goStatus *statusView,
) {
	sameTypes[*C.uint8_t, unsafe.Pointer](cBytes.ptr, goBytes.ptr)
	sameTypes[C.size_t, uintptr](cBytes.len, goBytes.len)

	sameTypes[*C.uint8_t, unsafe.Pointer](cArgs.path, goArgs.path)
	sameTypes[C.size_t, uintptr](cArgs.path_len, goArgs.pathLen)
	sameTypes[C.uint64_t, uint64](cArgs.overrides, goArgs.overrides)
	sameTypes[C.uint64_t, uint64](cArgs.decode_depth, goArgs.decodeDepth)
	sameTypes[C.uint64_t, uint64](cArgs.base64_mode, goArgs.base64Mode)
	sameTypes[C.uint64_t, uint64](cArgs.redaction_percent, goArgs.redactionPercent)
	sameTypes[C.uint64_t, uint64](cArgs.max_decoded_bytes, goArgs.maxDecodedBytes)
	sameTypes[C.uint64_t, uint64](cArgs.max_work_units, goArgs.maxWorkUnits)
	sameTypes[C.uint64_t, uint64](cArgs.max_finding_records, goArgs.maxFindingRecords)
	sameTypes[C.uint64_t, uint64](cArgs.max_finding_payload_bytes, goArgs.maxFindingPayloadBytes)
	sameTypes[C.uint64_t, uint64](cArgs.max_collected_spans, goArgs.maxCollectedSpans)
	sameTypes[C.uint64_t, uint64](cArgs.max_normalization_bytes, goArgs.maxNormalizationBytes)
	sameTypes[C.uint64_t, uint64](cArgs.deadline_ns, goArgs.deadlineNS)
	sameTypes[C.uint8_t, uint8](cArgs.allow_comments, goArgs.allowComments)

	sameTypes[C.rustleaks_bytes, nativeBytes](cRule.id, goRule.id)
	sameTypes[C.rustleaks_bytes, nativeBytes](cRule.description, goRule.description)
	sameTypes[*C.rustleaks_bytes, unsafe.Pointer](cRule.tags, goRule.tags)
	sameTypes[C.size_t, uintptr](cRule.tag_count, goRule.tagCount)
	sameTypes[*C.rustleaks_bytes, unsafe.Pointer](cRule.keywords, goRule.keywords)
	sameTypes[C.size_t, uintptr](cRule.keyword_count, goRule.keywordCount)

	sameTypes[C.rustleaks_bytes, nativeBytes](cFinding.rule_id, goFinding.ruleID)
	sameTypes[C.rustleaks_bytes, nativeBytes](cFinding.description, goFinding.description)
	sameTypes[*C.rustleaks_bytes, unsafe.Pointer](cFinding.tags, goFinding.tags)
	sameTypes[C.size_t, uintptr](cFinding.tag_count, goFinding.tagCount)
	sameTypes[C.rustleaks_bytes, nativeBytes](cFinding.secret, goFinding.secret)
	sameTypes[C.rustleaks_bytes, nativeBytes](cFinding.match_text, goFinding.matchText)
	sameTypes[C.rustleaks_bytes, nativeBytes](cFinding.line, goFinding.line)
	sameTypes[C.rustleaks_bytes, nativeBytes](cFinding.path, goFinding.path)
	sameTypes[C.rustleaks_bytes, nativeBytes](cFinding.fingerprint, goFinding.fingerprint)
	sameTypes[C.uint64_t, uint64](cFinding.start_line, goFinding.startLine)
	sameTypes[C.uint64_t, uint64](cFinding.end_line, goFinding.endLine)
	sameTypes[C.uint64_t, uint64](cFinding.start_column, goFinding.startColumn)
	sameTypes[C.uint64_t, uint64](cFinding.end_column, goFinding.endColumn)
	sameTypes[C.uint64_t, uint64](cFinding.last_line, goFinding.lastLine)
	sameTypes[C.uint64_t, uint64](cFinding.last_column, goFinding.lastColumn)
	sameTypes[C.uint64_t, uint64](cFinding.secret_start, goFinding.secretStart)
	sameTypes[C.uint64_t, uint64](cFinding.secret_end, goFinding.secretEnd)
	sameTypes[C.uint64_t, uint64](cFinding.match_start, goFinding.matchStart)
	sameTypes[C.uint64_t, uint64](cFinding.match_end, goFinding.matchEnd)
	sameTypes[C.double, float64](cFinding.entropy, goFinding.entropy)
	sameTypes[C.size_t, uintptr](cFinding.required_count, goFinding.requiredCount)
	sameTypes[C.uint8_t, uint8](cFinding.secret_range_exact, goFinding.secretRangeExact)
	sameTypes[C.uint8_t, uint8](cFinding.match_range_exact, goFinding.matchRangeExact)

	sameTypes[C.rustleaks_bytes, nativeBytes](cRequired.rule_id, goRequired.ruleID)
	sameTypes[C.rustleaks_bytes, nativeBytes](cRequired.secret, goRequired.secret)
	sameTypes[C.rustleaks_bytes, nativeBytes](cRequired.match_text, goRequired.matchText)
	sameTypes[C.rustleaks_bytes, nativeBytes](cRequired.line, goRequired.line)
	sameTypes[C.uint64_t, uint64](cRequired.start_line, goRequired.startLine)
	sameTypes[C.uint64_t, uint64](cRequired.end_line, goRequired.endLine)
	sameTypes[C.uint64_t, uint64](cRequired.start_column, goRequired.startColumn)
	sameTypes[C.uint64_t, uint64](cRequired.end_column, goRequired.endColumn)
	sameTypes[C.uint64_t, uint64](cRequired.last_line, goRequired.lastLine)
	sameTypes[C.uint64_t, uint64](cRequired.last_column, goRequired.lastColumn)
	sameTypes[C.uint64_t, uint64](cRequired.secret_start, goRequired.secretStart)
	sameTypes[C.uint64_t, uint64](cRequired.secret_end, goRequired.secretEnd)
	sameTypes[C.uint64_t, uint64](cRequired.match_start, goRequired.matchStart)
	sameTypes[C.uint64_t, uint64](cRequired.match_end, goRequired.matchEnd)
	sameTypes[C.uint8_t, uint8](cRequired.secret_range_exact, goRequired.secretRangeExact)
	sameTypes[C.uint8_t, uint8](cRequired.match_range_exact, goRequired.matchRangeExact)

	sameTypes[C.int32_t, int32](cStatus.termination, goStatus.termination)
	sameTypes[C.int32_t, int32](cStatus.budget, goStatus.budget)
	sameTypes[C.uint64_t, uint64](cStatus.limit, goStatus.limit)
	sameTypes[C.uint64_t, uint64](cStatus.consumed, goStatus.consumed)
	sameTypes[C.uint64_t, uint64](cStatus.requested, goStatus.requested)
	sameTypes[C.uint64_t, uint64](cStatus.decoded_bytes, goStatus.decodedBytes)
	sameTypes[C.uint64_t, uint64](cStatus.work_units, goStatus.workUnits)
	sameTypes[C.uint64_t, uint64](cStatus.finding_records, goStatus.findingRecords)
	sameTypes[C.uint64_t, uint64](cStatus.finding_payload_bytes, goStatus.findingPayloadBytes)
	sameTypes[C.uint64_t, uint64](cStatus.collected_spans, goStatus.collectedSpans)
	sameTypes[C.uint64_t, uint64](cStatus.normalization_bytes, goStatus.normalizationBytes)
}

// The type checks compile with the package; nothing calls them.
var _ = abiFieldTypes

func bytePtr(p unsafe.Pointer) *C.uint8_t { return (*C.uint8_t)(p) }

func callABIVersion(out *uint32) int32 {
	return int32(C.rustleaks_abi_version((*C.uint32_t)(unsafe.Pointer(out))))
}

func callVersion(ptr *unsafe.Pointer, n *uintptr) int32 {
	return int32(C.rustleaks_version((**C.uint8_t)(unsafe.Pointer(ptr)), (*C.size_t)(unsafe.Pointer(n))))
}

func callBuiltinRulesSHA256(ptr *unsafe.Pointer, n *uintptr) int32 {
	return int32(C.rustleaks_builtin_rules_sha256((**C.uint8_t)(unsafe.Pointer(ptr)), (*C.size_t)(unsafe.Pointer(n))))
}

func callOptionsNew(abi uint32, out *unsafe.Pointer) int32 {
	return int32(C.rustleaks_options_new(C.uint32_t(abi), (**C.rustleaks_options)(unsafe.Pointer(out))))
}

func callOptionsSetConfig(options, config unsafe.Pointer, n uintptr) int32 {
	return int32(C.rustleaks_options_set_config((*C.rustleaks_options)(options), bytePtr(config), C.size_t(n)))
}

func callOptionsAddRuleID(options, id unsafe.Pointer, n uintptr) int32 {
	return int32(C.rustleaks_options_add_rule_id((*C.rustleaks_options)(options), bytePtr(id), C.size_t(n)))
}

func callOptionsAddIgnoreFile(options, ignores unsafe.Pointer, n uintptr) int32 {
	return int32(C.rustleaks_options_add_ignore_file((*C.rustleaks_options)(options), bytePtr(ignores), C.size_t(n)))
}

func callOptionsSetBaseline(options, baseline unsafe.Pointer, n uintptr) int32 {
	return int32(C.rustleaks_options_set_baseline((*C.rustleaks_options)(options), bytePtr(baseline), C.size_t(n)))
}

func callOptionsSetU64(options unsafe.Pointer, key uint32, value uint64) int32 {
	return int32(C.rustleaks_options_set_u64((*C.rustleaks_options)(options), C.uint32_t(key), C.uint64_t(value)))
}

func callOptionsSetBool(options unsafe.Pointer, key uint32, value uint8) int32 {
	return int32(C.rustleaks_options_set_bool((*C.rustleaks_options)(options), C.uint32_t(key), C.uint8_t(value)))
}

func callOptionsFree(options unsafe.Pointer) int32 {
	return int32(C.rustleaks_options_free((*C.rustleaks_options)(options)))
}

func callEngineNew(options unsafe.Pointer, out, failure *unsafe.Pointer) int32 {
	return int32(C.rustleaks_engine_new(
		(*C.rustleaks_options)(options),
		(**C.rustleaks_engine)(unsafe.Pointer(out)),
		(**C.rustleaks_error)(unsafe.Pointer(failure)),
	))
}

func callEngineFree(engine unsafe.Pointer) int32 {
	return int32(C.rustleaks_engine_free((*C.rustleaks_engine)(engine)))
}

func callEngineWorkers(engine unsafe.Pointer, out *uintptr) int32 {
	return int32(C.rustleaks_engine_workers((*C.rustleaks_engine)(engine), (*C.size_t)(unsafe.Pointer(out))))
}

func callEngineMaxInputBytes(engine unsafe.Pointer, out *uint64) int32 {
	return int32(C.rustleaks_engine_max_input_bytes((*C.rustleaks_engine)(engine), (*C.uint64_t)(unsafe.Pointer(out))))
}

func callEngineRuleCount(engine unsafe.Pointer, out *uintptr) int32 {
	return int32(C.rustleaks_engine_rule_count((*C.rustleaks_engine)(engine), (*C.size_t)(unsafe.Pointer(out))))
}

func callEngineRule(engine unsafe.Pointer, index uintptr, out *ruleView) int32 {
	return int32(C.rustleaks_engine_rule(
		(*C.rustleaks_engine)(engine),
		C.size_t(index),
		(*C.rustleaks_rule_view)(unsafe.Pointer(out)),
	))
}

func callCancelNew(out *unsafe.Pointer) int32 {
	return int32(C.rustleaks_cancel_new((**C.rustleaks_cancel)(unsafe.Pointer(out))))
}

func callCancelSet(cancel unsafe.Pointer) int32 {
	return int32(C.rustleaks_cancel_set((*C.rustleaks_cancel)(cancel)))
}

func callCancelFree(cancel unsafe.Pointer) int32 {
	return int32(C.rustleaks_cancel_free((*C.rustleaks_cancel)(cancel)))
}

// callScan passes Go memory to C: the input bytes and args, whose path the
// caller has pinned. The library copies both before it returns.
func callScan(engine, input unsafe.Pointer, n uintptr, args *scanArgs, cancel unsafe.Pointer, out, failure *unsafe.Pointer) int32 {
	return int32(C.rustleaks_scan(
		(*C.rustleaks_engine)(engine),
		bytePtr(input),
		C.size_t(n),
		(*C.rustleaks_scan_args)(unsafe.Pointer(args)),
		(*C.rustleaks_cancel)(cancel),
		(**C.rustleaks_result)(unsafe.Pointer(out)),
		(**C.rustleaks_error)(unsafe.Pointer(failure)),
	))
}

func callResultStatus(result unsafe.Pointer, out *statusView) int32 {
	return int32(C.rustleaks_result_status((*C.rustleaks_result)(result), (*C.rustleaks_status_view)(unsafe.Pointer(out))))
}

func callResultCount(result unsafe.Pointer, out *uintptr) int32 {
	return int32(C.rustleaks_result_count((*C.rustleaks_result)(result), (*C.size_t)(unsafe.Pointer(out))))
}

func callResultFinding(result unsafe.Pointer, index uintptr, out *findingView) int32 {
	return int32(C.rustleaks_result_finding(
		(*C.rustleaks_result)(result),
		C.size_t(index),
		(*C.rustleaks_finding_view)(unsafe.Pointer(out)),
	))
}

func callResultRequired(result unsafe.Pointer, finding, index uintptr, out *requiredView) int32 {
	return int32(C.rustleaks_result_required(
		(*C.rustleaks_result)(result),
		C.size_t(finding),
		C.size_t(index),
		(*C.rustleaks_required_view)(unsafe.Pointer(out)),
	))
}

func callResultFree(result unsafe.Pointer) int32 {
	return int32(C.rustleaks_result_free((*C.rustleaks_result)(result)))
}

func callErrorKind(failure unsafe.Pointer, out *int32) int32 {
	return int32(C.rustleaks_error_kind((*C.rustleaks_error)(failure), (*C.int32_t)(unsafe.Pointer(out))))
}

func callErrorMessage(failure unsafe.Pointer, ptr *unsafe.Pointer, n *uintptr) int32 {
	return int32(C.rustleaks_error_message(
		(*C.rustleaks_error)(failure),
		(**C.uint8_t)(unsafe.Pointer(ptr)),
		(*C.size_t)(unsafe.Pointer(n)),
	))
}

func callErrorFree(failure unsafe.Pointer) int32 {
	return int32(C.rustleaks_error_free((*C.rustleaks_error)(failure)))
}
