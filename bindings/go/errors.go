package rustleaks

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"unsafe"
)

// ErrClosed is returned by a scan on an engine that [Engine.Close] has
// closed or is closing. It is also returned in a child process that a fork
// made from a process with engines, because the library does not use an
// engine of the parent process there.
var ErrClosed = errors.New("rustleaks: engine is closed")

// ErrInvalidOption is what the error for a bad option value wraps, such as
// a negative decode depth, a path over 32,768 bytes or a [RedactText]
// percent outside 1 to 100. [New], the scans and RedactText return it
// before the library runs. Test for it with [errors.Is]. The message names
// the option and the value.
var ErrInvalidOption = errors.New("rustleaks: invalid option")

// optionError is the error for a bad option value. It wraps
// ErrInvalidOption and keeps its own message.
type optionError struct{ message string }

func (e *optionError) Error() string { return e.message }

func (e *optionError) Unwrap() error { return ErrInvalidOption }

// ErrInputTooLarge is what an [*InputTooLargeError] wraps. Test for it with
// [errors.Is]. See [WithMaxInputBytes].
var ErrInputTooLarge = errors.New("rustleaks: input is larger than the input limit")

// InputTooLargeError is returned for an input longer than the engine's input
// limit. The input is never cut or skipped. It wraps [ErrInputTooLarge], so
// errors.Is(err, ErrInputTooLarge) is true; use [errors.As] to read the
// sizes.
type InputTooLargeError struct {
	// Size is the length of the input in bytes.
	Size uint64
	// Limit is the engine's inclusive input limit in bytes, as
	// [Engine.MaxInputBytes] returns it.
	Limit uint64
}

// Error returns the sizes. It never includes the scanned input.
func (e *InputTooLargeError) Error() string {
	return ErrInputTooLarge.Error() + ": input is " + strconv.FormatUint(e.Size, 10) +
		" bytes, more than the limit of " + strconv.FormatUint(e.Limit, 10) + " bytes"
}

// Unwrap returns [ErrInputTooLarge].
func (e *InputTooLargeError) Unwrap() error { return ErrInputTooLarge }

// ConfigErrorKind says why [New] could not build an engine.
type ConfigErrorKind int

const (
	// ConfigLoad means the configuration could not be loaded, for example
	// because it is not valid TOML, a pattern does not compile, or it uses
	// [extend] path, or the report given to [WithBaseline] does not parse.
	ConfigLoad ConfigErrorKind = iota + 1
	// ConfigRuleSelection means a rule ID given to [WithRules] does not
	// exist, or the selection is over a limit.
	ConfigRuleSelection
)

// String returns the kind name.
func (k ConfigErrorKind) String() string {
	switch k {
	case ConfigLoad:
		return "config"
	case ConfigRuleSelection:
		return "rule selection"
	default:
		return "ConfigErrorKind(" + strconv.Itoa(int(k)) + ")"
	}
}

// ConfigError is returned by [New] when the configuration, the baseline or
// the rule selection fails. Test for it with [errors.As].
type ConfigError struct {
	// Kind says whether the configuration or the rule selection failed.
	Kind ConfigErrorKind
	// Message is the full message from rustleaks-core. It can quote text
	// from the configuration, so treat it as you would the configuration.
	// For a baseline it gives the line and column of the error and quotes
	// nothing of the report.
	Message string
}

// Error returns the kind and the message.
func (e *ConfigError) Error() string {
	return "rustleaks: " + e.Kind.String() + " error: " + e.Message
}

// Termination says why a scan stopped before it finished.
type Termination int

const (
	// TerminationCancelled means the context was cancelled.
	TerminationCancelled Termination = iota + 1
	// TerminationDeadline means the context deadline passed.
	TerminationDeadline
	// TerminationBudget means a budget ran out.
	TerminationBudget
	// TerminationOther means the library stopped the scan for a reason
	// that this version of the package does not name.
	TerminationOther
)

// String returns the termination name.
func (t Termination) String() string {
	switch t {
	case TerminationCancelled:
		return "cancelled"
	case TerminationDeadline:
		return "deadline exceeded"
	case TerminationBudget:
		return "budget exceeded"
	case TerminationOther:
		return "stopped"
	default:
		return "Termination(" + strconv.Itoa(int(t)) + ")"
	}
}

// Usage is what a scan used before it ended. Each field counts the work
// that the [BudgetKind] of the same name limits.
type Usage struct {
	// DecodedBytes is the bytes the decoder produced ([BudgetDecodedBytes]).
	DecodedBytes uint64
	// WorkUnits is the detection steps ([BudgetWorkUnits]).
	WorkUnits uint64
	// FindingRecords is the candidate findings ([BudgetFindingRecords]).
	FindingRecords uint64
	// FindingPayloadBytes is the total length of the finding text
	// ([BudgetFindingPayloadBytes]).
	FindingPayloadBytes uint64
	// CollectedSpans is the candidate matches collected
	// ([BudgetCollectedSpans]).
	CollectedSpans uint64
	// NormalizationBytes is the bytes produced when text was normalized
	// for matching ([BudgetNormalizationBytes]).
	NormalizationBytes uint64
}

// IncompleteError is returned when a scan stopped before it finished. The
// scan returns no findings with it, because partial findings are not a full
// result. Test for it with [errors.As].
//
// For a cancelled context or a passed deadline, errors.Is(err,
// context.Canceled) or errors.Is(err, context.DeadlineExceeded) is true.
type IncompleteError struct {
	// Termination says why the scan stopped.
	Termination Termination
	// Budget, Limit, Consumed and Requested describe the budget that ran
	// out when Termination is TerminationBudget: its inclusive limit, the
	// units used before the step that did not fit, and the units that step
	// asked for. They are zero otherwise.
	Budget    BudgetKind
	Limit     uint64
	Consumed  uint64
	Requested uint64
	// Usage is what the scan used. It is zero when the scan stopped before
	// it started, for example while it waited for a worker.
	Usage Usage

	cause error
}

// Error says why the scan stopped and, for a budget, its numbers. It never
// includes the scanned input.
func (e *IncompleteError) Error() string {
	if e.Termination == TerminationBudget {
		return fmt.Sprintf("rustleaks: scan stopped: %s budget exceeded (limit %d, used %d, requested %d)",
			e.Budget, e.Limit, e.Consumed, e.Requested)
	}
	return "rustleaks: scan stopped: " + e.Termination.String()
}

// Unwrap returns context.Canceled or context.DeadlineExceeded when the
// context stopped the scan, and nil otherwise.
func (e *IncompleteError) Unwrap() error { return e.cause }

// contextError returns the IncompleteError for a context that is done.
func contextError(err error) *IncompleteError {
	if errors.Is(err, context.DeadlineExceeded) {
		return &IncompleteError{Termination: TerminationDeadline, cause: context.DeadlineExceeded}
	}
	return &IncompleteError{Termination: TerminationCancelled, cause: context.Canceled}
}

// LibraryErrorKind says how the native library failed.
type LibraryErrorKind int

const (
	// LibraryLoad means the library could not be found, extracted or
	// loaded, or lacks an export.
	LibraryLoad LibraryErrorKind = iota + 1
	// LibraryVersion means the library has a different ABI number or
	// version than this package.
	LibraryVersion
	// LibraryEngine means the library could not build or use an engine,
	// for example because a thread could not start, or it rejected a call
	// that this package made.
	LibraryEngine
	// LibraryPanic means the library caught an internal panic. The call
	// had no other effect.
	LibraryPanic
)

// String returns the kind name: load, version, engine or panic.
func (k LibraryErrorKind) String() string {
	switch k {
	case LibraryLoad:
		return "load"
	case LibraryVersion:
		return "version"
	case LibraryEngine:
		return "engine"
	case LibraryPanic:
		return "panic"
	default:
		return "LibraryErrorKind(" + strconv.Itoa(int(k)) + ")"
	}
}

// LibraryError is returned when the native library cannot be loaded, has a
// different ABI number or version than this package, cannot build an
// engine, or fails in a way that a correct call does not cause, such as an
// internal panic. Kind says which. Test for it with [errors.As].
type LibraryError struct {
	// Kind says how the library failed.
	Kind LibraryErrorKind
	// Op is what the package was doing, such as "load".
	Op string
	// Path is the library path, when one is involved.
	Path string
	// Message describes the failure.
	Message string
	// Err is the underlying error, if any.
	Err error
}

// Error returns the operation, the kind, the message and the path. It never
// includes the scanned input.
func (e *LibraryError) Error() string {
	text := "rustleaks: " + e.Op + ": " + e.Kind.String() + ": " + e.Message
	if e.Path != "" {
		text += " (" + e.Path + ")"
	}
	if e.Err != nil {
		text += ": " + e.Err.Error()
	}
	return text
}

// Unwrap returns the underlying error.
func (e *LibraryError) Unwrap() error { return e.Err }

// statusError turns a status without an error handle into an error. The
// library returns errorClosed for an engine made in another process, which
// is ErrClosed here.
func statusError(op string, status int32) error {
	if status == errorClosed {
		return ErrClosed
	}
	return &LibraryError{Kind: libraryKind(status), Op: op, Message: statusText(status)}
}

// scanError turns the error kind and message of a failed scan into an
// error. The caller handles errorInputTooLarge, which needs the sizes.
func scanError(kind int32, message string) error {
	if kind == errorClosed {
		return ErrClosed
	}
	return &LibraryError{Kind: libraryKind(kind), Op: "scan", Message: message}
}

// libraryKind is the LibraryErrorKind of a native status or error kind.
// Every other status, such as errorEngine, errorInvalidArgument or one
// that this package does not know, is a LibraryEngine failure.
func libraryKind(status int32) LibraryErrorKind {
	switch status {
	case errorPanic:
		return LibraryPanic
	case errorABIMismatch:
		return LibraryVersion
	default:
		return LibraryEngine
	}
}

func statusText(status int32) string {
	switch status {
	case errorInvalidArgument:
		return "the library rejected an argument"
	case errorABIMismatch:
		return "the library has a different ABI number"
	case errorPanic:
		return "the library caught an internal panic"
	default:
		return "the library returned status " + strconv.Itoa(int(status))
	}
}

// takeError reads and frees an error handle. It returns the status itself
// when the handle is null.
func takeError(failure unsafe.Pointer, status int32) (int32, string) {
	if failure == nil {
		return status, statusText(status)
	}
	defer callErrorFree(failure)
	kind := status
	if callErrorKind(failure, &kind) != statusOK {
		kind = status
	}
	var ptr unsafe.Pointer
	var n uintptr
	message := statusText(kind)
	if callErrorMessage(failure, &ptr, &n) == statusOK {
		message = nativeString(nativeBytes{ptr: ptr, len: n})
	}
	return kind, message
}
