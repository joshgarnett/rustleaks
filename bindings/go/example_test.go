package rustleaks_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"log/slog"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	rustleaks "github.com/joshgarnett/rustleaks-go"
)

// The examples build key-shaped values at run time, so that the source
// holds no complete key. The values are synthetic test data.

func Example() {
	engine, err := rustleaks.New()
	if err != nil {
		log.Fatal(err)
	}
	defer engine.Close()

	input := "string AWSToken = \"" + "AKIA" + "LALEMEL33243OLIB" + "\";\n"
	result, err := engine.ScanString(context.Background(), input, rustleaks.WithPath("src/app.go"))
	if err != nil {
		log.Fatal(err)
	}
	for _, f := range result.Findings {
		// Printing a finding shows the rule and position, not the secret.
		fmt.Println(f)
	}
	// Output:
	// {RuleID:aws-access-token Path:src/app.go StartLine:1 EndLine:1 StartColumn:20 EndColumn:39}
}

func ExampleNew() {
	// Options for content that other people write: no allow comments,
	// decoding as the rustleaks command does, and two scans at once.
	engine, err := rustleaks.New(
		rustleaks.WithAllowComments(false),
		rustleaks.WithDecodeDepth(5),
		rustleaks.WithWorkers(2),
	)
	if err != nil {
		log.Fatal(err)
	}
	defer engine.Close()
	fmt.Println(engine.Workers())

	// A bad option value makes New fail before it loads the library.
	_, err = rustleaks.New(rustleaks.WithDecodeDepth(-1))
	fmt.Println(err)
	// Output:
	// 2
	// rustleaks: WithDecodeDepth: -1 is negative
}

func ExampleEngine_ScanString() {
	engine, err := rustleaks.New(rustleaks.WithRules("aws-access-token"))
	if err != nil {
		log.Fatal(err)
	}
	defer engine.Close()

	input := "// settings\nstring AWSToken = \"" + "AKIA" + "LALEMEL33243OLIB" + "\";\n"
	result, err := engine.ScanString(context.Background(), input)
	if err != nil {
		log.Fatal(err)
	}
	for _, f := range result.Findings {
		// Lines count from 1. Columns count bytes, from 1 on the first
		// line and from 2 on later lines.
		fmt.Println(f.RuleID, f.StartLine, f.StartColumn, f.EndColumn)
	}
	// Usage counts the work of the scan in the units of the budgets.
	fmt.Println(result.Usage.WorkUnits > 0)
	// Output:
	// aws-access-token 2 21 40
	// true
}

func ExampleEngine_ScanBytes() {
	engine, err := rustleaks.New()
	if err != nil {
		log.Fatal(err)
	}
	defer engine.Close()

	result, err := engine.ScanBytes(context.Background(), []byte("name = \"example\"\n"),
		rustleaks.WithPath("config/app.toml"))
	if err != nil {
		log.Fatal(err)
	}
	// A scan that finds nothing returns nil findings.
	fmt.Println(len(result.Findings), result.Findings == nil)
	// Output:
	// 0 true
}

func ExampleEngine_ScanBytes_deadline() {
	engine, err := rustleaks.New()
	if err != nil {
		log.Fatal(err)
	}
	defer engine.Close()

	// Set a deadline for untrusted input.
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	result, err := engine.ScanBytes(ctx, []byte("nothing to find here\n"))
	if errors.Is(err, context.DeadlineExceeded) {
		fmt.Println("the scan ran out of time")
		return
	}
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(len(result.Findings), "findings")
	// Output:
	// 0 findings
}

func ExampleEngine_Rules() {
	config := []byte(`
[[rules]]
id = "example-ticket"
description = "Example ticket token"
regex = '''TICKET-[0-9]{6}'''
tags = ["example"]
keywords = ["ticket-"]
`)
	engine, err := rustleaks.New(rustleaks.WithConfig(config))
	if err != nil {
		log.Fatal(err)
	}
	defer engine.Close()

	for _, rule := range engine.Rules() {
		fmt.Println(rule.ID, rule.Description, rule.Tags, rule.Keywords)
	}
	// Output:
	// example-ticket Example ticket token [example] [ticket-]
}

func ExampleBuiltinRulesSHA256() {
	digest, err := rustleaks.BuiltinRulesSHA256()
	if err != nil {
		log.Fatal(err)
	}
	// Compare digest with the value that you recorded for the version whose
	// built-in rules you last reviewed. When they differ, the changelog
	// lists the rule changes under Default rule changes.
	fmt.Println(len(digest))
	// Output:
	// 64
}

func ExampleEngine_Close() {
	engine, err := rustleaks.New()
	if err != nil {
		log.Fatal(err)
	}
	if err := engine.Close(); err != nil {
		log.Fatal(err)
	}
	// Close can be called again, and later scans return ErrClosed.
	fmt.Println(engine.Close())
	_, err = engine.ScanString(context.Background(), "text\n")
	fmt.Println(errors.Is(err, rustleaks.ErrClosed))
	// Output:
	// <nil>
	// true
}

func ExampleWithConfig() {
	config := []byte(`
[extend]
useDefault = true

[[rules]]
id = "example-ticket"
description = "Example ticket token"
regex = '''TICKET-([0-9]{6})'''
secretGroup = 1
keywords = ["ticket-"]
`)
	engine, err := rustleaks.New(rustleaks.WithConfig(config))
	if err != nil {
		log.Fatal(err)
	}
	defer engine.Close()

	result, err := engine.ScanString(context.Background(), "first line\nnext TICKET-123456 here\n")
	if err != nil {
		log.Fatal(err)
	}
	for _, f := range result.Findings {
		fmt.Println(f.RuleID, f.StartLine, f.SecretRange.Start, f.SecretRange.End)
	}
	// Output:
	// example-ticket 2 23 29
}

func ExampleWithRules() {
	engine, err := rustleaks.New(rustleaks.WithRules("aws-access-token"))
	if err != nil {
		log.Fatal(err)
	}
	defer engine.Close()

	for _, rule := range engine.Rules() {
		fmt.Println(rule.ID)
	}

	_, err = rustleaks.New(rustleaks.WithRules("no-such-rule"))
	var configErr *rustleaks.ConfigError
	if errors.As(err, &configErr) {
		fmt.Println(configErr.Kind)
	}
	// Output:
	// aws-access-token
	// rule selection
}

func ExampleWithAllowComments() {
	config := []byte(`
[[rules]]
id = "example-ticket"
regex = '''TICKET-[0-9]{6}'''
keywords = ["ticket-"]
`)
	// Content that other people write can carry allow comments, so do not
	// honor them there.
	engine, err := rustleaks.New(rustleaks.WithConfig(config), rustleaks.WithAllowComments(false))
	if err != nil {
		log.Fatal(err)
	}
	defer engine.Close()

	result, err := engine.ScanString(context.Background(), "TICKET-123456 # rustleaks:allow\n")
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(len(result.Findings))
	// Output:
	// 1
}

func ExampleWithDecodeDepth() {
	engine, err := rustleaks.New(rustleaks.WithRules("aws-access-token"))
	if err != nil {
		log.Fatal(err)
	}
	defer engine.Close()

	key := "string AWSToken = \"" + "AKIA" + "LALEMEL33243OLIB" + "\";"
	input := "data = \"" + base64.StdEncoding.EncodeToString([]byte(key)) + "\"\n"
	for _, depth := range []int{0, 1} {
		result, err := engine.ScanString(context.Background(), input, rustleaks.WithDecodeDepth(depth))
		if err != nil {
			log.Fatal(err)
		}
		fmt.Println("depth", depth, "findings", len(result.Findings))
		for _, f := range result.Findings {
			// The secret is in decoded text, so it has no exact range in
			// the input.
			fmt.Println(f.RuleID, slices.Contains(f.Tags, "decoded:base64"), f.SecretRange.OK)
		}
	}
	// Output:
	// depth 0 findings 0
	// depth 1 findings 1
	// aws-access-token true false
}

func ExampleWithRedaction() {
	engine, err := rustleaks.New(rustleaks.WithRules("aws-access-token"), rustleaks.WithRedaction(100))
	if err != nil {
		log.Fatal(err)
	}
	defer engine.Close()

	input := "string AWSToken = \"" + "AKIA" + "LALEMEL33243OLIB" + "\";\n"
	result, err := engine.ScanString(context.Background(), input)
	if err != nil {
		log.Fatal(err)
	}
	for _, f := range result.Findings {
		fmt.Println(f.Secret)
		fmt.Println(strings.TrimSpace(f.Line))
	}
	// Output:
	// REDACTED
	// string AWSToken = "REDACTED";
}

func ExampleWithIgnoreFile() {
	input := "string AWSToken = \"" + "AKIA" + "LALEMEL33243OLIB" + "\";\n"
	plain, err := rustleaks.New(rustleaks.WithRules("aws-access-token"))
	if err != nil {
		log.Fatal(err)
	}
	defer plain.Close()
	result, err := plain.ScanString(context.Background(), input, rustleaks.WithPath("src/app.go"))
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(result.Findings[0].Fingerprint)

	// An ignore file holds one fingerprint on each line.
	ignores := []byte(result.Findings[0].Fingerprint + "\n")
	engine, err := rustleaks.New(rustleaks.WithRules("aws-access-token"), rustleaks.WithIgnoreFile(ignores))
	if err != nil {
		log.Fatal(err)
	}
	defer engine.Close()
	result, err = engine.ScanString(context.Background(), input, rustleaks.WithPath("src/app.go"))
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(len(result.Findings))
	// Output:
	// src/app.go:aws-access-token:1
	// 0
}

func ExampleWithBaseline() {
	report, err := os.ReadFile("rustleaks-baseline.json")
	if errors.Is(err, os.ErrNotExist) {
		report = []byte("[]")
	} else if err != nil {
		log.Fatal(err)
	}
	engine, err := rustleaks.New(rustleaks.WithBaseline(report))
	var config *rustleaks.ConfigError
	if errors.As(err, &config) {
		fmt.Println("the baseline is not a report:", config.Message)
		return
	} else if err != nil {
		log.Fatal(err)
	}
	defer engine.Close()
	fmt.Println(len(engine.Rules()) > 0)
	// Output:
	// true
}

func ExampleRedactText() {
	engine, err := rustleaks.New(rustleaks.WithRules("aws-access-token"))
	if err != nil {
		log.Fatal(err)
	}
	defer engine.Close()

	input := []byte("string AWSToken = \"" + "AKIA" + "LALEMEL33243OLIB" + "\";\n")
	result, err := engine.ScanBytes(context.Background(), input)
	if err != nil {
		log.Fatal(err)
	}
	// Mask each secret in a copy of the input before you log or store it.
	for _, percent := range []int{100, 50} {
		masked, err := rustleaks.RedactText(input, result.Findings, percent)
		if err != nil {
			log.Fatal(err)
		}
		fmt.Print(string(masked))
	}
	// Output:
	// string AWSToken = "REDACTED";
	// string AWSToken = "AKIALALEME...";
}

func ExampleWithMaxInputBytes() {
	engine, err := rustleaks.New(rustleaks.WithMaxInputBytes(16))
	if err != nil {
		log.Fatal(err)
	}
	defer engine.Close()

	// An input of exactly the limit is scanned; a longer one is an error.
	fmt.Println(engine.MaxInputBytes())
	_, err = engine.ScanString(context.Background(), strings.Repeat("a", 16))
	fmt.Println(err)
	_, err = engine.ScanString(context.Background(), strings.Repeat("a", 17))
	fmt.Println(errors.Is(err, rustleaks.ErrInputTooLarge))
	var tooLarge *rustleaks.InputTooLargeError
	if errors.As(err, &tooLarge) {
		fmt.Println(tooLarge.Size, tooLarge.Limit)
	}
	fmt.Println(err)
	// Output:
	// 16
	// <nil>
	// true
	// 17 16
	// rustleaks: input is larger than the input limit: input is 17 bytes, more than the limit of 16 bytes
}

func ExampleIncompleteError() {
	// A budget of 0 finding records stops the scan at the first candidate.
	engine, err := rustleaks.New(rustleaks.WithBudget(rustleaks.BudgetFindingRecords, 0))
	if err != nil {
		log.Fatal(err)
	}
	defer engine.Close()

	input := "string AWSToken = \"" + "AKIA" + "LALEMEL33243OLIB" + "\";\n"
	result, err := engine.ScanString(context.Background(), input)
	var incomplete *rustleaks.IncompleteError
	if errors.As(err, &incomplete) {
		// A stopped scan returns no findings.
		fmt.Println(len(result.Findings), incomplete.Termination, incomplete.Budget, incomplete.Limit)
	}
	// Output:
	// 0 budget exceeded finding records 0
}

func Example_errors() {
	engine, err := rustleaks.New()
	if err != nil {
		log.Fatal(err)
	}
	engine.Close()

	_, err = engine.ScanString(context.Background(), "text\n")
	var configErr *rustleaks.ConfigError
	var incomplete *rustleaks.IncompleteError
	var libraryErr *rustleaks.LibraryError
	switch {
	case err == nil:
		fmt.Println("the scan finished")
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		fmt.Println("the context stopped the scan")
	case errors.As(err, &incomplete) && incomplete.Termination == rustleaks.TerminationBudget:
		fmt.Println("a budget stopped the scan:", incomplete.Budget)
	case errors.As(err, &incomplete):
		fmt.Println("the library stopped the scan:", incomplete.Termination)
	case errors.Is(err, rustleaks.ErrInputTooLarge):
		fmt.Println("the input is over the limit")
	case errors.Is(err, rustleaks.ErrClosed):
		fmt.Println("the engine is closed")
	case errors.As(err, &configErr):
		fmt.Println("the configuration failed:", configErr.Kind)
	case errors.As(err, &libraryErr):
		fmt.Println("the native library failed:", libraryErr.Kind)
	case errors.Is(err, rustleaks.ErrInvalidOption):
		fmt.Println("an option is wrong:", err)
	default:
		fmt.Println("the call failed:", err)
	}
	// Output:
	// the engine is closed
}

func ExampleFinding() {
	engine, err := rustleaks.New(rustleaks.WithRules("aws-access-token"))
	if err != nil {
		log.Fatal(err)
	}
	defer engine.Close()

	input := "// settings\nstring AWSToken = \"" + "AKIA" + "LALEMEL33243OLIB" + "\";\n"
	result, err := engine.ScanString(context.Background(), input)
	if err != nil {
		log.Fatal(err)
	}
	// Remove each secret from the input with its byte range. Work from the
	// end, so earlier ranges stay valid.
	cleaned := input
	for _, f := range slices.Backward(result.Findings) {
		if r := f.SecretRange; r.OK {
			cleaned = cleaned[:r.Start] + "<removed>" + cleaned[r.End:]
		}
	}
	fmt.Print(cleaned)
	// Output:
	// // settings
	// string AWSToken = "<removed>";
}

func ExampleFinding_LogValue() {
	engine, err := rustleaks.New(rustleaks.WithRules("aws-access-token"))
	if err != nil {
		log.Fatal(err)
	}
	defer engine.Close()

	secret := "AKIA" + "LALEMEL33243OLIB"
	input := "string AWSToken = \"" + secret + "\";\n"
	result, err := engine.ScanString(context.Background(), input, rustleaks.WithPath("src/app.go"))
	if err != nil {
		log.Fatal(err)
	}

	// The slog handlers log the rule and position, never the secret. This
	// handler leaves out the time so that the output does not change.
	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{
		ReplaceAttr: func(groups []string, a slog.Attr) slog.Attr {
			if a.Key == slog.TimeKey && len(groups) == 0 {
				return slog.Attr{}
			}
			return a
		},
	}))
	for _, f := range result.Findings {
		logger.Warn("secret found", "finding", f)
		// json.Marshal writes every field except Secret, Match and Line.
		data, err := json.Marshal(f)
		if err != nil {
			log.Fatal(err)
		}
		fmt.Println(strings.Contains(string(data), secret))
	}
	// Output:
	// {"level":"WARN","msg":"secret found","finding":{"rule_id":"aws-access-token","path":"src/app.go","start_line":1,"end_line":1,"start_column":20,"end_column":39}}
	// false
}

func Example_concurrent() {
	// One engine serves many goroutines. Up to Workers scans run at once,
	// and the others wait for a free worker.
	engine, err := rustleaks.New(rustleaks.WithRules("aws-access-token"))
	if err != nil {
		log.Fatal(err)
	}
	defer engine.Close()

	key := "string AWSToken = \"" + "AKIA" + "LALEMEL33243OLIB" + "\";\n"
	inputs := []string{"nothing here\n", key, "still nothing\n", key + key}
	counts := make([]int, len(inputs))
	var wg sync.WaitGroup
	for i, input := range inputs {
		wg.Go(func() {
			result, err := engine.ScanString(context.Background(), input)
			if err != nil {
				log.Fatal(err)
			}
			counts[i] = len(result.Findings)
		})
	}
	wg.Wait()
	fmt.Println(counts)
	// Output:
	// [0 1 0 2]
}

func ExampleSetLibraryPath() {
	// On Windows, load a DLL from a path of your own instead of the one
	// that the platform module embeds. Call it before the first New. On
	// Linux and macOS it does nothing.
	if err := rustleaks.SetLibraryPath(`C:\Program Files\Example\rustleaks_ffi.dll`); err != nil {
		log.Fatal(err)
	}
}
