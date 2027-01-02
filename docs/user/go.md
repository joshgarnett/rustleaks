# Using the Go package

The Go package `github.com/joshgarnett/rustleaks-go` scans bytes and text
for secrets inside a Go program, with the same engine and built-in rules as
the `rustleaks` command.

Its user guide is the package README,
[`bindings/go/README.md`](../../bindings/go/README.md). The same file is the
README of [joshgarnett/rustleaks-go](https://github.com/joshgarnett/rustleaks-go)
and of the package page on
[pkg.go.dev](https://pkg.go.dev/github.com/joshgarnett/rustleaks-go). It
covers installation, the requirements of each system, scanning, rules,
options and defaults, errors, concurrency, safe logging, masking secrets in
scanned text, the Windows library, troubleshooting and licenses.
