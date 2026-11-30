// Package gochecks checks the first-party Go code with the pinned Go SDK
// and the Go standard library only: the format that gofmt gives, and go
// vet.
package gochecks

import (
	"bufio"
	"bytes"
	"fmt"
	"go/format"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// TestGoFilesAreFormatted checks that each Go file in GO_FILES is formatted
// as gofmt formats it. A Windows checkout may write CRLF line endings, so
// the check reads them as LF.
func TestGoFilesAreFormatted(t *testing.T) {
	paths := strings.Fields(os.Getenv("GO_FILES"))
	if len(paths) == 0 {
		t.Fatal("GO_FILES names no file")
	}
	for _, path := range paths {
		file, err := rlocation(path)
		if err != nil {
			t.Fatal(err)
		}
		source, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		source = bytes.ReplaceAll(source, []byte("\r\n"), []byte("\n"))
		formatted, err := format.Source(source)
		if err != nil {
			t.Errorf("%s does not parse: %v", path, err)
			continue
		}
		if !bytes.Equal(source, formatted) {
			t.Errorf("%s is not formatted as gofmt formats it", path)
		}
	}
}

// vetConfig is one target of go vet.
type vetConfig struct {
	goos, goarch string
	cgo          bool
}

// TestGoVet runs go vet on the Go package and the dry-run program: for
// Windows without cgo, and on Linux and macOS also for the host with cgo,
// which needs a C compiler named cc on PATH. Without cgo the package does
// not build on Linux and macOS, on purpose. The link test uses cgo in a
// test file, which the go command does not allow, so it is only formatted.
func TestGoVet(t *testing.T) {
	sdk, err := rlocation(os.Getenv("GO_SDK_ROOT"))
	if err != nil {
		t.Fatal(err)
	}
	// The runfiles tree links each SDK file; the SDK folder has them all.
	// Only the ROOT link is read: on Windows, filepath.EvalSymlinks also
	// normalizes every folder of the runfiles path and fails there. Where
	// the runfiles are copies, not links, the runfiles folder is the SDK.
	goRoot := filepath.Dir(sdk)
	if target, err := os.Readlink(sdk); err == nil {
		if !filepath.IsAbs(target) {
			target = filepath.Join(goRoot, target)
		}
		goRoot = filepath.Dir(target)
	}
	goTool := filepath.Join(goRoot, "bin", "go")
	if runtime.GOOS == "windows" {
		goTool += ".exe"
	}
	goMod, err := rlocation("_main/bindings/go/go.mod")
	if err != nil {
		t.Fatal(err)
	}
	pkg := filepath.Dir(goMod)
	work := t.TempDir()
	dryrun := module(t, work, "dryrun", "_main/release/go/dryrun/main.go", fmt.Sprintf(
		"module dryrun\n\ngo 1.27\n\nrequire github.com/joshgarnett/rustleaks-go v0.0.0\n\nreplace github.com/joshgarnett/rustleaks-go => %s\n",
		filepath.ToSlash(pkg),
	))

	env := []string{
		"GOROOT=" + goRoot,
		"GOPATH=" + filepath.Join(work, "gopath"),
		"GOCACHE=" + filepath.Join(work, "gocache"),
		"GOENV=off",
		"GOFLAGS=-mod=mod",
		"GOPROXY=off",
		"GOTELEMETRY=off",
		"GOTOOLCHAIN=local",
		"GOWORK=off",
		"HOME=" + work,
		"PATH=" + os.Getenv("PATH"),
	}
	for _, name := range []string{"SYSTEMROOT", "TEMP", "TMP", "LOCALAPPDATA", "APPDATA"} {
		if value, ok := os.LookupEnv(name); ok {
			env = append(env, name+"="+value)
		}
	}
	configs := []vetConfig{{"windows", "amd64", false}}
	if runtime.GOOS != "windows" {
		configs = append(configs, vetConfig{runtime.GOOS, runtime.GOARCH, true})
	}
	for _, config := range configs {
		name := fmt.Sprintf("%s_%s_cgo_%t", config.goos, config.goarch, config.cgo)
		t.Run(name, func(t *testing.T) {
			configEnv := append([]string{"GOOS=" + config.goos, "GOARCH=" + config.goarch}, env...)
			if config.cgo {
				cc, err := exec.LookPath("cc")
				if err != nil {
					t.Fatalf("go vet with cgo needs a C compiler named cc on PATH: %v", err)
				}
				configEnv = append(configEnv, "CGO_ENABLED=1", "CC="+cc)
			} else {
				configEnv = append(configEnv, "CGO_ENABLED=0")
			}
			for _, directory := range []string{pkg, dryrun} {
				command := exec.Command(goTool, "vet", ".")
				command.Dir = directory
				command.Env = configEnv
				if output, err := command.CombinedOutput(); err != nil {
					t.Errorf("go vet in %s: %v\n%s", directory, err, output)
				}
			}
		})
	}
}

// module writes a one-file module named name below work: the runfile at
// source and the go.mod text goMod. It returns its folder.
func module(t *testing.T, work, name, source, goMod string) string {
	t.Helper()
	path, err := rlocation(source)
	if err != nil {
		t.Fatal(err)
	}
	text, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	directory := filepath.Join(work, name)
	if err := os.MkdirAll(directory, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(directory, filepath.Base(path)), text, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(directory, "go.mod"), []byte(goMod), 0o644); err != nil {
		t.Fatal(err)
	}
	return directory
}

// rlocation finds a runfiles path with the runfiles folder or manifest
// that Bazel gives the test.
func rlocation(path string) (string, error) {
	if path == "" {
		return "", fmt.Errorf("no runfiles path")
	}
	for _, root := range []string{os.Getenv("RUNFILES_DIR"), os.Getenv("TEST_SRCDIR")} {
		if root == "" {
			continue
		}
		candidate := filepath.Join(root, filepath.FromSlash(path))
		if _, err := os.Stat(candidate); err == nil {
			return filepath.Abs(candidate)
		}
	}
	if manifest := os.Getenv("RUNFILES_MANIFEST_FILE"); manifest != "" {
		file, err := os.Open(manifest)
		if err != nil {
			return "", err
		}
		defer file.Close()
		scanner := bufio.NewScanner(file)
		scanner.Buffer(make([]byte, 64*1024), 1<<20)
		for scanner.Scan() {
			key, value, ok := strings.Cut(scanner.Text(), " ")
			if ok && key == path {
				return value, nil
			}
		}
	}
	return "", fmt.Errorf("runfile %s not found", path)
}
