package rustleaks

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// The README is the user guide, published as the README of rustleaks-go.
// These tests keep its Go code and its list of options and errors in step
// with the package.

// goBlocks returns the Go code blocks of a Markdown document.
func goBlocks(markdown string) [][]string {
	var blocks [][]string
	var current []string
	inGo := false
	for _, line := range strings.Split(markdown, "\n") {
		switch {
		case !inGo && strings.TrimSpace(line) == "```go":
			inGo, current = true, nil
		case inGo && strings.TrimSpace(line) == "```":
			inGo = false
			blocks = append(blocks, current)
		case inGo:
			current = append(current, line)
		}
	}
	return blocks
}

// codeLines trims each line and drops empty ones, so that indentation and
// blank lines do not matter.
func codeLines(lines []string) []string {
	var out []string
	for _, line := range lines {
		if line = strings.TrimSpace(line); line != "" {
			out = append(out, line)
		}
	}
	return out
}

// mainBody returns the lines inside func main of a complete program, which
// must end the program, and its import paths.
func mainBody(lines []string) (body, imports []string) {
	inImports := false
	for i, line := range lines {
		switch {
		case line == "func main() {":
			if lines[len(lines)-1] == "}" {
				body = lines[i+1 : len(lines)-1]
			}
			return body, imports
		case line == "import (":
			inImports = true
		case inImports && line == ")":
			inImports = false
		case inImports:
			fields := strings.Fields(line)
			imports = append(imports, fields[len(fields)-1])
		}
	}
	return nil, imports
}

func containsRun(haystack, needle []string) bool {
	for start := 0; start+len(needle) <= len(haystack); start++ {
		if slices.Equal(haystack[start:start+len(needle)], needle) {
			return true
		}
	}
	return false
}

func readRepoFile(t *testing.T, rel string) string {
	t.Helper()
	data, err := os.ReadFile(repoFile(t, rel))
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// Each Go block of the README is a run of lines of example_test.go, so it
// is compiled and, where the example has an Output comment, run. A complete
// program must have the body of an example as its main function and import
// only packages that the examples import.
func TestReadmeCodeIsExampleCode(t *testing.T) {
	readme := readRepoFile(t, "bindings/go/README.md")
	examples := codeLines(strings.Split(readRepoFile(t, "bindings/go/example_test.go"), "\n"))
	blocks := goBlocks(readme)
	if len(blocks) < 10 {
		t.Fatalf("the README has %d Go blocks", len(blocks))
	}
	for _, block := range blocks {
		lines := codeLines(block)
		if len(lines) > 0 && lines[0] == "package main" {
			body, imports := mainBody(lines)
			if len(body) == 0 {
				t.Errorf("a program in the README has no main function:\n%s", strings.Join(block, "\n"))
				continue
			}
			for _, path := range imports {
				if !slices.Contains(examples, path) && !slices.Contains(examples, "rustleaks "+path) {
					t.Errorf("a program in the README imports %s, which no example imports", path)
				}
			}
			lines = body
		}
		if !containsRun(examples, lines) {
			t.Errorf("this README block is not in example_test.go:\n%s", strings.Join(block, "\n"))
		}
	}
}

// Every exported option, error and sentinel of the package is named in
// the README, so a new one cannot be left out of the guide.
func TestReadmeNamesEveryOptionAndError(t *testing.T) {
	readme := readRepoFile(t, "bindings/go/README.md")
	dir := filepath.Dir(repoFile(t, "bindings/go/README.md"))
	sources, err := filepath.Glob(filepath.Join(dir, "*.go"))
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	var names []string
	for _, path := range sources {
		if strings.HasSuffix(path, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, path, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		for _, decl := range file.Decls {
			switch decl := decl.(type) {
			case *ast.FuncDecl:
				if decl.Recv == nil && decl.Name.IsExported() {
					names = append(names, decl.Name.Name)
				}
			case *ast.GenDecl:
				for _, spec := range decl.Specs {
					switch spec := spec.(type) {
					case *ast.TypeSpec:
						names = append(names, spec.Name.Name)
					case *ast.ValueSpec:
						for _, name := range spec.Names {
							names = append(names, name.Name)
						}
					}
				}
			}
		}
	}
	wanted := regexp.MustCompile(`^(With[A-Z]|Err[A-Z]|Budget[A-Z]|Termination[A-Z]|Library[A-Z]|Config[A-Z]|Base64[A-Z]|New$|SetLibraryPath$|Unlimited$)|Error$`)
	checked := 0
	for _, name := range names {
		if !token.IsExported(name) || !wanted.MatchString(name) {
			continue
		}
		checked++
		if !strings.Contains(readme, name) {
			t.Errorf("the README does not name %s", name)
		}
	}
	if checked < 30 {
		t.Fatalf("checked only %d names", checked)
	}
}
