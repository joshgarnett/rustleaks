package rustleaks

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
)

// The extraction tests use fake library bytes. Loading a real DLL is tested
// on Windows in library_windows_test.go.

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func fakeLibrary(t testing.TB, data []byte) *embeddedDLL {
	t.Helper()
	var compressed bytes.Buffer
	w := gzip.NewWriter(&compressed)
	if _, err := w.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return &embeddedDLL{
		version:    "0.2.0",
		dllSHA256:  sha256Hex(data),
		gzipSHA256: sha256Hex(compressed.Bytes()),
		gzipped:    compressed.Bytes(),
	}
}

// cacheRoot returns a temporary cache root. Extracted files are read-only,
// so the cleanup makes them writable before removal.
func cacheRoot(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	t.Cleanup(func() {
		_ = filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
			if err == nil {
				_ = os.Chmod(path, 0o700)
			}
			return nil
		})
	})
	return root
}

func TestExtractLibraryWritesAPrivateReadOnlyFile(t *testing.T) {
	root := cacheRoot(t)
	data := []byte("fake library bytes")
	lib := fakeLibrary(t, data)
	path, err := extractLibrary(root, lib)
	if err != nil {
		t.Fatal(err)
	}
	want := filepath.Join(root, "0.2.0-"+lib.dllSHA256[:16], "rustleaks_ffi.dll")
	if path != want {
		t.Fatalf("path %s, want %s", path, want)
	}
	got, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(got, data) {
		t.Fatalf("file holds %q, %v", got, err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm()&0o222 != 0 {
		t.Errorf("file mode %v is writable", info.Mode())
	}
	dir, err := os.Stat(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && dir.Mode().Perm() != 0o700 {
		t.Errorf("folder mode %v, want 0700", dir.Mode().Perm())
	}
	entries, _ := os.ReadDir(filepath.Dir(path))
	var names []string
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	if len(names) != 2 || names[0] != ".lock" || names[1] != "rustleaks_ffi.dll" {
		t.Errorf("the folder holds %q, want only the lock file and the library", names)
	}
}

func TestExtractLibraryAcceptsAPreReleaseVersion(t *testing.T) {
	root := cacheRoot(t)
	data := []byte("fake library bytes")
	lib := fakeLibrary(t, data)
	lib.version = "0.3.0-alpha.1"
	path, err := extractLibrary(root, lib)
	if err != nil {
		t.Fatal(err)
	}
	want := filepath.Join(root, "0.3.0-alpha.1-"+lib.dllSHA256[:16], "rustleaks_ffi.dll")
	if path != want {
		t.Fatalf("path %s, want %s", path, want)
	}
}

func TestExtractLibraryReusesAFileWithTheRightHash(t *testing.T) {
	root := cacheRoot(t)
	lib := fakeLibrary(t, []byte("first"))
	path, err := extractLibrary(root, lib)
	if err != nil {
		t.Fatal(err)
	}
	before, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	again, err := extractLibrary(root, lib)
	if err != nil || again != path {
		t.Fatalf("second extraction %s, %v", again, err)
	}
	after, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	// A rewrite renames a new file into place, which is a different file.
	if !os.SameFile(before, after) {
		t.Error("a valid file was written again")
	}
}

func TestExtractLibraryReplacesAChangedFile(t *testing.T) {
	root := cacheRoot(t)
	data := []byte("the real library")
	lib := fakeLibrary(t, data)
	path, err := extractLibrary(root, lib)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("changed by someone"), 0o600); err != nil {
		t.Fatal(err)
	}
	again, err := extractLibrary(root, lib)
	if err != nil || again != path {
		t.Fatalf("extraction over a changed file: %s, %v", again, err)
	}
	if got, _ := os.ReadFile(path); !bytes.Equal(got, data) {
		t.Fatalf("file holds %q after extraction", got)
	}
}

func TestExtractLibraryChecksBothHashes(t *testing.T) {
	root := cacheRoot(t)
	lib := fakeLibrary(t, []byte("library"))

	badCompressed := *lib
	badCompressed.gzipped = append([]byte(nil), lib.gzipped...)
	badCompressed.gzipped[len(badCompressed.gzipped)-1] ^= 0xff
	if _, err := extractLibrary(root, &badCompressed); err == nil {
		t.Error("changed compressed bytes were accepted")
	}

	badExtracted := fakeLibrary(t, []byte("other library"))
	badExtracted.dllSHA256 = lib.dllSHA256
	if _, err := extractLibrary(root, badExtracted); err == nil {
		t.Error("decompressed bytes with the wrong hash were accepted")
	}
	dir := filepath.Join(root, "0.2.0-"+lib.dllSHA256[:16])
	if _, err := os.Stat(filepath.Join(dir, embeddedLibraryName)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a library with the wrong hash was written: %v", err)
	}
}

func TestExtractLibraryRejectsBadMetadata(t *testing.T) {
	root := cacheRoot(t)
	for name, change := range map[string]func(*embeddedDLL){
		"version path":  func(l *embeddedDLL) { l.version = "../0.2.0" },
		"dot version":   func(l *embeddedDLL) { l.version = ".." },
		"empty version": func(l *embeddedDLL) { l.version = "" },
		"short hash":    func(l *embeddedDLL) { l.dllSHA256 = "abcd" },
		"not hex":       func(l *embeddedDLL) { l.dllSHA256 = strings.Repeat("z", 64) },
		"not gzip":      func(l *embeddedDLL) { l.gzipped = []byte("plain"); l.gzipSHA256 = sha256Hex(l.gzipped) },
		"gzip hash":     func(l *embeddedDLL) { l.gzipSHA256 = "" },
	} {
		lib := fakeLibrary(t, []byte("library"))
		change(lib)
		_, err := extractLibrary(root, lib)
		var libErr *LibraryError
		if !errors.As(err, &libErr) {
			t.Errorf("%s: error %v, want *LibraryError", name, err)
		}
	}
}

func lockPath(t *testing.T, root string, lib *embeddedDLL) string {
	t.Helper()
	dir := filepath.Join(root, "0.2.0-"+lib.dllSHA256[:16])
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	return filepath.Join(dir, ".lock")
}

func TestExtractLibraryNeedsTheLock(t *testing.T) {
	root := cacheRoot(t)
	lib := fakeLibrary(t, []byte("locked library"))
	unlock, err := lockFile(lockPath(t, root, lib), 0)
	if err != nil {
		t.Fatal(err)
	}
	// While another holder has the lock, extraction cannot write the file.
	if path, err := extractLibraryWait(root, lib, 0); err == nil {
		unlock()
		t.Fatalf("extraction wrote %s while the lock was held", path)
	}
	unlock()
	if _, err := extractLibraryWait(root, lib, 0); err != nil {
		t.Fatal(err)
	}
	// With the file in place, a held lock does not matter.
	unlock, err = lockFile(lockPath(t, root, lib), 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	if _, err := extractLibraryWait(root, lib, 0); err != nil {
		t.Fatalf("extraction of a valid file needed the lock: %v", err)
	}
}

func TestLockFileIsExclusive(t *testing.T) {
	root := cacheRoot(t)
	path := lockPath(t, root, fakeLibrary(t, []byte("x")))
	unlock, err := lockFile(path, 0)
	if err != nil {
		t.Fatal(err)
	}
	if second, err := lockFile(path, 0); err == nil {
		second()
		unlock()
		t.Fatal("a held lock was taken twice")
	}
	unlock()
	again, err := lockFile(path, 0)
	if err != nil {
		t.Fatalf("a released lock cannot be taken: %v", err)
	}
	again()
}

// A lock file that a stopped process left behind is not held, because the
// system releases the lock with the process, so it does not block.
func TestExtractLibraryRemovesLeftoverTemporaryFiles(t *testing.T) {
	// The second cache path holds glob pattern characters. A cleanup that
	// used the path as a pattern would match the decoy folder instead.
	// Windows does not allow * in a name.
	special := "cache[1]*"
	if runtime.GOOS == "windows" {
		special = "cache[1]"
	}
	for _, name := range []string{"cache", special} {
		t.Run(name, func(t *testing.T) {
			base := cacheRoot(t)
			root := filepath.Join(base, name)
			lib := fakeLibrary(t, []byte("library after a crash"))
			dir := filepath.Dir(lockPath(t, root, lib))
			relative, err := filepath.Rel(root, dir)
			if err != nil {
				t.Fatal(err)
			}
			decoyDir := filepath.Join(base, "cache1-decoy", relative)
			for _, folder := range []string{dir, decoyDir} {
				if err := os.MkdirAll(folder, 0o700); err != nil {
					t.Fatal(err)
				}
			}
			leftover := filepath.Join(dir, ".rustleaks-123.tmp")
			decoy := filepath.Join(decoyDir, ".rustleaks-123.tmp")
			for _, file := range []string{leftover, decoy} {
				if err := os.WriteFile(file, []byte("half a library"), 0o400); err != nil {
					t.Fatal(err)
				}
			}
			other := filepath.Join(dir, "notes.txt")
			if err := os.WriteFile(other, []byte("not ours"), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := extractLibraryWait(root, lib, 0); err != nil {
				t.Fatal(err)
			}
			if _, err := os.Stat(leftover); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("the leftover temporary file is still there: %v", err)
			}
			if _, err := os.Stat(other); err != nil {
				t.Errorf("a file that is not a temporary file was removed: %v", err)
			}
			if _, err := os.Stat(decoy); err != nil {
				t.Errorf("a temporary file outside the cache folder was removed: %v", err)
			}
		})
	}
}

func TestExtractLibraryChangesNoModeThroughAHardLink(t *testing.T) {
	// Hard links in the cache folder, one named like a temporary file and
	// one at the library name, point to a read-only file outside it. The
	// extraction removes both links and must not make the outside file
	// writable, as a mode change by path would.
	base := cacheRoot(t)
	root := filepath.Join(base, "cache")
	lib := fakeLibrary(t, []byte("library next to hard links"))
	dir := filepath.Dir(lockPath(t, root, lib))
	outside := filepath.Join(base, "outside.txt")
	if err := os.WriteFile(outside, []byte("not a library"), 0o400); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{".rustleaks-link.tmp", embeddedLibraryName} {
		if err := os.Link(outside, filepath.Join(dir, name)); err != nil {
			t.Skipf("hard links are not available here: %v", err)
		}
	}
	path, err := extractLibraryWait(root, lib, 0)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(path); err != nil || string(got) != "library next to hard links" {
		t.Fatalf("library holds %q, %v", got, err)
	}
	if _, err := os.Lstat(filepath.Join(dir, ".rustleaks-link.tmp")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the linked temporary file is still there: %v", err)
	}
	got, err := os.ReadFile(outside)
	if err != nil || string(got) != "not a library" {
		t.Fatalf("the outside file holds %q, %v", got, err)
	}
	// On Windows the read-only attribute belongs to the file, not to a
	// link, and os.Remove clears it to delete a read-only link. Only the
	// mode bits on Unix show what this package itself changed.
	if runtime.GOOS != "windows" {
		info, err := os.Stat(outside)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o400 {
			t.Errorf("the outside file has mode %v, not 0400", info.Mode().Perm())
		}
	}
}

func TestExtractLibraryIgnoresALeftoverLockFile(t *testing.T) {
	root := cacheRoot(t)
	lib := fakeLibrary(t, []byte("leftover lock library"))
	if err := os.WriteFile(lockPath(t, root, lib), []byte("left behind"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := extractLibraryWait(root, lib, 0); err != nil {
		t.Fatal(err)
	}
}

func TestExtractLibraryFromManyGoroutines(t *testing.T) {
	root := cacheRoot(t)
	data := bytes.Repeat([]byte("concurrent library "), 10000)
	lib := fakeLibrary(t, data)
	var wg sync.WaitGroup
	paths := make([]string, 8)
	errs := make([]error, 8)
	for i := range paths {
		wg.Add(1)
		go func() {
			defer wg.Done()
			paths[i], errs[i] = extractLibrary(root, lib)
		}()
	}
	wg.Wait()
	for i := range paths {
		if errs[i] != nil || paths[i] != paths[0] {
			t.Fatalf("goroutine %d: %s, %v", i, paths[i], errs[i])
		}
	}
	if got, _ := os.ReadFile(paths[0]); !bytes.Equal(got, data) {
		t.Fatal("the library bytes are wrong")
	}
}
