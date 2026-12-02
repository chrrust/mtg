package secrets

import (
	"bytes"
	"encoding/json"
	"errors"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/charmbracelet/log"
	"github.com/zalando/go-keyring"
)

// useTestStores points the keychain at an in-memory mock, index.json at
// configDir and the folder older versions of mtg kept index.json in at
// legacyDir.
func useTestStores(t *testing.T, configDir, legacyDir string) {
	t.Helper()
	keyring.MockInit()
	origConfigDir, origLegacyDir := getConfigDir, getLegacyDir
	getConfigDir = func() (string, error) { return configDir, nil }
	getLegacyDir = func() (string, error) { return legacyDir, nil }
	t.Cleanup(func() { getConfigDir, getLegacyDir = origConfigDir, origLegacyDir })
}

// useTempStores calls useTestStores with a config folder that doesn't exist
// yet and an empty legacy folder, and returns both.
func useTempStores(t *testing.T) (configDir, legacyDir string) {
	t.Helper()
	configDir = filepath.Join(t.TempDir(), "mtg")
	legacyDir = t.TempDir()
	useTestStores(t, configDir, legacyDir)
	return configDir, legacyDir
}

// captureLog sends the log to the returned buffer for the rest of the test.
func captureLog(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	orig := log.Default()
	log.SetDefault(log.New(&buf))
	t.Cleanup(func() { log.SetDefault(orig) })
	return &buf
}

func writeFile(t *testing.T, path string, dat []byte, perm fs.FileMode) {
	t.Helper()
	if err := os.WriteFile(path, dat, perm); err != nil {
		t.Fatalf("os.WriteFile: %v", err)
	}
	// Set the mode exactly, whatever the umask is.
	if err := os.Chmod(path, perm); err != nil {
		t.Fatalf("os.Chmod: %v", err)
	}
}

func readIndexFile(t *testing.T, path string) map[string]string {
	t.Helper()
	dat, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("os.ReadFile: %v", err)
	}
	var index map[string]string
	if err := json.Unmarshal(dat, &index); err != nil {
		t.Fatalf("json.Unmarshal(%s): %v", dat, err)
	}
	return index
}

func checkMode(t *testing.T, path string, want fs.FileMode) {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("os.Stat: %v", err)
	}
	if got := info.Mode().Perm(); got != want {
		t.Errorf("mode of %s = %v, want %v", path, got, want)
	}
}

func checkDirHolds(t *testing.T, dir string, want ...string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("os.ReadDir: %v", err)
	}
	var got []string
	for _, e := range entries {
		got = append(got, e.Name())
	}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("%s holds %q, want %q", dir, got, want)
	}
}

func TestConfigDirIsInUserConfigDir(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("XDG_CONFIG_HOME is only checked here on Linux")
	}
	xdg := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", xdg)

	got, err := getConfigDir()
	if err != nil {
		t.Fatalf("getConfigDir: %v", err)
	}
	if want := filepath.Join(xdg, "mtg"); got != want {
		t.Errorf("getConfigDir = %q, want %q", got, want)
	}
}

func TestFreshStartHasEmptyIndex(t *testing.T) {
	configDir, _ := useTempStores(t)
	logged := captureLog(t)

	index, err := List()
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(index) != 0 {
		t.Errorf("List = %v, want an empty index", index)
	}
	if _, err := os.Stat(configDir); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("os.Stat(config folder): err = %v, want the folder not to be created by a read", err)
	}

	if err := Add("prod", "client-1", "jwk-1"); err != nil {
		t.Fatalf("Add: %v", err)
	}
	got := readIndexFile(t, filepath.Join(configDir, fileName))
	if want := map[string]string{"prod": "client-1"}; !maps.Equal(got, want) {
		t.Errorf("index.json = %v, want %v", got, want)
	}
	if logged.Len() != 0 {
		t.Errorf("log = %q, want nothing logged", logged)
	}
}

// Client IDs for old index files. Every release of mtg has checked that
// client IDs are UUIDs, and the migration relies on that.
const (
	clientID1 = "11111111-1111-4111-8111-111111111111"
	clientID2 = "22222222-2222-4222-8222-222222222222"
)

// newIndexFile creates configDir with an index.json holding dat, and returns
// the path of that file.
func newIndexFile(t *testing.T, configDir string, dat []byte) string {
	t.Helper()
	if err := os.MkdirAll(configDir, 0o700); err != nil {
		t.Fatalf("os.MkdirAll: %v", err)
	}
	path := filepath.Join(configDir, fileName)
	writeFile(t, path, dat, 0o600)
	return path
}

func checkNotExist(t *testing.T, path string) {
	t.Helper()
	if _, err := os.Stat(path); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("os.Stat(%s) = %v, want the file to be gone", path, err)
	}
}

func checkFileHolds(t *testing.T, path string, want []byte) {
	t.Helper()
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("os.ReadFile: %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("%s holds %s, want %s", path, got, want)
	}
}

// failRemove makes deleting files fail for the rest of the test.
func failRemove(t *testing.T) {
	t.Helper()
	orig := removeFile
	removeFile = func(name string) error {
		return &fs.PathError{Op: "remove", Path: name, Err: fs.ErrPermission}
	}
	t.Cleanup(func() { removeFile = orig })
}

func TestMovesLegacyIndex(t *testing.T) {
	configDir, legacyDir := useTempStores(t)
	logged := captureLog(t)

	legacyPath := filepath.Join(legacyDir, fileName)
	newPath := filepath.Join(configDir, fileName)
	legacy := []byte(`{"prod":"` + clientID1 + `"}`)
	writeFile(t, legacyPath, legacy, 0o644)

	index, err := List()
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if want := map[string]string{"prod": clientID1}; !maps.Equal(index, want) {
		t.Errorf("List = %v, want %v", index, want)
	}
	checkFileHolds(t, newPath, legacy)
	checkNotExist(t, legacyPath)

	msg := logged.String()
	wantMsg := "Moved the credential index from " + legacyPath + " to " + newPath + "."
	if !strings.Contains(msg, "INFO") || !strings.Contains(msg, wantMsg) {
		t.Errorf("log = %q, want an INFO notice containing %q", msg, wantMsg)
	}

	// Later calls use the new file, and don't log anything.
	logged.Reset()
	if err := Add("test", clientID2, "jwk-2"); err != nil {
		t.Fatalf("Add: %v", err)
	}
	if _, err := List(); err != nil {
		t.Fatalf("List: %v", err)
	}
	if logged.Len() != 0 {
		t.Errorf("log after the first call = %q, want nothing logged", logged)
	}
	want := map[string]string{"prod": clientID1, "test": clientID2}
	if got := readIndexFile(t, newPath); !maps.Equal(got, want) {
		t.Errorf("new index.json = %v, want %v", got, want)
	}
	checkDirHolds(t, legacyDir)
}

func TestMoveKeepsOldFileItCantDelete(t *testing.T) {
	configDir, legacyDir := useTempStores(t)
	logged := captureLog(t)
	failRemove(t)

	legacyPath := filepath.Join(legacyDir, fileName)
	newPath := filepath.Join(configDir, fileName)
	legacy := []byte(`{"prod":"` + clientID1 + `"}`)
	writeFile(t, legacyPath, legacy, 0o644)

	index, err := List()
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if want := map[string]string{"prod": clientID1}; !maps.Equal(index, want) {
		t.Errorf("List = %v, want %v", index, want)
	}
	checkFileHolds(t, newPath, legacy)
	checkFileHolds(t, legacyPath, legacy)

	msg := logged.String()
	for _, want := range []string{
		"WARN",
		"Copied the credential index from " + legacyPath + " to " + newPath,
		"couldn't delete the old file",
		"permission denied",
		"you can delete it",
	} {
		if !strings.Contains(msg, want) {
			t.Errorf("log = %q, want it to contain %q", msg, want)
		}
	}

	// Later calls try again quietly: the warning is shown once.
	logged.Reset()
	if _, err := List(); err != nil {
		t.Fatalf("List: %v", err)
	}
	if logged.Len() != 0 {
		t.Errorf("log after the first call = %q, want nothing logged", logged)
	}
	checkFileHolds(t, legacyPath, legacy)
}

func TestDeletesLeftoverLegacyIndex(t *testing.T) {
	// An earlier build of mtg copied the old file and left it in place. Since
	// then, a credential set was added to the new file.
	configDir, legacyDir := useTempStores(t)
	logged := captureLog(t)

	legacyPath := filepath.Join(legacyDir, fileName)
	writeFile(t, legacyPath, []byte(`{"prod":"`+clientID1+`"}`), 0o644)
	current := []byte(`{"prod":"` + clientID1 + `","test":"` + clientID2 + `"}`)
	newPath := newIndexFile(t, configDir, current)

	index, err := List()
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if want := map[string]string{"prod": clientID1, "test": clientID2}; !maps.Equal(index, want) {
		t.Errorf("List = %v, want %v", index, want)
	}
	checkNotExist(t, legacyPath)
	checkFileHolds(t, newPath, current)

	msg := logged.String()
	wantMsg := "Deleted " + legacyPath + ", an old copy of the credential index. mtg uses " + newPath + "."
	if !strings.Contains(msg, "INFO") || !strings.Contains(msg, wantMsg) {
		t.Errorf("log = %q, want an INFO notice containing %q", msg, wantMsg)
	}
}

func TestKeepsLegacyIndexWithCredentialSetsTheNewOneLacks(t *testing.T) {
	tests := map[string]string{
		"name missing":       `{"old":"` + clientID1 + `"}`,
		"different clientID": `{"new":"` + clientID1 + `"}`,
	}
	for name, legacyJSON := range tests {
		t.Run(name, func(t *testing.T) {
			configDir, legacyDir := useTempStores(t)
			logged := captureLog(t)

			legacyPath := filepath.Join(legacyDir, fileName)
			legacy := []byte(legacyJSON)
			writeFile(t, legacyPath, legacy, 0o644)
			current := []byte(`{"new":"` + clientID2 + `"}`)
			newPath := newIndexFile(t, configDir, current)

			index, err := List()
			if err != nil {
				t.Fatalf("List: %v", err)
			}
			if want := map[string]string{"new": clientID2}; !maps.Equal(index, want) {
				t.Errorf("List = %v, want %v", index, want)
			}
			checkFileHolds(t, legacyPath, legacy)
			checkFileHolds(t, newPath, current)
			if logged.Len() != 0 {
				t.Errorf("log = %q, want nothing logged", logged)
			}
		})
	}
}

func TestLeavesOtherIndexFilesAlone(t *testing.T) {
	tests := map[string]string{
		"not JSON":          `<html></html>`,
		"not a flat object": `{"pages":["a","b"]}`,
		"values not UUIDs":  `{"prod":"client-1"}`,
		"some values UUIDs": `{"prod":"` + clientID1 + `","x":"y"}`,
		"empty file":        ``,
		"JSON array":        `["` + clientID1 + `"]`,
	}
	for name, legacyJSON := range tests {
		t.Run(name, func(t *testing.T) {
			configDir, legacyDir := useTempStores(t)
			logged := captureLog(t)

			legacyPath := filepath.Join(legacyDir, fileName)
			legacy := []byte(legacyJSON)
			writeFile(t, legacyPath, legacy, 0o644)

			index, err := List()
			if err != nil {
				t.Fatalf("List: %v", err)
			}
			if len(index) != 0 {
				t.Errorf("List = %v, want an empty index", index)
			}
			checkFileHolds(t, legacyPath, legacy)
			checkNotExist(t, filepath.Join(configDir, fileName))

			msg := logged.String()
			wantMsg := "Found " + legacyPath + ", but it isn't an mtg credential index"
			if !strings.Contains(msg, "WARN") || !strings.Contains(msg, wantMsg) {
				t.Errorf("log = %q, want a WARN notice containing %q", msg, wantMsg)
			}

			// Once there is a new index, the other file is left alone quietly.
			if err := Add("test", clientID2, "jwk-2"); err != nil {
				t.Fatalf("Add: %v", err)
			}
			logged.Reset()
			if _, err := List(); err != nil {
				t.Fatalf("List: %v", err)
			}
			if logged.Len() != 0 {
				t.Errorf("log once the new index exists = %q, want nothing logged", logged)
			}
			checkFileHolds(t, legacyPath, legacy)
		})
	}
}

func TestIndexIsKeptWhenExecutableIsInConfigDir(t *testing.T) {
	// mtg is run from its own config folder, so the old and the new path of
	// index.json are the same file.
	configDir := filepath.Join(t.TempDir(), "mtg")
	useTestStores(t, configDir, configDir)
	logged := captureLog(t)

	if err := Add("prod", clientID1, "jwk-1"); err != nil {
		t.Fatalf("Add: %v", err)
	}
	for range 2 {
		index, err := List()
		if err != nil {
			t.Fatalf("List: %v", err)
		}
		if want := map[string]string{"prod": clientID1}; !maps.Equal(index, want) {
			t.Errorf("List = %v, want %v", index, want)
		}
	}
	checkDirHolds(t, configDir, fileName)
	if logged.Len() != 0 {
		t.Errorf("log = %q, want nothing logged", logged)
	}
}

func TestMigrationIsSkippedWhenExecutableIsUnknown(t *testing.T) {
	configDir, _ := useTempStores(t)
	getLegacyDir = func() (string, error) { return "", errors.New("no executable") }

	index, err := List()
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(index) != 0 {
		t.Errorf("List = %v, want an empty index", index)
	}
	if err := Add("prod", "client-1", "jwk-1"); err != nil {
		t.Fatalf("Add: %v", err)
	}
	checkDirHolds(t, configDir, fileName)
}

func TestIndexPermissions(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows doesn't use Unix file modes")
	}

	t.Run("new index", func(t *testing.T) {
		configDir, _ := useTempStores(t)
		newPath := filepath.Join(configDir, fileName)

		if err := Add("prod", "client-1", "jwk-1"); err != nil {
			t.Fatalf("Add: %v", err)
		}
		checkMode(t, configDir, 0o700)
		checkMode(t, newPath, 0o600)

		// Rewriting the file keeps the mode.
		if err := Add("test", "client-2", "jwk-2"); err != nil {
			t.Fatalf("Add: %v", err)
		}
		checkMode(t, newPath, 0o600)
	})

	t.Run("migrated index", func(t *testing.T) {
		configDir, legacyDir := useTempStores(t)
		captureLog(t)

		// Older versions wrote index.json with mode 0777.
		writeFile(t, filepath.Join(legacyDir, fileName), []byte(`{"prod":"`+clientID1+`"}`), 0o777)

		if _, err := List(); err != nil {
			t.Fatalf("List: %v", err)
		}
		checkMode(t, configDir, 0o700)
		checkMode(t, filepath.Join(configDir, fileName), 0o600)
	})
}

func TestWritesLeaveNoTempFiles(t *testing.T) {
	configDir, legacyDir := useTempStores(t)
	captureLog(t)
	writeFile(t, filepath.Join(legacyDir, fileName), []byte(`{"prod":"`+clientID1+`"}`), 0o644)

	if err := Add("test", "client-2", "jwk-2"); err != nil {
		t.Fatalf("Add: %v", err)
	}
	if err := Add("dev", "client-3", "jwk-3"); err != nil {
		t.Fatalf("Add: %v", err)
	}
	if err := Remove("test"); err != nil {
		t.Fatalf("Remove: %v", err)
	}

	checkDirHolds(t, configDir, fileName)
}

func TestFailedWriteLeavesNoTempFile(t *testing.T) {
	dir := t.TempDir()
	filePath := filepath.Join(dir, fileName)
	// A folder that isn't empty, where the file should be, makes the rename
	// fail.
	if err := os.MkdirAll(filepath.Join(filePath, "in-the-way"), 0o700); err != nil {
		t.Fatalf("os.MkdirAll: %v", err)
	}

	if err := writeFileAtomic(filePath, []byte(`{}`)); err == nil {
		t.Fatal("writeFileAtomic: expected an error, got nil")
	}
	checkDirHolds(t, dir, fileName)
}

func TestAddRejectsDuplicateNameWithoutOverwriting(t *testing.T) {
	useTempStores(t)

	if err := Add("prod", "client-1", "jwk-1"); err != nil {
		t.Fatalf("first Add: %v", err)
	}

	if err := Add("prod", "client-2", "jwk-2"); err == nil {
		t.Fatal("second Add with the same name: expected an error, got nil")
	}

	clientId, jwk, err := Get("prod")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if clientId != "client-1" || jwk != "jwk-1" {
		t.Errorf("Get = (%q, %q), want (%q, %q)", clientId, jwk, "client-1", "jwk-1")
	}
}

func TestAddRemovesKeychainEntryWhenIndexWriteFails(t *testing.T) {
	// The config folder is inside a symlink to a folder that doesn't exist:
	// reading the index yields an empty index, but the folder can't be
	// created, so writing it fails.
	dir := t.TempDir()
	link := filepath.Join(dir, "link")
	if err := os.Symlink(filepath.Join(dir, "missing"), link); err != nil {
		t.Skipf("os.Symlink: %v", err)
	}
	useTestStores(t, filepath.Join(link, "mtg"), t.TempDir())

	if err := Add("prod", "client-1", "jwk-1"); err == nil {
		t.Fatal("Add: expected an error when index.json cannot be written, got nil")
	}

	if _, err := keyring.Get(service, "prod"); !errors.Is(err, keyring.ErrNotFound) {
		t.Errorf("keyring.Get after failed Add: err = %v, want %v", err, keyring.ErrNotFound)
	}
}

func TestRemoveDeletesFromKeychainAndIndex(t *testing.T) {
	useTempStores(t)

	if err := Add("prod", "client-1", "jwk-1"); err != nil {
		t.Fatalf("Add: %v", err)
	}
	if err := Remove("prod"); err != nil {
		t.Fatalf("Remove: %v", err)
	}

	index, err := List()
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if _, ok := index["prod"]; ok {
		t.Error("index.json still lists prod after Remove")
	}
	if _, err := keyring.Get(service, "prod"); !errors.Is(err, keyring.ErrNotFound) {
		t.Errorf("keyring.Get after Remove: err = %v, want %v", err, keyring.ErrNotFound)
	}
}

func TestRemoveUnknownNameKeepsOtherKeychainEntries(t *testing.T) {
	useTempStores(t)

	// A keychain entry that index.json doesn't know about must be left alone.
	if err := keyring.Set(service, "stray", "jwk-1"); err != nil {
		t.Fatalf("keyring.Set: %v", err)
	}

	err := Remove("stray")
	if err == nil || !strings.Contains(err.Error(), "no credential set named stray exists") {
		t.Fatalf("Remove: err = %v, want a 'no credential set named stray exists' error", err)
	}
	if _, err := keyring.Get(service, "stray"); err != nil {
		t.Errorf("keyring.Get after failed Remove: %v, want the entry to still exist", err)
	}
}

func TestRemoveSucceedsWhenKeychainEntryIsMissing(t *testing.T) {
	useTempStores(t)

	if err := Add("prod", "client-1", "jwk-1"); err != nil {
		t.Fatalf("Add: %v", err)
	}
	if err := keyring.Delete(service, "prod"); err != nil {
		t.Fatalf("keyring.Delete: %v", err)
	}

	if err := Remove("prod"); err != nil {
		t.Fatalf("Remove: %v", err)
	}
	index, err := List()
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if _, ok := index["prod"]; ok {
		t.Error("index.json still lists prod after Remove")
	}
}
