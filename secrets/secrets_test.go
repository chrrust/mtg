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

func TestMigratesLegacyIndex(t *testing.T) {
	configDir, legacyDir := useTempStores(t)
	logged := captureLog(t)

	legacyPath := filepath.Join(legacyDir, fileName)
	newPath := filepath.Join(configDir, fileName)
	legacy := []byte(`{"prod":"client-1"}`)
	writeFile(t, legacyPath, legacy, 0o644)

	index, err := List()
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if want := map[string]string{"prod": "client-1"}; !maps.Equal(index, want) {
		t.Errorf("List = %v, want %v", index, want)
	}

	got, err := os.ReadFile(newPath)
	if err != nil {
		t.Fatalf("reading the new index.json: %v", err)
	}
	if !bytes.Equal(got, legacy) {
		t.Errorf("new index.json = %s, want a copy of the old one, %s", got, legacy)
	}

	msg := logged.String()
	wantMsg := "Moved the credential index from " + legacyPath + " to " + newPath + "."
	if !strings.Contains(msg, "INFO") || !strings.Contains(msg, wantMsg) {
		t.Errorf("log = %q, want an INFO notice containing %q", msg, wantMsg)
	}

	// Later calls use the new file, and don't copy or log anything again.
	logged.Reset()
	if err := Add("test", "client-2", "jwk-2"); err != nil {
		t.Fatalf("Add: %v", err)
	}
	if _, err := List(); err != nil {
		t.Fatalf("List: %v", err)
	}
	if logged.Len() != 0 {
		t.Errorf("log after the first call = %q, want nothing logged", logged)
	}
	want := map[string]string{"prod": "client-1", "test": "client-2"}
	if got := readIndexFile(t, newPath); !maps.Equal(got, want) {
		t.Errorf("new index.json = %v, want %v", got, want)
	}

	// The old file is left as it was.
	old, err := os.ReadFile(legacyPath)
	if err != nil {
		t.Fatalf("reading the old index.json: %v", err)
	}
	if !bytes.Equal(old, legacy) {
		t.Errorf("old index.json = %s, want it unchanged, %s", old, legacy)
	}
}

func TestExistingIndexWinsOverLegacyIndex(t *testing.T) {
	configDir, legacyDir := useTempStores(t)
	logged := captureLog(t)

	writeFile(t, filepath.Join(legacyDir, fileName), []byte(`{"old":"client-old"}`), 0o644)
	if err := os.MkdirAll(configDir, 0o700); err != nil {
		t.Fatalf("os.MkdirAll: %v", err)
	}
	newPath := filepath.Join(configDir, fileName)
	writeFile(t, newPath, []byte(`{"new":"client-new"}`), 0o600)

	index, err := List()
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	want := map[string]string{"new": "client-new"}
	if !maps.Equal(index, want) {
		t.Errorf("List = %v, want %v", index, want)
	}
	if got := readIndexFile(t, newPath); !maps.Equal(got, want) {
		t.Errorf("new index.json = %v, want it unchanged, %v", got, want)
	}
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
		writeFile(t, filepath.Join(legacyDir, fileName), []byte(`{"prod":"client-1"}`), 0o777)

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
	writeFile(t, filepath.Join(legacyDir, fileName), []byte(`{"prod":"client-1"}`), 0o644)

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
