package secrets

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/charmbracelet/log"
	"github.com/zalando/go-keyring"
)

const (
	// service is the keychain service the private keys are stored under.
	// Changing it would lose the keys stored by earlier versions of mtg.
	service  string = "maskinporten-token-generator"
	fileName string = "index.json"
	appName  string = "mtg"
)

// getConfigDir returns the folder index.json is kept in: the mtg folder in
// the user's config folder. It is a variable so tests can use a temporary
// folder.
var getConfigDir = func() (string, error) {
	configDir, err := os.UserConfigDir()
	if err != nil {
		return "", fmt.Errorf("finding the user config folder: %w", err)
	}
	return filepath.Join(configDir, appName), nil
}

// getLegacyDir returns the folder older versions of mtg kept index.json in:
// the folder of the executable. It is a variable so tests can use a temporary
// folder.
var getLegacyDir = func() (string, error) {
	exePath, err := os.Executable()
	if err != nil {
		return "", err
	}
	return filepath.Dir(exePath), nil
}

// getFilePath returns the path of index.json. If there is no index.json there
// yet, but there is one where older versions of mtg kept it, that one is
// copied over first.
func getFilePath() (string, error) {
	configDir, err := getConfigDir()
	if err != nil {
		return "", err
	}
	filePath := filepath.Join(configDir, fileName)

	if err := migrateLegacyIndex(filePath); err != nil {
		return "", err
	}
	return filePath, nil
}

// migrateLegacyIndex copies index.json from the folder of the executable,
// where older versions of mtg kept it, to filePath, and logs a notice saying
// so. The old file is left in place. It does nothing if filePath exists, if
// the executable's folder is unknown or if there is no old file.
func migrateLegacyIndex(filePath string) error {
	_, err := os.Stat(filePath)
	if err == nil {
		return nil
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return err
	}

	legacyDir, err := getLegacyDir()
	if err != nil {
		return nil
	}
	legacyPath := filepath.Join(legacyDir, fileName)

	dat, err := os.ReadFile(legacyPath)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("reading the old credential index: %w", err)
	}
	if err := writeFileAtomic(filePath, dat); err != nil {
		return fmt.Errorf("moving the credential index from %s to %s: %w", legacyPath, filePath, err)
	}

	log.Infof("Moved the credential index from %s to %s. "+
		"The old file is no longer used and can be deleted.", legacyPath, filePath)
	return nil
}

// writeFileAtomic writes dat to filePath with mode 0600, and creates the
// folder with mode 0700 if it doesn't exist. It writes to a temporary file in
// the same folder and renames that over filePath, so a crash can't leave a
// half-written file. os.Rename replaces an existing file on Windows too: it
// uses MoveFileEx with MOVEFILE_REPLACE_EXISTING.
func writeFileAtomic(filePath string, dat []byte) (err error) {
	dir := filepath.Dir(filePath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}

	// os.CreateTemp creates the file with mode 0600.
	tmp, err := os.CreateTemp(dir, filepath.Base(filePath)+".*.tmp")
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			tmp.Close()
			os.Remove(tmp.Name())
		}
	}()

	if _, err = tmp.Write(dat); err != nil {
		return err
	}
	if err = tmp.Sync(); err != nil {
		return err
	}
	if err = tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), filePath)
}

func Get(key string) (string, string, error) {

	index, err := getIndex()
	if err != nil {
		return "", "", err
	}

	val, ok := index[key]
	if !ok {
		return "", "", fmt.Errorf("no credential set named %v exists", key)
	}

	secret, err := keyring.Get(service, key)
	if err != nil {
		return "", "", err
	}

	return val, secret, nil
}

func Remove(key string) error {
	index, err := getIndex()
	if err != nil {
		return err
	}

	// Check before deleting anything, so an unknown name gives a clear error.
	if !keyExists(index, key) {
		return fmt.Errorf("no credential set named %v exists", key)
	}

	// Update index.json first. If this fails, nothing has been deleted yet.
	delete(index, key)
	if err := setIndex(index); err != nil {
		return err
	}

	// A missing keychain entry is fine: the credential set is gone either way.
	if err := keyring.Delete(service, key); err != nil && !errors.Is(err, keyring.ErrNotFound) {
		return fmt.Errorf("removed %v from index.json, but deleting its keychain entry failed: %w", key, err)
	}

	return nil
}

func Add(key string, clientId string, encodedJwk string) error {
	index, err := getIndex()
	if err != nil {
		return err
	}

	// Check before writing anything, so an existing credential set is never overwritten.
	if keyExists(index, key) {
		return fmt.Errorf("a credential set named %v already exists", key)
	}

	if err := keyring.Set(service, key, encodedJwk); err != nil {
		return err
	}

	index[key] = clientId
	if err := setIndex(index); err != nil {
		// Undo the keychain write so the keychain and index.json stay consistent.
		if delErr := keyring.Delete(service, key); delErr != nil {
			return fmt.Errorf("%w (removing the keychain entry for %v also failed: %v)", err, key, delErr)
		}
		return err
	}

	return nil
}

func List() (map[string]string, error) {
	index, err := getIndex()
	if err != nil {
		return make(map[string]string), err
	}

	return index, nil

}

func keyExists(m map[string]string, k string) bool {
	_, ok := m[k]
	return ok
}

func setIndex(index map[string]string) error {
	filePath, err := getFilePath()
	if err != nil {
		return err
	}

	dat, err := json.Marshal(index)
	if err != nil {
		return err
	}

	return writeFileAtomic(filePath, dat)
}

func getIndex() (map[string]string, error) {
	filePath, err := getFilePath()
	if err != nil {
		return nil, err
	}

	dat, err := os.ReadFile(filePath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return make(map[string]string), nil
		}
		return nil, err
	}

	var index map[string]string
	if err = json.Unmarshal(dat, &index); err != nil {
		return nil, fmt.Errorf("reading %s: %w", filePath, err)
	}

	return index, nil
}
