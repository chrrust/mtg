package secrets

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/charmbracelet/log"
	"github.com/google/uuid"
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

// getFilePath returns the path of index.json. If an older version of mtg
// left an index.json next to the executable, it is moved over first.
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

// removeFile deletes a file. It is a variable so tests can make it fail,
// which file modes can't do when the tests run as root.
var removeFile = os.Remove

// migrateLegacyIndex moves index.json from the folder of the executable,
// where older versions of mtg kept it, to filePath. It does nothing if the
// executable's folder is unknown or if there is no old file.
func migrateLegacyIndex(filePath string) error {
	newInfo, err := os.Stat(filePath)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	newExists := err == nil

	legacyDir, err := getLegacyDir()
	if err != nil {
		return nil
	}
	legacyPath := filepath.Join(legacyDir, fileName)

	if newExists {
		removeLeftoverIndex(legacyPath, filePath, newInfo)
		return nil
	}
	return moveLegacyIndex(legacyPath, filePath)
}

// moveLegacyIndex moves the old index.json at legacyPath to filePath, which
// doesn't exist yet. It copies the file, checks the copy and then deletes the
// old file. If the old file can't be deleted, for example because its folder
// is read-only, it is left in place and a warning says so. A file that isn't
// an mtg credential index is left alone.
func moveLegacyIndex(legacyPath, filePath string) error {
	dat, err := os.ReadFile(legacyPath)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("reading the old credential index: %w", err)
	}
	legacy, err := parseLegacyIndex(dat)
	if err != nil {
		log.Warnf("Found %s, but it isn't an mtg credential index (%v), so mtg left it alone.", legacyPath, err)
		return nil
	}

	if err := writeFileAtomic(filePath, dat); err != nil {
		return fmt.Errorf("moving the credential index from %s to %s: %w", legacyPath, filePath, err)
	}
	if err := removeIfCovered(legacyPath, legacy, filePath); err != nil {
		log.Warnf("Copied the credential index from %s to %s, but couldn't delete the old file: %v. "+
			"mtg no longer uses it, so you can delete it.", legacyPath, filePath, err)
		return nil
	}

	log.Infof("Moved the credential index from %s to %s.", legacyPath, filePath)
	return nil
}

// removeLeftoverIndex deletes the old index.json at legacyPath if every
// credential set in it is also in filePath, so nothing is lost. Such a
// leftover is there if an earlier build of mtg copied the file without
// deleting it, or couldn't delete it. Otherwise, or if anything goes wrong,
// the old file is left alone: mtg doesn't use it.
func removeLeftoverIndex(legacyPath, filePath string, newInfo fs.FileInfo) {
	legacyInfo, err := os.Stat(legacyPath)
	if err != nil {
		return
	}
	// If mtg is run from its own config folder, both paths are one file.
	if os.SameFile(newInfo, legacyInfo) {
		return
	}

	dat, err := os.ReadFile(legacyPath)
	if err != nil {
		return
	}
	legacy, err := parseLegacyIndex(dat)
	if err != nil {
		return
	}
	if err := removeIfCovered(legacyPath, legacy, filePath); err != nil {
		log.Debugf("Kept the old credential index %s: %v", legacyPath, err)
		return
	}

	log.Infof("Deleted %s, an old copy of the credential index. mtg uses %s.", legacyPath, filePath)
}

// removeIfCovered deletes legacyPath if every credential set in legacy is
// also in the index at filePath, with the same client ID.
func removeIfCovered(legacyPath string, legacy map[string]string, filePath string) error {
	dat, err := os.ReadFile(filePath)
	if err != nil {
		return err
	}
	var current map[string]string
	if err := json.Unmarshal(dat, &current); err != nil {
		return fmt.Errorf("reading %s: %w", filePath, err)
	}
	for name, clientID := range legacy {
		if got, ok := current[name]; !ok || got != clientID {
			return fmt.Errorf("the credential set %v in it isn't in %s", name, filePath)
		}
	}

	if err := removeFile(legacyPath); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

// parseLegacyIndex parses an index.json written by an older version of mtg:
// a JSON object of names and client IDs. Every release of mtg has checked
// that client IDs are UUIDs, so a file with other values isn't mtg's.
func parseLegacyIndex(dat []byte) (map[string]string, error) {
	var index map[string]string
	if err := json.Unmarshal(dat, &index); err != nil {
		return nil, err
	}
	for name, clientID := range index {
		if _, err := uuid.Parse(clientID); err != nil {
			return nil, fmt.Errorf("the client ID of %q is not a UUID", name)
		}
	}
	return index, nil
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
