package secrets

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/zalando/go-keyring"
)

const (
	service  string = "maskinporten-token-generator"
	fileName string = "index.json"
)

// getAppDir is a variable so tests can keep index.json in a temporary directory.
var getAppDir = func() (string, error) {
	exePath, err := os.Executable()
	if err != nil {
		return "", err
	}
	return filepath.Dir(exePath), nil
}

func getFilePath() (string, error) {
	appDir, err := getAppDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(appDir, fileName), nil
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

	return os.WriteFile(filePath, dat, os.ModePerm)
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
		return nil, err
	}

	return index, nil
}
