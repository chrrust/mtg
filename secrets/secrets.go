package secrets

import (
	"encoding/json"
	"errors"
	"github.com/zalando/go-keyring"
	"os"
	"path/filepath"
)

const (
	service  string = "maskinporten-token-getter"
	fileName string = "index.json"
)

func getAppDir() (string, error) {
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

func Get(key string) (string, error) {
	return keyring.Get(service, key)
}

func Remove(key string) error {
	err := keyring.Delete(service, key)

	if err != nil {
		return err
	}

	index, err := getIndex()
	if err != nil {
		return err
	}

	delete(index, key)
	return setIndex(index)
}

func Add(key string, value string) error {
	err := keyring.Set(service, key, value)

	if err != nil {
		return err
	}

	index, err := getIndex()
	if err != nil {
		return err
	}

	index[key] = "stored" // You could store more metadata if necessary
	if err := setIndex(index); err != nil {
		return err
	}

	return nil
}

func List() ([]string, error) {
	index, err := getIndex()
	if err != nil {
		return nil, err
	}

	keys := make([]string, 0, len(index))
	for key := range index {
		keys = append(keys, key)
	}

	return keys, nil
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
