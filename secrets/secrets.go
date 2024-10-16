package secrets

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"

	"github.com/zalando/go-keyring"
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

	index, err := getIndex()
	if err != nil {
		return "", err
	}

	if slices.Contains(index, key) {
		return "", fmt.Errorf("no credential set named %v exists", key)
	}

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

	if slices.Contains(index, key) {
		return fmt.Errorf("no credential set named %v exists", key)
	}

	for i := 0; i < len(index); i++ {
		if index[i] == key {
			index = append(index[:i], index[i+1:]...)
			break
		}
	}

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

	if slices.Contains(index, key) {
		return fmt.Errorf("a credential set named %v already exists", key)
	}

	index = append(index, key)
	if err := setIndex(index); err != nil {
		return err
	}

	return nil
}

func List() ([]string, error) {
	index, err := getIndex()
	return index, err
}

func setIndex(index []string) error {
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

func getIndex() ([]string, error) {
	filePath, err := getFilePath()
	if err != nil {
		return nil, err
	}

	dat, err := os.ReadFile(filePath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return make([]string, 0), nil
		}
		return nil, err
	}

	var index []string
	if err = json.Unmarshal(dat, &index); err != nil {
		return nil, err
	}

	return index, nil
}
