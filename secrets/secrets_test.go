package secrets

import (
	"errors"
	"path/filepath"
	"testing"

	"github.com/zalando/go-keyring"
)

// useTestStores points the keychain at an in-memory mock and index.json at dir.
func useTestStores(t *testing.T, dir string) {
	t.Helper()
	keyring.MockInit()
	orig := getAppDir
	getAppDir = func() (string, error) { return dir, nil }
	t.Cleanup(func() { getAppDir = orig })
}

func TestAddRejectsDuplicateNameWithoutOverwriting(t *testing.T) {
	useTestStores(t, t.TempDir())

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
	// A directory that does not exist: reading the index yields an empty
	// index, but writing it fails.
	useTestStores(t, filepath.Join(t.TempDir(), "missing"))

	if err := Add("prod", "client-1", "jwk-1"); err == nil {
		t.Fatal("Add: expected an error when index.json cannot be written, got nil")
	}

	if _, err := keyring.Get(service, "prod"); !errors.Is(err, keyring.ErrNotFound) {
		t.Errorf("keyring.Get after failed Add: err = %v, want %v", err, keyring.ErrNotFound)
	}
}
