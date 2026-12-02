package cmd

import (
	"encoding/base64"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/golang-jwt/jwt/v5"
	"github.com/zalando/go-keyring"
)

func executeAdd(t *testing.T, stdin io.Reader, args ...string) (stdout, stderr string, err error) {
	t.Helper()
	stdout, stderr, _, err = executeCommand(t, stdin, append([]string{"credentials", "add"}, args...)...)
	return stdout, stderr, err
}

// writeFile writes data to a file in a temporary directory and returns its
// path.
func writeFile(t *testing.T, name string, data []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// checkStored checks that the credential set name holds testClientID and the
// test key, base64-encoded as it has always been stored.
func (s *fakeStore) checkStored(t *testing.T, name string) {
	t.Helper()
	clientID, encodedKey, err := s.get(name)
	if err != nil {
		t.Fatalf("credential set %v was not stored: %v", name, err)
	}
	if clientID != testClientID {
		t.Errorf("client ID = %q, want %q", clientID, testClientID)
	}
	want := base64.StdEncoding.EncodeToString(testJWK(t, testRSAKey(t), testKid))
	if encodedKey != want {
		t.Errorf("stored key = %q, want the JWK base64-encoded: %q", encodedKey, want)
	}
}

func TestAddCommandWithFlags(t *testing.T) {
	jwkJSON := testJWK(t, testRSAKey(t), testKid)
	jwkBase64 := base64.StdEncoding.EncodeToString(jwkJSON)

	tests := []struct {
		name  string
		stdin string
		args  []string
	}{
		{name: "JSON file", args: []string{"--jwk-file", writeFile(t, "key.json", jwkJSON)}},
		{name: "base64 file", args: []string{"--jwk-file", writeFile(t, "key.b64", []byte(jwkBase64+"\n"))}},
		{name: "JSON on stdin", stdin: string(jwkJSON) + "\n", args: []string{"--jwk-file", "-"}},
		{name: "base64 on stdin", stdin: jwkBase64 + "\n", args: []string{"--jwk-file", "-"}},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			store := useFakeStore(t)

			args := append([]string{"my-client", "--client-id", testClientID}, tc.args...)
			stdout, stderr, err := executeAdd(t, strings.NewReader(tc.stdin), args...)
			if err != nil {
				t.Fatalf("credentials add: %v", err)
			}
			if stdout != "" || stderr != "" {
				t.Errorf("stdout = %q, stderr = %q, want no output", stdout, stderr)
			}
			store.checkStored(t, "my-client")
		})
	}
}

func TestAddCommandErrors(t *testing.T) {
	jwkJSON := testJWK(t, testRSAKey(t), testKid)
	publicJSON := testJWK(t, &testRSAKey(t).PublicKey, testKid)
	noKidJSON := testJWK(t, testRSAKey(t), "")
	keyFile := writeFile(t, "key.json", jwkJSON)
	publicFile := writeFile(t, "public.json", publicJSON)

	tests := []struct {
		name    string
		stdin   string
		args    []string
		wantErr string
	}{
		{
			name:    "--jwk-file - without --client-id",
			stdin:   string(jwkJSON),
			args:    []string{"my-client", "--jwk-file", "-"},
			wantErr: "--jwk-file - reads the JWK from stdin, so --client-id must be given too",
		},
		{
			name:    "client ID is not a UUID",
			stdin:   string(jwkJSON),
			args:    []string{"my-client", "--client-id", "not-a-uuid", "--jwk-file", "-"},
			wantErr: `the client ID "not-a-uuid" is not a UUID`,
		},
		{
			name:    "no flags and no terminal",
			args:    []string{"my-client"},
			wantErr: "stdin is not a terminal, so mtg can't prompt: pass --client-id and --jwk-file",
		},
		{
			name:    "no --jwk-file and no terminal",
			args:    []string{"my-client", "--client-id", testClientID},
			wantErr: "stdin is not a terminal, so mtg can't prompt: pass --jwk-file",
		},
		{
			name:    "no --client-id and no terminal",
			args:    []string{"my-client", "--jwk-file", keyFile},
			wantErr: "stdin is not a terminal, so mtg can't prompt: pass --client-id",
		},
		{
			name:    "public key on stdin",
			stdin:   string(publicJSON),
			args:    []string{"my-client", "--client-id", testClientID, "--jwk-file", "-"},
			wantErr: "stdin: the JWK is a public key",
		},
		{
			name:    "key without kid on stdin",
			stdin:   string(noKidJSON),
			args:    []string{"my-client", "--client-id", testClientID, "--jwk-file", "-"},
			wantErr: `stdin: the JWK has no "kid"`,
		},
		{
			name:    "garbage on stdin",
			stdin:   "not a key\n",
			args:    []string{"my-client", "--client-id", testClientID, "--jwk-file", "-"},
			wantErr: "stdin: the key is neither JWK JSON nor base64",
		},
		{
			name:    "empty stdin",
			args:    []string{"my-client", "--client-id", testClientID, "--jwk-file", "-"},
			wantErr: "stdin: the key is empty",
		},
		{
			name:    "public key in a file",
			args:    []string{"my-client", "--client-id", testClientID, "--jwk-file", publicFile},
			wantErr: publicFile + ": the JWK is a public key",
		},
		{
			name:    "missing file",
			args:    []string{"my-client", "--client-id", testClientID, "--jwk-file", filepath.Join(t.TempDir(), "missing.json")},
			wantErr: "reading the JWK: open ",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			store := useFakeStore(t)

			stdout, stderr, err := executeAdd(t, strings.NewReader(tc.stdin), tc.args...)
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("credentials add: err = %v, want an error containing %q", err, tc.wantErr)
			}
			// stdout is also where Cobra would print the usage text.
			if stdout != "" {
				t.Errorf("stdout = %q, want nothing", stdout)
			}
			if want := "Error: " + err.Error(); !strings.Contains(stderr, want) {
				t.Errorf("stderr = %q, want it to contain %q", stderr, want)
			}
			if len(store.index) != 0 {
				t.Errorf("stored %v, want nothing stored", store.index)
			}
			if _, err := keyring.Get(fakeStoreService, "my-client"); !errors.Is(err, keyring.ErrNotFound) {
				t.Errorf("keyring.Get: err = %v, want %v", err, keyring.ErrNotFound)
			}
		})
	}
}

func TestAddCommandStdinIsTerminal(t *testing.T) {
	// /dev/null is a character device, like a terminal, which is all that
	// isTerminal checks.
	devNull, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer devNull.Close()
	store := useFakeStore(t)

	_, _, err = executeAdd(t, devNull, "my-client", "--client-id", testClientID, "--jwk-file", "-")
	if err == nil || !strings.Contains(err.Error(), "nothing is piped in") {
		t.Fatalf("credentials add: err = %v, want a 'nothing is piped in' error", err)
	}
	if len(store.index) != 0 {
		t.Errorf("stored %v, want nothing stored", store.index)
	}
}

func TestAddCommandKeepsExistingCredentialSet(t *testing.T) {
	store := useFakeStore(t)
	store.addTestCredentials(t)
	otherClientID := "0a2f9b8e-9b5c-4a43-8f0c-6b2b1f1f7d11"

	_, _, err := executeAdd(t, strings.NewReader(string(testJWK(t, testRSAKey(t), "other-kid"))),
		"my-client", "--client-id", otherClientID, "--jwk-file", "-")
	if err == nil || !strings.Contains(err.Error(), "storing the credential set: a credential set named my-client already exists") {
		t.Fatalf("credentials add: err = %v, want an 'already exists' error", err)
	}
	store.checkStored(t, "my-client")
}

func TestAddCommandNeedsAName(t *testing.T) {
	useFakeStore(t)
	_, _, err := executeAdd(t, strings.NewReader(""), "--client-id", testClientID, "--jwk-file", "-")
	if err == nil || !strings.Contains(err.Error(), "accepts 1 arg(s)") {
		t.Fatalf("credentials add: err = %v, want an argument error", err)
	}
}

// A credential set added with flags works with 'mtg token'.
func TestAddThenToken(t *testing.T) {
	useFakeStore(t)
	mp := startFakeMaskinporten(t, 200, mpTokenResponse)

	_, _, err := executeAdd(t, strings.NewReader(string(testJWK(t, testRSAKey(t), testKid))),
		"my-client", "--client-id", testClientID, "--jwk-file", "-")
	if err != nil {
		t.Fatalf("credentials add: %v", err)
	}

	stdout, _, _, err := executeToken(t, "-c", "my-client", "--test", "-s", "scope:one", "--raw")
	if err != nil {
		t.Fatalf("token: %v", err)
	}
	if stdout != "mp-token\n" {
		t.Errorf("stdout = %q, want %q", stdout, "mp-token\n")
	}

	grant, err := jwt.Parse(mp.grant(t), func(*jwt.Token) (any, error) {
		return &testRSAKey(t).PublicKey, nil
	}, jwt.WithValidMethods([]string{"RS256"}))
	if err != nil {
		t.Fatalf("the grant is not signed with the added key: %v", err)
	}
	if kid := grant.Header["kid"]; kid != testKid {
		t.Errorf("kid = %v, want %q", kid, testKid)
	}
	if iss, _ := grant.Claims.GetIssuer(); iss != testClientID {
		t.Errorf("iss = %q, want %q", iss, testClientID)
	}
}
