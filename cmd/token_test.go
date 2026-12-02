package cmd

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/charmbracelet/log"
	"github.com/golang-jwt/jwt/v5"
	"github.com/lestrrat-go/jwx/jwk"
	"github.com/spf13/cobra"
	"github.com/zalando/go-keyring"
)

// captureReport calls reportToken and returns what it wrote to stdout and
// what it logged.
func captureReport(t *testing.T, raw bool, message, token string) (stdout, logged string) {
	t.Helper()
	var outBuf, logBuf bytes.Buffer
	cmd := &cobra.Command{}
	cmd.SetOut(&outBuf)
	log.SetOutput(&logBuf)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })

	reportToken(cmd, raw, message, token)
	return outBuf.String(), logBuf.String()
}

func TestReportTokenRaw(t *testing.T) {
	stdout, logged := captureReport(t, true, "Generated maskinporten token.", "the-token")
	if stdout != "the-token\n" {
		t.Errorf("stdout = %q, want %q", stdout, "the-token\n")
	}
	if logged != "" {
		t.Errorf("log = %q, want nothing logged with raw", logged)
	}
}

func TestReportTokenLogsWithoutRaw(t *testing.T) {
	stdout, logged := captureReport(t, false, "Generated maskinporten token.", "the-token")
	if stdout != "" {
		t.Errorf("stdout = %q, want nothing without raw", stdout)
	}
	if !strings.Contains(logged, "INFO Generated maskinporten token. token=the-token") {
		t.Errorf("log = %q, want the token logged at info level", logged)
	}
}

func TestMaskinportenURLs(t *testing.T) {
	tests := []struct {
		env, tokenURL, audience string
	}{
		{"test", "https://test.maskinporten.no/token", "https://test.maskinporten.no/"},
		{"prod", "https://maskinporten.no/token", "https://maskinporten.no/"},
	}
	for _, tc := range tests {
		if got := maskinportenBaseURL(tc.env) + maskinportenTokenPath; got != tc.tokenURL {
			t.Errorf("token URL for %v = %q, want %q", tc.env, got, tc.tokenURL)
		}
		if got := maskinportenAudience(tc.env); got != tc.audience {
			t.Errorf("audience for %v = %q, want %q", tc.env, got, tc.audience)
		}
	}
}

const (
	testClientID = "1b671a64-40d5-491e-99b0-da01ff1f3341"
	testKid      = "test-kid"
)

var (
	testRSAKeyOnce sync.Once
	testRSAKeyVal  *rsa.PrivateKey
)

// testRSAKey returns an RSA key for the tests. It is generated once, since
// that is slow.
func testRSAKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	testRSAKeyOnce.Do(func() {
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			panic(err)
		}
		testRSAKeyVal = key
	})
	return testRSAKeyVal
}

// testJWK returns key as a JWK in JSON, with kid as its "kid" unless kid is
// empty.
func testJWK(t *testing.T, key any, kid string) []byte {
	t.Helper()
	k, err := jwk.New(key)
	if err != nil {
		t.Fatalf("jwk.New: %v", err)
	}
	if kid != "" {
		if err := k.Set(jwk.KeyIDKey, kid); err != nil {
			t.Fatalf("setting kid: %v", err)
		}
	}
	data, err := json.Marshal(k)
	if err != nil {
		t.Fatalf("marshalling the JWK: %v", err)
	}
	return data
}

// fakeStore stands in for the credential store in package secrets, so tests
// don't touch the real keychain or index.json. Keys are kept in go-keyring's
// in-memory mock, and client IDs in a map.
type fakeStore struct {
	index map[string]string // name -> client ID
}

const fakeStoreService = "mtg-test"

// useFakeStore points lookupCredentials and addCredentials at a new, empty
// fakeStore for the rest of the test.
func useFakeStore(t *testing.T) *fakeStore {
	t.Helper()
	keyring.MockInit()
	s := &fakeStore{index: map[string]string{}}

	origLookup, origAdd := lookupCredentials, addCredentials
	lookupCredentials, addCredentials = s.get, s.add
	t.Cleanup(func() { lookupCredentials, addCredentials = origLookup, origAdd })
	return s
}

func (s *fakeStore) add(name, clientID, encodedKey string) error {
	if _, ok := s.index[name]; ok {
		return fmt.Errorf("a credential set named %v already exists", name)
	}
	if err := keyring.Set(fakeStoreService, name, encodedKey); err != nil {
		return err
	}
	s.index[name] = clientID
	return nil
}

func (s *fakeStore) get(name string) (string, string, error) {
	clientID, ok := s.index[name]
	if !ok {
		return "", "", fmt.Errorf("no credential set named %v exists", name)
	}
	encodedKey, err := keyring.Get(fakeStoreService, name)
	if err != nil {
		return "", "", err
	}
	return clientID, encodedKey, nil
}

// addTestCredentials stores the test key as the credential set "my-client".
func (s *fakeStore) addTestCredentials(t *testing.T) {
	t.Helper()
	encoded := base64.StdEncoding.EncodeToString(testJWK(t, testRSAKey(t), testKid))
	if err := s.add("my-client", testClientID, encoded); err != nil {
		t.Fatalf("adding test credentials: %v", err)
	}
}

// fakeMaskinporten is a local stand-in for Maskinporten's token endpoint.
type fakeMaskinporten struct {
	*httptest.Server
	env string // the env the token URL was built for

	mu          sync.Mutex
	requests    int
	method      string
	path        string
	contentType string
	form        url.Values
}

// startFakeMaskinporten starts a server that answers every request with
// status and body, and points maskinportenBaseURL at it for the rest of the
// test.
func startFakeMaskinporten(t *testing.T, status int, body string) *fakeMaskinporten {
	t.Helper()
	f := &fakeMaskinporten{}
	f.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		f.mu.Lock()
		f.requests++
		f.method, f.path = r.Method, r.URL.Path
		f.contentType = r.Header.Get("Content-Type")
		f.form = r.PostForm
		f.mu.Unlock()
		w.WriteHeader(status)
		io.WriteString(w, body)
	}))
	t.Cleanup(f.Close)

	orig := maskinportenBaseURL
	maskinportenBaseURL = func(env string) string {
		f.env = env
		return f.URL
	}
	t.Cleanup(func() { maskinportenBaseURL = orig })
	return f
}

func (f *fakeMaskinporten) requestCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.requests
}

// grant checks that exactly one token request was sent, as a form POST to the
// token path with the JWT bearer grant type, and returns its assertion.
func (f *fakeMaskinporten) grant(t *testing.T) string {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.requests != 1 {
		t.Fatalf("Maskinporten got %d requests, want 1", f.requests)
	}
	if f.method != http.MethodPost {
		t.Errorf("method = %v, want POST", f.method)
	}
	if f.path != maskinportenTokenPath {
		t.Errorf("path = %q, want %q", f.path, maskinportenTokenPath)
	}
	if f.contentType != "application/x-www-form-urlencoded" {
		t.Errorf("Content-Type = %q, want a form", f.contentType)
	}
	if got, want := f.form.Get("grant_type"), "urn:ietf:params:oauth:grant-type:jwt-bearer"; got != want {
		t.Errorf("grant_type = %q, want %q", got, want)
	}
	return f.form.Get("assertion")
}

const mpTokenResponse = `{"access_token":"mp-token","token_type":"Bearer","expires_in":119}`

func executeToken(t *testing.T, args ...string) (stdout, stderr, logged string, err error) {
	t.Helper()
	return executeCommand(t, strings.NewReader(""), append([]string{"token"}, args...)...)
}

func TestTokenCommandRaw(t *testing.T) {
	useFakeStore(t).addTestCredentials(t)
	startFakeMaskinporten(t, 200, mpTokenResponse)

	stdout, _, logged, err := executeToken(t, "-c", "my-client", "--test", "-s", "scope:one", "--raw")
	if err != nil {
		t.Fatalf("token: %v", err)
	}
	if stdout != "mp-token\n" {
		t.Errorf("stdout = %q, want %q", stdout, "mp-token\n")
	}
	if logged != "" {
		t.Errorf("log = %q, want nothing logged with --raw", logged)
	}
}

func TestTokenCommandWithoutRawLogsTheToken(t *testing.T) {
	useFakeStore(t).addTestCredentials(t)
	startFakeMaskinporten(t, 200, mpTokenResponse)

	stdout, _, logged, err := executeToken(t, "-c", "my-client", "--test", "-s", "scope:one")
	if err != nil {
		t.Fatalf("token: %v", err)
	}
	if stdout != "" {
		t.Errorf("stdout = %q, want nothing without --raw", stdout)
	}
	if !strings.Contains(logged, "Generated maskinporten token.") || !strings.Contains(logged, "token=mp-token") {
		t.Errorf("log = %q, want the Maskinporten token logged", logged)
	}
}

func TestTokenCommandSendsSignedGrant(t *testing.T) {
	tests := []struct {
		flag     string
		env      string
		audience string
	}{
		{flag: "--test", env: "test", audience: "https://test.maskinporten.no/"},
		{flag: "--prod", env: "prod", audience: "https://maskinporten.no/"},
	}

	for _, tc := range tests {
		t.Run(tc.flag, func(t *testing.T) {
			useFakeStore(t).addTestCredentials(t)
			fake := startFakeMaskinporten(t, 200, mpTokenResponse)

			_, _, _, err := executeToken(t, "-c", "my-client", tc.flag, "-s", "scope:one,scope:two", "-s", "scope:three", "--raw")
			if err != nil {
				t.Fatalf("token: %v", err)
			}
			if fake.env != tc.env {
				t.Errorf("token URL built for env %q, want %q", fake.env, tc.env)
			}

			grant, err := jwt.Parse(fake.grant(t), func(*jwt.Token) (any, error) {
				return &testRSAKey(t).PublicKey, nil
			}, jwt.WithValidMethods([]string{"RS256"}), jwt.WithExpirationRequired())
			if err != nil {
				t.Fatalf("the grant is not a valid JWT signed with the test key: %v", err)
			}

			if kid := grant.Header["kid"]; kid != testKid {
				t.Errorf("kid = %v, want %q", kid, testKid)
			}
			claims := grant.Claims.(jwt.MapClaims)
			want := map[string]any{
				"aud":   tc.audience,
				"iss":   testClientID,
				"scope": "scope:one scope:two scope:three",
			}
			for name, value := range want {
				if claims[name] != value {
					t.Errorf("%v = %v, want %v", name, claims[name], value)
				}
			}
			iat, _ := claims["iat"].(float64)
			exp, _ := claims["exp"].(float64)
			if exp-iat != 120 {
				t.Errorf("exp - iat = %v seconds, want 120", exp-iat)
			}
			if jti, _ := claims["jti"].(string); jti == "" {
				t.Error("jti is empty")
			}
		})
	}
}

func TestTokenCommandExchangeRaw(t *testing.T) {
	useFakeStore(t).addTestCredentials(t)
	startFakeMaskinporten(t, 200, mpTokenResponse)
	altinn := startFakeAltinn(t, 200, "altinn-token\n")

	stdout, _, logged, err := executeToken(t, "-c", "my-client", "--test", "-s", "scope:one", "--exchange", "tt02", "--raw")
	if err != nil {
		t.Fatalf("token: %v", err)
	}
	if stdout != "altinn-token\n" {
		t.Errorf("stdout = %q, want %q", stdout, "altinn-token\n")
	}
	if logged != "" {
		t.Errorf("log = %q, want nothing logged with --raw", logged)
	}
	altinn.checkRequest(t, "mp-token")
	if altinn.env != "tt02" {
		t.Errorf("exchange URL built for env %q, want tt02", altinn.env)
	}
}

func TestTokenCommandErrors(t *testing.T) {
	tests := []struct {
		name           string
		args           []string
		mpStatus       int
		mpBody         string
		altinnStatus   int
		wantErr        []string
		mpRequests     int
		altinnRequests int
	}{
		{
			name:       "Maskinporten error",
			args:       []string{"-c", "my-client", "--test", "-s", "scope:one", "--raw"},
			mpStatus:   400,
			mpBody:     `{"error":"invalid_grant"}`,
			wantErr:    []string{"Maskinporten returned 400 Bad Request", "invalid_grant"},
			mpRequests: 1,
		},
		{
			name:       "Maskinporten error page",
			args:       []string{"-c", "my-client", "--prod", "-s", "scope:one", "--raw"},
			mpStatus:   502,
			mpBody:     "<html>Bad Gateway</html>",
			wantErr:    []string{"Maskinporten returned 502 Bad Gateway"},
			mpRequests: 1,
		},
		{
			name:       "no access_token",
			args:       []string{"-c", "my-client", "--test", "-s", "scope:one", "--raw"},
			mpStatus:   200,
			mpBody:     `{"token_type":"Bearer"}`,
			wantErr:    []string{"no access_token"},
			mpRequests: 1,
		},
		{
			name:       "response is not JSON",
			args:       []string{"-c", "my-client", "--test", "-s", "scope:one", "--raw"},
			mpStatus:   200,
			mpBody:     "mp-token",
			wantErr:    []string{"parsing the response from Maskinporten"},
			mpRequests: 1,
		},
		{
			name:    "unknown credential set",
			args:    []string{"-c", "nope", "--test", "-s", "scope:one", "--raw"},
			wantErr: []string{"no credential set named nope exists"},
		},
		{
			name:    "unknown Altinn env",
			args:    []string{"-c", "my-client", "--test", "-s", "scope:one", "--exchange", "test", "--raw"},
			wantErr: []string{`unknown Altinn environment "test"`},
		},
		{
			name:    "--test=false",
			args:    []string{"-c", "my-client", "--test=false", "-s", "scope:one", "--raw"},
			wantErr: []string{"--test or --prod"},
		},
		{
			name:           "Altinn error",
			args:           []string{"-c", "my-client", "--test", "-s", "scope:one", "--exchange", "tt02", "--raw"},
			altinnStatus:   401,
			wantErr:        []string{"Altinn token exchange returned 401 Unauthorized"},
			mpRequests:     1,
			altinnRequests: 1,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if tc.mpStatus == 0 {
				tc.mpStatus, tc.mpBody = 200, mpTokenResponse
			}
			if tc.altinnStatus == 0 {
				tc.altinnStatus = 200
			}
			useFakeStore(t).addTestCredentials(t)
			mp := startFakeMaskinporten(t, tc.mpStatus, tc.mpBody)
			altinn := startFakeAltinn(t, tc.altinnStatus, "altinn-token")

			stdout, stderr, _, err := executeToken(t, tc.args...)
			if err == nil {
				t.Fatalf("token: err = nil, want an error")
			}
			for _, want := range tc.wantErr {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("error %q does not contain %q", err, want)
				}
			}
			// stdout is also where Cobra would print the usage text.
			if stdout != "" {
				t.Errorf("stdout = %q, want nothing on a failure", stdout)
			}
			if want := "Error: " + err.Error(); !strings.Contains(stderr, want) {
				t.Errorf("stderr = %q, want it to contain %q", stderr, want)
			}
			if n := mp.requestCount(); n != tc.mpRequests {
				t.Errorf("Maskinporten got %d requests, want %d", n, tc.mpRequests)
			}
			if n := altinn.requestCount(); n != tc.altinnRequests {
				t.Errorf("Altinn got %d requests, want %d", n, tc.altinnRequests)
			}
		})
	}
}

func TestTokenCommandFlagErrors(t *testing.T) {
	tests := []struct {
		name    string
		args    []string
		wantErr string
	}{
		{name: "no --credentials", args: []string{"--test"}, wantErr: `required flag(s) "credentials" not set`},
		{name: "no --test or --prod", args: []string{"-c", "my-client"}, wantErr: "[test prod] is required"},
		{name: "--test and --prod", args: []string{"-c", "my-client", "--test", "--prod"}, wantErr: "none of the others can be"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			useFakeStore(t).addTestCredentials(t)
			mp := startFakeMaskinporten(t, 200, mpTokenResponse)

			_, _, _, err := executeToken(t, tc.args...)
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("token: err = %v, want an error containing %q", err, tc.wantErr)
			}
			if n := mp.requestCount(); n != 0 {
				t.Errorf("Maskinporten got %d requests, want none", n)
			}
		})
	}
}

func TestGenerateIsGone(t *testing.T) {
	useFakeStore(t).addTestCredentials(t)
	mp := startFakeMaskinporten(t, 200, mpTokenResponse)

	stdout, stderr, _, err := executeCommand(t, strings.NewReader(""), "generate", "-c", "my-client", "--test", "--raw")
	if err == nil || !strings.Contains(err.Error(), `unknown command "generate" for "mtg"`) {
		t.Fatalf("generate: err = %v, want an unknown command error", err)
	}
	if !strings.Contains(stderr, "Did you mean this?\n\ttoken") {
		t.Errorf("stderr = %q, want it to suggest 'token'", stderr)
	}
	if strings.Contains(stdout, "mp-token") || mp.requestCount() != 0 {
		t.Error("generate got a token, want it to fail")
	}
}

// A key stored before 'credentials add' checked keys is checked by token.
func TestTokenCommandInvalidStoredKey(t *testing.T) {
	store := useFakeStore(t)
	noKid := base64.StdEncoding.EncodeToString(testJWK(t, testRSAKey(t), ""))
	if err := store.add("old", testClientID, noKid); err != nil {
		t.Fatal(err)
	}
	mp := startFakeMaskinporten(t, 200, mpTokenResponse)

	stdout, _, _, err := executeToken(t, "-c", "old", "--test", "-s", "scope:one", "--raw")
	want := `credential set "old" has an invalid key: the JWK has no "kid"`
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("token: err = %v, want an error containing %q", err, want)
	}
	if stdout != "" {
		t.Errorf("stdout = %q, want nothing on a failure", stdout)
	}
	if n := mp.requestCount(); n != 0 {
		t.Errorf("Maskinporten got %d requests, want none", n)
	}
}

// The error from the credential lookup, such as a keychain error, is wrapped,
// not replaced.
func TestTokenCommandWrapsLookupError(t *testing.T) {
	cause := errors.New("keychain is locked")
	orig := lookupCredentials
	lookupCredentials = func(string) (string, string, error) { return "", "", cause }
	t.Cleanup(func() { lookupCredentials = orig })
	startFakeMaskinporten(t, 200, mpTokenResponse)

	_, _, _, err := executeToken(t, "-c", "my-client", "--test", "-s", "scope:one", "--raw")
	if !errors.Is(err, cause) {
		t.Fatalf("token: err = %v, want it to wrap %v", err, cause)
	}
}
