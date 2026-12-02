package cmd

import (
	"bytes"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"testing/iotest"

	"github.com/charmbracelet/log"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

func TestReadToken(t *testing.T) {
	tests := []struct {
		name       string
		args       []string
		stdin      string
		isTerminal bool
		want       string
		wantErr    string
	}{
		{name: "argument", args: []string{"arg-token"}, stdin: "stdin-token", want: "arg-token"},
		{name: "argument with whitespace", args: []string{" arg-token\n"}, want: "arg-token"},
		{name: "argument while stdin is a terminal", args: []string{"arg-token"}, isTerminal: true, want: "arg-token"},
		{name: "dash reads stdin", args: []string{"-"}, stdin: "stdin-token\n", want: "stdin-token"},
		{name: "no argument reads stdin", stdin: "stdin-token\n", want: "stdin-token"},
		{name: "stdin with spaces and newlines", stdin: "  stdin-token  \r\n\n", want: "stdin-token"},
		{name: "empty stdin", stdin: "", wantErr: "no token on stdin"},
		{name: "whitespace-only stdin", stdin: " \n\t\n", wantErr: "no token on stdin"},
		{name: "empty argument", args: []string{"  "}, wantErr: "the token argument is empty"},
		// stdin holds a token in these two, to show that it is not read.
		{name: "stdin is a terminal", stdin: "stdin-token", isTerminal: true, wantErr: "pipe a token in or pass it as an argument"},
		{name: "dash while stdin is a terminal", args: []string{"-"}, stdin: "stdin-token", isTerminal: true, wantErr: "pipe a token in or pass it as an argument"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := readToken(tc.args, strings.NewReader(tc.stdin), tc.isTerminal)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("readToken: got (%q, %v), want an error containing %q", got, err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("readToken: %v", err)
			}
			if got != tc.want {
				t.Errorf("readToken = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestReadTokenStdinError(t *testing.T) {
	_, err := readToken(nil, iotest.ErrReader(errors.New("boom")), false)
	if err == nil || !strings.Contains(err.Error(), "boom") {
		t.Fatalf("readToken: err = %v, want the read error", err)
	}
}

func TestIsTerminal(t *testing.T) {
	if isTerminal(strings.NewReader("token")) {
		t.Error("isTerminal(strings.Reader) = true, want false")
	}

	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	defer w.Close()
	if isTerminal(r) {
		t.Error("isTerminal(pipe) = true, want false")
	}

	f, err := os.Create(filepath.Join(t.TempDir(), "token.txt"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if isTerminal(f) {
		t.Error("isTerminal(regular file) = true, want false")
	}
}

func TestAltinnBaseURL(t *testing.T) {
	tests := map[string]string{
		"tt02": "https://platform.tt02.altinn.no/authentication/api/v1/exchange/maskinporten",
		"prod": "https://platform.altinn.no/authentication/api/v1/exchange/maskinporten",
	}
	for env, want := range tests {
		if got := altinnBaseURL(env) + altinnExchangePath; got != want {
			t.Errorf("exchange URL for %v = %q, want %q", env, got, want)
		}
	}
}

// fakeAltinn is a local stand-in for the Altinn token exchange endpoint.
type fakeAltinn struct {
	*httptest.Server
	env string // the env the exchange URL was built for

	mu       sync.Mutex
	requests int
	method   string
	path     string
	auth     string
}

// startFakeAltinn starts a server that answers every request with status and
// body, and points altinnBaseURL at it for the rest of the test.
func startFakeAltinn(t *testing.T, status int, body string) *fakeAltinn {
	t.Helper()
	f := &fakeAltinn{}
	f.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.requests++
		f.method, f.path, f.auth = r.Method, r.URL.Path, r.Header.Get("Authorization")
		f.mu.Unlock()
		w.WriteHeader(status)
		io.WriteString(w, body)
	}))
	t.Cleanup(f.Close)

	orig := altinnBaseURL
	altinnBaseURL = func(env string) string {
		f.env = env
		return f.URL
	}
	t.Cleanup(func() { altinnBaseURL = orig })
	return f
}

// checkRequest checks that exactly one exchange request was sent, and that it
// was a GET to the exchange path with token as the bearer token.
func (f *fakeAltinn) checkRequest(t *testing.T, token string) {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.requests != 1 {
		t.Fatalf("Altinn got %d requests, want 1", f.requests)
	}
	if f.method != http.MethodGet {
		t.Errorf("method = %v, want GET", f.method)
	}
	if f.path != altinnExchangePath {
		t.Errorf("path = %q, want %q", f.path, altinnExchangePath)
	}
	if want := "Bearer " + token; f.auth != want {
		t.Errorf("Authorization = %q, want %q", f.auth, want)
	}
}

func (f *fakeAltinn) requestCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.requests
}

// closeTracker is an http.RoundTripper that counts response bodies that are
// opened and closed.
type closeTracker struct {
	base           http.RoundTripper
	opened, closed int
}

func (c *closeTracker) RoundTrip(r *http.Request) (*http.Response, error) {
	resp, err := c.base.RoundTrip(r)
	if err != nil {
		return nil, err
	}
	c.opened++
	resp.Body = &trackedBody{ReadCloser: resp.Body, tracker: c}
	return resp, nil
}

type trackedBody struct {
	io.ReadCloser
	tracker *closeTracker
}

func (b *trackedBody) Close() error {
	b.tracker.closed++
	return b.ReadCloser.Close()
}

func TestExchangeForAltinnToken(t *testing.T) {
	longBody := strings.Repeat("x", maxErrorBodyLen+1)

	tests := []struct {
		name       string
		status     int
		body       string
		want       string
		wantErr    []string
		notInError string
	}{
		{name: "bare token", status: 200, body: "altinn-token", want: "altinn-token"},
		{name: "bare token with newline", status: 200, body: "altinn-token\n", want: "altinn-token"},
		{name: "quoted token", status: 200, body: `"altinn-token"`, want: "altinn-token"},
		{name: "quoted token with whitespace", status: 200, body: " \"altinn-token\"\r\n", want: "altinn-token"},
		{name: "empty body", status: 200, body: "", wantErr: []string{"empty token"}},
		{name: "empty quoted body", status: 200, body: `""`, wantErr: []string{"empty token"}},
		{name: "error with short body", status: 401, body: "token expired\n", wantErr: []string{"401 Unauthorized", "token expired"}},
		{name: "error with long body", status: 500, body: longBody, wantErr: []string{"500 Internal Server Error"}, notInError: longBody},
		{name: "error without body", status: 403, body: "", wantErr: []string{"403 Forbidden"}},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			fake := startFakeAltinn(t, tc.status, tc.body)
			tracker := &closeTracker{base: fake.Client().Transport}
			client := &http.Client{Transport: tracker}

			got, err := exchangeForAltinnToken(client, "tt02", "mp-token")

			fake.checkRequest(t, "mp-token")
			if fake.env != "tt02" {
				t.Errorf("exchange URL built for env %q, want tt02", fake.env)
			}
			if tracker.opened != 1 || tracker.closed != 1 {
				t.Errorf("response bodies: %d opened, %d closed, want 1 and 1", tracker.opened, tracker.closed)
			}

			if len(tc.wantErr) > 0 {
				if err == nil {
					t.Fatalf("exchangeForAltinnToken = %q, want an error", got)
				}
				for _, want := range tc.wantErr {
					if !strings.Contains(err.Error(), want) {
						t.Errorf("error %q does not contain %q", err, want)
					}
				}
				if tc.notInError != "" && strings.Contains(err.Error(), tc.notInError) {
					t.Errorf("error includes the response body, want it left out: %q", err)
				}
				if got != "" {
					t.Errorf("exchangeForAltinnToken returned token %q with an error", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("exchangeForAltinnToken: %v", err)
			}
			if got != tc.want {
				t.Errorf("exchangeForAltinnToken = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestExchangeForAltinnTokenRejectsUnknownEnv(t *testing.T) {
	fake := startFakeAltinn(t, 200, "altinn-token")

	_, err := exchangeForAltinnToken(fake.Client(), "test", "mp-token")
	if err == nil || !strings.Contains(err.Error(), `unknown Altinn environment "test"`) {
		t.Fatalf("err = %v, want an unknown environment error", err)
	}
	if n := fake.requestCount(); n != 0 {
		t.Errorf("Altinn got %d requests, want none", n)
	}
}

// resetFlags sets every flag of cmd back to its default, since Cobra keeps
// flag values between runs of the same command.
func resetFlags(cmd *cobra.Command) {
	cmd.Flags().VisitAll(func(f *pflag.Flag) {
		f.Value.Set(f.DefValue)
		f.Changed = false
	})
}

// executeExchange runs 'mtg exchange args...' through Cobra with stdin as its
// input. It returns what was written to stdout, Cobra's error output, what
// was logged, and the error from Execute.
func executeExchange(t *testing.T, stdin string, args ...string) (stdout, stderr, logged string, err error) {
	t.Helper()
	var outBuf, errBuf, logBuf bytes.Buffer

	resetFlags(exchangeCmd)
	exchangeCmd.SilenceUsage = false
	rootCmd.SetIn(strings.NewReader(stdin))
	rootCmd.SetOut(&outBuf)
	rootCmd.SetErr(&errBuf)
	rootCmd.SetArgs(append([]string{"exchange"}, args...))
	log.SetOutput(&logBuf)
	t.Cleanup(func() {
		rootCmd.SetIn(nil)
		rootCmd.SetOut(nil)
		rootCmd.SetErr(nil)
		rootCmd.SetArgs(nil)
		log.SetOutput(os.Stderr)
		resetFlags(exchangeCmd)
	})

	err = rootCmd.Execute()
	return outBuf.String(), errBuf.String(), logBuf.String(), err
}

func TestExchangeCommandRawFromStdin(t *testing.T) {
	fake := startFakeAltinn(t, 200, "altinn-token\n")

	stdout, _, logged, err := executeExchange(t, "  mp-token \n", "--env", "tt02", "--raw")
	if err != nil {
		t.Fatalf("exchange: %v", err)
	}
	if stdout != "altinn-token\n" {
		t.Errorf("stdout = %q, want %q", stdout, "altinn-token\n")
	}
	if logged != "" {
		t.Errorf("log = %q, want nothing logged with --raw", logged)
	}
	fake.checkRequest(t, "mp-token")
	if fake.env != "tt02" {
		t.Errorf("exchange URL built for env %q, want tt02", fake.env)
	}
}

func TestExchangeCommandRawFromArgument(t *testing.T) {
	fake := startFakeAltinn(t, 200, `"altinn-token"`)

	stdout, _, _, err := executeExchange(t, "", "--env", "prod", "--raw", "arg-token")
	if err != nil {
		t.Fatalf("exchange: %v", err)
	}
	if stdout != "altinn-token\n" {
		t.Errorf("stdout = %q, want %q", stdout, "altinn-token\n")
	}
	fake.checkRequest(t, "arg-token")
	if fake.env != "prod" {
		t.Errorf("exchange URL built for env %q, want prod", fake.env)
	}
}

func TestExchangeCommandDashReadsStdin(t *testing.T) {
	fake := startFakeAltinn(t, 200, "altinn-token")

	stdout, _, _, err := executeExchange(t, "mp-token\n", "--env", "tt02", "--raw", "-")
	if err != nil {
		t.Fatalf("exchange: %v", err)
	}
	if stdout != "altinn-token\n" {
		t.Errorf("stdout = %q, want %q", stdout, "altinn-token\n")
	}
	fake.checkRequest(t, "mp-token")
}

func TestExchangeCommandWithoutRawLogsTheToken(t *testing.T) {
	startFakeAltinn(t, 200, "altinn-token")

	stdout, _, logged, err := executeExchange(t, "mp-token", "--env", "tt02")
	if err != nil {
		t.Fatalf("exchange: %v", err)
	}
	if stdout != "" {
		t.Errorf("stdout = %q, want nothing without --raw", stdout)
	}
	if !strings.Contains(logged, "Generated Altinn token.") || !strings.Contains(logged, "token=altinn-token") {
		t.Errorf("log = %q, want the Altinn token logged", logged)
	}
}

func TestExchangeCommandErrors(t *testing.T) {
	tests := []struct {
		name     string
		status   int
		stdin    string
		args     []string
		wantErr  string
		requests int
	}{
		{name: "unknown env", stdin: "mp-token", args: []string{"--env", "nope", "--raw"}, wantErr: `unknown Altinn environment "nope"`},
		{name: "empty stdin", stdin: "", args: []string{"--env", "tt02", "--raw"}, wantErr: "no token on stdin"},
		{name: "whitespace-only stdin", stdin: "  \n", args: []string{"--env", "tt02", "--raw"}, wantErr: "no token on stdin"},
		{name: "Altinn error", status: 401, stdin: "mp-token", args: []string{"--env", "tt02", "--raw"}, wantErr: "401 Unauthorized", requests: 1},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			status := tc.status
			if status == 0 {
				status = 200
			}
			fake := startFakeAltinn(t, status, "altinn-token")

			stdout, stderr, _, err := executeExchange(t, tc.stdin, tc.args...)
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("exchange: err = %v, want an error containing %q", err, tc.wantErr)
			}
			if stdout != "" {
				t.Errorf("stdout = %q, want nothing on a failure", stdout)
			}
			if !strings.Contains(stderr, tc.wantErr) {
				t.Errorf("stderr = %q, want it to contain %q", stderr, tc.wantErr)
			}
			if n := fake.requestCount(); n != tc.requests {
				t.Errorf("Altinn got %d requests, want %d", n, tc.requests)
			}
		})
	}
}

func TestExchangeCommandFlagAndArgErrors(t *testing.T) {
	tests := []struct {
		name    string
		args    []string
		wantErr string
	}{
		{name: "missing --env", args: []string{"--raw"}, wantErr: `required flag(s) "env" not set`},
		{name: "two arguments", args: []string{"--env", "tt02", "one", "two"}, wantErr: "accepts at most 1 arg(s)"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			fake := startFakeAltinn(t, 200, "altinn-token")

			_, _, _, err := executeExchange(t, "mp-token", tc.args...)
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("exchange: err = %v, want an error containing %q", err, tc.wantErr)
			}
			if n := fake.requestCount(); n != 0 {
				t.Errorf("Altinn got %d requests, want none", n)
			}
		})
	}
}
