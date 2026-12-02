package cmd

import (
	"bytes"
	"os"
	"strings"
	"testing"

	"github.com/charmbracelet/log"
	"github.com/spf13/cobra"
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
