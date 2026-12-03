package cmd

import (
	"bytes"
	"io"
	"os"
	"testing"

	"github.com/charmbracelet/log"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

// resetCommands sets every flag of c and its subcommands back to its default
// and turns the usage text back on, since Cobra keeps both between runs.
func resetCommands(c *cobra.Command) {
	c.SilenceUsage = false
	resetFlags(c.Flags())
	resetFlags(c.PersistentFlags())
	for _, sub := range c.Commands() {
		resetCommands(sub)
	}
}

func resetFlags(flags *pflag.FlagSet) {
	flags.VisitAll(func(f *pflag.Flag) {
		if v, ok := f.Value.(pflag.SliceValue); ok {
			// Set would add the default to the slice instead of replacing it.
			v.Replace([]string{})
		} else {
			f.Value.Set(f.DefValue)
		}
		f.Changed = false
	})
}

// executeCommand runs 'mtg args...' through Cobra with stdin as its input. It
// returns what was written to stdout, Cobra's error output, what was logged,
// and the error from Execute.
func executeCommand(t *testing.T, stdin io.Reader, args ...string) (stdout, stderr, logged string, err error) {
	t.Helper()
	var outBuf, errBuf, logBuf bytes.Buffer

	resetCommands(rootCmd)
	rootCmd.SetIn(stdin)
	rootCmd.SetOut(&outBuf)
	rootCmd.SetErr(&errBuf)
	rootCmd.SetArgs(args)
	log.SetOutput(&logBuf)
	t.Cleanup(func() {
		rootCmd.SetIn(nil)
		rootCmd.SetOut(nil)
		rootCmd.SetErr(nil)
		rootCmd.SetArgs(nil)
		log.SetOutput(os.Stderr)
		resetCommands(rootCmd)
	})

	err = rootCmd.Execute()
	return outBuf.String(), errBuf.String(), logBuf.String(), err
}

// Every command returns its errors, so Cobra prints them all the same way.
func TestCommandsUseRunE(t *testing.T) {
	for _, c := range []*cobra.Command{tokenCmd, exchangeCmd, addCmd, listCmd, removeCmd} {
		if c.Run != nil || c.RunE == nil {
			t.Errorf("%v: want RunE and no Run", c.CommandPath())
		}
	}
}
