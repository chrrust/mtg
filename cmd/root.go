package cmd

import (
	"os"

	"github.com/charmbracelet/log"
	"github.com/spf13/cobra"
)

var logLevel string

// rootCmd represents the base command when called without any subcommands
var rootCmd = &cobra.Command{
	Use:   "mtg",
	Short: "Maskinporten token generator",
	Long: `mtg gets access tokens from Maskinporten and can exchange them for Altinn
tokens.

It signs a JWT grant with a Maskinporten client's private key (JWK), sends it
to Maskinporten and prints the access token it gets back. 'mtg exchange'
turns a Maskinporten token you already have into an Altinn token.

Getting started:
  1. Store the client's ID and private key under a name of your choice:
       mtg credentials add my-client
  2. Get a token with them:
       mtg generate -c my-client --test -s <scope>

Tokens are written to the log on stderr. Add --raw to 'generate' or
'exchange' to write only the token to stdout, for pipes and scripts:
  mtg generate -c my-client --test -s <scope> --raw | mtg exchange --env tt02

Private keys are kept in the operating system's keychain. Names and client IDs
are kept in index.json in your user config folder ('mtg credentials --help'
shows where).`,
	PersistentPreRun: func(cmd *cobra.Command, args []string) {
		switch logLevel {
		case "debug":
			log.SetLevel(log.DebugLevel)
		case "info":
			log.SetLevel(log.InfoLevel)
		case "warn":
			log.SetLevel(log.WarnLevel)
		case "error":
			log.SetLevel(log.ErrorLevel)
		default:
			log.SetLevel(log.InfoLevel)
			log.Warn("Invalid log level specified. Using 'info' level.")
		}
	},
}

// Execute adds all child commands to the root command and sets flags appropriately.
// This is called by main.main(). It only needs to happen once to the rootCmd.
func Execute() {
	err := rootCmd.Execute()
	if err != nil {
		os.Exit(1)
	}
}

func init() {
	rootCmd.PersistentFlags().StringVar(&logLevel, "log-level", "info", "Log `level`: debug, info, warn or error")
}
