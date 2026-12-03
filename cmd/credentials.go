package cmd

import (
	"github.com/spf13/cobra"
)

// credentialsCmd represents the credentials command
var credentialsCmd = &cobra.Command{
	Use:   "credentials",
	Short: "Manage the credential sets used to sign token requests",
	Long: `Manage credential sets.

A credential set is a Maskinporten client ID and that client's private key
(a JWK), stored under a name you choose. Pass the name to
'mtg token -c <name>' to get a token for that client.

The private key is stored in the operating system's keychain, under the
service "maskinporten-token-generator". The name and client ID are stored in
index.json in your user config folder:
  Linux:    ~/.config/mtg/index.json, or $XDG_CONFIG_HOME/mtg/index.json
            if XDG_CONFIG_HOME is set
  macOS:    ~/Library/Application Support/mtg/index.json
  Windows:  %AppData%\mtg\index.json`,
	Example: `  mtg credentials add my-client
  mtg credentials add my-client --client-id <client-id> --jwk-file key.json
  mtg credentials list
  mtg credentials remove my-client`,
}

func init() {
	rootCmd.AddCommand(credentialsCmd)
}
