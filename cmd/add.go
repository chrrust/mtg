package cmd

import (
	"fmt"
	"mtg/secrets"
	"strings"

	"github.com/google/uuid"
	"github.com/manifoldco/promptui"
	"github.com/spf13/cobra"
)

// addCmd represents the add command
var addCmd = &cobra.Command{
	Use:   "add <name>",
	Short: "Store a new credential set under the given name",
	Long: `Store a new credential set under the given name.

You are prompted for:
  Client ID            The Maskinporten client ID (a UUID).
  Base64 Encoded JWK   The client's private RSA key as a JWK, base64-encoded.
                       The JWK must include the "kid" of the key registered
                       on the Maskinporten client.

To base64-encode a JWK file without line breaks:
  Linux:       base64 -w0 key.json
  macOS:       base64 -i key.json
  PowerShell:  [Convert]::ToBase64String([IO.File]::ReadAllBytes("key.json"))

The name must not be in use already. To replace a credential set, remove it
first with 'mtg credentials remove <name>'.`,
	Example: `  mtg credentials add my-client-test`,
	Args:    cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		cmd.SilenceUsage = true

		name := args[0]

		clientIdPrompt := promptui.Prompt{
			Label:    "Client ID",
			Validate: validateUuid,
		}

		clientId, err := clientIdPrompt.Run()
		if err != nil {
			return fmt.Errorf("prompting for the client ID: %w", err)
		}

		encodedJwkPrompt := promptui.Prompt{
			Label: "Base64 Encoded JWK",
		}

		encodedJwk, err := encodedJwkPrompt.Run()
		if err != nil {
			return fmt.Errorf("prompting for the JWK: %w", err)
		}

		err = secrets.Add(name, strings.TrimSpace(clientId), strings.TrimSpace(encodedJwk))
		if err != nil {
			return fmt.Errorf("storing the credential set: %w", err)
		}
		return nil
	},
}

func init() {
	credentialsCmd.AddCommand(addCmd)
}

func validateUuid(clientId string) error {
	_, err := uuid.Parse(clientId)
	return err
}
