package cmd

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/chrrust/mtg/secrets"
	"github.com/google/uuid"
	"github.com/manifoldco/promptui"
	"github.com/spf13/cobra"
)

// addCmd represents the add command
var addCmd = &cobra.Command{
	Use:   "add <name>",
	Short: "Store a new credential set under the given name",
	Long: `Store a new credential set under the given name.

A credential set is a Maskinporten client ID and the client's private RSA
key as a JWK. The JWK must include the "kid" of the key registered on the
Maskinporten client. mtg checks the key before it stores it.

Give the values with flags, or leave them out to be prompted for them:
  --client-id   The Maskinporten client ID (a UUID).
  --jwk-file    A file with the JWK, as JSON or base64-encoded. Use - to
                read it from stdin. Then --client-id must be given too.

mtg only prompts when stdin is a terminal, so pass both flags in scripts.
The JWK itself is never taken as a flag value, since flag values end up in
your shell history and in the process list.

The prompt takes the JWK base64-encoded, or as JSON on one line. A JWK file
doesn't need to be base64-encoded, but it can be. To base64-encode a JWK
file without line breaks:
  Linux:       base64 -w0 key.json
  macOS:       base64 -i key.json
  PowerShell:  [Convert]::ToBase64String([IO.File]::ReadAllBytes("key.json"))

The private key is stored in the operating system's keychain. On Linux that
is the Secret Service (for example GNOME Keyring), which must be running.
Headless machines, such as most CI runners, usually don't have one.

The name must not be in use already. To replace a credential set, remove it
first with 'mtg credentials remove <name>'.`,
	Example: `  # Prompt for the client ID and the JWK
  mtg credentials add my-client

  # No prompts: read the JWK from a JSON file
  mtg credentials add my-client --client-id <client-id> --jwk-file key.json

  # Read the JWK from stdin, for example from a password manager
  pass show my-client-jwk |
    mtg credentials add my-client --client-id <client-id> --jwk-file -`,
	Args: cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		cmd.SilenceUsage = true

		name := args[0]
		clientID, _ := cmd.Flags().GetString("client-id")
		jwkFile, _ := cmd.Flags().GetString("jwk-file")
		hasClientID := cmd.Flags().Changed("client-id")
		hasJWKFile := jwkFile != ""

		in := cmd.InOrStdin()
		canPrompt := isTerminal(in)

		// Check the flags before reading or prompting for anything.
		if jwkFile == "-" {
			if !hasClientID {
				return errors.New("--jwk-file - reads the JWK from stdin, so --client-id must be given too")
			}
			if canPrompt {
				// Reading would wait for someone to type a JWK.
				return errors.New("--jwk-file - reads the JWK from stdin, but nothing is piped in: pipe the JWK in, or leave out --jwk-file to be prompted for it")
			}
		}
		if !canPrompt {
			var missing []string
			if !hasClientID {
				missing = append(missing, "--client-id")
			}
			if !hasJWKFile {
				missing = append(missing, "--jwk-file")
			}
			if len(missing) > 0 {
				return fmt.Errorf("stdin is not a terminal, so mtg can't prompt: pass %v", strings.Join(missing, " and "))
			}
		}
		if hasClientID {
			clientID = strings.TrimSpace(clientID)
			if err := validateUuid(clientID); err != nil {
				return fmt.Errorf("the client ID %q is not a UUID: %w", clientID, err)
			}
		}

		var key *clientKey
		if hasJWKFile {
			var err error
			if key, err = readKeyFile(jwkFile, in); err != nil {
				return err
			}
		}

		if !hasClientID {
			input, err := prompt(promptui.Prompt{Label: "Client ID", Validate: validateUuid}, "client ID")
			if err != nil {
				return err
			}
			clientID = strings.TrimSpace(input)
		}

		if key == nil {
			input, err := prompt(promptui.Prompt{Label: "JWK (base64, or JSON on one line)"}, "JWK")
			if err != nil {
				return err
			}
			if key, err = parseClientKey(input); err != nil {
				return err
			}
		}

		if err := addCredentials(name, clientID, key.encoded); err != nil {
			return fmt.Errorf("storing the credential set: %w", err)
		}
		return nil
	},
}

func init() {
	credentialsCmd.AddCommand(addCmd)

	addCmd.Flags().String("client-id", "", "Maskinporten client `ID` (a UUID)")
	addCmd.Flags().String("jwk-file", "", "Read the JWK from `path`, as JSON or base64 (- for stdin)")
}

// addCredentials stores a credential set. It is a variable so tests don't
// need a keychain and don't write index.json.
var addCredentials = secrets.Add

// readKeyFile reads and checks the JWK in path, or in stdin if path is "-".
func readKeyFile(path string, stdin io.Reader) (*clientKey, error) {
	var data []byte
	var err error
	if path == "-" {
		path = "stdin"
		data, err = io.ReadAll(stdin)
	} else {
		data, err = os.ReadFile(path)
	}
	if err != nil {
		return nil, fmt.Errorf("reading the JWK: %w", err)
	}

	key, err := parseClientKey(string(data))
	if err != nil {
		return nil, fmt.Errorf("%v: %w", path, err)
	}
	return key, nil
}

// prompt runs p and returns what was entered. what names the value in errors.
func prompt(p promptui.Prompt, what string) (string, error) {
	value, err := p.Run()
	if errors.Is(err, promptui.ErrInterrupt) || errors.Is(err, promptui.ErrEOF) {
		return "", fmt.Errorf("no %v entered", what)
	}
	if err != nil {
		return "", fmt.Errorf("prompting for the %v: %w", what, err)
	}
	return value, nil
}

func validateUuid(clientId string) error {
	_, err := uuid.Parse(clientId)
	return err
}
