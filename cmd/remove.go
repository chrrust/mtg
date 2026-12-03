package cmd

import (
	"fmt"

	"github.com/chrrust/mtg/secrets"
	"github.com/spf13/cobra"
)

// removeCmd represents the remove command
var removeCmd = &cobra.Command{
	Use:   "remove <name>",
	Short: "Delete a stored credential set",
	Long: `Delete a stored credential set. Its private key is removed from the
operating system's keychain and its entry from index.json.

Run 'mtg credentials list' to see the stored names.`,
	Example: `  mtg credentials remove my-client-test`,
	Args:    cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		cmd.SilenceUsage = true

		if err := secrets.Remove(args[0]); err != nil {
			return fmt.Errorf("removing the credential set: %w", err)
		}
		return nil
	},
}

func init() {
	credentialsCmd.AddCommand(removeCmd)
}
