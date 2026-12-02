package cmd

import (
	"github.com/charmbracelet/log"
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
	Run: func(cmd *cobra.Command, args []string) {
		err := secrets.Remove(args[0])
		if err != nil {
			log.Fatal("Failed to remove secret from secret store", "err", err)
		}
	},
}

func init() {
	credentialsCmd.AddCommand(removeCmd)
}
