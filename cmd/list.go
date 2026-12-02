package cmd

import (
	"fmt"
	"github.com/charmbracelet/log"
	"github.com/chrrust/mtg/secrets"

	"github.com/chrusty/go-tableprinter"
	"github.com/spf13/cobra"
)

// listCmd represents the list command
var listCmd = &cobra.Command{
	Use:   "list",
	Short: "List stored credential sets",
	Long: `List the stored credential sets by name and client ID.

Private keys are never printed.`,
	Example: `  mtg credentials list`,
	Run: func(cmd *cobra.Command, args []string) {
		credentialSets, err := secrets.List()
		if err != nil {
			log.Fatal("Failed to get all the secrets", "err", err)
		}

		tableView := make([]credentialRow, len(credentialSets))

		i := 0
		for k, v := range credentialSets {
			tableView[i] = credentialRow{
				Name:     k,
				ClientId: v,
			}
			i++
		}

		tableprinter.SetSortedHeaders(false)
		tableprinter.Print(tableView)
		fmt.Printf("\n\n")
	},
}

func init() {
	credentialsCmd.AddCommand(listCmd)
}

type credentialRow struct {
	Name     string
	ClientId string
}
