/*
Copyright © 2024 NAME HERE <EMAIL ADDRESS>
*/
package cmd

import (
	"fmt"
	"github.com/charmbracelet/log"
	"mtg/secrets"

	"github.com/chrusty/go-tableprinter"
	"github.com/spf13/cobra"
)

// listCmd represents the list command
var listCmd = &cobra.Command{
	Use:   "list",
	Short: "A brief description of your command",
	Long: `A longer description that spans multiple lines and likely contains examples
and usage of using your command. For example:

Cobra is a CLI library for Go that empowers applications.
This application is a tool to generate the needed files
to quickly create a Cobra application.`,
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

	// Here you will define your flags and configuration settings.

	// Cobra supports Persistent Flags which will work for this command
	// and all subcommands, e.g.:
	// listCmd.PersistentFlags().String("foo", "", "A help for foo")

	// Cobra supports local flags which will only run when this command
	// is called directly, e.g.:
	// listCmd.Flags().BoolP("toggle", "t", false, "Help message for toggle")
}

type credentialRow struct {
	Name     string
	ClientId string
}
