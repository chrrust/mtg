/*
Copyright © 2024 NAME HERE <EMAIL ADDRESS>
*/
package cmd

import (
	"github.com/spf13/cobra"
	"log"
	"maskinporten-token-generator/secrets"
)

// addCmd represents the add command
var addCmd = &cobra.Command{
	Use:   "add",
	Short: "Adds a new credentials set to work with",
	Args:  cobra.ExactArgs(1),
	Run: func(cmd *cobra.Command, args []string) {
		name := args[0]

		err := secrets.Add(name, "some-secret")
		if err != nil {
			log.Fatal(err)
		}
	},
}

func init() {
	credentialsCmd.AddCommand(addCmd)
}
