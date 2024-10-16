/*
Copyright © 2024 NAME HERE <EMAIL ADDRESS>
*/
package cmd

import (
	"bufio"
	"fmt"
	"log"
	"maskinporten-token-generator/secrets"
	"os"
	"strings"

	"github.com/spf13/cobra"
)

// addCmd represents the add command
var addCmd = &cobra.Command{
	Use:   "add",
	Short: "Adds a new credentials set to work with",
	Args:  cobra.ExactArgs(1),
	Run: func(cmd *cobra.Command, args []string) {
		name := args[0]

		reader := bufio.NewReader(os.Stdin)

		fmt.Print("enter the client ID: ")

		clientId, err := reader.ReadString('\n')
		if err != nil {
			log.Fatal(err)
		}

		fmt.Print("enter the encoded JWK: ")

		encodedJwk, err := reader.ReadString('\n')
		if err != nil {
			log.Fatal(err)
		}

		err = secrets.Add(name, strings.TrimSpace(clientId), strings.TrimSpace(encodedJwk))
		if err != nil {
			log.Fatal(err)
		}
	},
}

func init() {
	credentialsCmd.AddCommand(addCmd)
}
