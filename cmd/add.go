/*
Copyright © 2024 NAME HERE <EMAIL ADDRESS>
*/
package cmd

import (
	"log"
	"mtg/secrets"
	"strings"

	"github.com/google/uuid"
	"github.com/manifoldco/promptui"
	"github.com/spf13/cobra"
)

// addCmd represents the add command
var addCmd = &cobra.Command{
	Use:   "add",
	Short: "Adds a new credentials set to work with",
	Args:  cobra.ExactArgs(1),
	Run: func(cmd *cobra.Command, args []string) {
		name := args[0]

		clientIdPrompt := promptui.Prompt{
			Label:    "Client ID",
			Validate: validateUuid,
		}

		clientId, err := clientIdPrompt.Run()
		if err != nil {
			logError(err, "Prompt for client ID failed")
		}

		logDebug("Received client id: %v", clientId)

		encodedJwkPrompt := promptui.Prompt{
			Label: "Base64 Encoded JWK",
			Mask:  '*',
		}

		encodedJwk, err := encodedJwkPrompt.Run()
		if err != nil {
			logError(err, "Prompt for base64 encoded jwk failed")
		}

		logDebug("Received encoded jwk: %v", encodedJwk)

		err = secrets.Add(name, strings.TrimSpace(clientId), strings.TrimSpace(encodedJwk))
		if err != nil {
			log.Fatal(err)
		}
	},
}

func init() {
	credentialsCmd.AddCommand(addCmd)
}

func validateUuid(clientId string) error {
	_, err := uuid.Parse(clientId)
	return err
}
