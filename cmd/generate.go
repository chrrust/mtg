/*
Copyright © 2024 NAME HERE <EMAIL ADDRESS>
*/
package cmd

import (
	"crypto/rsa"
	"encoding/base64"
	"fmt"
	"log"
	"mtg/secrets"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"github.com/lestrrat-go/jwx/jwk"
	"github.com/spf13/cobra"
)

// generateCmd represents the generate command
var generateCmd = &cobra.Command{
	Use:   "generate",
	Short: "A brief description of your command",
	Long: `A longer description that spans multiple lines and likely contains examples
and usage of using your command. For example:

Cobra is a CLI library for Go that empowers applications.
This application is a tool to generate the needed files
to quickly create a Cobra application.`,
	Run: func(cmd *cobra.Command, args []string) {
		credentials, err := cmd.Flags().GetString("credentials")
		if err != nil {
			log.Fatal("Failed to get credentials.")
		}

		isTest, _ := cmd.Flags().GetBool("test")
		isProd, _ := cmd.Flags().GetBool("prod")

		var aud string
		if isTest {
			aud = "https://test.maskinporten.no/"
		} else if isProd {
			aud = "https://maskinporten.no/"
		}

		if aud == "" {
			log.Fatal("Failed to interpret if test or prod was specified")
		}

		clientId, encodedJwk, err := secrets.Get(credentials)
		if err != nil {
			log.Fatal("Failed to find credential set in secrets.")
		}

		jwkData, err := base64.RawStdEncoding.DecodeString(encodedJwk)
		if err != nil {
			log.Fatal("Failed to decode the jwk from secrets")
		}

		// var keyData map[string]interface{}
		// if err = json.Unmarshal(jwkData, &keyData); err != nil {
		// 	log.Fatal("Error parsing jwk")
		// }

		jwkKey, err := jwk.ParseKey(jwkData)
		if err != nil {
			log.Fatal("Failed parsing jwk key")
		}

		var secretKey rsa.PrivateKey
		if err = jwkKey.Raw(&secretKey); err != nil {
			log.Fatal("Error extracting the raw key from jwk", err)
		}

		token := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{
			"aud": aud,
			"iss": clientId,
			"iat": time.Now().Unix(),
			"exp": time.Now().Add(time.Hour * 1).Unix(),
			"jti": uuid.NewString(),
		})

		tokenString, err := token.SignedString(&secretKey)
		if err != nil {
			log.Fatal("Error signing token", err)
		}

		fmt.Printf("Generated token: %v", tokenString)
	},
}

func init() {
	rootCmd.AddCommand(generateCmd)

	generateCmd.Flags().StringSliceP("scopes", "s", []string{}, "Provide the needed scopes")

	generateCmd.Flags().Bool("test", false, "Generate token for test environment")
	generateCmd.Flags().Bool("prod", false, "Generate token for prod environment")
	generateCmd.MarkFlagsMutuallyExclusive("test", "prod")
	generateCmd.MarkFlagsOneRequired("test", "prod")

	generateCmd.Flags().StringP("credentials", "c", "", "The name of the credentials set that should be used when generating the token")
	generateCmd.MarkFlagRequired("credentials")

	generateCmd.Flags().String("exchange", "", "The altinn environment to exchange the maskinporten token in")
}
