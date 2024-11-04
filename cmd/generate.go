/*
Copyright © 2024 NAME HERE <EMAIL ADDRESS>
*/
package cmd

import (
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"mtg/secrets"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/charmbracelet/log"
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
			log.Fatal("Failed to get credentials from command.", "err", err)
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

		exchangeAltinn, err := cmd.Flags().GetString("exchange")
		if err != nil {
			log.Fatal("Failed to altinn exchange environment from command.", "err", err)
		}

		validateAltinnEnvironment(exchangeAltinn)

		clientId, encodedJwk, err := secrets.Get(credentials)
		if err != nil {
			log.Fatal("Failed to find credential set in secrets.", "err", err)
		}

		jwkData, err := base64.StdEncoding.DecodeString(encodedJwk)
		if err != nil {
			log.Fatal("Failed to decode the jwk from secrets", "err", err)
		}

		var keyData map[string]interface{}
		if err = json.Unmarshal(jwkData, &keyData); err != nil {
			log.Fatal("Failed to parse jwk from json structure", "err", err)
		}

		jwkKey, err := jwk.ParseKey(jwkData)
		if err != nil {
			log.Fatal("Failed parsing jwk key", "err", err)
		}

		var secretKey rsa.PrivateKey
		if err = jwkKey.Raw(&secretKey); err != nil {
			log.Fatal("Error extracting the raw key from jwk", "err", err)
		}
		
		scopes, err := cmd.Flags().GetStringSlice("scopes")
		if err != nil {
			log.Fatal("Failed to get scopes from command", "err", err)
		}

		token := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{
			"aud": aud,
			"iss": clientId,
			"iat": time.Now().Unix(),
			"exp": time.Now().Add(time.Minute * 2).Unix(),
			"jti": uuid.NewString(),
			"scope": strings.Join(scopes, " "),
		})

		token.Header["kid"] = jwkKey.KeyID()

		tokenString, err := token.SignedString(&secretKey)
		if err != nil {
			log.Fatal("Error signing token", "err", err)
		}

		log.Debug("Jwt generated to be sent to maskinporten", "jwt", tokenString)

		c := http.Client{}

		mpUrl := fmt.Sprintf("%vtoken", aud)

		data := url.Values{}
		data.Set("grant_type", "urn:ietf:params:oauth:grant-type:jwt-bearer")
		data.Set("assertion", tokenString)

		resp, err := c.Post(mpUrl, "application/x-www-form-urlencoded", strings.NewReader(data.Encode()))
		if err != nil {
			log.Debug("Maskinporten URL", "URL", mpUrl)
			log.Fatal("Failed to post token to maskinporten", "err", err)
		}

		defer resp.Body.Close()
		respBody, err := io.ReadAll(resp.Body)
		if err != nil {
			log.Fatal("Failed to read body from response from maskinporten", "err", err)
		}

		log.Debug(string(respBody))

		var mpResponse map[string]interface{}
		if err = json.Unmarshal(respBody, &mpResponse); err != nil {
			log.Fatal("Failed to parse maskinporten response as json", "err", err)
		}

		if resp.StatusCode != http.StatusOK {
			log.Fatal("Did not get 200 OK back from maskinporten", "statusCode", resp.Status)
		}

		mpToken := mpResponse["access_token"]
		if mpToken == nil || mpToken == "" {
			log.Fatal("Failed to get access_token property from maskinporten response body")
		}

		if exchangeAltinn == "" {
			log.Info("Generated maskinporten token.", "token", mpToken)
			os.Exit(0)
		}

		log.Debug("JWT received from maskinporten", "jwt", mpToken)

		var altinnEnv string
		if exchangeAltinn != "prod" {
			altinnEnv = fmt.Sprintf(".%v", exchangeAltinn)
		}

		aUrl := fmt.Sprintf("https://platform%v.altinn.no/authentication/api/v1/exchange/maskinporten", altinnEnv)

		req, err := http.NewRequest("GET", aUrl, nil)
		if err != nil {
			log.Fatal("Failed to create request for altinn exchange", "err", err)
		}

		req.Header.Add("Authorization", fmt.Sprintf("Bearer %v", mpToken))

		resp, err = c.Do(req)
		if err != nil {
			log.Debug("Altinn token exchange URL", "URL", aUrl)
			log.Fatal("Failed to post token to maskinporten", "err", err)
		}

		if resp.StatusCode != http.StatusOK {
			log.Fatal("Did not get 200 OK back from Altinn token exchange endpoint", "statusCode", resp.StatusCode)
		}

		defer resp.Body.Close()
		altinnRespBody, err := io.ReadAll(resp.Body)
		if err != nil {
			log.Fatal("Failed to read body from response from maskinporten", "err", err)
		}

		altinnToken := string(altinnRespBody)

		log.Info("Generated Altinn token.", "token", altinnToken)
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

func validateAltinnEnvironment(env string) {
	if env != "tt02" && env != "prod" && env != "" {
		log.Fatalf("Environment %q was not recognized", env)
	}
}
