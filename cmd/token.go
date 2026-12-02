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
	"strings"
	"time"

	"github.com/charmbracelet/log"
	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"github.com/lestrrat-go/jwx/jwk"
	"github.com/spf13/cobra"
)

// tokenCmd represents the token command
var tokenCmd = &cobra.Command{
	Use:   "token",
	Short: "Get a Maskinporten token, optionally exchanged for an Altinn token",
	// 'mtg generate' was renamed to 'mtg token'. It is not an alias: it
	// still fails, but the error suggests 'token'.
	SuggestFor: []string{"generate"},
	Long: `Get an access token from Maskinporten using a stored credential set
(see 'mtg credentials list').

mtg signs a JWT grant with the credential set's private key, valid for two
minutes, and sends it to Maskinporten's token endpoint. The access token is
printed when the request succeeds.

Choose the Maskinporten environment with exactly one of --test or --prod.

With --exchange, the Maskinporten token is then exchanged for an Altinn token
and the Altinn token is printed instead. Altinn tt02 accepts tokens from
Maskinporten test, and Altinn prod accepts tokens from Maskinporten prod.

The token is written to the log on stderr. With --raw, only the token and a
newline are written to stdout, so it can be piped to another command, such
as 'mtg exchange', or captured in a variable. Errors still go to stderr.

Run with --log-level debug to see the signed grant and the raw responses.`,
	Example: `  # Maskinporten token from the test environment
  mtg token -c my-client --test -s altinn:serviceowner/instances.read

  # Several scopes: separate them with commas, or repeat the flag
  mtg token -c my-client --prod -s scope:one,scope:two
  mtg token -c my-client --prod -s scope:one -s scope:two

  # Exchange the Maskinporten token for an Altinn token in tt02
  mtg token -c my-client --test -s altinn:serviceowner/instances.read \
    --exchange tt02

  # Write only the token to stdout and capture it in a variable
  TOKEN=$(mtg token -c my-client --test -s <scope> --raw)`,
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

		raw, _ := cmd.Flags().GetBool("raw")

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
			"aud":   aud,
			"iss":   clientId,
			"iat":   time.Now().Unix(),
			"exp":   time.Now().Add(time.Minute * 2).Unix(),
			"jti":   uuid.NewString(),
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

		mpToken, _ := mpResponse["access_token"].(string)
		if mpToken == "" {
			log.Fatal("Failed to get access_token property from maskinporten response body")
		}

		if exchangeAltinn == "" {
			reportToken(cmd, raw, "Generated maskinporten token.", mpToken)
			return
		}

		log.Debug("JWT received from maskinporten", "jwt", mpToken)

		altinnToken, err := exchangeForAltinnToken(&c, exchangeAltinn, mpToken)
		if err != nil {
			log.Fatal("Failed to exchange the maskinporten token for an Altinn token", "err", err)
		}

		reportToken(cmd, raw, "Generated Altinn token.", altinnToken)
	},
}

func init() {
	rootCmd.AddCommand(tokenCmd)

	tokenCmd.Flags().StringSliceP("scopes", "s", []string{}, "Scopes to request (comma-separated, or repeat -s)")

	tokenCmd.Flags().Bool("test", false, "Use Maskinporten test (test.maskinporten.no)")
	tokenCmd.Flags().Bool("prod", false, "Use Maskinporten production (maskinporten.no)")
	tokenCmd.MarkFlagsMutuallyExclusive("test", "prod")
	tokenCmd.MarkFlagsOneRequired("test", "prod")

	tokenCmd.Flags().StringP("credentials", "c", "", "Credential set `name` to sign with (required)")
	tokenCmd.MarkFlagRequired("credentials")

	tokenCmd.Flags().String("exchange", "", "Exchange for an Altinn token in `env`: tt02 or prod")

	tokenCmd.Flags().Bool("raw", false, "Write only the token to stdout, for use in pipes")
}

func validateAltinnEnvironment(env string) {
	if env != "" && checkAltinnEnvironment(env) != nil {
		log.Fatalf("Environment %q was not recognized", env)
	}
}

// reportToken shows the token the user asked for. With raw, only the token and
// a newline are written to stdout, for pipes and scripts. Otherwise the token
// is logged at info level, which goes to stderr.
func reportToken(cmd *cobra.Command, raw bool, message, token string) {
	if raw {
		fmt.Fprintln(cmd.OutOrStdout(), token)
		return
	}
	log.Info(message, "token", token)
}
