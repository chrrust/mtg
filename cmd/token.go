package cmd

import (
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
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
	RunE: func(cmd *cobra.Command, args []string) error {
		// Flags are parsed by now, so printing the usage text would not help
		// with any of the errors below.
		cmd.SilenceUsage = true

		name, _ := cmd.Flags().GetString("credentials")
		isTest, _ := cmd.Flags().GetBool("test")
		isProd, _ := cmd.Flags().GetBool("prod")
		scopes, _ := cmd.Flags().GetStringSlice("scopes")
		exchangeEnv, _ := cmd.Flags().GetString("exchange")
		raw, _ := cmd.Flags().GetBool("raw")

		var env string
		switch {
		case isTest:
			env = "test"
		case isProd:
			env = "prod"
		default:
			// Cobra's flag checks let --test=false through.
			return errors.New("choose Maskinporten test or production with --test or --prod")
		}

		if exchangeEnv != "" {
			if err := checkAltinnEnvironment(exchangeEnv); err != nil {
				return err
			}
		}

		clientID, encodedKey, err := lookupCredentials(name)
		if err != nil {
			return fmt.Errorf("reading the credential set: %w", err)
		}

		jwkData, err := base64.StdEncoding.DecodeString(encodedKey)
		if err != nil {
			return fmt.Errorf("decoding the key of credential set %q: %w", name, err)
		}
		key, err := jwk.ParseKey(jwkData)
		if err != nil {
			return fmt.Errorf("parsing the key of credential set %q: %w", name, err)
		}
		var privateKey rsa.PrivateKey
		if err := key.Raw(&privateKey); err != nil {
			return fmt.Errorf("the key of credential set %q is not an RSA private key: %w", name, err)
		}

		grant, err := signGrant(&privateKey, key.KeyID(), clientID, maskinportenAudience(env), scopes)
		if err != nil {
			return err
		}
		log.Debug("Signed grant for Maskinporten", "jwt", grant)

		client := &http.Client{}
		mpToken, err := getMaskinportenToken(client, maskinportenBaseURL(env)+maskinportenTokenPath, grant)
		if err != nil {
			return err
		}

		if exchangeEnv == "" {
			reportToken(cmd, raw, "Generated maskinporten token.", mpToken)
			return nil
		}

		log.Debug("JWT received from maskinporten", "jwt", mpToken)

		altinnToken, err := exchangeForAltinnToken(client, exchangeEnv, mpToken)
		if err != nil {
			return err
		}

		reportToken(cmd, raw, "Generated Altinn token.", altinnToken)
		return nil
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

// lookupCredentials returns the client ID and the base64-encoded JWK of a
// stored credential set. It is a variable so tests don't need a keychain.
var lookupCredentials = secrets.Get

// maskinportenAudience returns the audience of grants for Maskinporten in
// env, which is test or prod.
func maskinportenAudience(env string) string {
	if env == "prod" {
		return "https://maskinporten.no/"
	}
	return "https://test.maskinporten.no/"
}

// maskinportenBaseURL returns the base URL of Maskinporten in env, which is
// test or prod. It is a variable so tests can send the grant to a local
// server. The audience in the grant stays the real one.
var maskinportenBaseURL = func(env string) string {
	if env == "prod" {
		return "https://maskinporten.no"
	}
	return "https://test.maskinporten.no"
}

const maskinportenTokenPath = "/token"

// signGrant returns a JWT grant for Maskinporten, signed with key and valid
// for two minutes. kid is the ID of the key on the Maskinporten client.
func signGrant(key *rsa.PrivateKey, kid, clientID, audience string, scopes []string) (string, error) {
	now := time.Now()
	token := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{
		"aud":   audience,
		"iss":   clientID,
		"iat":   now.Unix(),
		"exp":   now.Add(2 * time.Minute).Unix(),
		"jti":   uuid.NewString(),
		"scope": strings.Join(scopes, " "),
	})
	token.Header["kid"] = kid

	signed, err := token.SignedString(key)
	if err != nil {
		return "", fmt.Errorf("signing the grant: %w", err)
	}
	return signed, nil
}

// getMaskinportenToken sends grant to the Maskinporten token endpoint at
// tokenURL and returns the access token from the response.
func getMaskinportenToken(client *http.Client, tokenURL, grant string) (string, error) {
	log.Debug("Maskinporten token URL", "URL", tokenURL)

	form := url.Values{}
	form.Set("grant_type", "urn:ietf:params:oauth:grant-type:jwt-bearer")
	form.Set("assertion", grant)

	resp, err := client.PostForm(tokenURL, form)
	if err != nil {
		return "", fmt.Errorf("sending the grant to Maskinporten: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	log.Debug("Maskinporten token response", "status", resp.Status, "body", string(body))

	if resp.StatusCode != http.StatusOK {
		return "", responseError("Maskinporten", resp.Status, body)
	}
	if err != nil {
		return "", fmt.Errorf("reading the response from Maskinporten: %w", err)
	}

	var result struct {
		AccessToken string `json:"access_token"`
	}
	if err := json.Unmarshal(body, &result); err != nil {
		return "", fmt.Errorf("parsing the response from Maskinporten: %w", err)
	}
	if result.AccessToken == "" {
		return "", errors.New("Maskinporten's response has no access_token")
	}
	return result.AccessToken, nil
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
