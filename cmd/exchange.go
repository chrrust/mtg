package cmd

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"

	"github.com/charmbracelet/log"
	"github.com/spf13/cobra"
)

// exchangeCmd represents the exchange command
var exchangeCmd = &cobra.Command{
	Use:   "exchange [token]",
	Short: "Exchange a Maskinporten token for an Altinn token",
	Long: `Exchange a Maskinporten access token for an Altinn token.

The Maskinporten token is read from stdin, or from the argument if one is
given. Prefer stdin: a token passed as an argument ends up in your shell
history and in the process list. Use - as the argument to read stdin.

Choose the Altinn environment with --env. Altinn tt02 accepts tokens from
Maskinporten test, and Altinn prod accepts tokens from Maskinporten prod.

The Altinn token is written to the log on stderr. With --raw, only the token
and a newline are written to stdout, so it can be piped to another command
or captured in a variable. Errors still go to stderr.

To get a Maskinporten token and exchange it in one step, use
'mtg token --exchange'.

Run with --log-level debug to see the raw response from Altinn.`,
	Example: `  # Pipe a token from 'mtg token'
  mtg token -c my-client --test -s altinn:serviceowner/instances.read --raw |
    mtg exchange --env tt02 --raw

  # Capture both tokens in variables
  TOKEN=$(mtg token -c my-client --test -s <scope> --raw)
  ALTINN_TOKEN=$(echo "$TOKEN" | mtg exchange --env tt02 --raw)

  # Read the token from a file
  mtg exchange --env prod < token.txt`,
	Args: cobra.MaximumNArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		// Flags and arguments are parsed by now, so printing the usage text
		// would not help with any of the errors below.
		cmd.SilenceUsage = true

		env, _ := cmd.Flags().GetString("env")
		raw, _ := cmd.Flags().GetBool("raw")

		if err := checkAltinnEnvironment(env); err != nil {
			return err
		}

		in := cmd.InOrStdin()
		mpToken, err := readToken(args, in, isTerminal(in))
		if err != nil {
			return err
		}

		altinnToken, err := exchangeForAltinnToken(&http.Client{}, env, mpToken)
		if err != nil {
			return err
		}

		reportToken(cmd, raw, "Generated Altinn token.", altinnToken)
		return nil
	},
}

func init() {
	rootCmd.AddCommand(exchangeCmd)

	exchangeCmd.Flags().String("env", "", "Altinn `env` to exchange in: tt02 or prod (required)")
	exchangeCmd.MarkFlagRequired("env")

	exchangeCmd.Flags().Bool("raw", false, "Write only the token to stdout, for use in pipes")
}

// altinnBaseURL returns the base URL of the Altinn platform in env. It is a
// variable so tests can send the exchange to a local server.
var altinnBaseURL = func(env string) string {
	if env == "prod" {
		return "https://platform.altinn.no"
	}
	return fmt.Sprintf("https://platform.%v.altinn.no", env)
}

const altinnExchangePath = "/authentication/api/v1/exchange/maskinporten"

// maxErrorBodyLen is the longest response body that is included in the error
// for a failed request. Run with --log-level debug to see longer ones.
const maxErrorBodyLen = 512

// responseError returns the error for a response from service with a status
// other than 200 OK. A short body is included, since it often says what went
// wrong.
func responseError(service, status string, body []byte) error {
	msg := fmt.Sprintf("%v returned %v", service, status)
	if detail := strings.TrimSpace(string(body)); detail != "" && len(detail) <= maxErrorBodyLen {
		msg += ": " + detail
	}
	return errors.New(msg)
}

// checkAltinnEnvironment returns an error unless env is tt02 or prod.
func checkAltinnEnvironment(env string) error {
	if env != "tt02" && env != "prod" {
		return fmt.Errorf("unknown Altinn environment %q: use tt02 or prod", env)
	}
	return nil
}

// exchangeForAltinnToken exchanges a Maskinporten access token for an Altinn
// token in env, which is tt02 or prod.
func exchangeForAltinnToken(client *http.Client, env, maskinportenToken string) (string, error) {
	if err := checkAltinnEnvironment(env); err != nil {
		return "", err
	}

	exchangeURL := altinnBaseURL(env) + altinnExchangePath
	log.Debug("Altinn token exchange URL", "URL", exchangeURL)

	req, err := http.NewRequest(http.MethodGet, exchangeURL, nil)
	if err != nil {
		return "", fmt.Errorf("creating the Altinn token exchange request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+maskinportenToken)

	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("sending the token to Altinn: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	log.Debug("Altinn token exchange response", "status", resp.Status, "body", string(body))

	if resp.StatusCode != http.StatusOK {
		return "", responseError("Altinn token exchange", resp.Status, body)
	}
	if err != nil {
		return "", fmt.Errorf("reading the response from Altinn: %w", err)
	}

	// Altinn may send the token as bare text or as a JSON string.
	token := strings.TrimSpace(string(body))
	if len(token) >= 2 && strings.HasPrefix(token, `"`) && strings.HasSuffix(token, `"`) {
		token = token[1 : len(token)-1]
	}
	if token == "" {
		return "", errors.New("Altinn token exchange returned an empty token")
	}

	return token, nil
}

// readToken returns the Maskinporten token to exchange: args[0] if it is given
// and is not "-", and otherwise what is read from in. in is not read when
// inIsTerminal is true, because that would wait for someone to type a token.
func readToken(args []string, in io.Reader, inIsTerminal bool) (string, error) {
	if len(args) > 0 && args[0] != "-" {
		token := strings.TrimSpace(args[0])
		if token == "" {
			return "", errors.New("the token argument is empty")
		}
		return token, nil
	}

	if inIsTerminal {
		return "", errors.New("no token given: pipe a token in or pass it as an argument")
	}

	data, err := io.ReadAll(in)
	if err != nil {
		return "", fmt.Errorf("reading the token from stdin: %w", err)
	}

	token := strings.TrimSpace(string(data))
	if token == "" {
		return "", errors.New("no token on stdin (when piping from 'mtg token', pass --raw to it)")
	}
	return token, nil
}

// isTerminal reports whether in is a character device, such as a terminal.
// /dev/null is a character device too, and is treated the same way.
func isTerminal(in io.Reader) bool {
	f, ok := in.(*os.File)
	if !ok {
		return false
	}
	info, err := f.Stat()
	if err != nil {
		return false
	}
	return info.Mode()&os.ModeCharDevice != 0
}
