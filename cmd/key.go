package cmd

import (
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/lestrrat-go/jwx/jwa"
	"github.com/lestrrat-go/jwx/jwk"
)

// clientKey is the private key of a Maskinporten client.
type clientKey struct {
	kid     string // the ID of the key on the Maskinporten client
	private *rsa.PrivateKey
	encoded string // the JWK base64-encoded, as it is stored
}

// parseClientKey parses the private key of a Maskinporten client from s,
// which is a JWK as JSON or base64-encoded JSON. The JWK must be an RSA
// private key with a "kid".
func parseClientKey(s string) (*clientKey, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, errors.New("the key is empty")
	}

	isJSON := strings.HasPrefix(s, "{")
	data := []byte(s)
	if !isJSON {
		decoded, err := base64.StdEncoding.DecodeString(s)
		if err != nil {
			return nil, fmt.Errorf("the key is neither JWK JSON nor base64: %w", err)
		}
		data = decoded
	}

	var fields map[string]any
	if err := json.Unmarshal(data, &fields); err != nil {
		if isJSON {
			return nil, fmt.Errorf("the key is not valid JSON: %w", err)
		}
		return nil, fmt.Errorf("the key is base64, but not of JWK JSON: %w", err)
	}
	if _, ok := fields["keys"]; ok {
		return nil, errors.New(`the key is a JWK set: use one of the JWKs in its "keys"`)
	}

	key, err := jwk.ParseKey(data)
	if err != nil {
		return nil, fmt.Errorf("the key is not a valid JWK: %w", err)
	}

	var private rsa.PrivateKey
	if err := key.Raw(&private); err != nil {
		if key.KeyType() == jwa.RSA {
			return nil, errors.New(`the JWK is a public key, but mtg needs the private key (a JWK with "d")`)
		}
		return nil, fmt.Errorf("the JWK has key type %q, but mtg needs an RSA private key", key.KeyType())
	}

	if key.KeyID() == "" {
		return nil, errors.New(`the JWK has no "kid": add the kid of the key registered on the Maskinporten client`)
	}

	return &clientKey{
		kid:     key.KeyID(),
		private: &private,
		encoded: base64.StdEncoding.EncodeToString(data),
	}, nil
}
