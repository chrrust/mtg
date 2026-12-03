package cmd

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
)

// wrapLines splits s into lines of n characters, like base64 without -w0.
func wrapLines(s string, n int) string {
	var b strings.Builder
	for len(s) > n {
		b.WriteString(s[:n] + "\n")
		s = s[n:]
	}
	b.WriteString(s + "\n")
	return b.String()
}

func TestParseClientKeyAccepts(t *testing.T) {
	good := testJWK(t, testRSAKey(t), testKid)
	goodBase64 := base64.StdEncoding.EncodeToString(good)
	var pretty bytes.Buffer
	if err := json.Indent(&pretty, good, "", "  "); err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name  string
		input string
		// The stored form. Base64 input is stored as it decodes, without
		// line breaks, and JSON input is stored base64-encoded.
		wantEncoded string
	}{
		{name: "base64", input: goodBase64, wantEncoded: goodBase64},
		{name: "base64 with a newline", input: goodBase64 + "\n", wantEncoded: goodBase64},
		{name: "base64 with line breaks", input: wrapLines(goodBase64, 76), wantEncoded: goodBase64},
		{name: "raw JSON", input: string(good), wantEncoded: goodBase64},
		{name: "raw JSON with whitespace", input: "\n  " + string(good) + "\r\n", wantEncoded: goodBase64},
		{
			name:        "raw JSON on several lines",
			input:       pretty.String() + "\n",
			wantEncoded: base64.StdEncoding.EncodeToString(pretty.Bytes()),
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			key, err := parseClientKey(tc.input)
			if err != nil {
				t.Fatalf("parseClientKey: %v", err)
			}
			if key.kid != testKid {
				t.Errorf("kid = %q, want %q", key.kid, testKid)
			}
			if !key.private.Equal(testRSAKey(t)) {
				t.Error("the private key differs from the test key")
			}
			if key.encoded != tc.wantEncoded {
				t.Errorf("encoded = %q, want %q", key.encoded, tc.wantEncoded)
			}
		})
	}
}

func TestParseClientKeyRejects(t *testing.T) {
	rsaKey := testRSAKey(t)
	good := testJWK(t, rsaKey, testKid)
	public := testJWK(t, &rsaKey.PublicKey, testKid)
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	b64 := base64.StdEncoding.EncodeToString

	tests := []struct {
		name    string
		input   string
		wantErr string
	}{
		{name: "empty", input: "", wantErr: "the key is empty"},
		{name: "whitespace only", input: " \n\t", wantErr: "the key is empty"},
		{name: "garbage", input: "not a key", wantErr: "neither JWK JSON nor base64"},
		{name: "base64 of garbage", input: b64([]byte("not a key")), wantErr: "the key is base64, but not of JWK JSON"},
		{name: "broken JSON", input: string(good[:40]), wantErr: "the key is not valid JSON"},
		{name: "JSON that is not a JWK", input: `{"foo":"bar"}`, wantErr: "the key is not a valid JWK"},
		{name: "JWK set", input: `{"keys":[` + string(good) + `]}`, wantErr: "the key is a JWK set"},
		{name: "public key", input: string(public), wantErr: "the JWK is a public key"},
		{name: "public key in base64", input: b64(public), wantErr: "the JWK is a public key"},
		{name: "EC key", input: string(testJWK(t, ecKey, testKid)), wantErr: `the JWK has key type "EC"`},
		{name: "no kid", input: string(testJWK(t, rsaKey, "")), wantErr: `the JWK has no "kid"`},
		{name: "no kid in base64", input: b64(testJWK(t, rsaKey, "")), wantErr: `the JWK has no "kid"`},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			key, err := parseClientKey(tc.input)
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("parseClientKey: got (%v, %v), want an error containing %q", key, err, tc.wantErr)
			}
		})
	}
}
