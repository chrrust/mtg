# mtg

mtg gets access tokens from Maskinporten for a Maskinporten client, and can
exchange them for Altinn tokens.

It signs a JWT grant with the client's private key (a JWK), sends it to
Maskinporten and gives you the access token it gets back. Run
`mtg <command> --help` for the full help of any command.

## Install

### From a release

Download the zip for your OS and architecture from the
[releases page](https://github.com/chrrust/mtg/releases). There are builds for
Linux, macOS (`darwin`) and Windows, each for `amd64` and `arm64`, named
`mtg_<version>_<os>_<arch>.zip`, like `mtg_v1.0.0_linux_amd64.zip` and
`mtg_v1.0.0_darwin_arm64.zip`. Each zip holds the binary (`mtg`, or
`mtg.exe` on Windows) and the `LICENSE` file.

- On Linux and macOS, make it executable if it isn't: `chmod +x mtg`.

Each release also has a `checksums.txt` with the SHA-256 of every zip. To
check a download, compare its hash with the line for it in `checksums.txt`:

```text
Linux:       sha256sum mtg_v1.0.0_linux_amd64.zip
macOS:       shasum -a 256 mtg_v1.0.0_darwin_arm64.zip
PowerShell:  Get-FileHash mtg_v1.0.0_windows_amd64.zip
```

### With `go install`

You need Go 1.23.1 or newer.

```sh
go install github.com/chrrust/mtg@latest
```

This installs `mtg` (`mtg.exe` on Windows) in `$(go env GOPATH)/bin`, or in
`$GOBIN` if that is set. Make sure that folder is on your `PATH`. Use a tag
instead of `latest`, such as `@v1.0.0`, to install a specific release.

### From source

You need Go 1.23.1 or newer.

```sh
git clone https://github.com/chrrust/mtg.git
cd mtg
go build
```

This builds `mtg` (`mtg.exe` on Windows) in the current folder.

### Where to put it

Put `mtg` in any folder on your `PATH`, such as `/usr/local/bin`. mtg doesn't
write to the folder it's in.

## Set up credentials

A credential set is a Maskinporten client ID and that client's private key,
stored under a name you choose.

```sh
mtg credentials add my-client
```

You are prompted for:

- **Client ID**: the Maskinporten client ID (a UUID).
- **Base64 Encoded JWK**: the client's private RSA key as a JWK,
  base64-encoded. The JWK must include the `kid` of the key registered on the
  Maskinporten client.

To base64-encode a JWK file without line breaks:

```text
Linux:       base64 -w0 key.json
macOS:       base64 -i key.json
PowerShell:  [Convert]::ToBase64String([IO.File]::ReadAllBytes("key.json"))
```

A name can only be used once. To replace a credential set, remove it first.

```sh
mtg credentials list               # names and client IDs, never private keys
mtg credentials remove my-client
```

Where things are stored:

- The private key is stored in the operating system's keychain, under the
  service `maskinporten-token-generator`.
- The name and client ID are stored in `index.json` in your user config
  folder:
  - Linux: `~/.config/mtg/index.json`, or `$XDG_CONFIG_HOME/mtg/index.json`
    if `XDG_CONFIG_HOME` is set
  - macOS: `~/Library/Application Support/mtg/index.json`
  - Windows: `%AppData%\mtg\index.json`

Older versions of mtg kept `index.json` next to the executable. When you
update in place, the first run of the new version moves that file to your
config folder and tells you. If the old file can't be deleted, for example
because the folder is read-only, mtg says so once. It no longer uses that
file, so you can delete it yourself. An `index.json` next to the executable
that isn't an mtg credential index is left alone.

After the move, older versions of mtg no longer find your credential sets,
so update every copy of mtg you use.

## Get a token

```sh
mtg generate -c my-client --test -s altinn:serviceowner/instances.read
```

- `-c`, `--credentials`: the credential set to sign with. Required.
- `--test` or `--prod`: Maskinporten test (test.maskinporten.no) or production
  (maskinporten.no). Use exactly one.
- `-s`, `--scopes`: the scopes to request. Separate them with commas, or
  repeat the flag:

```sh
mtg generate -c my-client --prod -s scope:one,scope:two
mtg generate -c my-client --prod -s scope:one -s scope:two
```

By default the token is written to the log on stderr, like this:

```text
2026/01/01 12:00:00 INFO Generated maskinporten token. token=eyJ...
```

## Pipes and scripts: `--raw`

With `--raw`, `mtg generate` and `mtg exchange` write only the token and a
newline to stdout. Errors still go to stderr and mtg exits with a non-zero
status, so a failure never puts anything on stdout.

```sh
# Capture the token in a variable
TOKEN=$(mtg generate -c my-client --test -s <scope> --raw)

# Use it with curl
curl -H "Authorization: Bearer $TOKEN" https://<api>/<path>

# Get a Maskinporten token and exchange it for an Altinn token
mtg generate -c my-client --test -s altinn:serviceowner/instances.read --raw |
  mtg exchange --env tt02 --raw
```

In PowerShell: `$TOKEN = mtg generate -c my-client --test -s <scope> --raw`.

In scripts, check the exit status (or use `set -e` in bash), since `TOKEN` is
empty when mtg fails.

## Exchange for an Altinn token

Altinn tt02 accepts tokens from Maskinporten test, and Altinn prod accepts
tokens from Maskinporten prod. So pair `--test` with `tt02`, and `--prod`
with `prod`.

To get a Maskinporten token and exchange it in one step, add `--exchange` to
`mtg generate`:

```sh
mtg generate -c my-client --test -s altinn:serviceowner/instances.read --exchange tt02
```

To exchange a Maskinporten token you already have, use `mtg exchange`. It
needs `--env tt02` or `--env prod`, and reads the token from stdin:

```sh
echo "$TOKEN" | mtg exchange --env tt02 --raw
mtg exchange --env prod < token.txt
```

You can also pass the token as an argument (`mtg exchange --env tt02 <token>`),
but stdin is preferred: a token passed as an argument ends up in your shell
history and in the process list. An argument of `-` means stdin. If no token
is piped in or given as an argument, mtg exits with an error instead of
waiting for input.

## Troubleshooting

Add `--log-level debug` to any command to see more. For `mtg generate`, that
is the signed grant and the raw responses from Maskinporten and Altinn. For
`mtg exchange`, it is the exchange URL and Altinn's raw response.

**Debug output includes tokens and the signed grant.** Treat it as a secret:
don't paste it into issues, chats or anywhere public.

When you report a problem, include the output of `mtg --version`.

Some errors and what they mean:

- `no token on stdin (when piping from 'mtg generate', pass --raw to it)`:
  without `--raw`, `mtg generate` writes the token to stderr, so nothing
  reaches the pipe.
- `no token given: pipe a token in or pass it as an argument`: `mtg exchange`
  had no token argument, and stdin was a terminal (or `/dev/null`).
- `unknown Altinn environment` or `Environment "..." was not recognized`: use
  `tt02` or `prod`.
- On Linux, the keychain is the Secret Service (for example GNOME Keyring).
  Storing or reading credentials fails if no Secret Service is running.

## License

MIT, see [LICENSE](LICENSE).
