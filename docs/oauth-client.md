# OAuth Upstream Client

## What it does

When a remote MCP server over HTTP/SSE requires OAuth 2.1 authentication, the gateway can act as an OAuth client using the Authorization Code + PKCE flow. Without this, users would have to manually obtain a static bearer token and paste it into `http_headers`.

The module `oauth_client.py` handles:

- Generating a PKCE `code_verifier` / `code_challenge` pair
- Opening the browser for the Authorization Code flow
- Capturing the callback via a loopback HTTP server on `localhost`
- Exchanging the authorization code for an access token
- Storing tokens on disk and auto-refreshing them when expired

The gateway injects the resulting `Authorization: Bearer <token>` header automatically on every upstream HTTP/SSE request to that server.

---

## Configuration example

Add OAuth client fields to your server entry in `gateway.toml`:

```toml
[servers.my-remote]
url = "https://mcp.example.com/sse"
oauth_client_id = "my-app-id"
oauth_authorization_endpoint = "https://auth.example.com/authorize"
oauth_token_endpoint = "https://auth.example.com/token"
oauth_scopes = ["mcp:read", "mcp:write"]
```

All three endpoint fields (`oauth_client_id`, `oauth_authorization_endpoint`, `oauth_token_endpoint`) must be present for OAuth to be active. `oauth_scopes` is optional.

---

## Logging in

After configuring the server, run:

```sh
mcpwarden-gate oauth-login my-remote --policy gateway.toml
```

This will:

1. Print and open a browser with the authorization URL
2. Wait for the browser to redirect back to `http://127.0.0.1:9876/callback`
3. Exchange the authorization code for a token
4. Save the token to disk
5. Print a confirmation with the token expiry time

Once logged in, the gateway injects the bearer token automatically. When the token expires and a refresh token is available, the gateway refreshes it transparently.

If the browser does not open automatically, the URL is printed — visit it manually.

---

## Token storage location and security notes

Tokens are stored as JSON files in:

```
$XDG_DATA_HOME/mcpwarden-gate/oauth_tokens/   (if XDG_DATA_HOME is set)
~/.local/share/mcpwarden-gate/oauth_tokens/   (default)
```

Each file is named after the server (special characters replaced with `_`) and written with mode `0600` (owner-read-only). The directory is created with mode `0700`.

**Tokens are stored unencrypted.** Protect the state directory:

- Do not place it on a shared filesystem
- Do not commit it to version control
- Consider full-disk encryption on the host

---

## Limitations

- **No dynamic client registration** — `client_id` must be pre-registered with the authorization server
- **No device flow** — a browser and loopback network access are required
- **Loopback redirect only** — the redirect URI is always `http://127.0.0.1:<redirect_port>/callback` (default port 9876)
- **Single user** — one token per server name; no multi-user support
- **No PKCS#11 or OS keychain** — tokens are stored in plain JSON files
