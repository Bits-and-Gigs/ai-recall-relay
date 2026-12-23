# AI Recall Relay

A lightweight WebSocket tunnel relay that lets AI clients reach MCP servers running on users' local machines. It includes an OAuth 2.1 (PKCE) flow so clients like Claude Desktop can connect through a browser approval page rather than requiring manual config file editing.

## Privacy

All AI Recall data (memories, the database, the embedding model) is stored locally on your computer or self-hosted server and is never persisted by the relay.

**Desktop/relay mode:** MCP requests from AI clients travel to the relay over HTTPS and are forwarded to your local app over an encrypted WebSocket tunnel (WSS). The relay terminates TLS, so request content is visible to it in transit — it is not end-to-end encrypted. However, the relay never logs or stores memory content. Only aggregate request counts and payload sizes are tracked per license key for abuse detection.

**Docker/self-hosted mode:** Nothing passes through the relay except a license registration call at startup and a daily heartbeat (license key + instance ID only). All MCP traffic goes directly between AI clients and your server — the relay never sees your memory content.

In both modes, the relay holds only an in-memory map of active connections that is cleared on every restart.

**Logs:** the relay's logs never contain license keys, MCP URLs, access tokens or client IP addresses. Where a log line needs to name a connection, it uses a short one-way ID (`k-` plus 10 hex characters, a keyed hash of the license key or connection ID) that can't be turned back into the key. Request URLs are logged without their query strings.

Your email address is stored by our payment processor (not this server) in association with your license key. It may be used to contact you if abuse is detected.

> **Note:** This privacy policy applies only to the official relay at `https://relay.airecall.app`. Custom or self-hosted relays may behave differently. If you are using a custom relay URL, make sure you trust the operator of that server.

## Routes

| Method | Path | Description |
|--------|------|-------------|
| `POST` | `/register` | Desktop app checks its license key and gets its MCP URL |
| `POST` | `/license/activate` | Docker startup registration (kicks previous instance) |
| `POST` | `/license/heartbeat` | Docker daily liveness check |
| `WS` | `/tunnel` | App opens persistent WebSocket tunnel (license key in the Authorization header) |
| `GET` | `/.well-known/oauth-authorization-server` | OAuth 2.1 server metadata |
| `GET` | `/.well-known/oauth-protected-resource` | OAuth resource metadata |
| `GET` | `[/{connection}]/authorize` | Browser page with a number, while the app asks its user to allow the login |
| `GET` | `/authorize/status` | That page asks for the answer here |
| `POST` | `/token` | Exchange auth code + PKCE verifier for an access token made by the app |
| `*` | `/{connection}/mcp[/...]` | Proxy AI client requests to the user's local app |

## Deploy on Fly.io

1. Edit `fly.toml` and set your own `app` name.
2. From this directory:
   ```bash
   flyctl launch --no-deploy
   flyctl deploy
   ```

The included `fly.toml` configures `auto_stop_machines = 'off'` — this is required to keep WebSocket tunnels alive across all connected users.

## Run locally

```bash
pip install -r requirements.txt
python server.py --host 0.0.0.0 --port 8080
```

## How it works

1. The local app opens `WS /tunnel` with its license key in a header. Its connection ID is a hash of the key and a random number the app keeps, so the ID doesn't reveal the key and nobody else can claim it.
2. The AI client is pointed at `https://relay.example.com/{connection}/mcp`.
3. On first connection the relay returns a 401 that triggers the OAuth flow. The browser shows a number, the app shows "X wants to connect" with the same number, and nothing happens until the user clicks Allow **in the app**. The app then creates an access token for that client.
4. Subsequent requests carry that token. The relay forwards it over the tunnel without storing it, and the app checks it before answering. The URL alone gives access to nothing.
