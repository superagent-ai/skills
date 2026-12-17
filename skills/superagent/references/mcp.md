# Connect an agent to Superagent MCP

Endpoint: `https://www.superagent.sh/mcp` (Streamable HTTP). Use the `www`
host exactly. The bare `superagent.sh` domain redirects, and some clients fail
on a redirected POST.

## Choose how it signs in

| Who runs the agent | Use | Why |
| --- | --- | --- |
| The user, interactively (Cursor, Claude Code, Codex CLI, an IDE) | **OAuth sign-in** | No key to copy or leak. The client stores and renews its own tokens. |
| Nobody: automations, CI runners, webhook-triggered cloud agents, relays | **Organization API key** | There is no one to complete a browser sign-in. |

OAuth facts to tell the user:

- Only an organization owner can connect a client. The client acts as that
  user, with full access to the organization they choose, including billable
  and destructive tools.
- Tokens work only with the MCP server, not the dashboard or the REST API.
  Access tokens last an hour and renew automatically.
- Connected clients are listed under
  [Settings → Connected MCP clients](https://www.superagent.sh/app/settings#mcp-clients),
  where the user can change a client's organization or disconnect it.

API key facts:

- An owner creates the key at
  [Settings → API keys](https://www.superagent.sh/app/settings#api-keys). It
  can access everything in the organization, so use one dedicated key per
  automation and revoke it if it leaks.
- The user stores it as `SUPERAGENT_API_KEY` in their shell profile, the
  platform's secret store, or the runner's environment. Never in a repository,
  a tracked `.env` file, chat, or command output.

## Setup workflow

1. Identify the client and whether this is a new connection or a fix.
2. Show the exact configuration change or command, and get approval before
   editing configuration or running anything.
3. Apply it. For OAuth, tell the user a browser window will ask them to sign
   in, check the app name, choose an organization, and select **Allow
   access**.
4. Verify: the client lists Superagent tools. Make one read-only call, such as
   `get_usage`, before any product work.

## Client configuration

### Claude Code

```bash
claude mcp add --transport http --scope user superagent https://www.superagent.sh/mcp
```

Then run `/mcp`, select `superagent`, and choose **Authenticate**.

Unattended, after confirming `SUPERAGENT_API_KEY` is exported:

```bash
claude mcp add --transport http --scope user superagent https://www.superagent.sh/mcp \
  --header "Authorization: Bearer $SUPERAGENT_API_KEY"
```

### Cursor

Merge into the existing `mcp.json` (user `~/.cursor/mcp.json`, or the
project's `.cursor/mcp.json` in a trusted repository). Do not replace other
servers.

```json
{
  "mcpServers": {
    "superagent": {
      "url": "https://www.superagent.sh/mcp"
    }
  }
}
```

Cursor then shows a sign-in prompt for the server in its MCP settings.

Unattended, add a header. Remote servers cannot read `envFile`, so the
variable must exist in the environment that launches Cursor:

```json
{
  "mcpServers": {
    "superagent": {
      "url": "https://www.superagent.sh/mcp",
      "headers": { "Authorization": "Bearer ${env:SUPERAGENT_API_KEY}" }
    }
  }
}
```

### Codex CLI

In `~/.codex/config.toml`. The feature flag must appear above every
`[mcp_servers.*]` block:

```toml
experimental_use_rmcp_client = true

[mcp_servers.superagent]
url = "https://www.superagent.sh/mcp"
```

Then sign in with `codex mcp login superagent` and verify with `/mcp`.

Unattended, add `bearer_token_env_var = "SUPERAGENT_API_KEY"` to the block. It
takes the variable's name, not the key, and the variable must be exported
before Codex starts.

### Devin and other hosted agents

In Devin, open **Settings → Connections → MCPs** and add
`https://www.superagent.sh/mcp` as a remote server with an
`Authorization: Bearer <key>` header stored as a protected secret. Other
hosted agents follow the same pattern: remote MCP server, Streamable HTTP,
bearer header from the platform's secret store.

### Any other client

Configure a Streamable HTTP server at `https://www.superagent.sh/mcp`. If the
client supports MCP OAuth, add only the URL and let it sign in. Otherwise
send `Authorization: Bearer $SUPERAGENT_API_KEY` from the client's secret or
environment store.

## Security Graph intent

When the server requires an `intent` field on tool calls, pass a short,
specific description of the security task the call supports, without secrets
or customer data. Example: `"Review open critical findings for acme/api before
the release"`.

## Troubleshooting

| Symptom | Fix |
| --- | --- |
| `401 invalid_token` with OAuth | The sign-in expired or the user no longer owns the chosen organization. Re-authenticate (Claude Code: `/mcp` → **Authenticate**; Codex: `codex mcp login superagent`). |
| `401 invalid_token` with an API key | The key is missing, revoked, or malformed. The header must read `Authorization: Bearer sk_live_...`. |
| Sign-in says only owners can connect | An owner must connect, or make the user an owner. Automations can use an owner's API key. |
| Sign-in says the client's registration is unknown or expired | Remove the server from the client, add it again, and sign in. |
| The client acts for the wrong organization | Change it under Settings → Connected MCP clients, or reconnect and choose another organization. |
| `404` or failed connection | The client points at `superagent.sh/mcp`; use `https://www.superagent.sh/mcp`. |
| Connected but no tools | A proxy strips the `Authorization` header, or the sign-in was not completed. |
| Codex server unavailable | `experimental_use_rmcp_client = true` is missing or below the server blocks. |
| Codex reports a missing token | `bearer_token_env_var` holds the key instead of the variable name. |
| `429` | Wait for `Retry-After`. Usage tools allow 10 requests a minute and one active query per organization. |
