# Step 1: Connect sources

All integrations are in the dashboard at
[Integrations](https://www.superagent.sh/app/integrations). Only an
organization owner can connect or configure them, and none can be created
through MCP or the API. The agent's job is to tell the user exactly what to
click and grant, then verify the result with a read-only MCP call.

Grant the least access that covers what the user wants to protect. Extra
access can be added later.

## GitHub (Superagent Security app)

Enables PR scanning, supply-chain scanning, Contributor Trust, Dependency
Validation, repository Red Teaming, and Context Guardrails scans of public
skills and MCP repositories (`scan_skill`, `scan_mcp`).

1. Integrations → **GitHub** → install the **Superagent Security** GitHub App.
2. In GitHub, choose **Only select repositories** and pick the repositories to
   protect, unless the user wants all of them.
3. Verify: `list_repositories` shows them.

Docs: https://www.superagent.sh/docs/connect/github

## Bitbucket Cloud (beta)

Integrations → **Bitbucket** → install the Forge app and authorize. Covers
repository security for Bitbucket workspaces.

Docs: https://www.superagent.sh/docs/connect/bitbucket

## Vercel (beta)

Enables **Site Guard** for Next.js apps hosted on Vercel.

1. Integrations → **Vercel** → **Connect**, which installs the Superagent
   integration in Vercel.
2. In Vercel, give the integration access only to the projects to protect.
3. Superagent reads those projects and their domains, and writes one
   environment variable, `SUPERAGENT_SITE_KEY`, to each project added as a
   site.

Continue in [sites.md](sites.md#on-vercel).

## Cloudflare

One connection serves **Script Guard**, **Site Guard** (no code, deployed as a
Worker), and **application inventory import**.

Connect with **Connect with Cloudflare** (OAuth) or **Use an API token
instead**. For a user API token, limit it to the zones to protect and grant
only what the chosen features need:

| Feature | Permissions |
| --- | --- |
| Application inventory import | Zone:Read, DNS:Read |
| Script Guard | Zone:Read, DNS:Read, **Zone Transform Rules:Edit** |
| Site Guard | All of the above, plus **Account Workers Scripts:Edit**, **Zone Workers Routes:Edit**, **Account Filter Lists:Edit**, **Zone WAF:Edit**, **Zone Analytics:Read** |

The website must already be proxied by Cloudflare (orange cloud). DNS-only
records cannot be set up automatically. Connections made before Site Guard
existed must reconnect to grant the extra permissions. Cloudflare cannot be
disconnected while Site Guard is on for one of its sites.

Docs: https://www.superagent.sh/docs/connect and
https://www.superagent.sh/docs/products/script-guard#connect-cloudflare

## Container registries

Enables **Image Validation**. One connection per provider.

- **Amazon ECR:** deploy the provided CloudFormation stack, which creates a
  read-only role with an external ID.
- **Google Artifact Registry:** keyless Google sign-in, or a service-account
  key with read access.

Verify with `list_image_connections`, then continue in
[protect.md](protect.md#container-images).

## Slack (beta)

Slack is a destination, not a source. See [factory.md](factory.md#slack).

## Nothing to connect

These need no integration:

- **Web applications and APIs:** add them by URL. Cloudflare only helps
  discover hosts.
- **AI agents:** the Runtime Guardrails client is installed on the machine
  that runs the agent.
- **Infrastructure logs:** a log drain or OTLP exporter sends logs to a source
  URL with an API key.
- **One-off scans** of packages, public skills, MCP repositories, files, and
  email through MCP.
