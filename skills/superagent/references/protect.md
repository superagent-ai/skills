# Step 2: Protect objects

Each section names what the object is, how it is created, the settings worth
discussing with the user, and what it costs. Always read current settings
before changing them, change only what the user asked for, and confirm
anything that starts billable or automatic work. Sites (Site Guard and Script
Guard) are in [sites.md](sites.md).

Credit costs: PR scan 1 per scan; Dependency Validation and Image Validation 5
per run; Red Teaming report 500 per report; Context Guardrails 1 per item;
Script Guard 1 per new script version; Site Guard 1 per 10,000 requests.
Contributor Trust, contributor agreements, and Runtime Guardrails use no
credits. Check `get_usage` for the remaining balance.

## Repositories

Created by connecting GitHub or Bitbucket ([sources.md](sources.md)). There is
no create tool. `list_repositories` returns each repository with its current
settings; `repository_id` is the GitHub repository ID as a string.

Recommended starting point for an application repository, after confirmation:

| Protection | Fields | Suggested start |
| --- | --- | --- |
| PR security scans | `pr_scan_enabled`, `pr_scan_base_branches`, `pr_scan_max_runs_per_pull_request`, `pr_scan_allowed_actors`, `pr_scan_custom_instructions` | On, default branch only, a run limit per pull request |
| Supply-chain scans | `supply_chain_enabled`, `supply_chain_base_branches`, `supply_chain_max_runs_per_pull_request` | On |
| Dependency Validation (Dependabot and Renovate security PRs) | `dependency_validation_enabled` and its branch, run-limit, bot, and label fields | On if the repository uses either bot |
| Contributor Trust | `contributor_trust_enabled`, `trusted_authors` | On for public repositories |
| Advisory triage | `advisory_triage_enabled` | On |
| Clean-scan comments | `clean_scan_comment_enabled` | User preference |
| Automatic Red Teaming | `red_team_mode` (`off`, `release`, `tag`, `daily`, `weekly`, `monthly`), `red_team_custom_goal_prompt`, `red_team_attack_scenario` | `release` or `weekly`; each run is a 500-credit report |

Branch lists take up to 20 exact names; an empty list means all branches. Run
limits take a positive integer or `null` for unlimited. A `409` means a
concurrent update; read the settings again and retry.

One-off test: `create_repository_report` after confirmation.
Attack scenarios to focus a run: `list_attack_scenarios`,
`save_attack_scenario`.

Docs: https://www.superagent.sh/docs/concepts/repositories,
https://www.superagent.sh/docs/products/pr-scanning,
https://www.superagent.sh/docs/products/red-teaming/repositories

## Applications

A running web application or API that Red Teaming tests from the outside.

- Create in the dashboard ([Applications](https://www.superagent.sh/app/applications)
  → **Add new**) or with `create_application` (name, URL, and optionally the
  source repository).
- Give it test credentials and a test email address so Red Teaming can reach
  authenticated features. The user enters credentials in the dashboard; never
  pass real user credentials through chat.
- Optional application inventory: `discover_application_inventory`,
  `list_application_inventory`, `add_application_inventory_hosts`, and
  `update_application_inventory_asset`, or import hosts from Cloudflare.
- Schedule: `update_application` with `red_team_schedule` (`daily`, `weekly`,
  `monthly`, `off`). Configure the target and credentials first.
- One-off test: `create_web_app_report` after confirmation.

Only test applications the user owns or is authorized to test.

Docs: https://www.superagent.sh/docs/concepts/applications,
https://www.superagent.sh/docs/products/red-teaming/applications

## Container images

Requires an Amazon ECR or Google Artifact Registry connection.

1. `list_image_connections` → `discover_images` to see repositories in the
   registry.
2. `create_image` for each image to track.
3. `update_image` to bound the work: `tracked_tags`, `tag_patterns`,
   `newest_versions`, `max_runs_per_day`, and `auto_validate` (validates new
   advisories automatically, 5 credits per run).
4. `list_image_versions` and `list_image_advisories` show what was found.
   `create_image_report` runs a validation now, after confirmation.

Docs: https://www.superagent.sh/docs/products/image-validation

## AI agents

Two complementary protections:

- **Runtime Guardrails** watch and enforce rules on a coding or AI agent as it
  runs. Create the agent in the dashboard
  ([Agents](https://www.superagent.sh/app/agents) → **Connect agent**) or with
  `create_agent`. The dashboard shows a one-time pairing command the user runs
  on the agent's machine. Then manage groups and rules (`create_agent_group`,
  `create_agent_rule`, `generate_agent_rule`, `validate_agent_rule`,
  `set_agent_group_rules`, built-in rule modes) and review
  `list_agent_alerts`. Every rule, group, and mode change takes effect on
  connected clients; confirm first.
- **Agent Red Teaming** tests an agent's behavior from the outside:
  `create_agent_report` after confirmation, or a `red_team_schedule` on the
  agent.

Docs: https://www.superagent.sh/docs/products/runtime-guardrails,
https://www.superagent.sh/docs/products/red-teaming/agents

## Infrastructure logs

An owner adds a source at
[Infrastructure](https://www.superagent.sh/app/infrastructure) → **Add
source**, then points a Vercel Log Drain or an OpenTelemetry (OTLP/HTTP)
exporter at the source URL it shows, authenticated with an organization API
key. Superagent analyzes logs and escalates incidents.

MCP manages existing sources (`update_infrastructure_source`: `enabled`,
`name`, `application_group`, `environment`) and incidents (`list_incidents`,
`get_incident`, `update_incident_triage`).

Docs: https://www.superagent.sh/docs/infrastructure-log-sources

## Telemetry export

Send Superagent security events to Datadog, Grafana, or any OTLP endpoint.
The destination's API key would pass through the agent if set with
`create_telemetry_endpoint`, so have the user create the endpoint in
[Telemetry](https://www.superagent.sh/app/telemetry). The agent can then run
`test_telemetry_endpoint` and manage non-secret fields.

Docs: https://www.superagent.sh/docs/telemetry

## One-off checks

No stored object is needed for these:

| Check | Tool | Notes |
| --- | --- | --- |
| A package before installing it | `scan_package` | Supply-chain risk. A full test is `create_package_report` (500 credits). |
| A public skill | `scan_skill` | skills.sh or public GitHub; needs the GitHub App. |
| A public MCP server repository | `scan_mcp` | Public GitHub; needs the GitHub App. |
| A public file or web page | `scan_file`, `get_context_score` | Public URLs only. |
| An email or chat message | `scan_email`, `scan_message` | Only content the user authorized for remote analysis. |
| A contributor | `get_contributor_trust`, `scan_contributor_trust` | Free. |
