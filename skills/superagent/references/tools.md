# Superagent MCP tools

The connected server is the source of truth: read its tool list and input
schemas before calling anything, because tools and fields change. This map
groups the tools by job and marks the ones that need confirmation.

Legend: **R** read-only; **W** changes configuration or data (confirm);
**$** spends credits or starts billable work (confirm with the cost);
**!** destructive or changes enforcement (confirm with the consequence).

## Orientation and usage

| Tool | | Use |
| --- | --- | --- |
| `get_usage`, `get_usage_breakdown` | R | Credits used and remaining, by product |
| `analyze_pr_usage` | R | PR scan volume and spend by repository |

The usage tools share a limit of 10 requests a minute and one active query
per organization.

## Findings and reports

| Tool | | Use |
| --- | --- | --- |
| `list_findings`, `get_finding` | R | Filter by kind, `triage_status`, severity, and date |
| `list_finding_comments` | R | Discussion shared with the dashboard |
| `create_finding_comment`, `update_finding_comment` | W | Record evidence, decisions, and PR links |
| `delete_finding_comment` | W ! | |
| `update_finding_triage` | W | Set status; `resolved` needs a `triage_resolution` |
| `triage_finding` | W $ | Automated triage |
| `delete_finding` | W ! | Permanent |
| `list_reports`, `get_report` | R | |
| `update_report_review_status` | W | |
| `create_repository_report`, `create_web_app_report`, `create_agent_report`, `create_package_report` | W $ | Red Teaming, 500 credits each |
| `list_attack_scenarios`, `save_attack_scenario` | R / W | Focus a Red Teaming run |
| `get_dependency_update` | R | Dependency Validation result |
| `list_incidents`, `get_incident` | R | Infrastructure incidents |
| `update_incident_triage` | W | |

## Settings for protected objects

| Tool | | Use |
| --- | --- | --- |
| `list_repositories`, `get_repository_settings` | R | |
| `update_repository_settings` | W $ | PR scans, supply chain, Dependency Validation, Contributor Trust, Red Teaming schedule |
| `list_sites`, `get_site` | R | Cloudflare and Vercel sites |
| `update_site` | W $ | Script Guard on or off (`monitoring_enabled`), Cloudflare only |
| `get_site_guard` | R | Never returns the scanner header value |
| `update_site_guard` | W $ ! | Partial update: enable, mode, sensitivity, block duration, decoys, allowlist, rotate scanner header |
| `list_infrastructure_sources`, `get_infrastructure_source` | R | |
| `update_infrastructure_source` | W $ | Enable, rename, group, environment |

## Applications

| Tool | | Use |
| --- | --- | --- |
| `list_applications`, `get_application` | R | |
| `create_application`, `update_application` | W $ | `red_team_schedule` starts recurring reports |
| `list_application_inventory`, `discover_application_inventory` | R | |
| `add_application_inventory_hosts`, `update_application_inventory_asset` | W | |

## Container images

| Tool | | Use |
| --- | --- | --- |
| `list_image_connections`, `discover_images`, `list_images`, `get_image`, `list_image_versions`, `list_image_advisories`, `list_image_report_events` | R | |
| `create_image`, `update_image` | W $ | `auto_validate` starts validations |
| `refresh_image`, `create_image_report` | W $ | |
| `cancel_image_report` | W | |
| `delete_image`, `delete_image_report` | W ! | |

## AI agents and Runtime Guardrails

| Tool | | Use |
| --- | --- | --- |
| `list_agents`, `get_agent` | R | |
| `create_agent`, `update_agent` | W $ | Schedules start agent Red Teaming |
| `list_agent_clients`, `get_agent_client` | R | Machines running the client |
| `create_agent_client`, `update_agent_client`, `create_agent_pairing_token`, `set_agent_client_groups` | W ! | Changes which rules apply |
| `revoke_agent_client` | W ! | |
| `list_agent_groups`, `get_agent_group` | R | |
| `create_agent_group`, `update_agent_group`, `set_agent_group_rules`, `set_agent_group_builtin_rules` | W ! | Effective on connected clients |
| `delete_agent_group` | W ! | |
| `list_agent_rules`, `get_agent_rule`, `list_agent_builtin_rules`, `get_agent_builtin_rule` | R | |
| `generate_agent_rule`, `validate_agent_rule` | R | Draft and check a rule before saving |
| `create_agent_rule`, `update_agent_rule`, `delete_agent_rule` | W ! | |
| `set_agent_builtin_rule_mode`, `restore_agent_builtin_rule` | W ! | |
| `list_agent_alerts`, `get_agent_alert` | R | |

## Context Guardrails and Contributor Trust

| Tool | | Use |
| --- | --- | --- |
| `get_context_score` | $ | Web page score |
| `scan_file`, `scan_email`, `scan_message`, `scan_skill`, `scan_mcp`, `scan_package` | $ | 1 credit per item; send only authorized content |
| `get_contributor_trust`, `get_contributor_trust_scan` | R | |
| `scan_contributor_trust` | W | Free |

## Telemetry export

| Tool | | Use |
| --- | --- | --- |
| `list_telemetry_endpoints`, `get_telemetry_endpoint` | R | |
| `test_telemetry_endpoint` | W | Sends a test event |
| `create_telemetry_endpoint`, `update_telemetry_endpoint` | W | Prefer the dashboard when a destination secret is involved |
| `delete_telemetry_endpoint` | W ! | |

## Security Graph

When the deployment exposes Security Graph, tools such as `list_assets`,
`get_context`, `get_neighbors`, `list_changes`, `get_vulnerability_catalog`,
and the finding classification tools give shared security context across
products. Agents that investigate or remediate return a structured report
through the report tools the server exposes (`create_report`,
`submit_finding`, `finish_report`). Use the generated schema; do not invent
fields. Every call needs a short `intent`.

## Not available through MCP

Integrations, sites, log sources, webhook targets, Slack, API keys, and
personal notification preferences are managed only in the dashboard. Say so
and give the page instead of attempting a workaround.
