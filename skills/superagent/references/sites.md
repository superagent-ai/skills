# Sites: Site Guard and Script Guard

A **site** is a website Superagent protects, added under
[DNS](https://www.superagent.sh/app/dns) → **Add site** by an organization
owner. The provider decides what is available:

| Provider | Site Guard | Script Guard |
| --- | --- | --- |
| Cloudflare (proxied zone) | Yes, no code: a decoy Worker and WAF rules | Yes |
| Vercel (Next.js 16+ with `proxy.ts`) | Yes, with the `@superagent-labs/site-guard` package | No |

Sites cannot be added through MCP. After the owner adds one, `list_sites` and
`get_site` show it, and the tools below change its settings.

## Site Guard

Site Guard serves decoys that real users never touch: paths scanners probe
(`/.env`, `/.git/config`, cloud credentials, a fake admin sign-in, debug and
model endpoints), `robots.txt` and page or `llms.txt` lures that point at them,
and "context bombs" that make AI attack agents stop. Each decoy hands out
unique fake credentials, so later use of one is traced to the visitor. A
visitor who touches enough decoys is flagged, and in **Block** mode blocked
from the whole site.

It never replaces a real page: a decoy path is deployed only where the site
returns `404`/`410` or its catch-all page.

### On Cloudflare

1. Cloudflare is connected with the Site Guard permissions
   ([sources.md](sources.md#cloudflare)). Older connections must reconnect.
2. The owner adds the site under DNS → **Add site** → Cloudflare, opens the
   **Site guard** tab, and turns on **Enable**, or the agent calls
   `update_site_guard` with `enabled: true` after confirmation. Decoys go live
   within a minute.

### On Vercel

Prerequisites: a Next.js 16 or later app deployed on Vercel, the Vercel
integration connected with access to the project, and the site added under
DNS → **Add site** → **Vercel** (project and domain). Adding the site writes
`SUPERAGENT_SITE_KEY` to the project for Production and Preview. Never copy
that key into the repository or `.env` files.

The agent then changes the app:

1. Check `next` in `package.json` is 16 or later. If the app still has a
   `middleware.ts`, Next.js 16 replaces it with `proxy.ts`; migrate it rather
   than keeping both.
2. Install the package with the project's package manager (0.3.0 or later):

   ```bash
   npm install @superagent-labs/site-guard
   ```

3. Create `proxy.ts` next to the `app` directory (inside `src/` if the app
   uses one):

   ```ts
   import { siteGuard } from "@superagent-labs/site-guard";

   export default siteGuard();

   export const config = {
     matcher: ["/((?!_next/static|_next/image|favicon.ico).*)"],
   };
   ```

   If the app already has a proxy, keep its logic and wrap it. Site Guard runs
   it for every request it does not answer:

   ```ts
   import { siteGuard } from "@superagent-labs/site-guard";
   import { NextResponse, type NextRequest } from "next/server";

   function proxy(request: NextRequest) {
     // existing proxy logic, unchanged
     return NextResponse.next();
   }

   export default siteGuard({ proxy: (request) => proxy(request as NextRequest) });

   export const config = {
     matcher: ["/((?!_next/static|_next/image|favicon.ico).*)"],
   };
   ```

   Site Guard passes Next.js's own request object (and the event, as the
   second argument) through unchanged, but types it as a standard `Request`.
   The cast is safe; drop it and use `siteGuard({ proxy })` when the existing
   code does not use `NextRequest` fields such as `nextUrl` or `cookies`.
   Keep an existing matcher if there is one, as long as it still sends page
   and decoy paths through the proxy. Excluded paths are neither protected
   nor billed.

4. Show the diff, get approval, then commit through the user's normal flow.
   Typecheck or build if the project has a script for it.
5. Redeploy. Locally, without `SUPERAGENT_SITE_KEY`, the proxy passes every
   request through unchanged, so local development is unaffected.
6. Verify: the site's setup guide in the dashboard gives way to Site Guard's
   settings once the package checks in, and `get_site_guard` reports the site.
   Then turn on **Enable** (or `update_site_guard` with `enabled: true`).

The package fetches settings with the site key and caches them for a minute,
so later setting changes need no redeploy. If Superagent cannot be reached,
requests pass through to the app. To rotate the site key: the site's sidebar
→ **Site key** → **Rotate key**, then redeploy.

### Roll out: Shadow, then Block

Always start in **Shadow**: hits are recorded and visitors who would be
blocked show as **Would block**, but nobody is blocked.

Before suggesting **Block**:

1. Review the visitors list with the user after a few days of real traffic.
2. Add the fixed IP addresses or CIDR ranges of uptime monitors, scanners, and
   pentest tools to the **allowlist** (up to 100 entries).
3. For tools without a fixed IP (CI jobs, hosted pentests), the user copies
   the **Scanner header** name and value from the dashboard into that tool's
   secret store. MCP never returns the value; anyone holding it bypasses
   blocking, so treat it as a secret.
4. Confirm the switch, then call `update_site_guard` with `mode: "block"`.

Superagent's own Red Teaming sends the scanner header automatically.

### Settings

Read current values with `get_site_guard`, and change only the fields the user
asked about with `update_site_guard` (partial updates):

| Setting | Values | Notes |
| --- | --- | --- |
| `enabled` | true / false | Turning off removes Cloudflare decoys, or stops the Vercel package within a minute. |
| `mode` | `shadow` / `block` | Start in shadow. |
| `sensitivity` | `high` (1 decoy) / `medium` (3, default) / `low` (6) | Distinct decoys a visitor must touch within an hour before being acted on and alerted. A sign-in attempt, use of a decoy credential, or a disguised path counts at once. |
| `block_duration` | `1h` (default) / `24h` / `7d` / `30d` / `indefinite` | Applies to new blocks. Members can **Unblock** anyone. |
| Decoy types | scanner paths, `robots.txt` lures, page lures (**Agent lures** on Vercel), context bombs | Turn off a type only with a reason. |
| Allowlist | IPs or CIDRs, up to 100 | Never blocked, recorded as **Allowed**. |
| Scanner header | rotate only | Rotating invalidates the old value immediately. |

Limits: 5,000 active blocked visitors per Cloudflare account or Vercel site;
2,000 hits per site per hour, above which every hit counts as reaching the
sensitivity. Hits are kept 30 days.

Cost: 1 credit per 10,000 requests the site handles while Site Guard is on (on
Vercel, only requests the proxy matcher includes). On the Free plan, Site
Guard turns off when credits run out.

### Alerts

Every member sees flagged visitors in the Home activity feed. To route them to
the software factory, use the `site_guard.visitor_flagged` webhook event or
the Slack **Site guard alerts** category
([factory.md](factory.md)). Each visitor is reported once per site in 24
hours, and again if they escalate.

Docs: https://www.superagent.sh/docs/products/site-guard

## Script Guard

Script Guard watches the JavaScript a website loads. Every hour an isolated
browser captures the site's external scripts, and each new version is diffed
and analyzed in a sandbox for skimming, credential theft, and other malicious
behavior. It also adds a report-only response-header rule through Cloudflare
Transform Rules. It never blocks scripts.

Requirements: a Cloudflare site, proxied (orange cloud), connected with **Zone
Transform Rules:Edit**. Vercel sites cannot use Script Guard.

Setup:

1. The owner adds the site under DNS → **Add site** → Cloudflare, selecting
   the zone and websites. Adding a site does not start monitoring.
2. Turn on **Monitor third-party scripts** on the **Script guard** tab, or
   call `update_site` with `monitoring_enabled: true` after confirmation.
3. Optionally add up to 20 email recipients in the site's settings.

Script statuses: **Clear**, **Suspicious**, **Unknown**, **Queued** or
**Scanning**, **Limited** (daily scan limit reached; resumes at midnight UTC),
**Failed**, and **Reported** or **Uncaptured**. A suspicious script is the one
to act on: identify which vendor or tag manager loads it and remove or pin it.

Cost and limits: 1 credit per new script version analyzed. Archives keep up to
1 GiB and 10,000 versions per site, and 5 GiB and 50,000 versions per
organization.

Alerts: email, the `script_guard.suspicious_script` webhook event, and the
Slack **Script guard alerts** category.

Docs: https://www.superagent.sh/docs/products/script-guard
