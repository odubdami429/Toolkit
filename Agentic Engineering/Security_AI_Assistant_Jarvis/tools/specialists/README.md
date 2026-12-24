# Specialist prompts

Each folder here holds the system prompt for one Jarvis specialist, named for what it does (`edr`, `idp`,
`productivity_suite`, `email_security`, `brand_protection`, `insider_risk`, `cloud_security`, `siem`, `mdm`,
`source_code`, `web_research`), never for a product. The Mac app review is no longer a specialist: Jarvis runs it
itself with the `app-review` skill (`hermes/skills/app-review/`), calling the EDR, device management and web research
specialists for what they hold.

No specialist has ticket, wiki or enterprise search tools: Jarvis runs those searches itself and passes the results in
the specialist's `context` under a line starting `Internal context (from Jarvis` (`specialist.INTERNAL_CONTEXT_MARKER`).
The prompts read that section wherever they need internal history.

## How a prompt is composed

The server (`tools/app/server.py`) builds a specialist's system prompt at startup from:

1. `<domain>/prompt.md`: the vendor-neutral domain prompt. It is written against the domain contract in
   `tools/app/providers/<domain>/contract.py`: the tool names, parameters, enum values, return fields and statuses
   it relies on all come from there.
2. `<domain>/providers/<adapter>.md` (optional): an addendum for the configured adapter (`<PREFIX>_PROVIDER` in
   `org.env`). If the file exists, it is appended after the domain prompt; if not, the domain prompt stands alone.
3. `corporate_egress.md` (optional, one file for all of them): the organisation's own egress addresses (web proxy,
   zero-trust client, automation platforms, the MDM's cloud, Jarvis's NAT). It is appended to every specialist that
   judges an IP in a person's or a host's activity (EDR, identity provider, productivity suite, insider risk, cloud
   security, SIEM, device management), so a proxy address a product flags as foreign isn't read as unexplained. Copy
   `corporate_egress.example.md` and fill it in; without it nothing is appended. Keep the short list in `SOUL.md`'s
   alert-triage section in step with it.

Both files are rendered with `{{NAME}}` placeholders from `tools/app/org.py`. The allowed names are `ORG_NAME`,
`ORG_EMAIL_DOMAIN`, `ORG_EMAIL_DOMAINS`, `ORG_DOMAINS`, `ORG_SECURITY_TEAM`, `ALERT_BOT_NAME` and
`SANCTIONED_AI_TOOLS`. An unknown
placeholder fails at startup.

## What belongs where

The domain prompt holds the policy: workflow, gates, thresholds, automatic-action rules, output formats. It must
contain no product or vendor names, and every tool name, parameter, enum value and return field it mentions must
exist in the domain contract.

An adapter documents product-specific details in its tool descriptions first (the contracts' `with_primer` puts a
query-language primer into `edr_query`, `search_tickets` and `search_wiki`). An addendum is for whatever the model
still needs that doesn't fit there:

- query-language syntax and worked examples of the standard queries;
- ID and console-link formats;
- how the product's own values map onto the contract's neutral enums (states, verdicts, severities, event names);
- product limits, such as telemetry or audit-log retention.

An addendum never changes policy. It can't relax a gate, a threshold or an automatic-action rule: those stay in the
domain prompt and in the contract's guardrails.

This repository ships no addenda. Don't create a `providers/` folder here unless you're adding a real addendum,
because the server treats any `<adapter>.md` file in that folder as one.
