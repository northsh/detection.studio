---
icon: edge
title: Cloudflare WAF
description: Hunt ARTEX agents in Cloudflare logs, then block them at the edge.
badges: ["webserver", "cloudflare"]
---

ARTEX is an open-source penetration testing framework in which LLM-driven agents run scanners such as nuclei, ffuf and sqlmap against a target. It was written for authorised testing, but threat actors have adopted it, and [Wiz](https://wiz.io/blog/artex-in-the-wild-storm-0940-expands-targeting-of-it-and-software-vendors) and [Sophos](https://www.sophos.com/blog/backstage-at-an-artex-financial-campaign) have both reported campaigns built on it. Its agents leave fingerprints in web requests: distinctive user agents, probe paths that should never exist, and malformed OAuth callbacks that test how an application handles errors.

Those fingerprints are useful in two places. In your SIEM they answer the question "did these agents visit us before we noticed?", and at the edge they stop the requests before they reach the application. Most teams write a hunting query and a WAF rule separately, and the two drift apart. This page writes the logic once in Sigma and converts it for both.

> [!FIELD] Mandiant, 2023
> The earliest [MOVEit Transfer exploitation](https://cloud.google.com/blog/topics/threat-intelligence/zero-day-moveit-data-theft) Mandiant found was on 27 May 2023, four days before Progress announced the flaw. A WAF rule written after disclosure protects you from then on, while the same logic run over stored web logs tells you whether you were already a victim.

## The rule

The rule uses Sigma's generic `webserver` [log source](/docs/sources), so its fields are the W3C names that every web log maps to: `cs-user-agent` for the user agent, `cs-uri-stem` for the path and `cs-uri-query` for the query string. The indicators come from [ThreatDefence's ARTEX detections](https://github.com/ThreatDefence/agentic-attack-detections), which collect them from public reporting.

```sigma live targets="splunk,athena,esql,cloudflare" focus="5-16"
title: ARTEX agent fingerprints
logsource:
  category: webserver
detection:
  agent:
    cs-user-agent|contains:
      - 'artex-pentest/'
      - 'artex-readonly/'
      - 'ARTEX-worker/'
      - 'spa-api-recon'
  probe:
    cs-uri-stem|contains:
      - 'zzz-nonexistent'
      - 'Notexist-xyz'
  oauth:
    cs-uri-query|contains: 'code=AAAA&state=notvalidb64!!'
  condition: 1 of them
level: high
```
```json events
[
  {"_expect": true, "_note": "An ARTEX agent calls the users API with its pentest user agent", "ClientRequestUserAgent": "artex-pentest/0.4", "ClientRequestPath": "/api/v1/users", "ClientRequestQuery": "", "ClientIP": "203.0.113.50"},
  {"_expect": true, "_note": "An ARTEX worker hits the login page with an uppercase user agent", "ClientRequestUserAgent": "ARTEX-Worker/1.2", "ClientRequestPath": "/login", "ClientRequestQuery": "", "ClientIP": "203.0.113.51"},
  {"_expect": true, "_note": "An agent behind a browser user agent requests a nonexistent probe path", "ClientRequestUserAgent": "Mozilla/5.0 (X11; Linux x86_64)", "ClientRequestPath": "/zzz-nonexistent-4f2a", "ClientRequestQuery": "", "ClientIP": "203.0.113.52"},
  {"_expect": true, "_note": "An agent sends a malformed OAuth callback to test error handling", "ClientRequestUserAgent": "Mozilla/5.0 (X11; Linux x86_64)", "ClientRequestPath": "/oauth/callback", "ClientRequestQuery": "code=AAAA&state=notvalidb64!!", "ClientIP": "203.0.113.53"},
  {"_expect": false, "_note": "A customer browses the team pricing page in a normal browser", "ClientRequestUserAgent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36", "ClientRequestPath": "/pricing", "ClientRequestQuery": "plan=team", "ClientIP": "198.51.100.7"}
]
```
```yaml pipeline focus="3,7-11"
name: Cloudflare Logpush
allowed_backends: [splunk, athena, esql]
priority: 100
transformations:
  - id: logpush_fields
    type: field_name_mapping
    mapping:
      c-ip: ClientIP
      cs-user-agent: ClientRequestUserAgent
      cs-uri-stem: ClientRequestPath
      cs-uri-query: ClientRequestQuery
      cs-method: ClientRequestMethod
      cs-host: ClientRequestHost
      sc-status: EdgeResponseStatus
```
```yaml pipeline target="splunk" focus="7"
name: Logpush in Splunk
priority: 101
transformations:
  - id: logpush_sourcetype
    type: add_condition
    conditions:
      sourcetype: cloudflare:json
```
```yaml pipeline target="athena" focus="7"
name: Logpush in Athena
priority: 101
postprocessing:
  - id: logpush_table
    type: replace
    pattern: '<TABLE>'
    replacement: cloudflare_logs.http_requests
```

The first pipeline maps the W3C names to the fields of Cloudflare's [Logpush](https://developers.cloudflare.com/logs/logpush/) `http_requests` dataset, which is what you have if Cloudflare ships its request logs to your SIEM or to a bucket. The test events are Logpush records, so they use those field names too.

Its `allowed_backends` line keeps it away from the WAF target, which needs the W3C names untouched. The other two pipelines point the query at the right place: a sourcetype in [Splunk](/docs/splunk), or a table in Athena for logs delivered to S3.

The second test event uses `ARTEX-Worker` with a capital W. Sigma matches case-insensitively, and Splunk and Athena keep that promise, Athena by lowering both sides. Switch the target to ES|QL and look at the query: `like` in ES|QL is case-sensitive, so `"*ARTEX-worker/*"` would miss that event in Elastic. The [Elastic](/docs/elastic) track shows how to work around it.

## As a WAF expression

Cloudflare's WAF evaluates custom rules written in the [Rules language](https://developers.cloudflare.com/ruleset-engine/rules-language/), a filter syntax similar to Wireshark's. Each custom rule has an expression and an action, and the expression sees the request as it arrives at the edge. [pySigma-backend-cloudflare](https://github.com/sifex/pySigma-backend-cloudflare) converts Sigma rules into those expressions, and it is the Cloudflare WAF target in the editor above. Switch to it and the query becomes this:

```txt [cloudflare-waf.txt]
lower(http.user_agent) contains "artex-pentest/" or lower(http.user_agent) contains "artex-readonly/" or lower(http.user_agent) contains "artex-worker/" or lower(http.user_agent) contains "spa-api-recon" or lower(http.request.uri.path) contains "zzz-nonexistent" or lower(http.request.uri.path) contains "notexist-xyz" or lower(http.request.uri.query) contains "code=aaaa&state=notvalidb64!!"
```

The backend maps the W3C fields to Cloudflare's own, so `cs-user-agent` becomes `http.user_agent` and `c-ip` becomes `ip.src`. A field it does not know, such as `Image` or `ClientRequestPath`, stops the conversion with an error instead of producing a rule that never matches. That is also why the Logpush pipeline has to stay out of the way.

Before reading on, try to break the case handling. Change the agent selection to `cs-user-agent|cased|contains`, then watch the test events and the WAF expression. One event stops matching, and `lower()` disappears from the user agent clauses.

Cloudflare's string operators are case-sensitive, so a plain `contains` would miss `ARTEX-Worker`. The backend keeps Sigma's promise by wrapping the field in `lower()` and lowering the value too. With `cased`, it drops `lower()` and matches the exact text. The other modifiers follow the same pattern.

| Sigma | Cloudflare | Note |
| --- | --- | --- |
| `contains`, `startswith`, `endswith` | `lower(f) contains`, `starts_with(lower(f), ...)`, `ends_with(lower(f), ...)` | Case-insensitive, like Sigma. |
| `cased` | `contains`, `eq` without `lower()` | The rule asked for an exact case. |
| `re` | `matches` | Rust regex syntax, so no lookarounds or backreferences. `matches` needs a Business or Enterprise plan. |
| `cidr` | `ip.src in {203.0.113.0/24}` | Long lists belong in an [IP list](https://developers.cloudflare.com/waf/tools/lists/) instead. |
| `sc-status` | `http.response.code` | A response field. See the warning below. |

> [!WARNING] Response fields need a response rule
> The backend converts `sc-status` to `http.response.code`, but a request custom rule runs before the origin answers. Cloudflare evaluates response fields in [response custom rules](https://developers.cloudflare.com/waf/custom-rules/), which run in the `http_response_firewall_custom` phase and support only the `block`, `log` and `execute` actions. Every plan gets three per zone. The Terraform output targets the request phase, so move a rule like this one by hand.

## Rules to the edge

One rule is easy to paste into the dashboard. Thirty rules with different actions need a build. The setup below converts a repository of Sigma web rules into one Cloudflare ruleset, where the folder a rule sits in decides its action, and CI deploys it on merge.

<Flow :steps="[
  { label: 'rules/', sub: 'a folder per action', code: true },
  { label: 'sigma convert', sub: 'one run per folder', code: true, via: 'per folder' },
  { label: 'ruleset.json', sub: 'merged in order', code: true, via: 'jq' },
  { label: 'Cloudflare', sub: 'custom rules phase', via: 'PUT on merge', accent: true },
]" />

| Folder | Action | Use it for |
| --- | --- | --- |
| `rules/skip/` | `skip` | Your own traffic, such as uptime monitors, that later rules must not touch |
| `rules/log/` | `log` | New rules soaking before they block anything |
| `rules/block/` | `block` | Tool fingerprints and exploit strings that no real user sends |
| `rules/challenge/` | `managed_challenge` | Reported addresses, whose next tenant may be a customer |

Moving a file between folders is the whole promotion process, so a rule's action is visible in the pull request that changes it.

### Build

The backend applies one `rule_action` to every rule in a run, so the script converts each folder separately with the `rule` format, then merges the results with `jq`.

```bash [build.sh]
#!/usr/bin/env bash
set -euo pipefail
mkdir -p build
for folder in skip log block challenge; do
  action=$folder
  [ "$folder" = challenge ] && action=managed_challenge
  sigma convert -t cloudflare -f rule -O rule_action="$action" -o "build/$folder.json" "rules/$folder"
done
jq -s '{
  description: "Custom rules converted from Sigma",
  rules: map(if .action == "skip" then . + {action_parameters: {ruleset: "current"}} else . end)
}' build/skip.json build/log.json build/block.json build/challenge.json > build/ruleset.json
```

The order of the files in the `jq` call is the order of evaluation. Cloudflare evaluates custom rules [top to bottom](https://developers.cloudflare.com/waf/custom-rules/), and `block` and `managed_challenge` stop evaluation. Skip rules come first so your monitors pass untouched, and log rules come next because `log` never stops evaluation, so they see every request the later rules would act on.

A skip rule needs to say what it skips, which the backend's output leaves out. The `jq` step adds [`ruleset: "current"`](https://developers.cloudflare.com/waf/custom-rules/skip/api-examples/), which skips the remaining custom rules.

With five sample rules, the build produces this, trimmed to the first and last rule:

```json [build/ruleset.json]
{
  "description": "Custom rules converted from Sigma",
  "rules": [
    {
      "action": "skip",
      "description": "Contoso uptime monitor",
      "enabled": true,
      "expression": "starts_with(lower(http.user_agent), \"contosouptime/\") and ip.src in {192.0.2.0/28}",
      "action_parameters": { "ruleset": "current" }
    },
    ...
    {
      "action": "managed_challenge",
      "description": "ARTEX reported infrastructure",
      "enabled": true,
      "expression": "ip.src in {198.51.100.0/24} or ip.src in {203.0.113.0/24}"
    }
  ]
}
```

### Deploy

A `PUT` to the phase entry point [replaces the whole rule list](https://developers.cloudflare.com/ruleset-engine/rulesets-api/update/), which is what you want: a rule deleted from the repository disappears from the zone. The workflow checks and builds on every pull request, and deploys only from `main`.

```yaml [.github/workflows/cloudflare.yml]
name: Cloudflare rules
on:
  pull_request: { paths: ["rules/**", "build.sh"] }
  push: { branches: [main], paths: ["rules/**", "build.sh"] }
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with: { python-version: "3.12" }
      - run: pip install sigma-cli==4.2.0 pysigma-backend-cloudflare==0.1.0
      - run: sigma check --fail-on-error --fail-on-issues rules/
      - run: ./build.sh
      - uses: actions/upload-artifact@v4
        with: { name: ruleset, path: build/ruleset.json }
      - if: github.event_name == 'push'
        env:
          CLOUDFLARE_API_TOKEN: ${{ secrets.CLOUDFLARE_API_TOKEN }}
          ZONE_ID: ${{ vars.CLOUDFLARE_ZONE_ID }}
        run: |
          curl --fail-with-body -X PUT \
            "https://api.cloudflare.com/client/v4/zones/$ZONE_ID/rulesets/phases/http_request_firewall_custom/entrypoint" \
            -H "Authorization: Bearer $CLOUDFLARE_API_TOKEN" \
            -H "Content-Type: application/json" \
            --data @build/ruleset.json
```

The `sigma check`, convert and `jq` steps were run against the sample repository with sigma-cli 4.2.0 and pysigma-backend-cloudflare 0.1.0. The final `curl` needs a real zone and an API token with permission to edit the zone's WAF.

> [!WARNING] The repository owns the phase
> The `PUT` removes any custom rule that is not in the file, including rules someone added in the dashboard. Export the zone's existing custom rules into the repository first, or keep Sigma as the only source of custom rules for that zone. The backend's `terraform` format has the same effect through a `cloudflare_ruleset` resource.

> [!WARNING] Expressions have limits
> A custom rule expression can be at most 4,096 characters and contain at most 64 regular expressions. The backend checks both before it returns, through its `max_expression_length` and `max_regexes` options. Long indicator lists belong in an [IP list](https://developers.cloudflare.com/waf/tools/lists/) that the expression references.

> [!FIELD] Florian Roth, SigmaHQ, 2021
> SigmaHQ's [generic Log4Shell rule](https://github.com/SigmaHQ/sigma/blob/master/rules-emerging-threats/2021/Exploits/CVE-2021-44228/web_cve_2021_44228_log4j.yml) was written on 10 December 2021, and its last revision in February 2022 lists more than twenty strings, many of them [obfuscated](/docs/deeper/encoded#switches-with-many-spellings) forms of the same lookup such as `${${lower:j}ndi:` and `${::-j}`. Exact strings invite this kind of evasion, so the probe paths and user agents here should sit alongside behavioural rules rather than replace them.

## Other targets

Cloudflare is one example of a target that is not a SIEM. The same idea works wherever an engine can evaluate a condition on an event, and several Sigma backends already exist for that purpose.

| Target | What it does with a rule | Backend |
| --- | --- | --- |
| Cribl Stream | Adds the IDs of matching rules to each event in the pipeline, so storage holds the result before anyone searches | [pySigma-backend-cribl](https://github.com/SigmaHQ/pySigma-backend-cribl) |
| CrowdSec | Turns web rules into scenarios that bouncers can enforce on any web server | [pySigma-backend-crowdsec](https://github.com/crowdsecurity/pySigma-backend-crowdsec) |
| Go services | Compiles the rule to an `expr` expression that your own middleware evaluates per request | [pySigma-backend-golangexpr](https://github.com/SigmaHQ/pySigma-backend-golangexpr) |
| Tenzir | Runs rules as a filter inside a streaming pipeline | [Tenzir sigma operator](https://docs.tenzir.com/reference/operators/sigma) |

Each target accepts a different subset of Sigma, just as the WAF refuses fields it has no equivalent for. A good backend refuses what it cannot express, and a good pipeline makes the refusal visible, which the [Pipelines](/docs/pipelines) page shows how to do.

## References

- [ThreatDefence: Agentic attack detections](https://github.com/ThreatDefence/agentic-attack-detections)
- [Mandiant: Zero-day vulnerability in MOVEit Transfer (2023)](https://cloud.google.com/blog/topics/threat-intelligence/zero-day-moveit-data-theft)
- [SigmaHQ: Log4j RCE CVE-2021-44228 Generic](https://github.com/SigmaHQ/sigma/blob/master/rules-emerging-threats/2021/Exploits/CVE-2021-44228/web_cve_2021_44228_log4j.yml)
- [Wiz: ARTEX in the wild](https://wiz.io/blog/artex-in-the-wild-storm-0940-expands-targeting-of-it-and-software-vendors)
- [Cloudflare: Rules language operators](https://developers.cloudflare.com/ruleset-engine/rules-language/operators/)
- [Cloudflare: Custom rules](https://developers.cloudflare.com/waf/custom-rules/)
- [pySigma-backend-cloudflare](https://github.com/sifex/pySigma-backend-cloudflare)
- [pysigma-backend-cloudflare on PyPI](https://pypi.org/project/pysigma-backend-cloudflare/)
- [Cloudflare: Logpush](https://developers.cloudflare.com/logs/logpush/)
- [Sigma taxonomy: webserver](https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-appendix-taxonomy.md)
- [pySigma plugin directory](https://github.com/SigmaHQ/pySigma-plugin-directory)
